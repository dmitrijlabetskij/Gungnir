use crate::{
    Engine, ExitConfig, RUN_DIR, effective_uid, find_engine, find_system_tool, masque,
    parse_exit_uri, proxy, read_private_file_as, render_sing_box_config, render_xray,
    replace_host, require_root, secure_write,
    warp::{self, ProbeCore, Strategy},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Seek, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}};
use std::time::{Duration, Instant};

pub const MAX_NODES: usize = 10_000;
const WIDTH: usize = 32;
const RECHECK: Duration = Duration::from_secs(45);

#[derive(Debug, Serialize, Deserialize)]
pub enum Event {
    Ready,
    Stage(String),
    Results(Vec<Sample>),
    Error(String),
    Finished,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Sample {
    pub index: usize,
    pub ms: Option<u32>,
}

#[derive(Default, Deserialize, Serialize)]
struct Score {
    health: f64,
    reach: f64,
    latency: f64,
    observations: u32,
}

pub(crate) struct History {
    path: PathBuf,
    values: BTreeMap<String, Score>,
}

impl History {
    pub(crate) fn load(uid: u32) -> Self {
        // Use the physical gateway/interface to keep observations for different networks apart.
        let mut routes = Vec::new();
        if let Some(ip) = find_system_tool("ip") {
            for family in ["-4", "-6"] {
                if let Ok(output) = Command::new(&ip).args([family, "-j", "route", "show", "default"]).output() {
                    if let Ok(entries) = serde_json::from_slice::<Vec<Value>>(&output.stdout) {
                        routes.extend(entries.into_iter().map(|route| {
                            format!("{family}:{}:{}", route["dev"], route["gateway"])
                        }));
                    }
                }
            }
        }
        routes.sort_unstable();
        let mut hash = DefaultHasher::new();
        routes.hash(&mut hash);
        let path = Path::new(RUN_DIR).join(format!("warp-quality-{uid}-{:x}.json", hash.finish()));
        let values = read_private_file_as(&path, effective_uid()).ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        Self { path, values }
    }

    pub(crate) fn weight(&self, strategy: Strategy) -> f64 {
        let Some(score) = self.values.get(&strategy.label()) else { return 0.55; };
        let confidence = (f64::from(score.observations) / 5.0).min(1.0);
        let quality = score.health * 0.45 + score.reach * 0.45 + 0.10 / (1.0 + score.latency / 150.0);
        quality * confidence + 0.55 * (1.0 - confidence)
    }

    pub(crate) fn health(&mut self, strategy: Strategy, latency: Option<u32>) {
        let score = self.values.entry(strategy.label()).or_insert(Score {
            health: 0.5, reach: 0.5, latency: 300.0, observations: 0,
        });
        score.health = 0.55 * score.health + 0.45 * f64::from(latency.is_some());
        if let Some(latency) = latency {
            score.latency = 0.75 * score.latency + 0.25 * f64::from(latency);
        }
        score.observations = score.observations.saturating_add(1);
    }

    pub(crate) fn reach(&mut self, strategy: Strategy, successes: usize, total: usize) {
        if total == 0 { return; }
        let score = self.values.entry(strategy.label()).or_insert(Score {
            health: 0.5, reach: 0.5, latency: 300.0, observations: 0,
        });
        score.reach = 0.65 * score.reach + 0.35 * successes as f64 / total as f64;
    }

    pub(crate) fn save(&self) {
        if let Ok(data) = serde_json::to_vec(&self.values) {
            let _ = secure_write(&self.path, &data);
        }
    }
}

fn send(out: &mut impl Write, event: Event) -> Result<(), String> {
    serde_json::to_writer(&mut *out, &event).map_err(|e| e.to_string())?;
    writeln!(out).and_then(|_| out.flush()).map_err(|e| e.to_string())
}

pub fn root_run(request: &Path, registration: &Path, engines: &Path, choice: Engine, mode: masque::Mode) -> Result<(), String> {
    require_root()?;
    if [request, registration, engines].iter().any(|path| !path.is_absolute()) {
        return Err("нужны абсолютные пути к данным проверки".into());
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    send(&mut out, Event::Ready)?;
    let cancelled = AtomicBool::new(false);
    // The stdin pipe belongs to the UI. EOF cancels even if the whole UI process is closed.
    // Do not join the reader on a normal exit, since the UI may still own the write end.
    let cancelled = std::sync::Arc::new(cancelled);
    let monitor = cancelled.clone();
    std::thread::Builder::new().spawn(move || {
        let _ = io::stdin().read(&mut [0]);
        monitor.store(true, Ordering::Relaxed);
    }).map_err(|e| e.to_string())?;
    let result = run(request, registration, engines, choice, mode, &cancelled, &mut out);
    if cancelled.load(Ordering::Relaxed) {
        return Ok(());
    }
    match result {
        Ok(()) => send(&mut out, Event::Finished),
        Err(error) => send(&mut out, Event::Error(error)),
    }
}

fn run(
    request: &Path, registration: &Path, engines: &Path, choice: Engine, mode: masque::Mode,
    cancel: &AtomicBool, out: &mut impl Write,
) -> Result<(), String> {
    let uid = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok()).unwrap_or_else(effective_uid);
    let bytes = read_private_file_as(request, uid)?;
    let uris: Vec<String> = serde_json::from_slice(&bytes).map_err(|_| "не удалось прочитать профили подписки")?;
    if uris.is_empty() || uris.len() > MAX_NODES {
        return Err(format!("подписка должна содержать от 1 до {MAX_NODES} серверов"));
    }
    let nodes: Vec<_> = uris.into_iter().map(|uri| {
        let exit = parse_exit_uri(&uri)?;
        let engine = choice.resolve(&exit).or_else(|_| Engine::Auto.resolve(&exit))?;
        Ok((exit, engine))
    }).collect::<Result<_, String>>()?;
    let binaries = Binaries::new(engines, &nodes)?;
    let curl = find_system_tool("curl").ok_or("для проверки MASQUE нужен curl")?;
    let auth = proxy::Probe::prepare()?;
    let mut batch = Batch { binaries, nodes: &nodes, cancel, curl, auth, dns: HashMap::new() };
    send(out, Event::Stage("Запуск MASQUE для проверки подписки".into()))?;
    masque::with_subscription_tunnel(registration, engines, mode, uid, cancel, || {
        batch.run(out)
    })
}

fn vps_address(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
            && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_loopback() && !ip.is_unicast_link_local()
            && !ip.is_unspecified() && !ip.is_multicast(),
    }
}

fn stopped(cancel: &AtomicBool) -> bool { cancel.load(Ordering::Relaxed) }

fn failed(indices: &[usize]) -> Vec<Sample> {
    indices.iter().map(|&index| Sample { index, ms: None }).collect()
}

struct Binaries {
    sing: Option<PathBuf>,
    xray: Option<PathBuf>,
}

impl Binaries {
    fn new(dir: &Path, nodes: &[(ExitConfig, Engine)]) -> Result<Self, String> {
        let locate = |engine: Engine| match nodes.iter().any(|(_, item)| *item == engine) {
            true => find_engine(engine.name(), Some(dir)).map(Some)
                .ok_or_else(|| format!("не найдено ядро {}", engine.name())),
            false => Ok(None),
        };
        Ok(Self { sing: locate(Engine::SingBox)?, xray: locate(Engine::Xray)? })
    }
}

struct Batch<'a> {
    binaries: Binaries,
    nodes: &'a [(ExitConfig, Engine)],
    cancel: &'a AtomicBool,
    curl: PathBuf,
    auth: proxy::Probe,
    dns: HashMap<String, (Instant, Vec<IpAddr>)>,
}

struct Resolved {
    index: usize,
    exit: ExitConfig,
}

impl Batch<'_> {
    fn run(&mut self, out: &mut impl Write) -> Result<(), String> {
        let mut working = vec![false; self.nodes.len()];
        let mut misses = vec![0u8; self.nodes.len()];
        let mut pending = (0..self.nodes.len()).collect::<Vec<_>>();
        let mut failed_cursor = 0;
        let mut initial = true;
        loop {
            if stopped(self.cancel) { return Ok(()); }
            send(out, Event::Stage(format!("Проверка через MASQUE · {} серверов", pending.len())))?;
            let ipv6 = masque::tunnel_has_ipv6();
            for chunk in pending.chunks(WIDTH) {
                if stopped(self.cancel) { return Ok(()); }
                let deadline = Instant::now() + RECHECK;
                loop {
                    if stopped(self.cancel) { return Ok(()); }
                    if Instant::now() >= deadline {
                        return Err("MASQUE нестабилен. Повторите проверку".into());
                    }
                    if masque::connected() {
                        let results = self.check(chunk, ipv6)?;
                        if masque::connected() {
                            self.report(results, &mut working, &mut misses, out)?;
                            break;
                        }
                    }
                    send(out, Event::Stage("Ожидание переподключения MASQUE".into()))?;
                    while !masque::connected() && !stopped(self.cancel) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if stopped(self.cancel) { return Ok(()); }
                    if !masque::connected() { return Err("MASQUE не переподключился. Повторите проверку".into()); }
                }
            }
            if initial && !working.iter().any(|&ok| ok) {
                return Err("ни один сервер подписки не ответил через MASQUE".into());
            }
            initial = false;
            send(out, Event::Stage("Наблюдение · перепроверка серверов через MASQUE".into()))?;
            let deadline = Instant::now() + RECHECK;
            while !stopped(self.cancel) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            pending.clear();
            pending.extend(working.iter().enumerate().filter_map(|(i, &ok)| ok.then_some(i)));
            for _ in 0..working.len().min(WIDTH) {
                if !working[failed_cursor] { pending.push(failed_cursor); }
                failed_cursor = (failed_cursor + 1) % working.len();
            }
        }
    }

    fn report(
        &self, results: Vec<Sample>, working: &mut [bool], misses: &mut [u8], out: &mut impl Write,
    ) -> Result<(), String> {
        let updates: Vec<_> = results.into_iter().filter(|result| {
            let i = result.index;
            if result.ms.is_some() {
                misses[i] = 0;
                working[i] = true;
            } else if working[i] {
                misses[i] += 1;
                if misses[i] < 2 { return false; }
                working[i] = false;
            }
            true
        }).collect();
        if !updates.is_empty() { send(out, Event::Results(updates))?; }
        Ok(())
    }

    fn check(&mut self, indices: &[usize], ipv6: bool) -> Result<Vec<Sample>, String> {
        let mut missing: Vec<_> = indices.iter().map(|&i| self.nodes[i].0.endpoint().0)
            .filter(|host| self.dns.get(*host).is_none_or(|(expires, _)| *expires <= Instant::now())).collect();
        missing.sort_unstable();
        missing.dedup();
        let cancel = self.cancel;
        let lookups = parallel(missing.len(), |i| {
            if stopped(cancel) { return Ok(Vec::new()); }
            masque::addresses(missing[i], ipv6)
                .map(|mut addresses| {
                    addresses.retain(|&ip| vps_address(ip));
                    addresses
                })
        });
        for (host, addresses) in missing.into_iter().zip(lookups) {
            let addresses = addresses?;
            let ttl = if addresses.is_empty() { 8 } else { 180 };
            self.dns.insert(host.to_owned(), (Instant::now() + Duration::from_secs(ttl), addresses));
        }

        let mut results = failed(indices);
        for address_index in 0..2 {
            if stopped(self.cancel) { break; }
            for engine in [Engine::SingBox, Engine::Xray] {
                let targets: Vec<_> = results.iter().enumerate().filter_map(|(at, result)| {
                    let (exit, wanted) = &self.nodes[result.index];
                    if *wanted != engine || result.ms.is_some() {
                        return None;
                    }
                    let addr = self.dns.get(exit.endpoint().0)?.1.iter().filter(|addr| ipv6 || addr.is_ipv4()).nth(address_index)?;
                    Some(Resolved { index: at, exit: replace_host(exit.clone(), addr.to_string()) })
                }).collect();
                self.group(&targets, engine, &mut results)?;
            }
        }
        Ok(results)
    }

    fn group(&self, targets: &[Resolved], engine: Engine, results: &mut [Sample]) -> Result<(), String> {
        if targets.is_empty() || stopped(self.cancel) { return Ok(()); }
        match self.start_core(targets, engine)? {
            Some((_core, ports)) => {
                let measurements = parallel(targets.len(), |i| self.measure(ports[i]));
                for (target, ms) in targets.iter().zip(measurements) {
                    results[target.index].ms = ms;
                }
            }
            None if targets.len() > 1 => {
                // A malformed node must not prevent other profiles in that core from starting.
                let middle = targets.len() / 2;
                self.group(&targets[..middle], engine, results)?;
                self.group(&targets[middle..], engine, results)?;
            }
            None => {}
        }
        Ok(())
    }

    fn start_core(&self, targets: &[Resolved], engine: Engine) -> Result<Option<(ProbeCore, Vec<u16>)>, String> {
        let (binary, args) = if engine == Engine::Xray {
            (self.binaries.xray.as_ref(), ["run", "-config", "stdin:"])
        } else {
            (self.binaries.sing.as_ref(), ["run", "-c", "/dev/stdin"])
        };
        let binary = binary.ok_or("не найдено ядро проверки")?;
        let sockets = targets.iter().map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0))).collect::<io::Result<Vec<_>>>()
            .map_err(|e| format!("не удалось выделить порты проверки: {e}"))?;
        let ports = sockets.iter().map(|socket| socket.local_addr().map(|addr| addr.port()))
            .collect::<io::Result<Vec<_>>>().map_err(|e| e.to_string())?;
        let config = render_group(targets, engine, &ports, &self.auth.password)?;
        let input = config_input(&config)?;
        drop(sockets);
        let mut child = ProbeCore(Command::new(binary).args(args).env("GOMAXPROCS", "2")
            .stdin(Stdio::from(input)).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| e.to_string())?);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !stopped(self.cancel) {
            if child.0.try_wait().map_err(|e| e.to_string())?.is_some() { return Ok(None); }
            if TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).is_ok() { return Ok(Some((child, ports))); }
            std::thread::sleep(Duration::from_millis(35));
        }
        if stopped(self.cancel) { return Ok(None); }
        Err(format!("ядро {} не открыло порты проверки за отведённое время", engine.name()))
    }

    fn measure(&self, port: u16) -> Option<u32> {
        if stopped(self.cancel) { return None; }
        let mut cmd = Command::new(&self.curl);
        cmd.args(["--disable", "--silent", "--fail", "--noproxy", "",
            "--proxy", &format!("socks5h://127.0.0.1:{port}"), "--proto", "=https",
            "--connect-timeout", "3", "--max-time", "4", "--max-filesize", "8192",
            "--output", "/dev/null", "--write-out", "%{time_starttransfer} %{http_code}", warp::CHECK_URL]);
        let auth = config_input(&format!("proxy-user = {:?}\n", format!("{}:{}", proxy::USER, self.auth.password))).ok()?;
        cmd.args(["--config", "-"]);
        let mut child = ProbeCore(cmd.stdin(Stdio::from(auth)).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stopped(self.cancel) && Instant::now() < deadline {
            if let Some(status) = child.0.try_wait().ok()? {
                if !status.success() { return None; }
                let mut output = String::new();
                child.0.stdout.take()?.take(128).read_to_string(&mut output).ok()?;
                let (time, code) = output.split_once(' ')?;
                let time: f64 = time.parse().ok()?;
                let code: u16 = code.parse().ok()?;
                return (time.is_finite() && (200..300).contains(&code)).then(|| (time * 1000.0).round() as u32);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

// Keep credentials off the command line and avoid a blocking write into an engine's stdin pipe.
pub(crate) fn config_input(config: &str) -> Result<std::fs::File, String> {
    config_input_bytes(config.as_bytes())
}

pub(crate) fn config_input_bytes(config: &[u8]) -> Result<std::fs::File, String> {
    let fd = unsafe { libc::memfd_create(c"warp-vps-probe".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("не удалось создать временный конфиг: {}", io::Error::last_os_error()));
    }
    let mut input = unsafe { std::fs::File::from_raw_fd(fd) };
    input.write_all(config).and_then(|_| input.rewind())
        .map_err(|e| format!("не удалось подготовить конфиг для проверки: {e}"))?;
    Ok(input)
}

fn render_group(targets: &[Resolved], engine: Engine, ports: &[u16], password: &str) -> Result<String, String> {
    let mut inbounds = Vec::new();
    let mut outbounds = if engine == Engine::Xray { vec![json!({"tag":"blocked","protocol":"blackhole"})] } else { Vec::new() };
    let mut rules = Vec::new();
    for (i, target) in targets.iter().enumerate() {
        let text = if engine == Engine::Xray {
            render_xray(&target.exit)?
        } else {
            render_sing_box_config(&target.exit, engine, None, false)
        };
        let mut config: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let mut inbound = config["inbounds"][0].take();
        let mut outbound = config["outbounds"][0].take();
        let from = format!("probe-{i}");
        let to = format!("vps-{i}");
        inbound["tag"] = json!(from);
        outbound["tag"] = json!(to);
        let port = ports[i];
        if engine == Engine::Xray {
            inbound["port"] = json!(port);
            inbound["settings"]["auth"] = json!("password");
            inbound["settings"]["accounts"] = json!([{"user":proxy::USER,"pass":password}]);
            rules.push(json!({"type":"field","inboundTag":[from],"outboundTag":to}));
        } else {
            inbound["listen_port"] = json!(port);
            inbound["users"] = json!([{"username":proxy::USER,"password":password}]);
            rules.push(json!({"inbound":from,"action":"route","outbound":to}));
        }
        inbounds.push(inbound);
        outbounds.push(outbound);
    }
    let config = if engine == Engine::Xray {
        json!({"log":{"loglevel":"error"},"inbounds":inbounds,"outbounds":outbounds,"routing":{"rules":rules}})
    } else {
        rules.push(json!({"action":"reject"}));
        json!({"log":{"level":"error"},"inbounds":inbounds,"outbounds":outbounds,"route":{"rules":rules}})
    };
    Ok(config.to_string())
}

fn parallel<T: Send, F: Fn(usize) -> T + Sync>(count: usize, f: F) -> Vec<T> {
    assert!(count <= WIDTH);
    let results = Mutex::new(Vec::with_capacity(count));
    let next = AtomicUsize::new(0);
    let worker = || {
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count { break; }
            let value = f(index);
            results.lock().unwrap().push((index, value));
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..count {
            let _ = std::thread::Builder::new().spawn_scoped(scope, &worker);
        }
        worker();
    });
    let mut results = results.into_inner().unwrap();
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, value)| value).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_five_thousand_jobs_with_a_bounded_worker_count() {
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let mut values = Vec::new();
        for start in (0..5_000).step_by(WIDTH) {
            values.extend(parallel(WIDTH.min(5_000 - start), |index| {
                let count = active.fetch_add(1, Ordering::Relaxed) + 1;
                peak.fetch_max(count, Ordering::Relaxed);
                std::thread::yield_now();
                active.fetch_sub(1, Ordering::Relaxed);
                start + index
            }));
        }
        assert!(peak.load(Ordering::Relaxed) <= WIDTH);
        assert!(values.into_iter().eq(0..5_000));
    }

    fn two_targets() -> Vec<Resolved> {
        (0..2).map(|index| Resolved {
            index,
            exit: parse_exit_uri(&format!("vless://c0a406f4-3c39-4ea6-8515-e96228ead6a9@192.0.2.{}:443?type=tcp&security=tls&sni=example.com", index + 1)).unwrap(),
        }).collect()
    }

    #[test]
    fn isolates_each_probe_route() {
        for engine in [Engine::SingBox, Engine::Xray] {
            let config: Value = serde_json::from_str(&render_group(&two_targets(), engine, &[23000, 23001], "test-password").unwrap()).unwrap();
            let nodes = config["inbounds"].as_array().unwrap();
            assert_eq!(nodes[0]["tag"], "probe-0");
            assert_eq!(nodes[1]["tag"], "probe-1");
            if engine == Engine::Xray {
                assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
                assert_eq!(config["routing"]["rules"][1]["outboundTag"], "vps-1");
            } else {
                assert_eq!(config["route"]["rules"][1]["outbound"], "vps-1");
                assert_eq!(config["route"]["rules"][2]["action"], "reject");
            }
        }
    }

    #[test]
    #[ignore = "requires the bundled sing-box and Xray binaries"]
    fn bundled_cores_accept_multi_server_probe_configurations() {
        let directory = PathBuf::from(std::env::var_os("WARP_TEST_ENGINE_DIR").unwrap());
        for (engine, args) in [
            (Engine::SingBox, &["check", "-c", "/dev/stdin"][..]),
            (Engine::Xray, &["run", "-test", "-config", "stdin:"][..]),
        ] {
            let data = render_group(&two_targets(), engine, &[23000, 23001], "test-password").unwrap();
            let output = Command::new(directory.join(engine.name())).args(args)
                .stdin(Stdio::from(config_input(&data).unwrap())).output().unwrap();
            assert!(output.status.success(), "{}: {}\n{}", engine.name(), String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        }
    }
}
