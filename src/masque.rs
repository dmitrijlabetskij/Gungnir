use crate::{
    ExitConfig, RUN_DIR, SYSTEM_PATH, config_dir, effective_uid, ensure_config_dir, executable_dir,
    find_engine, find_system_tool, interface_exists, read_private_file_as, replace_host, secure_write,
};
use crate::relay::{self, CONSUMER_SNI, Split, TEAM_SNI};
use serde_json::Value;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const INTERFACE: &str = "warp";
const RULE: &str = "7788";
const TABLE: &str = "42768";
const ROUTE_STATE: &str = "masque-routes";
const PROFILE: &str = "masque.json";
const H2_DEFAULT: Ipv4Addr = Ipv4Addr::new(162, 159, 198, 2);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Http2,
    Http3,
}

impl Mode {
    pub fn parse(mode: &str) -> Result<Self, String> {
        match mode {
            "auto" => Ok(Self::Auto),
            "masque-h2" => Ok(Self::Http2),
            "masque-h3" => Ok(Self::Http3),
            _ => Err("выберите auto, masque-h2 или masque-h3".into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http2 => "masque-h2",
            Self::Http3 => "masque-h3",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Авто",
            Self::Http2 => "MASQUE HTTP/2 · разделение ClientHello",
            Self::Http3 => "MASQUE HTTP/3 · QUIC",
        }
    }

    pub fn load() -> Result<Self, String> {
        let path = config_dir().join("warp-transport");
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_private_file_as(&path, effective_uid())?;
                let saved = std::str::from_utf8(&bytes).map_err(|_| "не удалось прочитать транспорт WARP")?.trim();
                if saved == "awg" { Ok(Self::Auto) } else { Self::parse(saved) }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::Auto),
            Err(error) => Err(format!("не удалось прочитать транспорт WARP: {error}")),
        }
    }

    pub fn save(self) -> Result<(), String> {
        secure_write(&config_dir().join("warp-transport"), self.name().as_bytes())
    }

    pub fn uses_relay(self) -> bool {
        self != Self::Http3
    }
}

pub fn profile_path() -> PathBuf { config_dir().join(PROFILE) }

fn load_profile(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 64 * 1024 {
        return Err("профиль MASQUE превышает 64 КиБ".into());
    }
    let config: Value = serde_json::from_slice(bytes).map_err(|_| "профиль usque должен быть JSON")?;
    for field in ["private_key", "endpoint_pub_key"] {
        if config[field].as_str().is_none_or(str::is_empty) {
            return Err(format!("в профиле MASQUE отсутствует {field}"));
        }
    }
    for (field, ipv6) in [("ipv4", false), ("ipv6", true)] {
        let address = config[field].as_str().unwrap_or("").parse::<IpAddr>();
        if !address.is_ok_and(|address| address.is_ipv6() == ipv6) {
            return Err(format!("в профиле MASQUE отсутствует корректный адрес {field}"));
        }
    }
    for (field, ipv6) in [("endpoint_v4", false), ("endpoint_v6", true),
        ("endpoint_h2_v4", false), ("endpoint_h2_v6", true)] {
        if let Some(value) = config.get(field) {
            let text = value.as_str().ok_or_else(|| format!("{field} должен быть строкой"))?;
            if !text.is_empty() && !text.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6() == ipv6 && !ip.is_loopback() && !ip.is_unspecified()) {
                return Err(format!("в профиле MASQUE некорректный адрес {field}"));
            }
        }
    }
    Ok(config)
}

pub fn check_profile(path: &Path, uid: u32) -> Result<(), String> {
    let bytes = read_private_file_as(path, uid).map_err(|_| "сначала зарегистрируйте или импортируйте профиль MASQUE")?;
    load_profile(&bytes)?;
    Ok(())
}

fn save_profile(bytes: &[u8]) -> Result<(), String> {
    let mut config = load_profile(bytes)?;
    // The local tunnel consumes the enrolled private key and endpoint pin. No API bearer token is needed.
    config.as_object_mut().unwrap().remove("access_token");
    secure_write(&profile_path(), &serde_json::to_vec(&config).map_err(|e| e.to_string())?)
}

pub fn import(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("не удалось прочитать профиль usque: {e}"))?;
    save_profile(&bytes)?;
    println!("Профиль MASQUE сохранён. Выберите транспорт в меню WARP.");
    Ok(())
}

pub fn register() -> Result<(), String> {
    ensure_config_dir()?;
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW).open(config_dir().join("masque-register.lock"))
        .map_err(|e| format!("не удалось открыть lock-файл MASQUE: {e}"))?;
    lock.lock().map_err(|e| format!("не удалось заблокировать регистрацию MASQUE: {e}"))?;
    if profile_path().exists() {
        load_profile(&read_private_file_as(&profile_path(), effective_uid())?)?;
        println!("Профиль MASQUE уже сохранён.");
        return Ok(());
    }

    let binary = find_engine("usque", executable_dir().as_deref())
        .ok_or("usque не найден. Запустите новую AppImage или установите usque")?;
    let directory = config_dir().join("masque-registration");
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("не удалось создать каталог регистрации: {e}")),
    }
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
    if !metadata.is_dir() || metadata.uid() != effective_uid() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("каталог регистрации MASQUE должен принадлежать пользователю и иметь права 0700".into());
    }

    let path = std::path::absolute(directory.join("device.json")).map_err(|e| e.to_string())?;
    // A previous attempt may already have saved the device. Retry the local import in that case.
    if !path.try_exists().map_err(|e| e.to_string())? {
        let timeout = find_system_tool("timeout").ok_or("для регистрации нужна команда timeout")?;
        let result = Command::new(timeout).args(["--kill-after=2s", "35s"])
            .arg(binary).arg("--config").arg(&path).args(["register", "--accept-tos", "--name", crate::APP_NAME])
            .stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
        if !result.status.success() {
            let text = String::from_utf8_lossy(&result.stderr).to_ascii_lowercase();
            let reason = if text.contains("429") || text.contains("too many requests") {
                "Cloudflare ограничил регистрацию (HTTP 429)"
            } else if text.contains("403") || text.contains("forbidden") {
                "Cloudflare отклонил регистрацию (HTTP 403)"
            } else if text.contains("lookup") || text.contains("no such host") {
                "DNS не смог разрешить адрес Cloudflare"
            } else if result.status.code() == Some(124) {
                "истекло время ожидания Cloudflare"
            } else if text.contains("failed to enroll") {
                "Cloudflare не принял ключ устройства MASQUE"
            } else {
                "не удалось зарегистрировать устройство через usque"
            };
            return Err(format!("Регистрация MASQUE: {reason}. Можно импортировать действующий JSON usque"));
        }
    }
    let metadata = fs::symlink_metadata(&path).map_err(|e| format!("usque не создал профиль: {e}"))?;
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err("некорректные права созданного профиля MASQUE".into());
    }
    fs::set_permissions(&path, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    save_profile(&read_private_file_as(&path, effective_uid())?)?;
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(directory);
    println!("Регистрация MASQUE сохранена. Выберите VPS и подключитесь.");
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    endpoint: SocketAddr,
    split: Option<Split>,
    sni: &'static str,
    small_initial: bool,
}

impl Candidate {
    fn label(self) -> &'static str {
        match self.split {
            Some(Split::Tcp) => "MASQUE HTTP/2 · TCP split",
            Some(Split::TlsRecords) => "MASQUE HTTP/2 · TLS records",
            None if self.small_initial => "MASQUE HTTP/3 · QUIC 1200",
            None => "MASQUE HTTP/3 · QUIC",
        }
    }

    fn args(self) -> Vec<&'static str> {
        let mut args = vec!["nativetun", "--interface-name", INTERFACE, "--always-reconnect", "--reconnect-delay", "3s",
            "--sni-address", self.sni];
        if self.split.is_some() {
            args.push("--http2");
        } else if self.endpoint.is_ipv6() {
            args.push("--ipv6");
        }
        if self.small_initial {
            args.extend(["--initial-packet-size", "1200"]);
        }
        args
    }

    fn config(self, mut profile: Value) -> Value {
        if self.split.is_some() {
            profile["endpoint_h2_v4"] = Value::String(Ipv4Addr::LOCALHOST.to_string());
        }
        profile
    }

    fn description(self) -> String {
        format!("{} {} ({})", self.label(), self.endpoint, self.sni)
    }
}

fn candidates(profile: &Value, mode: Mode) -> Vec<Candidate> {
    let ip = |field: &str| profile[field].as_str().and_then(|value| value.parse::<IpAddr>().ok());
    let mut result = Vec::new();
    if mode.uses_relay() {
        let endpoints = [Some(ip("endpoint_h2_v4").unwrap_or(H2_DEFAULT.into())), ip("endpoint_h2_v6")];
        for sni in [CONSUMER_SNI, TEAM_SNI] {
            for endpoint in endpoints.into_iter().flatten() {
                for split in [Split::Tcp, Split::TlsRecords] {
                    result.push(Candidate { endpoint: SocketAddr::new(endpoint, 443), split: Some(split), sni, small_initial: false });
                }
            }
        }
    }
    if mode != Mode::Http2 {
        let endpoints = [ip("endpoint_v4"), ip("endpoint_v6")];
        let quic = |port, small_initial| endpoints.into_iter().flatten().map(move |ip| Candidate {
            endpoint: SocketAddr::new(ip, port), split: None, sni: CONSUMER_SNI, small_initial,
        });
        let early_position = usize::from(mode == Mode::Auto);
        result.splice(early_position..early_position,
            quic(443, false).chain(quic(443, true)).chain(quic(4443, false)));
        result.extend(quic(8443, false).chain(quic(500, false)));
    }
    result
}

pub fn start(
    profile: &Path, uid: u32, binary: &Path, relay: &Path, mode: Mode, log: &Path,
    cancel: &AtomicBool, mut verify_vps: impl FnMut(IpAddr, String) -> Result<(), String>,
) -> Result<String, String> {
    let profile = load_profile(&read_private_file_as(profile, uid)?)?;
    let mut candidates = candidates(&profile, mode);
    if candidates.is_empty() {
        return Err("в профиле MASQUE нет адресов для выбранного транспорта".into());
    }
    let mut ipv6_routes = std::collections::BTreeMap::new();
    candidates.retain(|candidate| !candidate.endpoint.is_ipv6() || *ipv6_routes.entry(candidate.endpoint.ip())
        .or_insert_with(|| ip(&["-6", "route", "get", &candidate.endpoint.ip().to_string()])
            .is_ok_and(|output| output.status.success())));
    if candidates.is_empty() {
        return Err("в выбранном режиме MASQUE доступен только IPv6, но маршрута до Cloudflare нет".into());
    }
    let mut history = crate::sweep::History::load(uid, "masque");
    let mut ranked: Vec<_> = candidates.into_iter().map(|candidate| {
        (history.weight(&candidate.description()), candidate)
    }).collect();
    ranked.sort_by(|(left, _), (right, _)| right.total_cmp(left));
    let mut errors = Vec::new();
    for (_, candidate) in ranked {
        if cancel.load(Ordering::Relaxed) {
            return Err("запуск MASQUE отменён".into());
        }
        let started = Instant::now();
        let mut warp_latency = None;
        let result = connect_candidate(&profile, binary, relay, candidate, log, cancel, &mut |endpoint, state| {
            warp_latency = Some(started.elapsed().as_millis() as u32);
            verify_vps(endpoint, state)
        });
        let description = candidate.description();
        if !cancel.load(Ordering::Relaxed) {
            history.health(&description, warp_latency);
            if warp_latency.is_some() {
                history.reach(&description, usize::from(result.is_ok()), 1);
            }
            history.save();
        }
        match result {
            Ok(()) => return Ok(description),
            Err(error) => {
                crate::cleanup_masque_attempt(Path::new(RUN_DIR))
                    .map_err(|cleanup| format!("{error}. Очистка попытки MASQUE: {cleanup}"))?;
                let detail = format!("{description}: {error}");
                if let Ok(mut log) = crate::open_append(log) {
                    let _ = writeln!(log, "{detail}");
                }
                errors.push(detail);
            }
        }
    }
    Err(format!("Не удалось установить требуемое соединение через MASQUE. {}", errors.join(". ")))
}

fn path(name: &str) -> PathBuf { Path::new(RUN_DIR).join(name) }

fn connect_candidate(
    profile: &Value, binary: &Path, relay_binary: &Path, candidate: Candidate, log: &Path,
    cancel: &AtomicBool, verify_vps: &mut impl FnMut(IpAddr, String) -> Result<(), String>,
) -> Result<(), String> {
    let ipv6 = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .is_ok_and(|value| value.trim() == "0");
    ensure_route_slot(ipv6)?;
    let config = path(PROFILE);
    secure_write(&config, &serde_json::to_vec(&candidate.config(profile.clone())).map_err(|e| e.to_string())?)?;
    let connect_hook = create_hook("masque-connect", b"#!/bin/sh\numask 022\n: > /run/warp-vps-client/masque-up\n")?;
    let disconnect_hook = create_hook("masque-disconnect", b"#!/bin/sh\nrm -f -- /run/warp-vps-client/masque-up\n")?;
    let output = crate::open_append(log)?;
    let offset = output.metadata().map_err(|e| e.to_string())?.len();
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config).args(candidate.args());
    let run_dir = Path::new(RUN_DIR);
    let mut state = String::from("transport=masque\n");
    if let Some(split) = candidate.split {
        let (mut child, port) = relay::spawn(relay_binary, candidate.endpoint, candidate.sni, split, log)?;
        crate::record_process(run_dir, &mut state, "relay", &mut child)?;
        command.arg("--connect-port").arg(port.to_string());
    } else {
        command.arg("--connect-port").arg(candidate.endpoint.port().to_string());
    }
    if !ipv6 {
        command.arg("--no-tunnel-ipv6");
    }
    let mut usque = command.arg("--on-connect").arg(connect_hook).arg("--on-disconnect").arg(disconnect_hook)
        // usque honors proxy environment settings. The only dial target in H2 must be our local relay.
        .env_clear().env("PATH", SYSTEM_PATH).process_group(0).stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone().map_err(|e| e.to_string())?)).stderr(Stdio::from(output))
        .spawn().map_err(|error| format!("не удалось запустить usque: {error}"))?;
    crate::record_process(run_dir, &mut state, "usque", &mut usque)?;
    let result = (|| {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut routes = false;
        while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
            if usque.try_wait().map_err(|e| e.to_string())?.is_some() {
                break;
            }
            if candidate.split.is_some() && !crate::process_matches(&state, "relay", relay::BINARY) {
                return Err("ретранслятор MASQUE завершился при запуске".into());
            }
            if !routes && interface_exists(INTERFACE) && connected() {
                install_routes(ipv6)?;
                routes = true;
            }
            if routes && connected() && health()? {
                verify_vps(candidate.endpoint.ip(), state)?;
                return Ok(());
            }
            thread::sleep(Duration::from_millis(120));
        }
        if connected() {
            return Err("CONNECT-IP открыт, но тестовый HTTPS-запрос через WARP не прошёл".into());
        }
        Err(describe_failure(log, offset, interface_exists(INTERFACE), candidate.split.is_some()))
    })();
    if result.is_err() {
        let _ = usque.kill();
        let _ = usque.wait();
    }
    result
}

fn create_hook(name: &str, data: &[u8]) -> Result<PathBuf, String> {
    let hook = path(name);
    secure_write(&hook, data)?;
    fs::set_permissions(&hook, Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(hook)
}

fn describe_failure(log: &Path, offset: u64, interface_ready: bool, http2: bool) -> String {
    use std::io::{Read, Seek};
    let text = (|| {
        let mut log = fs::File::open(log).ok()?;
        log.seek(io::SeekFrom::Start(offset)).ok()?;
        let mut text = String::new();
        log.take(32 * 1024).read_to_string(&mut text).ok()?;
        Some(text.to_ascii_lowercase())
    })().unwrap_or_default();
    if text.contains("masque relay: tcp 443:") {
        "ретранслятор не смог открыть TCP-соединение с адресом Cloudflare на порту 443".into()
    } else if text.contains("masque relay: некорректный clienthello") {
        "ретранслятор получил некорректный ClientHello или неожиданное имя Cloudflare".into()
    } else if text.contains("certificate") || text.contains("public key mismatch") || text.contains("tls") && text.contains("handshake") {
        "TLS-рукопожатие или проверка ключа Cloudflare не прошли".into()
    } else if text.contains("unexpected status") {
        "Cloudflare не открыл CONNECT-IP".into()
    } else if !interface_ready {
        "usque не поднял IP-интерфейс".into()
    } else if http2 {
        "TLS/CONNECT-IP через ретранслятор не завершились".into()
    } else {
        "QUIC/CONNECT-IP не завершились".into()
    }
}

pub fn with_subscription_tunnel<T>(
    profile: &Path, engines: &Path, mode: Mode, uid: u32, cancel: &AtomicBool,
    action: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let run_dir = Path::new(RUN_DIR);
    let _lock = crate::lock_runtime(run_dir)?;
    if let Ok(state) = fs::read_to_string(run_dir.join("state")) {
        if crate::state_value(&state, "transport") == Some("masque") && crate::connection_active(&state) {
            return action();
        }
        return Err("сначала отключите прежнее подключение WARP".into());
    }
    if has_runtime() || interface_exists(INTERFACE) || interface_exists("sb-tun") || run_dir.join("warp.conf").exists() {
        return Err("сначала отключите прежнее подключение WARP".into());
    }
    if !Path::new("/dev/net/tun").exists() {
        return Err("для MASQUE нужен /dev/net/tun".into());
    }
    check_profile(profile, uid)?;
    let bin = run_dir.join("subscription-bin");
    crate::ensure_root_owned_dir(&bin)?;
    let result = (|| {
        let usque = crate::copy_engine("usque", engines, &bin)?;
        let relay = bin.join(relay::BINARY);
        if mode.uses_relay() {
            let helper = std::env::current_exe().map_err(|e| e.to_string())?;
            crate::copy_runtime_binary(relay::BINARY, &helper, &relay)?;
        }
        let log = run_dir.join("client.log");
        start(profile, uid, &usque, &relay, mode, &log, cancel, |_, _| Ok(()))?;
        action()
    })();
    let cleanup = crate::cleanup_masque_attempt(run_dir).and_then(|_| {
        crate::remove_runtime_file(&bin.join("usque"))?;
        crate::remove_runtime_file(&bin.join(relay::BINARY))?;
        fs::remove_dir(&bin).map_err(|error| error.to_string())
    });
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(format!("не удалось остановить временный MASQUE: {error}")),
        (Err(error), Err(cleanup)) => Err(format!("{error}. Очистка временного MASQUE: {cleanup}")),
    }
}

pub fn tunnel_has_ipv6() -> bool {
    fs::read_to_string("/proc/net/if_inet6").is_ok_and(|text| text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let address = fields.next().unwrap_or_default();
        !address.starts_with("fe80") && fields.last() == Some(INTERFACE)
    }))
}

pub fn connected() -> bool { path("masque-up").is_file() && interface_exists(INTERFACE) }

fn tunnel_curl(args: &[&str]) -> Result<Output, String> {
    let curl = find_system_tool("curl").ok_or("для MASQUE нужен curl")?;
    Command::new(curl).args([
        "--disable", "--silent", "--fail", "--noproxy", "*", "--proto", "=https",
        "--interface", "if!warp", "--connect-timeout", "2", "--max-time", "3", "--max-filesize", "16384",
    ]).args(args).output().map_err(|e| e.to_string())
}

fn health() -> Result<bool, String> {
    let response = tunnel_curl(&[warp_check_url()])?;
    Ok(response.status.success() && String::from_utf8_lossy(&response.stdout)
        .lines().any(|line| matches!(line.trim(), "warp=on" | "warp=plus")))
}

fn warp_check_url() -> &'static str { crate::warp::CHECK_URL }

fn dns(host: &str, record: &str) -> Result<Vec<IpAddr>, String> {
    let result = tunnel_curl(&[
        "--resolve", "cloudflare-dns.com:443:1.1.1.1", "--header", "accept: application/dns-json",
        "--get", "--data-urlencode", &format!("name={host}"), "--data-urlencode", &format!("type={record}"),
        "https://cloudflare-dns.com/dns-query",
    ])?;
    Ok(if result.status.success() { crate::warp::dns_addresses(&result.stdout, record) } else { Vec::new() })
}

pub fn addresses(host: &str, ipv6: bool) -> Result<Vec<IpAddr>, String> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(if address.is_ipv4() || ipv6 { vec![address] } else { Vec::new() });
    }
    let ipv4 = dns(host, "A")?;
    let ipv6 = if ipv6 { dns(host, "AAAA")? } else { Vec::new() };
    Ok(ipv4.iter().take(1).chain(ipv6.iter()).chain(ipv4.iter().skip(1)).take(2).copied().collect())
}

pub fn resolve_vps(exit: &ExitConfig, endpoint: IpAddr) -> Result<ExitConfig, String> {
    let (host, _) = exit.endpoint();
    let address = match host.parse::<IpAddr>() {
        Ok(address) => address,
        Err(_) => {
            let ipv4 = dns(host, "A")?.into_iter().find(|&ip| ip != endpoint);
            match ipv4 {
                Some(ip) => ip,
                None => dns(host, "AAAA")?.into_iter().find(|&ip| ip != endpoint)
                    .ok_or_else(|| format!("MASQUE подключён, но DNS через WARP не вернул адрес VPS {host}"))?,
            }
        }
    };
    if address == endpoint {
        return Err("адрес VPS совпадает с внешней точкой MASQUE".into());
    }
    Ok(replace_host(exit.clone(), address.to_string()))
}

fn ip(args: &[&str]) -> Result<Output, String> {
    let binary = find_system_tool("ip").ok_or("для MASQUE нужен iproute2")?;
    Command::new(binary).args(args).env("LC_ALL", "C").output().map_err(|e| e.to_string())
}

fn checked(args: &[&str]) -> Result<Output, String> {
    let output = ip(args)?;
    if output.status.success() { Ok(output) } else {
        Err(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()))
    }
}

fn families(ipv6: bool) -> impl Iterator<Item = &'static str> {
    std::iter::once("-4").chain(ipv6.then_some("-6"))
}

fn ensure_route_slot(ipv6: bool) -> Result<(), String> {
    for family in families(ipv6) {
        let rules = checked(&[family, "-j", "rule", "show"])?;
        let rules: Vec<Value> = serde_json::from_slice(&rules.stdout).map_err(|_| "не удалось прочитать правила маршрутизации")?;
        if rules.iter().any(|rule| rule["priority"].as_u64() == RULE.parse().ok()) {
            return Err(format!("приоритет ip rule {RULE} уже занят"));
        }
        let routes = ip(&[family, "-j", "route", "show", "table", TABLE])?;
        if routes.status.success() {
            let routes: Vec<Value> = serde_json::from_slice(&routes.stdout).map_err(|_| "не удалось прочитать таблицу MASQUE")?;
            if !routes.is_empty() {
                return Err(format!("таблица маршрутизации {TABLE} уже занята"));
            }
        } else if !String::from_utf8_lossy(&routes.stderr).contains("FIB table does not exist") {
            return Err("не удалось проверить доступность таблицы MASQUE".into());
        }
    }
    Ok(())
}

fn install_routes(ipv6: bool) -> Result<(), String> {
    secure_write(&path(ROUTE_STATE), if ipv6 { b"dual\n" } else { b"ipv4\n" })?;
    for family in families(ipv6) {
        checked(&[family, "route", "add", "default", "dev", INTERFACE, "table", TABLE])?;
        checked(&[family, "rule", "add", "pref", RULE, "oif", INTERFACE, "lookup", TABLE])?;
    }
    Ok(())
}

pub fn cleanup() -> Result<(), String> {
    let route_state = match fs::read_to_string(path(ROUTE_STATE)) {
        Ok(state) => Some(state),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("не удалось прочитать состояние маршрутов MASQUE: {error}")),
    };
    if let Some(state) = route_state {
        for family in families(state.trim() != "ipv4") {
            let output = ip(&[family, "rule", "del", "pref", RULE, "oif", INTERFACE, "lookup", TABLE])?;
            let error = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() && !error.contains("No such file or directory") {
                return Err(format!("не удалось убрать правило MASQUE: {}", error.trim()));
            }
        }
        crate::remove_runtime_file(&path(ROUTE_STATE))?;
    }
    for file in [PROFILE, "masque-up", "masque-connect", "masque-disconnect"] {
        crate::remove_runtime_file(&path(file))?;
    }
    Ok(())
}

pub fn has_runtime() -> bool { path(ROUTE_STATE).exists() || path(PROFILE).exists() }

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn uses_distinct_pinned_endpoints_and_transports() {
        let profile = json!({"endpoint_v4":"162.159.198.1","endpoint_v6":"2606:4700:100::1"});
        let dial = candidates(&profile, Mode::Http2);
        assert_eq!(dial[0].split, Some(Split::Tcp));
        assert_eq!(dial[1].split, Some(Split::TlsRecords));
        assert!(dial.iter().all(|candidate| candidate.split.is_some()));
        assert_eq!(dial[0].config(profile.clone())["endpoint_h2_v4"], "127.0.0.1");
        assert_eq!(dial[0].endpoint, SocketAddr::new(H2_DEFAULT.into(), 443));
        assert!(dial[0].args().contains(&"--http2"));
        assert!(!dial[0].args().contains(&"--insecure"));
        let quic = candidates(&profile, Mode::Http3);
        assert_eq!(quic[1].endpoint, "[2606:4700:100::1]:443".parse().unwrap());
        assert!(quic[1].args().contains(&"--ipv6"));
        assert!(!quic[1].args().contains(&"--http2"));
        assert!(dial.last().unwrap().args().contains(&TEAM_SNI));
        assert_eq!(quic.iter().map(|candidate| candidate.endpoint.port()).collect::<Vec<_>>(),
            [443, 443, 443, 443, 4443, 4443, 8443, 8443, 500, 500]);
        assert!(quic[2].args().ends_with(&["--initial-packet-size", "1200"]));
        assert!(!quic[0].args().contains(&"--initial-packet-size"));
        assert!(quic.iter().all(|candidate| candidate.split.is_none()));
        let auto = candidates(&profile, Mode::Auto);
        assert_eq!(auto[0], dial[0]);
        assert_eq!(auto[1..7], quic[..6]);
        assert_eq!(auto[7..7 + dial.len() - 1], dial[1..]);
        assert_eq!(auto[7 + dial.len() - 1..], quic[6..]);
    }
}
