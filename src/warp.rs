mod registration;
pub use registration::{automatic as register_account, import_official, root_official};

use crate::{Engine, ExitConfig, RUN_DIR, SYSTEM_PATH, config_dir, effective_uid, find_engine,
    find_system_tool, interface_exists, lock_runtime, privilege, proxy,
    read_exit_profile, read_private_file_as, render_sing_box_config, render_xray, replace_host,
    require_root, secure_write, validate_warp_config, warp_path};
use serde_json::Value;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AUTO_MARKER: &str = "# warp-vps: auto";
pub const MANUAL_MARKER: &str = "# warp-vps: manual";
pub(crate) const CHECK_URL: &str = "https://1.1.1.1/cdn-cgi/trace";
const MASKS: [(&str, &str); 3] = [
    ("WireGuard", ""),
    ("STUN", "I1 = <b 0x000100002112a442><r 12>\n"),
    ("AmneziaWG", "Jc = 4\nJmin = 40\nJmax = 80\n"),
];

pub(crate) struct Account {
    private: String,
    peer: String,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    endpoint: Option<SocketAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Strategy {
    endpoint: SocketAddr,
    mask: usize,
    mtu: u16,
}

impl Account {
    fn parse(value: &Value) -> Result<Self, String> {
        let address = |name| -> Result<&str, String> {
            let value = field(value, name)?;
            Ok(value.split('/').next().unwrap_or(value))
        };
        let v4 = address("v4")?.parse().map_err(|_| "WARP вернул некорректный IPv4")?;
        let v6 = address("v6")?.parse().map_err(|_| "WARP вернул некорректный IPv6")?;
        Ok(Self {
            private: key(field(value, "private_key")?)?.into(),
            peer: key(field(value, "peer_key")?)?.into(),
            v4,
            v6,
            endpoint: value["endpoint"].as_str().and_then(endpoint),
        })
    }

    fn config(&self, strategy: Strategy, full: bool) -> String {
        let interface = if full {
            format!("Address = {}/32, {}/128\nMTU = {}\n", self.v4, self.v6, strategy.mtu)
        } else {
            String::new()
        };
        format!(
            "[Interface]\nPrivateKey = {}\n{interface}{}\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
            self.private, MASKS[strategy.mask].1, self.peer, strategy.endpoint
        )
    }

    pub(crate) fn strategies(&self) -> Vec<Strategy> {
        // A small sample of known WARP endpoints from the ByeByeRKN catalog.
        let mut endpoints: Vec<_> = self.endpoint.into_iter().collect();
        for address in ["162.159.192.1:2408", "162.159.195.1:500", "188.114.97.1:4500",
            "162.159.192.5:1701", "[2606:4700:d0::a29f:c001]:2408"] {
            let address = address.parse().expect("static WARP endpoint");
            if !endpoints.contains(&address) {
                endpoints.push(address);
            }
        }
        let mut strategies = Vec::new();
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            for mask in [0, 1, 2] {
                // Try all masks on the first two endpoints, then cover more endpoints and ports.
                if index > 1 && mask == 2 {
                    continue;
                }
                strategies.push(Strategy { endpoint, mask, mtu: 1280 });
            }
        }
        if let Some(first) = strategies.first().copied() {
            strategies.push(Strategy { mtu: 1420, ..first });
        }
        strategies
    }
}

fn endpoint(value: &str) -> Option<SocketAddr> {
    let addr = value.parse::<SocketAddr>().ok().or_else(|| {
        value.trim_matches(['[', ']']).parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 2408))
    })?;
    Some(if addr.port() == 0 { SocketAddr::new(addr.ip(), 2408) } else { addr })
}

fn key(value: &str) -> Result<&str, String> {
    let data = value.strip_suffix('=').unwrap_or_default();
    if data.len() == 43 && data.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')) {
        return Ok(value);
    }
    Err("некорректный ключ WireGuard в профиле WARP".into())
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value[name].as_str().filter(|value| !value.is_empty())
        .ok_or_else(|| format!("в ответе WARP отсутствует поле {name}"))
}

pub fn profile_path() -> PathBuf {
    config_dir().join("warp-registration.json")
}

pub fn needs_registration() -> bool {
    !profile_path().is_file()
}

pub(crate) fn read_account(path: &Path, uid: u32) -> Result<Account, String> {
    let bytes = read_private_file_as(path, uid)?;
    let value = serde_json::from_slice(&bytes).map_err(|_| "не удалось прочитать профиль регистрации WARP")?;
    Account::parse(&value)
}

pub fn search(allow_registration: bool) -> Result<(), String> {
    let vps_profile = std::path::absolute(crate::profile_path()).map_err(|e| e.to_string())?;
    let original_vps = read_private_file_as(&vps_profile, effective_uid())
        .map_err(|_| "сначала выберите профиль VPS в разделе «VPS и подписки»")?;
    let original_engine = Engine::load()?;
    let exit = read_exit_profile(&vps_profile, effective_uid())?;
    let engine = original_engine.resolve(&exit)?;
    if interface_exists("warp") || interface_exists("sb-tun") {
        return Err("перед подбором отключите текущий туннель".into());
    }
    for tool in ["awg", "ip", "ss", "unshare", "nsenter", "curl"] {
        find_system_tool(tool).ok_or_else(|| format!("для подбора WARP нужна системная команда {tool}"))?;
    }
    let path = std::path::absolute(profile_path()).map_err(|e| e.to_string())?;
    if needs_registration() {
        if !allow_registration {
            return Err("сначала зарегистрируйте WARP или импортируйте регистрацию warp-cli".into());
        }
        registration::automatic()?;
        eprintln!("Регистрация WARP сохранена. Проверяется доступ к VPS.");
    }
    let account = read_account(&path, effective_uid())?;
    let index = privilege::warp_strategy(&path, &vps_profile, engine)?;
    if read_private_file_as(&vps_profile, effective_uid())? != original_vps || Engine::load()? != original_engine {
        return Err("во время подбора изменился профиль VPS или ядро. Запустите подбор снова".into());
    }
    let strategy = *account.strategies().get(index).ok_or("helper вернул неизвестную стратегию")?;
    let config = auto_config(&account, strategy);
    validate_warp_config(&config)?;
    secure_write(&warp_path(), config.as_bytes())?;
    println!("WARP: {} · {} · MTU {}. Доступ через VPS подтверждён.", MASKS[strategy.mask].0, strategy.endpoint, strategy.mtu);
    Ok(())
}

fn auto_config(account: &Account, strategy: Strategy) -> String {
    format!("{AUTO_MARKER}\n{}", account.config(strategy, true))
}

pub fn root_search(path: &Path, profile: &Path, engines: &Path, engine: Engine) -> Result<(), String> {
    require_root()?;
    if [path, profile, engines].iter().any(|path| !path.is_absolute()) {
        return Err("для проверки WARP нужны абсолютные пути к профилям и ядрам".into());
    }
    let _lock = lock_runtime(Path::new(RUN_DIR))?;
    if interface_exists("warp") || interface_exists("sb-tun") || Path::new(RUN_DIR).join("state").exists() {
        return Err("выполните отключение перед подбором WARP".into());
    }
    let uid = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok()).unwrap_or_else(effective_uid);
    let exit = read_exit_profile(profile, uid)?;
    let current = read_private_file_as(&profile.with_file_name("warp.conf"), uid).ok().and_then(|bytes| String::from_utf8(bytes).ok());
    let index = verified_strategy(path, uid, &exit, engine, engines, current.as_deref())?;
    println!("{index}");
    Ok(())
}

fn verified_strategy(
    path: &Path, uid: u32, exit: &ExitConfig, engine: Engine, engines: &Path, preferred: Option<&str>,
) -> Result<usize, String> {
    let engine = engine.resolve(exit)?;
    let binary = find_engine(engine.name(), Some(engines))
        .ok_or_else(|| format!("для проверки VPS не найдено ядро {}", engine.name()))?;
    let account = read_account(path, uid)?;
    let namespace = ProbeNamespace::new()?;
    let target = VpsTarget { exit, engine, binary };
    let mut history = crate::sweep::History::load(uid, "warp");
    let mut candidates: Vec<_> = account.strategies().into_iter().enumerate().collect();
    let weight = |strategy| {
        let saved = preferred.is_some_and(|text| {
            account.config(strategy, true).trim() == text.strip_prefix(AUTO_MARKER).unwrap_or(text).trim()
        });
        history.weight(&strategy.label()) + if saved { 0.06 } else { 0.0 }
    };
    candidates.sort_by(|(_, left), (_, right)| weight(*right).total_cmp(&weight(*left)));
    let (host, port) = exit.endpoint();
    let result = select_strategy(candidates, host, port, |strategy| {
        let start = Instant::now();
        let answer = namespace.probe(&account, strategy, &target)?;
        let label = strategy.label();
        if answer.is_some() {
            history.health(&label, Some(start.elapsed().as_millis() as u32));
        }
        history.reach(&label, usize::from(answer.is_some()), 1);
        Ok(answer)
    });
    history.save();
    result.map(|(index, _, _)| index)
}

fn select_strategy(
    candidates: Vec<(usize, Strategy)>, host: &str, port: u16,
    mut probe: impl FnMut(Strategy) -> Result<Option<IpAddr>, String>,
) -> Result<(usize, Strategy, IpAddr), String> {
    let count = candidates.len();
    for (index, strategy) in candidates {
        if let Some(address) = probe(strategy)? {
            return Ok((index, strategy, address));
        }
    }
    Err(format!("ни одна из {count} стратегий WARP не обеспечила доступ через VPS {host}:{port}"))
}

struct VpsTarget<'a> {
    exit: &'a ExitConfig,
    engine: Engine,
    binary: PathBuf,
}

pub(crate) struct ProbeCore(pub Child);

impl Drop for ProbeCore {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) struct ProbeNamespace {
    keeper: Child,
    ip: PathBuf,
    nsenter: PathBuf,
    awg: PathBuf,
    pub curl: PathBuf,
    timeout: PathBuf,
    ss: PathBuf,
}

impl ProbeNamespace {
    pub(crate) fn new() -> Result<Self, String> {
        let tool = |name| find_system_tool(name).ok_or_else(|| format!("не найдена команда {name}"));
        let ip = tool("ip")?;
        let nsenter = tool("nsenter")?;
        let awg = tool("awg")?;
        let curl = tool("curl")?;
        let timeout = tool("timeout")?;
        let ss = tool("ss")?;
        let unshare = tool("unshare")?;
        let cat = tool("cat")?;
        let current = std::fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
        let keeper = Command::new(unshare).arg("--net").arg("--").arg(cat)
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("не удалось запустить изолированный тест: {e}"))?;
        let mut space = Self { keeper, ip, nsenter, awg, curl, timeout, ss };
        let path = format!("/proc/{}/ns/net", space.keeper.id());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if space.keeper.try_wait().map_err(|e| e.to_string())?.is_some() {
                break;
            }
            if std::fs::read_link(&path).is_ok_and(|netns| netns != current) {
                checked(space.command(&space.ip).args(["link", "set", "lo", "up"]), "запуск loopback для проверки VPS")?;
                return Ok(space);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("не удалось создать Linux network namespace для проверки WARP".into())
    }

    pub(crate) fn command(&self, tool: &Path) -> Command {
        let mut cmd = Command::new(&self.nsenter);
        cmd.arg("--net").arg("--target").arg(self.keeper.id().to_string()).arg("--").arg(tool);
        cmd.env("PATH", SYSTEM_PATH);
        cmd
    }

    fn short_command(&self, tool: &Path) -> Command {
        let mut cmd = Command::new(&self.timeout);
        cmd.args(["--kill-after=1s", "5s"]).arg(&self.nsenter).args(["--net", "--target"])
            .arg(self.keeper.id().to_string()).arg("--").arg(tool);
        cmd.env("PATH", SYSTEM_PATH);
        cmd
    }

    fn probe(&self, account: &Account, strategy: Strategy, target: &VpsTarget<'_>) -> Result<Option<IpAddr>, String> {
        let Some(link) = self.start_link(account, strategy)? else { return Ok(None); };
        let (host, _) = target.exit.endpoint();
        for address in self.addresses(host, link.ipv6)? {
            if self.probe_vps(target, address)? {
                return Ok(Some(address));
            }
        }
        Ok(None)
    }

    pub(crate) fn start_link(&self, account: &Account, strategy: Strategy) -> Result<Option<ProbeLink<'_>>, String> {
        let name = format!("wp{:x}", self.keeper.id());
        checked(Command::new(&self.ip).args(["link", "add", &name, "type", "amneziawg"]), "создание интерфейса AmneziaWG")?;
        let pid = self.keeper.id().to_string();
        if let Err(error) = checked(Command::new(&self.ip).args(["link", "set", "dev", &name, "netns", &pid]), "перенос интерфейса в namespace") {
            let _ = Command::new(&self.ip).args(["link", "del", &name]).output();
            return Err(error);
        }
        let mut link = ProbeLink { namespace: self, name, ipv6: false };
        checked(self.short_command(&self.ip).args(["link", "set", "dev", &link.name, "name", "warp"]), "настройка имени тестового интерфейса")?;
        link.name = "warp".into();
        let name = &link.name;
        let mut child = ProbeCore(self.short_command(&self.awg).args(["setconf", name, "/dev/stdin"])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("не удалось запустить awg setconf: {e}"))?);
        let write = child.0.stdin.take().unwrap().write_all(account.config(strategy, false).as_bytes());
        let result = child.0.wait().map_err(|e| e.to_string())?;
        if !result.success() || write.is_err() {
            return Ok(None);
        }
        checked(self.short_command(&self.ip).args(["address", "add", &format!("{}/32", account.v4), "dev", name]), "адрес тестового интерфейса")?;
        checked(self.short_command(&self.ip).args(["link", "set", "dev", name, "mtu", &strategy.mtu.to_string(), "up"]), "запуск тестового интерфейса")?;
        checked(self.short_command(&self.ip).args(["route", "add", "default", "dev", name]), "маршрут проверки WARP")?;
        link.ipv6 = checked(self.short_command(&self.ip).args(["-6", "address", "add", &format!("{}/128", account.v6), "dev", name, "nodad"]), "IPv6 WARP")
            .and_then(|_| checked(self.short_command(&self.ip).args(["-6", "route", "add", "default", "dev", name]), "маршрут IPv6 WARP"))
            .is_ok();
        Ok(Some(link))
    }

    pub(crate) fn addresses(&self, host: &str, ipv6: bool) -> Result<Vec<IpAddr>, String> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(if address.is_ipv4() || ipv6 { vec![address] } else { Vec::new() });
        }
        let ipv4 = self.dns(host, "A")?;
        let ipv6 = if ipv6 { self.dns(host, "AAAA")? } else { Vec::new() };
        Ok(ipv4.iter().take(1).chain(ipv6.iter()).chain(ipv4.iter().skip(1)).take(2).copied().collect())
    }

    fn dns(&self, host: &str, record: &str) -> Result<Vec<IpAddr>, String> {
        // The system stub resolver may live on the host's loopback, outside this namespace.
        let output = self.short_command(&self.curl).args([
            "--disable", "--silent", "--fail", "--noproxy", "*", "--proto", "=https",
            "--connect-timeout", "2", "--max-time", "2", "--max-filesize", "16384",
            "--resolve", "cloudflare-dns.com:443:1.1.1.1", "--header", "accept: application/dns-json",
            "--get", "--data-urlencode", &format!("name={host}"), "--data-urlencode", &format!("type={record}"),
            "https://cloudflare-dns.com/dns-query",
        ]).output().map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Ok(Vec::new());
        }
        Ok(dns_addresses(&output.stdout, record))
    }

    fn probe_vps(&self, target: &VpsTarget<'_>, address: IpAddr) -> Result<bool, String> {
        let exit = replace_host(target.exit.clone(), address.to_string());
        let (config, args, port) = if target.engine == Engine::Xray {
            (render_xray(&exit)?, ["run", "-config", "stdin:"], 10808)
        } else {
            (render_sing_box_config(&exit, target.engine, None, false),
                ["run", "-c", "/dev/stdin"], proxy::PREVIEW_PORT)
        };
        let input = crate::sweep::config_input(&config)?;
        let mut child = ProbeCore(self.command(&target.binary).args(args)
            .stdin(Stdio::from(input)).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("не удалось запустить проверочное ядро {}: {e}", target.engine.name()))?);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if child.0.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Err(format!("ядро {} не смогло запуститься с выбранным профилем VPS", target.engine.name()));
            }
            if self.listening(port)? {
                let mut cmd = self.command(&self.curl);
                cmd.args(["--disable", "--silent", "--fail", "--noproxy", "",
                    "--proxy", &format!("socks5h://127.0.0.1:{port}"), "--proto", "=https",
                    "--connect-timeout", "3", "--max-time", "4", "--max-filesize", "8192",
                    "--output", "/dev/null", "--write-out", "%{http_code}", CHECK_URL]);
                if target.engine == Engine::SingBox {
                    // This test-only listener lives in the isolated namespace.
                    cmd.args(["--proxy-user", &format!("{}:{}", proxy::USER, proxy::PREVIEW_PASSWORD)]);
                }
                let output = cmd.output().map_err(|e| format!("не удалось проверить доступ через VPS: {e}"))?;
                let status = std::str::from_utf8(&output.stdout).ok().and_then(|value| value.parse::<u16>().ok());
                return Ok(output.status.success() && status.is_some_and(|code| (200..300).contains(&code)));
            }
            std::thread::sleep(Duration::from_millis(70));
        }
        Err(format!("ядро {} не открыло SOCKS5 для проверки VPS", target.engine.name()))
    }

    pub(crate) fn listening(&self, port: u16) -> Result<bool, String> {
        let filter = format!("sport = :{port}");
        let output = checked(self.short_command(&self.ss).args(["-ltnH", &filter]), "проверка готовности SOCKS5")?;
        Ok(!output.stdout.is_empty())
    }

}

pub(crate) struct ProbeLink<'a> {
    namespace: &'a ProbeNamespace,
    name: String,
    pub ipv6: bool,
}

impl Drop for ProbeLink<'_> {
    fn drop(&mut self) {
        let _ = self.namespace.short_command(&self.namespace.ip).args(["link", "del", &self.name]).output();
    }
}

impl Strategy {
    pub(crate) fn label(self) -> String {
        format!("{} · {} · MTU {}", MASKS[self.mask].0, self.endpoint, self.mtu)
    }
}

pub(crate) fn dns_addresses(bytes: &[u8], record: &str) -> Vec<IpAddr> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else { return Vec::new(); };
    if value["Status"].as_u64() != Some(0) { return Vec::new(); }
    let Some(answers) = value["Answer"].as_array() else { return Vec::new(); };
    let expected_type = if record == "A" { 1 } else { 28 };
    let mut addresses = Vec::new();
    for answer in answers {
        if answer["type"].as_u64() != Some(expected_type) { continue; }
        let Some(address) = answer["data"].as_str().and_then(|value| value.parse::<IpAddr>().ok()) else { continue; };
        if ((record == "A" && address.is_ipv4()) || (record == "AAAA" && address.is_ipv6()))
            && !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}

impl Drop for ProbeNamespace {
    fn drop(&mut self) {
        let _ = self.keeper.kill();
        let _ = self.keeper.wait();
    }
}

fn checked(cmd: &mut Command, label: &str) -> Result<Output, String> {
    let output = cmd.output().map_err(|e| format!("{label}: {e}"))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(format!("{label}: {}", String::from_utf8_lossy(&output.stderr).trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn candidate(port: u16) -> Strategy {
        Strategy { endpoint: SocketAddr::from(([162, 159, 192, 1], port)), mask: 0, mtu: 1280 }
    }

    #[test]
    fn selects_only_a_strategy_that_reaches_the_vps() {
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let mut ports = Vec::new();
        let (index, _, selected_vps) = select_strategy(
            vec![(3, candidate(500)), (0, candidate(2408)), (1, candidate(4500))],
            "vps.example", 443,
            |strategy| {
                let port = strategy.endpoint.port();
                ports.push(port);
                Ok((port == 2408).then_some(address))
            },
        ).unwrap();
        assert_eq!(ports, [500, 2408]);
        assert_eq!(index, 0);
        assert_eq!(selected_vps, address);
    }

    #[test]
    fn reports_an_error_after_all_strategies_fail() {
        let mut attempted = 0;
        let result = select_strategy(
            vec![(0, candidate(2408)), (1, candidate(500))], "vps.example", 8443,
            |_| { attempted += 1; Ok(None) },
        );
        assert_eq!(attempted, 2);
        let Err(error) = result else { panic!("no strategy should be accepted"); };
        assert!(error.contains("2 стратегий"));
        assert!(error.contains("vps.example:8443"));
    }

    #[test]
    fn parses_only_addresses_for_the_requested_dns_family() {
        let response = br#"{"Status":0,"Answer":[{"type":5,"data":"alias.example."},{"type":1,"data":"192.0.2.1"},{"type":1,"data":"192.0.2.1"},{"type":28,"data":"2001:db8::1"}]}"#;
        assert_eq!(dns_addresses(response, "A"), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dns_addresses(response, "AAAA"), ["2001:db8::1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn provisioned_account_produces_probe_and_usable_configs() {
        let wireguard_key = format!("{}=", "A".repeat(43));
        let profile = Account::parse(&json!({
            "private_key": wireguard_key, "peer_key": wireguard_key,
            "v4": "172.16.0.2", "v6": "2606:4700:110:8a9b::1/128",
            "endpoint": "162.159.192.2:0"
        })).unwrap();
        let strategies = profile.strategies();
        assert_eq!(strategies[0].endpoint, "162.159.192.2:2408".parse().unwrap());
        assert!(strategies.iter().any(|strategy| strategy.mtu == 1420));
        assert!(strategies.iter().any(|strategy| strategy.mask == 1));
        for strategy in strategies {
            let config = profile.config(strategy, true);
            validate_warp_config(&config).unwrap();
            assert!(config.contains("Address = 172.16.0.2/32, 2606:4700:110:8a9b::1/128"));
            assert!(!profile.config(strategy, false).contains("Address"));
        }
    }

    #[test]
    fn registration_keys_cannot_inject_profile_directives() {
        let value = json!({
            "private_key": "AAAA\nPostUp = something", "peer_key": format!("{}=", "A".repeat(43)),
            "v4": "172.16.0.2", "v6": "::1"
        });
        assert!(Account::parse(&value).is_err());
    }
}
