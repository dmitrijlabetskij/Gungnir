use crate::{config_dir, effective_uid, ensure_config_dir, http, parse_exit_uri, percent_decode, proxy, read_private_file_as, read_private_file_as_with_limit, secure_write};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const BODY_LIMIT: usize = 16 * 1024 * 1024;
const MAX_SOURCES: usize = 64;

pub struct Source {
    pub name: String,
    pub url: String,
}

pub struct Node {
    pub label: String,
    pub server: String,
    pub kind: &'static str,
    pub uri: String,
}

pub struct Feed {
    pub nodes: Vec<Node>,
    pub skipped: usize,
}

fn sources_path() -> PathBuf {
    config_dir().join("subscriptions")
}

pub fn list() -> Result<Vec<Source>, String> {
    let path = sources_path();
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("не удалось прочитать список подписок: {e}")),
        Ok(_) => {}
    }
    let bytes = read_private_file_as(&path, effective_uid())?;
    let data = std::str::from_utf8(&bytes).map_err(|_| "список подписок должен быть в UTF-8")?;
    data.lines().map(|line| {
        let (name, url) = line.split_once('\t').ok_or("повреждён список подписок")?;
        validate_name(name)?;
        http::validate_url(url)?;
        Ok(Source { name: name.into(), url: url.into() })
    }).collect()
}

pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > 60 || safe_label(name, 60) != name {
        return Err("введите имя подписки длиной от 1 до 60 символов без управляющих знаков".into());
    }
    Ok(())
}

pub fn save(source: &Source) -> Result<(), String> {
    validate_name(&source.name)?;
    http::validate_url(&source.url)?;
    edit(|sources| {
        if let Some(saved) = sources.iter_mut().find(|saved| saved.name == source.name) {
            saved.url.clone_from(&source.url);
        } else {
            if sources.len() >= MAX_SOURCES {
                return Err("достигнут лимит сохранённых подписок".into());
            }
            sources.push(Source { name: source.name.clone(), url: source.url.clone() });
        }
        Ok(())
    })
}

pub fn remove(name: &str) -> Result<(), String> {
    validate_name(name)?;
    let _lock = lock_sources()?;
    let mut sources = list()?;
    sources.retain(|source| source.name != name);
    write_sources(&sources)?;
    crate::remove_runtime_file(&cache_path(name))
}

fn lock_sources() -> Result<File, String> {
    ensure_config_dir()?;
    let lock = OpenOptions::new().write(true).create(true).truncate(false)
        .mode(0o600).custom_flags(0o400000)
        .open(config_dir().join("subscriptions.lock"))
        .map_err(|e| format!("не удалось открыть lock-файл подписок: {e}"))?;
    lock.lock().map_err(|e| format!("не удалось заблокировать список подписок: {e}"))?;
    Ok(lock)
}

fn write_sources(sources: &[Source]) -> Result<(), String> {
    let body: String = sources.iter().map(|source| format!("{}\t{}\n", source.name, source.url)).collect();
    secure_write(&sources_path(), body.as_bytes())
}

fn edit(change: impl FnOnce(&mut Vec<Source>) -> Result<(), String>) -> Result<(), String> {
    let _lock = lock_sources()?;
    let mut sources = list()?;
    change(&mut sources)?;
    write_sources(&sources)
}

fn cache_path(name: &str) -> PathBuf {
    let name = name.replace('%', "%25").replace('/', "%2F");
    config_dir().join("subscription-cache").join(format!("feed-{name}"))
}

fn cached_body<'a>(url: &str, data: &'a [u8]) -> Option<&'a [u8]> {
    data.strip_prefix(url.as_bytes())?.strip_prefix(b"\n")
}

pub fn cached(source: &Source) -> Result<Option<Feed>, String> {
    let path = cache_path(&source.name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("не удалось открыть сохранённую подписку: {error}")),
        Ok(_) => {}
    }
    let data = read_private_file_as_with_limit(&path, effective_uid(), (BODY_LIMIT + 8193) as u64)?;
    cached_body(&source.url, &data).map(parse).transpose()
}

fn cache(source: &Source, body: &[u8]) -> Result<(), String> {
    let _lock = lock_sources()?;
    if !list()?.iter().any(|saved| saved.name == source.name && saved.url == source.url) {
        return Err("подписка изменилась во время обновления. Откройте её заново".into());
    }
    let mut data = Vec::with_capacity(source.url.len() + 1 + body.len());
    data.extend_from_slice(source.url.as_bytes());
    data.push(b'\n');
    data.extend_from_slice(body);
    secure_write(&cache_path(&source.name), &data)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DownloadRoute {
    Auto,
    Connection,
    Masque,
}

impl DownloadRoute {
    pub fn load() -> Result<Self, String> {
        let path = config_dir().join("subscription-route");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::Auto),
            Err(error) => Err(format!("не удалось прочитать маршрут подписок: {error}")),
            Ok(_) => match read_private_file_as(&path, effective_uid())?.as_slice() {
                b"auto" | b"system" => Ok(Self::Auto),
                b"connection" => Ok(Self::Connection),
                b"masque" => Ok(Self::Masque),
                _ => Err("неизвестный маршрут обновления подписок".into()),
            },
        }
    }

    pub fn save(self) -> Result<(), String> {
        let value = match self {
            Self::Auto => "auto",
            Self::Connection => "connection",
            Self::Masque => "masque",
        };
        secure_write(&config_dir().join("subscription-route"), value.as_bytes())
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Авто",
            Self::Connection => "Активное подключение WARP → VPS",
            Self::Masque => "MASQUE",
        }
    }

    pub fn resolve(self) -> Self {
        match self {
            Self::Auto if proxy::active() => Self::Connection,
            Self::Auto => Self::Masque,
            route => route,
        }
    }
}

pub fn refresh(source: &Source, route: DownloadRoute) -> Result<Feed, String> {
    let url = &source.url;
    let bytes = match route.resolve() {
        DownloadRoute::Connection => fetch_through_proxy(url, &proxy::active_probe()?)
            .map_err(|error| format!("обновление подписки через активное подключение: {error}"))?,
        DownloadRoute::Masque | DownloadRoute::Auto => crate::privilege::download_feed(url)?,
    };
    let feed = parse(&bytes)?;
    cache(source, &bytes)?;
    Ok(feed)
}

pub(crate) fn fetch_through_proxy(url: &str, probe: &proxy::Probe) -> Result<Vec<u8>, String> {
    fetch_through_proxy_limited(url, probe, BODY_LIMIT)
}

pub(crate) fn fetch_through_proxy_limited(url: &str, probe: &proxy::Probe, limit: usize) -> Result<Vec<u8>, String> {
    let redirects = if url.starts_with("https://") { "=https" } else { "=http,https" };
    let address = format!("socks5h://127.0.0.1:{}", probe.port);
    let auth = format!("{}:{}", proxy::USER, probe.password);
    http::request(url, &[
        "--location", "--max-redirs", "5", "--proto-redir", redirects,
        "--connect-timeout", "6", "--max-time", "25", "--max-filesize", &limit.to_string(),
        "--proxy", &address, "--noproxy", "",
    ], Some(&auth), limit)
}

pub fn root_download(
    request: &Path, profile: &Path, engines: &Path, mode: crate::masque::Mode,
) -> Result<(), String> {
    use std::io::Write;

    crate::require_root()?;
    if [request, profile, engines].iter().any(|path| !path.is_absolute()) {
        return Err("нужны абсолютные пути к данным подписки".into());
    }
    let uid = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok()).unwrap_or_else(effective_uid);
    let bytes = read_private_file_as(request, uid)?;
    let url = std::str::from_utf8(&bytes).map_err(|_| "URL должен быть в UTF-8")?;
    http::validate_url(url)?;
    let bytes = with_download_proxy(profile, engines, mode, uid, |probe| fetch_through_proxy(url, probe)
        .map_err(|error| format!("обновление подписки через MASQUE: {error}")))?;
    std::io::stdout().lock().write_all(&bytes).map_err(|e| e.to_string())
}

pub(crate) fn with_download_proxy<T>(
    profile: &Path, engines: &Path, mode: crate::masque::Mode, uid: u32,
    action: impl FnOnce(&proxy::Probe) -> Result<T, String>,
) -> Result<T, String> {
    use crate::{find_engine, masque, sweep, warp::ProbeCore};
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;

    let binary = find_engine("sing-box", Some(engines)).ok_or("для загрузки через MASQUE нужен sing-box")?;
    masque::with_subscription_tunnel(profile, engines, mode, uid, &AtomicBool::new(false), || {
        let proxy = proxy::Probe::prepare()?;
        let config = download_proxy_config(&proxy);
        let input = sweep::config_input(&config)?;
        let log = crate::open_append(&Path::new(crate::RUN_DIR).join("client.log"))?;
        let mut child = ProbeCore(Command::new(binary).args(["run", "-c", "/dev/stdin"])
            .env("GOMAXPROCS", "2").stdin(Stdio::from(input)).stdout(Stdio::null()).stderr(Stdio::from(log))
            .spawn().map_err(|e| format!("не удалось запустить прокси загрузки: {e}"))?);
        crate::wait_until_ready(&mut child.0, "прокси загрузки", || proxy.listening())?;
        action(&proxy)
    })
}

fn download_proxy_config(probe: &crate::proxy::Probe) -> String {
    serde_json::json!({
        "log":{"level":"warn"},
        "dns":{"servers":[{"type":"https","tag":"warp-dns","server":"1.1.1.1",
            "tls":{"enabled":true,"server_name":"cloudflare-dns.com"}, "headers":{"Host":"cloudflare-dns.com"},
            "bind_interface":"warp"}],"strategy":"prefer_ipv4"},
        "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":probe.port,
            "users":[{"username":crate::proxy::USER,"password":probe.password}]}],
        "outbounds":[{"type":"direct","tag":"warp","bind_interface":"warp","domain_resolver":"warp-dns"}],
        "route":{"rules":[
            {"action":"resolve","server":"warp-dns"},
            {"ip_is_private":true,"action":"reject"}
        ],"final":"warp"}
    }).to_string()
}

fn parse(body: &[u8]) -> Result<Feed, String> {
    let text = std::str::from_utf8(body).map_err(|_| "ответ подписки должен быть в UTF-8")?;
    let text = text.trim_start_matches('\u{feff}').trim();
    let decoded;
    let text = if text.contains("://") {
        text
    } else {
        decoded = decode_base64(text).ok_or("ожидался список ссылок VLESS/Hysteria2 в тексте или Base64")?;
        std::str::from_utf8(&decoded).map_err(|_| "список ссылок внутри Base64 должен быть в UTF-8")?
            .trim_start_matches('\u{feff}')
    };
    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();
    let mut skipped = 0;
    for uri in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        if uri.len() > 16 * 1024 || uri.chars().any(|c| c.is_control()) {
            skipped += 1;
            continue;
        }
        let Ok(exit) = parse_exit_uri(uri) else {
            skipped += 1;
            continue;
        };
        let (identity, fragment) = uri.split_once('#').unwrap_or((uri, ""));
        if !seen.insert(identity) {
            skipped += 1;
            continue;
        }
        let (host, port) = exit.endpoint();
        let host = safe_label(host, 80);
        let server = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let label = percent_decode(fragment).unwrap_or_else(|_| fragment.to_owned());
        if nodes.len() == crate::sweep::MAX_NODES {
            return Err(format!("в подписке больше {} поддерживаемых серверов", crate::sweep::MAX_NODES));
        }
        nodes.push(Node { label: safe_label(&label, 60), server, kind: exit.name(), uri: uri.to_owned() });
    }
    if nodes.is_empty() {
        return Err("в подписке нет поддерживаемых профилей VLESS или Hysteria2".into());
    }
    Ok(Feed { nodes, skipped })
}

pub fn safe_label(input: &str, max_chars: usize) -> String {
    input.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(max_chars).collect()
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = 0u16;
    let mut bits = 0u8;
    let mut padding = 0;
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            padding += 1;
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        if padding != 0 {
            return None;
        }
        buffer = (buffer << 6) | u16::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    let valid_padding = padding == 0 || (bits == 2 && padding == 1) || (bits == 4 && padding == 2);
    (bits != 6 && buffer == 0 && valid_padding).then_some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_content_belongs_to_the_exact_subscription_url() {
        let body = b"hysteria2://secret@example.org:443/#Test\n";
        let url = "https://example.com/feed?token=first";
        let mut stored = format!("{url}\n").into_bytes();
        stored.extend_from_slice(body);
        assert_eq!(cached_body(url, &stored), Some(body.as_slice()));
        assert!(cached_body("https://example.com/feed", &stored).is_none());
        assert!(cached_body("https://example.com/feed?token=next", &stored).is_none());
    }

    #[test]
    fn cache_names_are_single_path_components() {
        let raw = cache_path("../test");
        assert_eq!(raw.parent(), Some(config_dir().join("subscription-cache").as_path()));
        assert_ne!(raw, cache_path("..%2Ftest"));
        let unicode = "🛰".repeat(60);
        let path = cache_path(&unicode);
        assert!(path.file_name().unwrap().len() <= 255);
    }

    #[test]
    #[ignore = "requires bundled sing-box"]
    fn bundled_sing_box_accepts_masque_download_config() {
        let directory = PathBuf::from(std::env::var_os("WARP_TEST_ENGINE_DIR").unwrap());
        let probe = crate::proxy::Probe { port: 23456, password: "a-testing-password".into() };
        let config = download_proxy_config(&probe);
        let data: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(data["dns"]["servers"][0]["bind_interface"], "warp");
        assert_eq!(data["outbounds"][0]["bind_interface"], "warp");
        assert_eq!(data["outbounds"][0]["domain_resolver"], "warp-dns");
        assert_eq!(data["route"]["rules"][0]["server"], "warp-dns");
        assert_eq!(data["route"]["rules"][1]["action"], "reject");
        let output = std::process::Command::new(directory.join("sing-box")).args(["check", "-c", "/dev/stdin"])
            .stdin(std::process::Stdio::from(crate::sweep::config_input(&config).unwrap())).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[test]
    fn reads_five_thousand_distinct_profiles() {
        let content: String = (0..5_000)
            .map(|index| format!("hysteria2://secret-{index}@vps.example:443/#VPS-{index}\n"))
            .collect();
        let feed = parse(content.as_bytes()).unwrap();
        assert_eq!(feed.nodes.len(), 5_000);
        assert_eq!(feed.skipped, 0);
    }

    #[test]
    fn loads_text_and_skips_duplicates_and_unsupported_entries() {
        let feed = parse(b"\xef\xbb\xbf# profiles\r\nhy2://abc@example.test:443/#Office%20VPN\r\nhy2://abc@example.test:443/#Alias\r\nss://not-supported\r\n").unwrap();
        assert_eq!(feed.skipped, 2);
        assert_eq!(feed.nodes.len(), 1);
        assert_eq!(feed.nodes[0].label, "Office VPN");
        assert_eq!(feed.nodes[0].server, "example.test:443");
    }

    #[test]
    fn loads_wrapped_base64_and_accepts_urlsafe_alphabet() {
        let feed = parse(b"aHkyOi8vYUBleGFt\ncGxlLnRlc3Q6NDQz").unwrap();
        assert_eq!(feed.nodes[0].uri, "hy2://a@example.test:443");
        assert_eq!(decode_base64("_w"), Some(vec![255]));
        assert_eq!(decode_base64("/w=="), Some(vec![255]));
        assert!(decode_base64("/w=").is_none());
    }
}
