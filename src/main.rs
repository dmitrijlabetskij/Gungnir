use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod engine;
mod http;
mod masque;
mod relay;
mod routing;
mod loyalsoldier;
mod privilege;
mod proxy;
mod subscription;
mod sweep;
mod tui;
mod warp;

use engine::Engine;

const APP_NAME: &str = "Gungnir";
const RUN_DIR: &str = "/run/warp-vps-client";
const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExitConfig {
    Vless(VlessConfig),
    Hysteria2(Hysteria2Config),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VlessConfig {
    host: String,
    port: u16,
    uuid: String,
    security: String,
    flow: String,
    sni: String,
    fingerprint: String,
    public_key: String,
    short_id: String,
    transport: String,
    path: String,
    host_header: String,
    mode: String,
    service_name: String,
    spider_x: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hysteria2Config {
    host: String,
    port: u16,
    password: String,
    sni: String,
    insecure: bool,
    obfs_password: String,
}

impl ExitConfig {
    fn endpoint(&self) -> (&str, u16) {
        match self {
            Self::Vless(v) => (&v.host, v.port),
            Self::Hysteria2(v) => (&v.host, v.port),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Vless(v) if v.transport == "xhttp" => "VLESS Reality XHTTP",
            Self::Vless(_) => "VLESS",
            Self::Hysteria2(_) => "Hysteria2",
        }
    }


}

fn main() {
    if let Err(error) = run() {
        eprintln!("Ошибка: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "menu".into());
    match command.as_str() {
        "menu" => tui::run(),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        "--version" | "-V" => {
            println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "import-warp" => {
            let source = args.next().ok_or("Использование: gungnir import-warp <awg.conf>")?;
            import_warp(Path::new(&source))
        }
        "import-exit" => {
            let source = args.next().ok_or("Использование: gungnir import-exit <vless://...|hysteria2://...>")?;
            import_exit(&source)
        }
        "show-config" => show_config(),
        "show-xray-config" => show_xray_config(),
        "check" => check_config(),
        "connect" | "start" => connect(),
        "disconnect" | "stop" => disconnect(),
        "status" => connection_status().map(|message| println!("{message}")),
        "ping" => proxy::ping(),
        "masque-register" => masque::register(),
        "masque-import" => {
            let path = args.next().ok_or("использование: gungnir masque-import <usque.json>")?;
            masque::import(Path::new(&path))
        }
        "warp-transport" => match args.next() {
            Some(name) => masque::Mode::parse(&name)?.save(),
            None => Ok(println!("{}", masque::Mode::load()?.name())),
        },
        "warp-register" => {
            warp::register_account()?;
            println!("Регистрация WARP сохранена. Выберите VPS и запустите подбор WARP.");
            Ok(())
        }
        "warp-import-cli" => warp::import_official(),
        "--root-warp-import-cli" => warp::root_official(),
        "warp-search" => warp::search(args.next().as_deref() == Some("--register")),
        "--root-warp-search" => {
            let source = args.next().ok_or("не передан локальный профиль WARP")?;
            let exit = args.next().ok_or("не передан профиль VPS")?;
            let engines = args.next().ok_or("не передан каталог ядер")?;
            let engine = Engine::parse(&args.next().ok_or("не передано ядро VPS")?)?;
            warp::root_search(Path::new(&source), Path::new(&exit), Path::new(&engines), engine)
        }
        "--root-feed-check" => {
            let request = args.next().ok_or("не передан список серверов")?;
            let registration = args.next().ok_or("не передан профиль WARP")?;
            let engines = args.next().ok_or("не переданы ядра проверки")?;
            let engine = Engine::parse(&args.next().ok_or("не передано предпочтение ядра")?)?;
            let mode = masque::Mode::parse(&args.next().ok_or("не передан транспорт WARP")?)?;
            sweep::root_run(Path::new(&request), Path::new(&registration), Path::new(&engines), engine, mode)
        }
        "--root-feed-download" => {
            let request = args.next().ok_or("не передан запрос подписки")?;
            let profile = args.next().ok_or("не передан профиль MASQUE")?;
            let engines = args.next().ok_or("не переданы ядра")?;
            let mode = masque::Mode::parse(&args.next().ok_or("не передан транспорт WARP")?)?;
            subscription::root_download(Path::new(&request), Path::new(&profile), Path::new(&engines), mode)
        }
        "--root-loyalsoldier-download" => {
            require_root()?;
            let profile = args.next().ok_or("не передан профиль MASQUE")?;
            let engines = args.next().ok_or("не переданы ядра")?;
            let mode = masque::Mode::parse(&args.next().ok_or("не передан транспорт WARP")?)?;
            let (profile, engines) = (Path::new(&profile), Path::new(&engines));
            if !profile.is_absolute() || !engines.is_absolute() {
                return Err("нужны абсолютные пути к профилю и ядру".into());
            }
            let uid = env::var("PKEXEC_UID").ok().and_then(|value| value.parse().ok()).unwrap_or_else(effective_uid);
            let files = subscription::with_download_proxy(profile, engines, mode, uid, loyalsoldier::fetch_through_proxy)?;
            std::io::stdout().lock().write_all(&files).map_err(|error| error.to_string())
        }
        "engine" => match args.next() {
            Some(name) => Engine::parse(&name)?.save(),
            None => Ok(println!("{}", Engine::load()?.name())),
        },
        "--root-start" => root_start(),
        "--masque-relay" => relay::run(args),
        "--root-stop" => root_stop(),
        other => Err(format!("Неизвестная команда «{other}». Запустите `gungnir help`.")),
    }
}

fn import_exit(uri: &str) -> Result<(), String> {
    let exit = save_exit(uri)?;
    println!("Сохранено: {}", exit.name());
    Ok(())
}

fn save_exit(uri: &str) -> Result<ExitConfig, String> {
    let uri = uri.trim();
    if uri.len() > 16 * 1024 || uri.chars().any(|c| c.is_control()) {
        return Err("ссылка профиля слишком длинная или содержит управляющие символы".into());
    }
    let parsed = parse_exit_uri(uri)?;
    secure_write(&profile_path(), uri.as_bytes())?;
    Ok(parsed)
}

fn print_help() {
    println!(
        "{APP_NAME} — WARP (MASQUE) → VPS (sing-box / Xray)\n\n\
         Без аргументов открывается TUI с настройками и подписками.\n\n\
         Команды:\n\
         import-warp <awg.conf>     импорт рабочего AmneziaWG-конфига WARP\n\
         import-exit <URI>          импорт vless:// или hysteria2:// ссылки\n\
         show-config                вывести сгенерированный sing-box JSON\n\
         show-xray-config           вывести Xray JSON (VLESS Reality XHTTP)\n\
         check                      проверить конфиг движка и зависимости\n\
         connect                    подключить (запросит права администратора)\n\
         disconnect                 отключить и убрать маршруты\n\
         status                     показать состояние\n\
         ping                       замерить задержку HTTP через SOCKS5\n\
         engine [auto|sing-box|xray] посмотреть или задать ядро для VPS\n\
         warp-search [--register]   подобрать WARP, при первом запуске создать профиль\n\n\
         warp-transport [auto|masque-h2|masque-h3] выбрать транспорт WARP\n\
         masque-register            зарегистрировать отдельный профиль MASQUE\n\
         masque-import <usque.json> импортировать профиль MASQUE\n\
         warp-register              зарегистрировать WARP отдельно от подбора\n\
         warp-import-cli            импортировать регистрацию официального Warp CLI\n\n\
         sing-box создаёт системный TUN. Ядро VPS выбирается в меню или командой engine.\n\n\
         Конфиги хранятся в ~/.config/warp-vps-client/ с правами только для владельца."
    );
}

fn config_dir() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("warp-vps-client")
}

fn warp_path() -> PathBuf {
    config_dir().join("warp.conf")
}

fn profile_path() -> PathBuf {
    config_dir().join("exit-uri.txt")
}

fn ensure_config_dir() -> Result<(), String> {
    fs::create_dir_all(config_dir()).map_err(|e| format!("не удалось создать каталог конфигов: {e}"))?;
    fs::set_permissions(config_dir(), fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("не удалось ограничить права каталога конфигов: {e}"))
}

fn secure_write(path: &Path, data: &[u8]) -> Result<(), String> {
    if path.parent() == Some(config_dir().as_path()) {
        ensure_config_dir()?;
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("не удалось создать {}: {e}", parent.display()))?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() || metadata.uid() != effective_uid() => {
            return Err(format!("отказ перезаписывать {}: нужен обычный файл текущего владельца", path.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("не удалось проверить {}: {e}", path.display())),
    }

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let (temp, mut file) = loop {
        let index = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temp = path.with_file_name(format!(".warp-vps.{}.{index}.tmp", std::process::id()));
        match OpenOptions::new().create_new(true).write(true).mode(0o600).open(&temp) {
            Ok(file) => break (temp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("не удалось подготовить запись {}: {e}", path.display())),
        }
    };
    let result = file.set_permissions(fs::Permissions::from_mode(0o600))
        .and_then(|_| file.write_all(data))
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result.map_err(|e| format!("не удалось сохранить {}: {e}", path.display()))
}

fn import_warp(source: &Path) -> Result<(), String> {
    let text = fs::read_to_string(source).map_err(|e| format!("не удалось прочитать {}: {e}", source.display()))?;
    validate_warp_config(&text)?;
    let text = format!("{}\n{text}", warp::MANUAL_MARKER);
    secure_write(&warp_path(), text.as_bytes())?;
    println!("Конфиг WARP сохранён в {}", warp_path().display());
    println!("Хуки AWG (PostUp/PreDown и подобные) запрещены из соображений безопасности.");
    Ok(())
}

fn validate_warp_config(text: &str) -> Result<(), String> {
    let mut section = String::new();
    let mut interface = false;
    let mut peer = false;
    let mut allowed_ips = None;
    let mut keys = BTreeMap::<String, usize>::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            match section.to_ascii_lowercase().as_str() {
                "interface" if !interface && !peer => interface = true,
                "peer" if interface && !peer => peer = true,
                _ => return Err(format!("строка {}: ожидались одна секция [Interface] и одна [Peer] в этом порядке", number + 1)),
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("строка {}: ожидался параметр key = value", number + 1));
        };
        let key = key.trim().to_ascii_lowercase();
        if value.trim().is_empty() { return Err(format!("строка {}: пустое значение {key}", number + 1)); }
        if matches!(key.as_str(), "preup" | "postup" | "predown" | "postdown" | "saveconfig") {
            return Err(format!("строка {}: директива {key} запрещена", number + 1));
        }
        let valid = if section.eq_ignore_ascii_case("interface") {
            matches!(key.as_str(), "privatekey" | "address" | "dns" | "mtu" | "table" | "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" | "h1" | "h2" | "h3" | "h4" | "i1" | "i2" | "i3" | "i4" | "i5" | "headerprotectionkey" | "contentpaddingaddition" | "rekeyaftertime" | "rekeytimeout" | "rejectaftertime" | "keepalivetimeout" | "maxhandshakeattempts" | "randomtrailers" | "disablecookies")
        } else if section.eq_ignore_ascii_case("peer") {
            matches!(key.as_str(), "publickey" | "presharedkey" | "allowedips" | "endpoint" | "persistentkeepalive")
        } else { false };
        if !valid {
            return Err(format!("строка {}: параметр {key} неизвестен или запрещён", number + 1));
        }
        if key == "table" && value.trim() != "auto" {
            return Err(format!("строка {}: для профиля WARP требуется Table = auto", number + 1));
        }
        let key_id = format!("{}:{key}", section.to_ascii_lowercase());
        if keys.insert(key_id, number + 1).is_some() {
            return Err(format!("строка {}: повтор параметра {key}; перечислите несколько значений через запятую", number + 1));
        }
        if section.eq_ignore_ascii_case("peer") && key == "allowedips" {
            allowed_ips = Some(value.trim().to_string());
        }
    }
    if !interface || !peer {
        return Err("AWG-конфиг должен содержать [Interface] и [Peer]".into());
    }
    for required in ["interface:privatekey", "peer:publickey", "peer:endpoint", "peer:allowedips"] {
        if !keys.contains_key(required) {
            return Err(format!("в AWG-конфиге отсутствует обязательное поле {}", required.split_once(':').unwrap().1));
        }
    }
    if let Some(allowed_ips) = allowed_ips {
        let routes: Vec<_> = allowed_ips.split(',').map(str::trim).collect();
        if !routes.contains(&"0.0.0.0/0") || !routes.contains(&"::/0") { return Err("AllowedIPs должен направлять IPv4 и IPv6 default routes в WARP (0.0.0.0/0, ::/0) для цепочки VPN".into()); }
    }
    Ok(())
}

fn validate_tunnel_helper(name: &str, path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("не удалось проверить {name}: {e}"))?;
    let mode = metadata.mode();
    if !metadata.file_type().is_file() || metadata.uid() != 0 || mode & 0o022 != 0 || mode & 0o6000 != 0 {
        return Err(format!("{name} должен быть обычным root-owned файлом без group/world write и без setuid/setgid"));
    }
    if mode & 0o111 == 0 { return Err(format!("{name} не executable")); }
    Ok(())
}

fn parse_exit_uri(uri: &str) -> Result<ExitConfig, String> {
    let (scheme, rest) = uri.split_once("://").ok_or("ссылка должна начинаться с vless:// или hysteria2://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "vless" && scheme != "hysteria2" && scheme != "hy2" {
        return Err(format!("протокол {scheme} пока не поддержан"));
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority_user, tail) = rest.split_once('@').ok_or("в ссылке нет учётных данных перед @")?;
    let (authority, query) = tail.split_once('?').unwrap_or((tail, ""));
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (host, port) = parse_host_port(authority)?;
    let params = parse_query(query)?;
    if scheme == "hysteria2" || scheme == "hy2" {
        let password = percent_decode(authority_user)?;
        if password.is_empty() {
            return Err("в Hysteria2-ссылке пустой пароль".into());
        }
        let sni = params.get("sni").cloned().unwrap_or_else(|| host.clone());
        let insecure = matches!(params.get("insecure").map(String::as_str), Some("1" | "true"));
        let obfs_password = params.get("obfs-password").cloned().unwrap_or_default();
        let obfs = params.get("obfs").map(String::as_str).unwrap_or("");
        if !obfs.is_empty() && obfs != "salamander" {
            return Err(format!("Hysteria2 obfs={obfs} не поддержан"));
        }
        if obfs == "salamander" && obfs_password.is_empty() {
            return Err("для salamander требуется obfs-password".into());
        }
        return Ok(ExitConfig::Hysteria2(Hysteria2Config { host, port, password, sni, insecure, obfs_password }));
    }

    let uuid = percent_decode(authority_user)?;
    if !looks_like_uuid(&uuid) {
        return Err("идентификатор VLESS должен быть UUID".into());
    }
    let security = params.get("security").cloned().unwrap_or_else(|| "none".into()).to_ascii_lowercase();
    if security != "reality" && security != "tls" && security != "none" {
        return Err(format!("TLS security={security} не поддержан"));
    }
    let transport = params.get("type").cloned().unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    let transport = if transport == "raw" { "tcp".into() } else { transport };
    if !matches!(transport.as_str(), "tcp" | "raw" | "ws" | "grpc" | "http" | "httpupgrade" | "xhttp") {
        return Err(format!("транспорт VLESS type={transport} пока не поддержан"));
    }
    let sni = params.get("sni").or_else(|| params.get("host")).cloned().unwrap_or_else(|| host.clone());
    let fingerprint = params.get("fp").cloned().unwrap_or_else(|| "chrome".into());
    let public_key = params.get("pbk").cloned().unwrap_or_default();
    let short_id = params.get("sid").cloned().unwrap_or_default();
    if security == "reality" && (public_key.is_empty() || short_id.len() > 16 || short_id.len() % 2 != 0 || !short_id.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err("для Reality нужны pbk и sid (sid — до 16 hex-символов, чётная длина)".into());
    }
    if transport == "xhttp" && security != "reality" {
        return Err("для XHTTP требуется security=reality в этом клиенте".into());
    }
    if security == "reality" && matches!(transport.as_str(), "ws" | "http" | "httpupgrade") {
        return Err("sing-box не поддерживает Reality поверх WebSocket/HTTPUpgrade; выберите XHTTP или gRPC".into());
    }
    let flow = params.get("flow").cloned().unwrap_or_default();
    if !flow.is_empty() && flow != "xtls-rprx-vision" {
        return Err(format!("VLESS flow={flow} не поддерживается"));
    }
    if !flow.is_empty() && (security != "reality" || transport != "tcp") {
        return Err("xtls-rprx-vision поддерживается только с VLESS TCP + TLS/Reality".into());
    }
    if transport == "xhttp" && !flow.is_empty() {
        return Err("XHTTP и flow=xtls-rprx-vision не комбинируются".into());
    }
    let path = params.get("path").cloned().unwrap_or_else(|| "/".into());
    let host_header = params.get("host").cloned().unwrap_or_default();
    let mode = params.get("mode").cloned().unwrap_or_else(|| "auto".into());
    let service_name = params.get("serviceName").or_else(|| params.get("service_name")).cloned().unwrap_or_default();
    let spider_x = params.get("spx").cloned().unwrap_or_else(|| "/".into());
    Ok(ExitConfig::Vless(VlessConfig {
        host, port, uuid, security, flow, sni, fingerprint, public_key, short_id,
        transport, path, host_header, mode, service_name, spider_x,
    }))
}

fn parse_host_port(authority: &str) -> Result<(String, u16), String> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or("некорректный IPv6-адрес в ссылке")?;
        let port = suffix.strip_prefix(':').ok_or("в ссылке не указан порт")?;
        (host, port)
    } else {
        authority.rsplit_once(':').ok_or("в ссылке не указан порт")?
    };
    let host = percent_decode(host)?;
    let port = port.parse::<u16>().map_err(|_| "порт должен быть числом от 1 до 65535")?;
    if host.is_empty() || port == 0 {
        return Err("адрес сервера или порт пуст".into());
    }
    Ok((host, port))
}

fn parse_query(query: &str) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key)?;
        let value = percent_decode(value)?;
        if values.insert(key.clone(), value).is_some() {
            return Err(format!("параметр ссылки {key} указан несколько раз"));
        }
    }
    Ok(values)
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() { return Err("некорректное percent-кодирование URI".into()); }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or("некорректное percent-кодирование URI")?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or("некорректное percent-кодирование URI")?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8(out).map_err(|_| "URI содержит некорректный UTF-8".into())
}

fn looks_like_uuid(s: &str) -> bool {
    s.len() == 36 && s.chars().enumerate().all(|(i, c)| {
        if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() }
    })
}

fn load_exit() -> Result<ExitConfig, String> {
    let path = profile_path();
    let bytes = read_private_file_as(&path, effective_uid())
        .map_err(|_| format!("сначала импортируйте ссылку через gungnir import-exit <URI> (ожидался {})", path.display()))?;
    let uri = String::from_utf8(bytes).map_err(|_| "сохранённая ссылка не является UTF-8")?;
    let uri = uri.trim();
    if uri.len() > 16 * 1024 { return Err("ссылка профиля слишком длинная".into()); }
    parse_exit_uri(uri)
}

fn read_exit_profile(path: &Path, uid: u32) -> Result<ExitConfig, String> {
    let uri = String::from_utf8(read_private_file_as(path, uid)?)
        .map_err(|_| "профиль VPS должен быть UTF-8")?;
    if uri.len() > 16 * 1024 {
        return Err("ссылка профиля слишком длинная".into());
    }
    parse_exit_uri(uri.trim())
}

fn read_private_file_as(path: &Path, expected_uid: u32) -> Result<Vec<u8>, String> {
    read_private_file_as_with_limit(path, expected_uid, 16 * 1024 * 1024)
}

fn read_private_file_as_with_limit(path: &Path, expected_uid: u32, limit: u64) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new().read(true).custom_flags(0o404000).open(path) // O_NOFOLLOW | O_NONBLOCK
        .map_err(|e| format!("не удалось безопасно открыть {}: {e}", path.display()))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file() || metadata.uid() != expected_uid || metadata.mode() & 0o077 != 0 {
        return Err(format!("{} должен принадлежать uid {expected_uid} и иметь права не шире 0600", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)
        .map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
    if bytes.len() as u64 > limit { return Err("файл превышает допустимый размер".into()); }
    Ok(bytes)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn q(s: &str) -> String { format!("\"{}\"", json_escape(s)) }

fn render_sing_box(exit: &ExitConfig, engine: Engine, probe: Option<&proxy::Probe>) -> String {
    render_sing_box_config(exit, engine, probe, true)
}

fn render_sing_box_config(exit: &ExitConfig, engine: Engine, probe: Option<&proxy::Probe>, tun: bool) -> String {
    let (port, password) = probe.map(|probe| (probe.port, probe.password.as_str()))
        .unwrap_or((proxy::PREVIEW_PORT, proxy::PREVIEW_PASSWORD));
    let socks = format!(
        r#"{{"type":"socks","tag":"probe-in","listen":"127.0.0.1","listen_port":{port},"users":[{{"username":{},"password":{}}}]}}"#,
        q(proxy::USER), q(password),
    );
    let outbound = match exit {
        ExitConfig::Vless(v) if engine == Engine::Xray => {
            let network = if v.transport == "xhttp" { r#","network":"tcp""# } else { "" };
            format!(r#"{{"type":"socks","tag":"exit","server":"127.0.0.1","server_port":10808,"version":"5"{network}}}"#)
        }
        ExitConfig::Vless(v) => {
            let tls = match v.security.as_str() {
                "reality" => format!(
                    r#""tls":{{"enabled":true,"server_name":{},"utls":{{"enabled":true,"fingerprint":{}}},"reality":{{"enabled":true,"public_key":{},"short_id":{}}}}},"#,
                    q(&v.sni), q(&v.fingerprint), q(&v.public_key), q(&v.short_id)
                ),
                "tls" => format!(
                    r#""tls":{{"enabled":true,"server_name":{},"utls":{{"enabled":true,"fingerprint":{}}}}},"#,
                    q(&v.sni), q(&v.fingerprint)
                ),
                _ => String::new(),
            };
            let transport = match v.transport.as_str() {
                "ws" => format!(r#","transport":{{"type":"ws","path":{},"headers":{{"Host":{}}}}}"#, q(&v.path), q(&v.host_header)),
                "grpc" => format!(r#","transport":{{"type":"grpc","service_name":{}}}"#, q(&v.service_name)),
                "http" => format!(r#","transport":{{"type":"http","host":[{}],"path":{}}}"#, q(&v.host_header), q(&v.path)),
                "httpupgrade" => format!(r#","transport":{{"type":"httpupgrade","path":{},"host":{}}}"#, q(&v.path), q(&v.host_header)),
                _ => String::new(),
            };
            let flow = if v.flow.is_empty() { String::new() } else { format!(r#","flow":{}"#, q(&v.flow)) };
            format!(r#"{{"type":"vless","tag":"exit","server":{},"server_port":{},"uuid":{}{},{}"bind_interface":"warp"{}}}"#,
                q(&v.host), v.port, q(&v.uuid), flow, tls, transport)
        }
        ExitConfig::Hysteria2(v) => {
            let tls = format!(r#""tls":{{"enabled":true,"server_name":{},"insecure":{}}},"#, q(&v.sni), v.insecure);
            let obfs = if v.obfs_password.is_empty() { String::new() } else {
                format!(r#","obfs":{{"type":"salamander","password":{}}}"#, q(&v.obfs_password))
            };
            format!(r#"{{"type":"hysteria2","tag":"exit","server":{},"server_port":{},"password":{},{}"bind_interface":"warp"{}}}"#,
                q(&v.host), v.port, q(&v.password), tls, obfs)
        }
    };
    let tun_inbound = if tun { r#"{"type":"tun","tag":"tun-in","interface_name":"sb-tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1280,"auto_route":true,"auto_redirect":true,"strict_route":true},"# } else { "" };
    format!(
        "{{\n  \"log\":{{\"level\":\"info\"}},\n  \"dns\":{{\"servers\":[{{\"type\":\"https\",\"tag\":\"doh\",\"server\":\"1.1.1.1\",\"server_port\":443,\"path\":\"/dns-query\",\"headers\":{{\"Host\":\"cloudflare-dns.com\"}},\"tls\":{{\"enabled\":true,\"server_name\":\"cloudflare-dns.com\"}},\"detour\":\"exit\"}}],\"final\":\"doh\",\"strategy\":\"prefer_ipv4\"}},\n  \"inbounds\":[{tun_inbound}{socks}],\n  \"outbounds\":[{outbound},{{\"type\":\"direct\",\"tag\":\"direct\"}}],\n  \"route\":{{\"rules\":[{{\"inbound\":\"probe-in\",\"action\":\"route\",\"outbound\":\"exit\"}},{{\"protocol\":\"dns\",\"action\":\"hijack-dns\"}}],\"auto_detect_interface\":{tun},\"final\":\"exit\"}}\n}}\n"
    )
}

fn render_xray(exit: &ExitConfig) -> Result<String, String> {
    use serde_json::json;

    Engine::Xray.resolve(exit)?;
    let ExitConfig::Vless(v) = exit else { return Err("Xray требует профиль VLESS".into()); };
    let mut stream = json!({
        "security": v.security,
        "sockopt": { "interface": "warp" }
    });
    let (method, settings, value) = match v.transport.as_str() {
        "tcp" | "raw" => ("raw", "rawSettings", json!({})),
        "ws" => ("ws", "wsSettings", json!({ "host": v.host_header, "path": v.path })),
        "grpc" => ("grpc", "grpcSettings", json!({ "serviceName": v.service_name })),
        "httpupgrade" => ("httpupgrade", "httpupgradeSettings", json!({ "host": v.host_header, "path": v.path })),
        "xhttp" => ("xhttp", "xhttpSettings", json!({ "host": v.host_header, "path": v.path, "mode": v.mode })),
        _ => return Err(format!("Xray не поддерживает транспорт {}", v.transport)),
    };
    stream["method"] = json!(method);
    stream[settings] = value;
    match v.security.as_str() {
        "tls" => stream["tlsSettings"] = json!({ "serverName": v.sni, "fingerprint": v.fingerprint }),
        "reality" => stream["realitySettings"] = json!({
            "serverName": v.sni, "fingerprint": v.fingerprint,
            "publicKey": v.public_key, "shortId": v.short_id, "spiderX": v.spider_x
        }),
        _ => {}
    }
    Ok(json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" }
        }],
        "outbounds": [{
            "tag": "vps", "protocol": "vless",
            "settings": { "vnext": [{
                "address": v.host, "port": v.port,
                "users": [{ "id": v.uuid, "encryption": "none", "flow": v.flow }]
            }] },
            "streamSettings": stream
        }]
    }).to_string())
}

fn show_config() -> Result<(), String> {
    let exit = load_exit()?;
    let engine = Engine::load()?.resolve(&exit)?;
    print!("{}", configured_sing_box(&exit, engine, None)?);
    Ok(())
}

fn configured_sing_box(exit: &ExitConfig, engine: Engine, probe: Option<&proxy::Probe>) -> Result<String, String> {
    routing::Settings::load()?.apply(render_sing_box(exit, engine, probe))
}

fn show_xray_config() -> Result<(), String> {
    print!("{}", render_xray(&load_exit()?)?);
    Ok(())
}

fn check_config() -> Result<(), String> {
    let mode = masque::Mode::load()?;
    let tool_dir = executable_dir();
    masque::check_profile(&masque::profile_path(), effective_uid())?;
    find_engine("usque", tool_dir.as_deref()).ok_or("для MASQUE нужен usque")?;
    find_system_tool("curl").ok_or("для проверки MASQUE нужен curl")?;
    let exit = load_exit()?;
    let engine = Engine::load()?.resolve(&exit)?;
    let sing = find_engine("sing-box", tool_dir.as_deref()).ok_or("sing-box не найден рядом с приложением или в системных каталогах")?;
    for tool in ["ip", "nft"] {
        find_system_tool(tool).ok_or_else(|| format!("не найдена команда {tool}; установите iproute2 и nftables"))?;
    }
    if effective_uid() != 0 && find_system_tool("pkexec").is_none() {
        return Err("для системного TUN нужен pkexec (polkit)".into());
    }
    let sing_path = config_dir().join("sing-box.check.json");
    secure_write(&sing_path, configured_sing_box(&exit, engine, None)?.as_bytes())?;
    run_checked(&sing, &["check", "-c", sing_path.to_str().unwrap()], "sing-box check")?;
    if engine == Engine::Xray {
        let xray = find_engine("xray", tool_dir.as_deref()).ok_or("выбрано ядро Xray, но бинарник не найден")?;
        let xray_path = config_dir().join("xray.check.json");
        secure_write(&xray_path, render_xray(&exit)?.as_bytes())?;
        run_checked(&xray, &["run", "-test", "-config", xray_path.to_str().unwrap()], "Xray config test")?;
    }
    println!("Конфиги проверены. WARP: {}; выход: {} / {}", mode.label(), engine.name(), exit.name());
    Ok(())
}

fn connect() -> Result<(), String> {
    check_config()?;
    let exit = load_exit()?;
    let profile = std::path::absolute(profile_path()).map_err(|e| e.to_string())?;
    let engine = Engine::load()?.resolve(&exit)?;
    let masque = std::path::absolute(masque::profile_path()).map_err(|e| e.to_string())?;
    let routing = std::path::absolute(routing::Settings::path()).map_err(|e| e.to_string())?;
    privilege::run("--root-start", Some(privilege::Connect {
        exit: &profile, engine, masque: &masque, mode: masque::Mode::load()?, routing: &routing,
    }))
}

fn disconnect() -> Result<(), String> {
    privilege::run("--root-stop", None)
}

fn connection_status() -> Result<String, String> {
    let run_dir = Path::new(RUN_DIR);
    let state = match fs::read_to_string(run_dir.join("state")) {
        Ok(state) => state,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(if run_dir.join("warp.conf").exists() || masque::has_runtime() {
                "Подключение не завершено. Если запуск завершился ошибкой, выполните disconnect."
            } else {
                "Отключено"
            }.into());
        }
        Err(e) => return Err(format!("не удалось прочитать состояние: {e}")),
    };
    let profile = state_value(&state, "profile").unwrap_or("");
    Ok(if connection_active(&state) {
        format!("Туннели запущены — {profile}")
    } else {
        "Соединение неактивно или ещё запускается. Если запуск завершился, выполните disconnect.".into()
    })
}

fn connection_active(state: &str) -> bool {
    let profile = state_value(state, "profile").unwrap_or("");
    state_value(state, "ready") != Some("no")
        && interface_exists("warp")
        && interface_exists("sb-tun")
        && process_matches(state, "singbox", "sing-box")
        && (state_value(state, "transport") != Some("masque")
            || (masque::connected() && process_matches(state, "usque", "usque")))
        && (state_value(state, "relay_pid").is_none() || process_matches(state, "relay", relay::BINARY))
        && (!profile.to_ascii_lowercase().contains("xray") || process_matches(state, "xray", "xray"))
}

fn root_start() -> Result<(), String> {
    require_root()?;
    let run_dir = Path::new(RUN_DIR);
    let _lock = lock_runtime(run_dir)?;
    if masque::has_runtime() || ["state", "warp.conf", "sing-box.json", "xray.json", proxy::ACCESS_FILE]
        .iter().any(|name| run_dir.join(name).exists()) {
        return Err("сохранено состояние предыдущей попытки; сначала выполните disconnect".into());
    }
    for interface in ["warp", "sb-tun"] {
        if interface_exists(interface) {
            return Err(format!("сетевой интерфейс {interface} уже существует"));
        }
    }
    if !Path::new("/dev/net/tun").exists() {
        return Err("нет /dev/net/tun; включите системную поддержку TUN".into());
    }

    let mut args = env::args_os().skip(2).map(PathBuf::from);
    let exit_source = args.next().ok_or("не передан путь к профилю VPS")?;
    let app_bin = args.next().ok_or("не передан путь к бинарникам движков")?;
    let engine_arg = args.next().ok_or("не передано ядро VPS")?;
    let engine = Engine::parse(engine_arg.to_str().ok_or("некорректное имя ядра")?)?;
    let masque_profile = args.next().ok_or("не передан путь к профилю MASQUE")?;
    let mode_arg = args.next().ok_or("не передан транспорт WARP")?;
    let mode = masque::Mode::parse(mode_arg.to_str().ok_or("некорректный транспорт WARP")?)?;
    let rules_path = args.next().ok_or("не передан путь к правилам маршрутизации")?;
    if [&exit_source, &app_bin, &masque_profile, &rules_path].iter().any(|p| !p.is_absolute()) {
        return Err("helper принимает абсолютные пути к файлам".into());
    }
    let source_uid = env::var("PKEXEC_UID").ok().and_then(|value| value.parse().ok()).unwrap_or_else(effective_uid);
    let exit = read_exit_profile(&exit_source, source_uid)?;
    let engine = engine.resolve(&exit)?;
    let rules = routing::Settings::read(&rules_path, source_uid)?;

    let runtime_bin = run_dir.join("bin");
    ensure_root_owned_dir(&runtime_bin)?;
    let result = (|| {
        copy_engine("sing-box", &app_bin, &runtime_bin)?;
        if engine == Engine::Xray {
            copy_engine("xray", &app_bin, &runtime_bin)?;
        }
        let log_path = run_dir.join("client.log");
        let usque = copy_engine("usque", &app_bin, &runtime_bin)?;
        let relay = runtime_bin.join(relay::BINARY);
        if mode.uses_relay() {
            let helper = env::current_exe().map_err(|e| e.to_string())?;
            copy_runtime_binary(relay::BINARY, &helper, &relay)?;
        }
        let cancel = std::sync::atomic::AtomicBool::new(false);
        masque::start(&masque_profile, source_uid, &usque, &relay, mode, &log_path, &cancel, |endpoint, state| {
            let verified_exit = masque::resolve_vps(&exit, endpoint)?;
            start_inner(&verified_exit, engine, &runtime_bin, &log_path, run_dir, source_uid, state, endpoint, &rules)
        })
    })();

    let transport = match result {
        Ok(transport) => transport,
        Err(error) => {
            let detail = match cleanup_runtime(run_dir) {
                Ok(()) => String::new(),
                Err(cleanup) => format!(" Очистка не завершена: {cleanup}. Повторите disconnect."),
            };
            let log = if run_dir.join("client.log").is_file() { " Журнал: /run/warp-vps-client/client.log." } else { "" };
            return Err(format!("{error}.{log}{detail}"));
        }
    };
    println!("Туннели запущены — {transport} → {} / {}", engine.name(), exit.name());
    Ok(())
}

fn copy_engine(name: &str, app_bin: &Path, runtime_bin: &Path) -> Result<PathBuf, String> {
    let source = find_engine(name, Some(app_bin))
        .ok_or_else(|| format!("{name} не найден в AppImage или системных каталогах"))?;
    let target = runtime_bin.join(name);
    copy_runtime_binary(name, &source, &target)?;
    Ok(target)
}

fn copy_runtime_binary(name: &str, source: &Path, target: &Path) -> Result<(), String> {
    if source != target {
        fs::copy(source, target).map_err(|e| format!("не удалось подготовить {name}: {e}"))?;
    }
    fs::set_permissions(target, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    validate_tunnel_helper(name, target)
}

fn open_append(path: &Path) -> Result<std::fs::File, String> {
    OpenOptions::new().create(true).append(true).mode(0o600).open(path)
        .map_err(|e| format!("не удалось открыть журнал: {e}"))
}

fn start_inner(
    exit: &ExitConfig, engine: Engine, runtime_bin: &Path, log_path: &Path, run_dir: &Path,
    source_uid: u32, mut state: String, outer_endpoint: std::net::IpAddr, rules: &routing::Settings,
) -> Result<(), String> {
    // Resolve the VPS before sing-box installs the TUN routes. Both VPS outbounds bind to warp.
    let resolved = resolve_endpoint(exit.endpoint().0, exit.endpoint().1)?;
    let exit = replace_host(exit.clone(), resolved);
    let sing = runtime_bin.join("sing-box");
    let sing_config = run_dir.join("sing-box.json");
    let probe = proxy::Probe::prepare()?;
    let config = rules.apply(render_sing_box(&exit, engine, Some(&probe)))?;
    let config = exclude_outer_endpoint(&config, outer_endpoint)?;
    secure_write(&sing_config, config.as_bytes())?;
    let check = Command::new(&sing).env("PATH", SYSTEM_PATH).args(["check", "-c"]).arg(&sing_config)
        .status().map_err(|e| format!("не удалось запустить sing-box check: {e}"))?;
    if !check.success() { return Err("sing-box отклонил сгенерированный конфиг".into()); }

    state.push_str(&format!("profile={} / {}\n", engine.name(), exit.name()));
    if engine == Engine::Xray {
        let xray = runtime_bin.join("xray");
        let config = run_dir.join("xray.json");
        secure_write(&config, render_xray(&exit)?.as_bytes())?;
        let test = Command::new(&xray).env("PATH", SYSTEM_PATH).args(["run", "-test", "-config"])
            .arg(&config).status().map_err(|e| format!("не удалось запустить проверку Xray: {e}"))?;
        if !test.success() { return Err("Xray отклонил конфигурацию VLESS XHTTP".into()); }
        let listener_ready = || TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, 10808)).is_ok();
        if listener_ready() {
            return Err("порт 127.0.0.1:10808 уже занят".into());
        }
        let mut child = launch(&xray, &["run", "-config"], &config, log_path)?;
        record_process(run_dir, &mut state, "xray", &mut child)?;
        wait_until_ready(&mut child, "Xray", listener_ready)?;
    }

    let mut child = launch(&sing, &["run", "-c"], &sing_config, log_path)?;
    record_process(run_dir, &mut state, "singbox", &mut child)?;
    wait_until_ready(&mut child, "sing-box", || interface_exists("sb-tun") && probe.listening())?;
    if !interface_exists("warp") {
        return Err("интерфейс warp исчез во время запуска sing-box".into());
    }
    if engine == Engine::Xray && !process_matches(&state, "xray", "xray") {
        return Err("Xray завершился во время запуска sing-box".into());
    }
    proxy::measure(warp::CHECK_URL, &probe)
        .map_err(|error| format!("MASQUE подключён, но проверка трафика через VPS не прошла: {error}"))?;
    if !masque::connected() || !process_matches(&state, "usque", "usque")
        || (state_value(&state, "relay_pid").is_some() && !process_matches(&state, "relay", relay::BINARY))
    {
        return Err("сессия MASQUE разорвалась при проверке VPS".into());
    }
    probe.publish(run_dir, source_uid)?;
    save_state(run_dir, &state, "yes")
}

fn exclude_outer_endpoint(config: &str, endpoint: std::net::IpAddr) -> Result<String, String> {
    let mut config: serde_json::Value = serde_json::from_str(config).map_err(|e| e.to_string())?;
    let prefix = if endpoint.is_ipv4() { 32 } else { 128 };
    config["inbounds"][0]["route_exclude_address"] = serde_json::json!([format!("{endpoint}/{prefix}")]);
    // Keep VPS sockets on the policy route bound to warp. Linux nftables
    // auto_redirect can capture those sockets and send them back to the proxy.
    config["inbounds"][0]["auto_redirect"] = serde_json::json!(false);
    config["inbounds"][0]["strict_route"] = serde_json::json!(false);
    Ok(config.to_string())
}

fn wait_until_ready(child: &mut Child, name: &str, ready: impl Fn() -> bool) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("{name} завершился при запуске ({status})"));
        }
        if ready() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{name} не успел подготовить интерфейс или порт"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn save_state(run_dir: &Path, state: &str, ready: &str) -> Result<(), String> {
    let pending = run_dir.join("state.new");
    fs::write(&pending, format!("{state}ready={ready}\n"))
        .and_then(|_| fs::set_permissions(&pending, fs::Permissions::from_mode(0o644)))
        .and_then(|_| fs::rename(&pending, run_dir.join("state")))
        .map_err(|error| format!("не удалось сохранить состояние соединения: {error}"))
}

fn record_process(run_dir: &Path, state: &mut String, name: &str, child: &mut Child) -> Result<(), String> {
    let pid = child.id();
    let result = process_start_time(pid)
        .ok_or_else(|| format!("процесс {name} завершился при запуске"))
        .and_then(|started| {
            state.push_str(&format!("{name}_pid={pid}\n{name}_start={started}\n"));
            save_state(run_dir, state, "no")
        });
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn root_stop() -> Result<(), String> {
    require_root()?;
    let run_dir = Path::new(RUN_DIR);
    if run_dir.exists() {
        let _lock = lock_runtime(run_dir)?;
        cleanup_runtime(run_dir)?;
        remove_runtime_file(&run_dir.join("client.log"))?;
    }
    println!("Отключено");
    Ok(())
}

fn cleanup_masque_attempt(run_dir: &Path) -> Result<(), String> {
    let state = match fs::read_to_string(run_dir.join("state")) {
        Ok(state) => state,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("не удалось прочитать состояние: {e}")),
    };
    for (name, exe) in [("singbox", "sing-box"), ("xray", "xray"), ("usque", "usque"), ("relay", relay::BINARY)] {
        stop_process(&state, name, exe)?;
    }
    masque::cleanup()?;
    for name in ["sing-box.json", "xray.json", "starting", "state.new", proxy::ACCESS_FILE, "state"] {
        remove_runtime_file(&run_dir.join(name))?;
    }
    Ok(())
}

fn cleanup_runtime(run_dir: &Path) -> Result<(), String> {
    cleanup_masque_attempt(run_dir)?;
    let config = run_dir.join("warp.conf");
    if config.exists() && interface_exists("warp") {
        let legacy_quick = run_dir.join("bin/awg-quick");
        let (quick, path) = if legacy_quick.is_file() {
            let path = format!("{}/bin:{SYSTEM_PATH}", run_dir.display());
            (legacy_quick, path)
        } else {
            let quick = find_system_tool("awg-quick").ok_or("для удаления интерфейса нужен awg-quick")?;
            (quick, SYSTEM_PATH.to_owned())
        };
        let output = Command::new(quick).env("PATH", path).arg("down").arg(config).output()
            .map_err(|e| format!("не удалось запустить awg-quick down: {e}"))?;
        if !output.status.success() {
            return Err(format!("awg-quick down: {}", String::from_utf8_lossy(&output.stderr).trim()));
        }
    }
    let subscription_bin = run_dir.join("subscription-bin");
    for name in ["usque", relay::BINARY] {
        remove_runtime_file(&subscription_bin.join(name))?;
    }
    if subscription_bin.is_dir() {
        fs::remove_dir(&subscription_bin).map_err(|e| e.to_string())?;
    }
    remove_runtime_file(&run_dir.join("warp.conf"))?;
    for name in ["sing-box", "xray", "awg-quick", "awg", "usque", relay::BINARY] {
        remove_runtime_file(&run_dir.join("bin").join(name))?;
    }
    Ok(())
}

fn remove_runtime_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("не удалось удалить {}: {e}", path.display())),
    }
}

fn launch(binary: &Path, args: &[&str], config: &Path, log_path: &Path) -> Result<Child, String> {
    let log = open_append(log_path)?;
    Command::new(binary).args(args).arg(config).env("PATH", SYSTEM_PATH).process_group(0).stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log)).spawn()
        .map_err(|e| format!("не удалось запустить {}: {e}", binary.display()))
}

fn stop_process(state: &str, name: &str, exe: &str) -> Result<(), String> {
    let Some(pid) = state_pid(state, name) else { return Ok(()); };
    let running = || process_matches(state, name, exe) && is_managed_process(pid, exe);
    for signal in [15, 9] {
        if !running() { return Ok(()); }
        if unsafe { send_signal(pid, signal) } != 0 && running() {
            return Err(format!("не удалось остановить {exe} (PID {pid})"));
        }
        for _ in 0..40 {
            if !running() { return Ok(()); }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Err(format!("{exe} (PID {pid}) продолжает работать"))
}

unsafe fn send_signal(pid: u32, signal: i32) -> i32 {
    unsafe extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
    unsafe { kill(pid as i32, signal) }
}

fn state_value<'a>(state: &'a str, key: &str) -> Option<&'a str> {
    state.lines().filter_map(|line| line.split_once('='))
        .find_map(|(name, value)| (name == key).then_some(value))
}

fn state_pid(state: &str, name: &str) -> Option<u32> {
    state_value(state, &format!("{name}_pid"))?.parse::<u32>().ok().filter(|pid| *pid > 0)
}

fn process_matches(state: &str, name: &str, exe: &str) -> bool {
    let Some(pid) = state_pid(state, name) else { return false; };
    let Some(started) = process_start_time(pid) else { return false; };
    match state_value(state, &format!("{name}_start")) {
        Some(expected) => expected.parse() == Ok(started),
        // The 0.1.1 state file stored only PIDs. An elevated disconnect still checks /proc/PID/exe.
        None => is_managed_process(pid, exe),
    }
}

fn process_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_process_start_time(&stat)
}

fn parse_process_start_time(stat: &str) -> Option<u64> {
    // The parenthesized comm field can itself contain whitespace and closing parentheses.
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    if matches!(fields.next()?, "Z" | "X" | "x") { return None; }
    fields.nth(18)?.parse().ok()
}

fn interface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

fn lock_runtime(path: &Path) -> Result<fs::File, String> {
    ensure_root_owned_dir(path)?;
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600)
        .open(path.join("operation.lock")).map_err(|e| format!("не удалось открыть lock-файл: {e}"))?;
    lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => "уже выполняется подключение или отключение".into(),
        fs::TryLockError::Error(e) => format!("не удалось заблокировать сетевую операцию: {e}"),
    })?;
    Ok(lock)
}

fn ensure_root_owned_dir(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
        Err(e) => return Err(format!("не удалось создать {}: {e}", path.display())),
    }
    validate_root_owned_dir(path)
}

fn validate_root_owned_dir(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("не удалось проверить {}: {e}", path.display()))?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!("{} должен быть каталогом root, не доступным для записи группе/остальным", path.display()));
    }
    if metadata.mode() & 0o777 != 0o755 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| format!("не удалось исправить права {}: {e}", path.display()))?;
    }
    Ok(())
}

fn is_managed_process(pid: u32, executable: &str) -> bool {
    let expected = Path::new(RUN_DIR).join("bin").join(executable);
    fs::read_link(Path::new("/proc").join(pid.to_string()).join("exe"))
        .is_ok_and(|actual| actual == expected || (matches!(executable, "usque" | relay::BINARY)
            && actual == Path::new(RUN_DIR).join("subscription-bin").join(executable)))
}

fn resolve_endpoint(host: &str, port: u16) -> Result<String, String> {
    if host.parse::<std::net::IpAddr>().is_ok() { return Ok(host.to_string()); }
    let addrs = (host, port).to_socket_addrs().map_err(|e| format!("не удалось разрешить VPS {host} через WARP: {e}"))?;
    addrs.into_iter().next().map(|addr| addr.ip().to_string()).ok_or_else(|| format!("DNS не вернул адрес для {host}"))
}

fn replace_host(exit: ExitConfig, resolved: String) -> ExitConfig {
    match exit {
        ExitConfig::Vless(mut v) => { v.host = resolved; ExitConfig::Vless(v) }
        ExitConfig::Hysteria2(mut v) => { v.host = resolved; ExitConfig::Hysteria2(v) }
    }
}

fn require_root() -> Result<(), String> {
    if effective_uid() != 0 { return Err("helper должен запускаться через pkexec".into()); }
    Ok(())
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    unsafe extern "C" { fn geteuid() -> u32; }
    unsafe { geteuid() }
}

fn executable_dir() -> Option<PathBuf> { env::current_exe().ok()?.parent().map(Path::to_path_buf) }

fn find_engine(name: &str, dir: Option<&Path>) -> Option<PathBuf> {
    dir.map(|dir| dir.join(name))
        .filter(|candidate| candidate.is_file())
        .or_else(|| find_system_tool(name))
}

fn find_system_tool(name: &str) -> Option<PathBuf> {
    SYSTEM_PATH.split(':').map(|dir| Path::new(dir).join(name)).find(|candidate| candidate.is_file())
}

fn run_checked(binary: &Path, args: &[&str], label: &str) -> Result<(), String> {
    let output = Command::new(binary).args(args).output().map_err(|e| format!("{label}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{label}: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    if !output.stdout.is_empty() { print!("{}", String::from_utf8_lossy(&output.stdout)); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reality_xhttp_link() {
        let uri = "vless://00000000-0000-4000-8000-000000000000@example.com:443?type=xhttp&security=reality&sni=cdn.example&fp=chrome&pbk=PubKey&sid=1234&path=%2Fedge&host=cdn.example&mode=auto";
        let parsed = parse_exit_uri(uri).unwrap();
        let ExitConfig::Vless(v) = parsed else { panic!("wrong protocol") };
        assert_eq!(v.transport, "xhttp");
        assert_eq!(v.path, "/edge");
        assert_eq!(v.host_header, "cdn.example");
        assert_eq!(v.short_id, "1234");
    }

    #[test]
    fn rejects_xhttp_without_reality() {
        let uri = "vless://00000000-0000-4000-8000-000000000000@example.com:443?type=xhttp&security=tls";
        assert!(parse_exit_uri(uri).unwrap_err().contains("security=reality"));
    }

    #[test]
    fn parses_hysteria2_link() {
        let uri = "hysteria2://secret%3Apass@example.com:443/?sni=cdn.example&obfs=salamander&obfs-password=hello";
        let parsed = parse_exit_uri(uri).unwrap();
        let ExitConfig::Hysteria2(v) = parsed else { panic!("wrong protocol") };
        assert_eq!(v.password, "secret:pass");
        assert_eq!(v.obfs_password, "hello");
    }

    #[test]
    fn rejects_unsafe_awg_hooks() {
        let conf = "[Interface]\nPrivateKey = x\nPostUp = touch /tmp/pwn\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:443\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        assert!(validate_warp_config(conf).unwrap_err().contains("запрещена"));
    }

    #[test]
    fn rejects_warp_config_without_full_default_route() {
        let conf = "[Interface]\nPrivateKey = x\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:443\nAllowedIPs = 10.0.0.0/8\n";
        assert!(validate_warp_config(conf).unwrap_err().contains("default routes"));
        let ipv4_only = conf.replace("10.0.0.0/8", "0.0.0.0/0");
        assert!(validate_warp_config(&ipv4_only).unwrap_err().contains("default routes"));
    }

    #[test]
    fn reads_process_start_time_and_rejects_stale_identity() {
        let pid = std::process::id();
        let started = process_start_time(pid).unwrap();
        let state = format!("singbox_pid={pid}\nsingbox_start={started}\n");
        assert!(process_matches(&state, "singbox", "sing-box"));
        let stale = format!("singbox_pid={pid}\nsingbox_start={}\n", started + 1);
        assert!(!process_matches(&stale, "singbox", "sing-box"));

        let fields = (1..=19).map(|field| field.to_string()).collect::<Vec<_>>().join(" ");
        assert_eq!(parse_process_start_time(&format!("1 (with ) in name) S {fields}")), Some(19));
        assert_eq!(parse_process_start_time(&format!("1 (exited) Z {fields}")), None);
    }

    #[test]
    fn accepts_amneziawg_s3_s4_parameters() {
        let conf = "[Interface]\nPrivateKey = x\nAddress = 172.16.0.2/32\nJc = 4\nJmin = 40\nJmax = 80\nS3 = 10\nS4 = 20\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:443\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        assert!(validate_warp_config(conf).is_ok());
    }

    #[test]
    fn renders_sing_box_tun_for_xhttp() {
        let exit = parse_exit_uri("vless://00000000-0000-4000-8000-000000000000@example.com:443?type=xhttp&security=reality&sni=cdn.example&pbk=key&sid=1234").unwrap();
        let config = render_sing_box(&exit, Engine::Xray, None);
        assert!(config.contains("127.0.0.1"));
        assert!(config.contains("auto_redirect"));
        assert!(config.contains(r#""inbound":"probe-in","action":"route","outbound":"exit""#));
        assert!(render_xray(&exit).unwrap().contains("xhttp"));
    }

    #[test]
    fn renders_a_proxy_only_check_with_the_real_vps_outbound() {
        let exit = parse_exit_uri("hysteria2://secret@192.0.2.1:443/?sni=example.com").unwrap();
        let config: serde_json::Value = serde_json::from_str(&render_sing_box_config(
            &exit, Engine::SingBox, None, false,
        )).unwrap();
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(config["inbounds"][0]["type"], "socks");
        assert_eq!(config["outbounds"][0]["type"], "hysteria2");
        assert_eq!(config["outbounds"][0]["server"], "192.0.2.1");
        assert_eq!(config["outbounds"][0]["bind_interface"], "warp");
        assert_eq!(config["route"]["final"], "exit");
    }

    #[test]
    fn masque_keeps_hysteria_udp_bound_to_warp_and_only_excludes_cloud_endpoint() {
        let exit = parse_exit_uri("hysteria2://secret@192.0.2.1:443/?sni=example.com").unwrap();
        let config = render_sing_box(&exit, Engine::SingBox, None);
        let config = exclude_outer_endpoint(&config, "162.159.198.2".parse().unwrap()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(config["inbounds"][0]["route_exclude_address"], serde_json::json!(["162.159.198.2/32"]));
        assert_eq!(config["inbounds"][0]["auto_route"], true);
        assert_eq!(config["inbounds"][0]["auto_redirect"], false);
        assert_eq!(config["inbounds"][0]["strict_route"], false);
        assert_eq!(config["outbounds"][0]["type"], "hysteria2");
        assert_eq!(config["outbounds"][0]["server"], "192.0.2.1");
        assert_eq!(config["outbounds"][0]["bind_interface"], "warp");
    }

    #[test]
    fn preserves_plus_in_uri_credentials() {
        assert_eq!(percent_decode("a+b%2Bc").unwrap(), "a+b+c");
    }

    #[test]
    fn rejects_reality_over_websocket() {
        let uri = "vless://00000000-0000-4000-8000-000000000000@example.com:443?type=ws&security=reality&pbk=key&sid=01";
        assert!(parse_exit_uri(uri).unwrap_err().contains("WebSocket"));
    }

    #[test]
    fn accepts_vision_for_vless_tcp_reality() {
        let uri = "vless://00000000-0000-4000-8000-000000000000@example.com:443?type=tcp&security=reality&pbk=key&sid=01&flow=xtls-rprx-vision";
        let parsed = parse_exit_uri(uri).unwrap();
        assert!(render_sing_box(&parsed, Engine::SingBox, None).contains("xtls-rprx-vision"));
    }
}
