use crate::{
    config_dir, effective_uid, executable_dir, find_engine, http, privilege, proxy,
    read_private_file_as, secure_write, subscription, sweep,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LIMIT: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Vps,
    Direct,
    Block,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vps => "Через VPS",
            Self::Direct => "Напрямую",
            Self::Block => "Блокировать",
        }
    }

    fn rule(self, tag: String) -> Value {
        match self {
            Self::Vps => json!({"inbound":"tun-in","rule_set":tag,"action":"route","outbound":"exit"}),
            Self::Direct => json!({"inbound":"tun-in","rule_set":tag,"action":"route","outbound":"direct"}),
            Self::Block => json!({"inbound":"tun-in","rule_set":tag,"action":"reject"}),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub action: Action,
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loyal: bool,
    rules: Vec<Value>,
}

impl Entry {
    pub fn manual(input: &str, action: Action) -> Result<Self, String> {
        let input = input.trim();
        let cidr = if let Some((address, prefix)) = input.split_once('/') {
            let address = address.parse::<IpAddr>().map_err(|_| "некорректный IP-адрес")?;
            let limit = if address.is_ipv4() { 32 } else { 128 };
            let prefix = prefix.parse::<u8>().ok().filter(|&value| value <= limit)
                .ok_or("некорректная длина префикса CIDR")?;
            Some(format!("{address}/{prefix}"))
        } else {
            input.parse::<IpAddr>().ok().map(|address| {
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                format!("{address}/{prefix}")
            })
        };
        let (name, rule) = if let Some(cidr) = cidr {
            (cidr.clone(), json!({"ip_cidr":[cidr]}))
        } else {
            let domain = input.trim_end_matches('.').to_ascii_lowercase();
            if domain.len() > 253 || !domain.split('.').all(valid_label) {
                return Err("введите домен в ASCII (или Punycode), IP-адрес или сеть CIDR".into());
            }
            (domain.clone(), json!({"domain_suffix":[domain]}))
        };
        Ok(Self { name, action, url: None, loyal: false, rules: vec![rule] })
    }

    pub fn repository(name: String, url: String, action: Action) -> Result<Self, String> {
        subscription::validate_name(&name)?;
        let url = repository_url(&url)?;
        let rules = download(&url)?;
        Ok(Self { name, action, url: Some(url), loyal: false, rules })
    }

    pub fn loyalsoldier(kind: crate::loyalsoldier::Kind, name: &str, action: Action, rule: Value) -> Result<Self, String> {
        let binary = find_engine("sing-box", executable_dir().as_deref()).ok_or("для проверки правил нужен sing-box")?;
        let source = serde_json::to_vec(&json!({"version":3,"rules":[rule]})).map_err(|error| error.to_string())?;
        let rules = import(&binary, &source)?;
        let name = format!("{}:{name}", kind.label());
        Ok(Self { name, action, url: None, loyal: true, rules })
    }

    pub fn refresh(&mut self) -> Result<(), String> {
        let url = self.url.as_deref().ok_or("у локального правила нет источника")?;
        self.rules = download(&repository_url(url)?)?;
        Ok(())
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 63
        && !label.starts_with('-') && !label.ends_with('-')
        && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn repository_url(url: &str) -> Result<String, String> {
    let url = url.trim();
    http::validate_url(url)?;
    let path = url.strip_prefix("https://").ok_or("для набора правил нужен URL HTTPS")?;
    if let Some(github) = path.strip_prefix("github.com/") {
        let (repo, file) = github.split_once("/blob/").ok_or("укажите ссылку GitHub на файл .json или .srs")?;
        if repo.split('/').count() != 2 || !file.contains('/') {
            return Err("укажите ссылку GitHub на файл .json или .srs".into());
        }
        let file = file.split('#').next().unwrap_or(file);
        return Ok(format!("https://raw.githubusercontent.com/{repo}/{file}"));
    }
    Ok(url.into())
}

fn download(url: &str) -> Result<Vec<Value>, String> {
    let binary = find_engine("sing-box", executable_dir().as_deref()).ok_or("для проверки правил нужен sing-box")?;
    let data = if proxy::active() {
        subscription::fetch_through_proxy(url, &proxy::active_probe()?)
    } else {
        privilege::download_feed(url)
    }.map_err(|error| format!("не удалось загрузить набор правил: {error}"))?;
    import(&binary, &data)
}

fn import(binary: &Path, data: &[u8]) -> Result<Vec<Value>, String> {
    let mut decoded = Vec::new();
    let source = if data.starts_with(b"SRS") {
        let input = sweep::config_input_bytes(data)?;
        let mut child = crate::warp::ProbeCore(Command::new(binary)
            .args(["rule-set", "decompile", "/dev/stdin", "-o", "/dev/stdout"])
            .stdin(Stdio::from(input)).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("не удалось запустить sing-box: {e}"))?);
        child.0.stdout.take().unwrap().take(LIMIT as u64 + 1).read_to_end(&mut decoded)
            .map_err(|e| format!("не удалось прочитать набор правил: {e}"))?;
        if decoded.len() > LIMIT {
            return Err("распакованный набор правил превышает 16 МиБ".into());
        }
        if !child.0.wait().map_err(|e| e.to_string())?.success() {
            return Err("sing-box не смог открыть набор SRS".into());
        }
        decoded.as_slice()
    } else {
        data
    };
    #[derive(Deserialize)]
    struct Source {
        version: u8,
        rules: Vec<Value>,
    }
    let source: Source = serde_json::from_slice(source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source))
        .map_err(|_| "ожидался набор правил sing-box в JSON или SRS")?;
    if source.rules.is_empty() {
        return Err("набор правил пуст".into());
    }
    let input = sweep::config_input(&json!({"version":source.version,"rules":source.rules}).to_string())?;
    let status = Command::new(binary).args(["rule-set", "compile", "/dev/stdin", "-o", "/dev/null"])
        .stdin(Stdio::from(input)).stdout(Stdio::null()).stderr(Stdio::null()).status()
        .map_err(|e| format!("не удалось проверить набор правил: {e}"))?;
    if !status.success() {
        return Err("sing-box отклонил набор правил".into());
    }
    Ok(source.rules)
}

#[derive(Default, Serialize, Deserialize)]
pub struct Settings {
    pub entries: Vec<Entry>,
    #[serde(skip)]
    revision: Option<u64>,
}

fn revision(content: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    hasher.finish()
}

impl Settings {
    pub fn path() -> PathBuf {
        config_dir().join("routing.json")
    }

    pub fn load() -> Result<Self, String> {
        Self::read(&Self::path(), effective_uid())
    }

    pub fn read(path: &Path, uid: u32) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(format!("не удалось прочитать маршрутизацию: {error}")),
            Ok(_) => {}
        }
        let data = read_private_file_as(path, uid)?;
        let mut settings: Self = serde_json::from_slice(&data).map_err(|_| "повреждены настройки маршрутизации")?;
        if settings.entries.len() > MAX_ENTRIES || settings.entries.iter().any(|entry| entry.rules.is_empty()) {
            return Err("некорректный список правил маршрутизации".into());
        }
        settings.revision = Some(revision(&data));
        Ok(settings)
    }

    pub fn save(&mut self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("достигнут лимит правил маршрутизации ({MAX_ENTRIES})"));
        }
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        if bytes.len() > LIMIT {
            return Err("все наборы правил вместе превышают 16 МиБ".into());
        }
        crate::ensure_config_dir()?;
        let lock = OpenOptions::new().write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(config_dir().join("routing.lock"))
            .map_err(|error| format!("не удалось открыть lock-файл маршрутизации: {error}"))?;
        lock.lock().map_err(|error| format!("не удалось заблокировать правила: {error}"))?;
        if Self::load()?.revision != self.revision {
            return Err("правила изменились в другом окне. Повторите изменение".into());
        }
        secure_write(&Self::path(), &bytes)?;
        self.revision = Some(revision(&bytes));
        Ok(())
    }

    pub fn refresh_loyalsoldier(&self, catalog: &crate::loyalsoldier::Catalog) -> Result<Vec<(usize, Entry)>, String> {
        use crate::loyalsoldier::Kind;
        let sites = catalog.lists(Kind::Site)?;
        let ips = catalog.lists(Kind::Ip)?;
        self.entries.iter().enumerate().filter(|(_, entry)| entry.loyal).map(|(index, entry)| {
            let (category, name) = entry.name.split_once(':').ok_or("некорректное имя списка Loyalsoldier")?;
            let (kind, lists) = match category {
                "geosite" => (Kind::Site, &sites),
                "geoip" => (Kind::Ip, &ips),
                _ => return Err("неизвестная категория Loyalsoldier".into()),
            };
            let new = Entry::loyalsoldier(kind, name, entry.action, lists.rule(name)?)?;
            Ok((index, new))
        }).collect()
    }

    pub fn apply(&self, base: String) -> Result<String, String> {
        if self.entries.is_empty() {
            return Ok(base);
        }
        let mut config: Value = serde_json::from_str(&base).map_err(|e| e.to_string())?;
        if let Some(dns) = config.get_mut("dns").and_then(Value::as_object_mut) {
            dns.insert("reverse_mapping".into(), json!(true));
        }
        let rules = config["route"]["rules"].as_array_mut().ok_or("в конфигурации отсутствуют маршруты")?;
        // The authenticated SOCKS inbound remains an unconditional route to the selected VPS.
        rules.insert(1, json!({"inbound":"tun-in","action":"sniff"}));
        let mut sets = Vec::with_capacity(self.entries.len());
        for (index, entry) in self.entries.iter().enumerate() {
            let tag = format!("user-rule-{index}");
            sets.push(json!({"type":"inline","tag":tag,"rules":entry.rules}));
            rules.push(entry.action.rule(tag));
        }
        config["route"]["rule_set"] = json!(sets);
        Ok(config.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_github_file_links_and_manual_selectors() {
        let url = repository_url("https://github.com/acme/rules/blob/main/net.srs#L8").unwrap();
        assert_eq!(url, "https://raw.githubusercontent.com/acme/rules/main/net.srs");
        assert!(repository_url("https://github.com/acme/rules").is_err());
        assert!(repository_url("http://example.org/rules.json").is_err());
        assert_eq!(Entry::manual("Example.ORG.", Action::Vps).unwrap().rules[0], json!({"domain_suffix":["example.org"]}));
        assert_eq!(Entry::manual("2001:db8::1", Action::Block).unwrap().rules[0], json!({"ip_cidr":["2001:db8::1/128"]}));
        assert!(Entry::manual("192.0.2.0/33", Action::Block).is_err());
    }

    #[test]
    fn adds_prioritized_tun_rules_after_the_probe_and_dns() {
        let base = json!({"dns":{"final":"doh"},"route":{"final":"exit","rules":[
            {"inbound":"probe-in","action":"route","outbound":"exit"},
            {"protocol":"dns","action":"hijack-dns"}
        ]}});
        let settings = Settings { entries: vec![
            Entry::manual("192.0.2.0/24", Action::Block).unwrap(),
            Entry::manual("example.org", Action::Direct).unwrap(),
        ], ..Settings::default() };
        let config: Value = serde_json::from_str(&settings.apply(base.to_string()).unwrap()).unwrap();
        let route = &config["route"];
        assert_eq!(config["dns"]["reverse_mapping"], true);
        assert_eq!(route["rules"][0]["inbound"], "probe-in");
        assert_eq!(route["rules"][1]["action"], "sniff");
        assert_eq!(route["rules"][2]["action"], "hijack-dns");
        assert_eq!(route["rules"][3]["action"], "reject");
        assert_eq!(route["rules"][4]["outbound"], "direct");
        assert_eq!(route["final"], "exit");
        assert_eq!(route["rule_set"][1]["rules"][0]["domain_suffix"][0], "example.org");
    }

    #[test]
    #[ignore = "requires bundled sing-box"]
    fn bundled_sing_box_validates_source_and_binary_rule_sets() {
        let binary = PathBuf::from(std::env::var_os("WARP_TEST_ENGINE_DIR").unwrap()).join("sing-box");
        let source = br#"{"version":3,"rules":[{"domain_suffix":["example.org"]}]}"#;
        let input = sweep::config_input_bytes(source).unwrap();
        let compiled = Command::new(&binary).args(["rule-set", "compile", "/dev/stdin", "-o", "/dev/stdout"])
            .stdin(Stdio::from(input)).output().unwrap();
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        assert_eq!(import(&binary, source).unwrap()[0]["domain_suffix"], json!(["example.org"]));
        let rules = import(&binary, &compiled.stdout).unwrap();
        assert!(rules[0].to_string().contains("example.org"));
        assert!(import(&binary, b"<html>not a rule set</html>").is_err());

        let exit = crate::parse_exit_uri("hysteria2://example@192.0.2.5:443/?sni=example.org").unwrap();
        let config = crate::render_sing_box(&exit, crate::Engine::SingBox, None);
        let settings = Settings { entries: vec![
            Entry { name: "Repository".into(), action: Action::Block, url: None, loyal: false, rules },
            Entry::manual("example.net", Action::Direct).unwrap(),
        ], ..Settings::default() };
        let input = sweep::config_input(&settings.apply(config).unwrap()).unwrap();
        let checked = Command::new(binary).args(["check", "-c", "/dev/stdin"])
            .stdin(Stdio::from(input)).output().unwrap();
        assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stderr));
    }
}
