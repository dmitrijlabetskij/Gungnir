use crate::{config_dir, effective_uid, http, privilege, proxy, read_private_file_as_with_limit, secure_write, subscription};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SITE_URL: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";
pub const IP_URL: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";
const LIMIT: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind { Site, Ip }

impl Kind {
    pub fn label(self) -> &'static str {
        match self { Self::Site => "geosite", Self::Ip => "geoip" }
    }
}

pub struct Catalog {
    files: Vec<u8>,
}

impl Catalog {
    pub fn load() -> Result<Option<Self>, String> {
        let path = config_dir().join("loyalsoldier.dat");
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Ok(None);
        }
        let files = read_private_file_as_with_limit(&path, effective_uid(), (2 * LIMIT + 4) as u64)?;
        split_files(&files)?;
        Ok(Some(Self { files }))
    }

    pub fn download<T>(direct: bool, validate: impl FnOnce(&Self) -> Result<T, String>) -> Result<T, String> {
        let files = if direct {
            let fetch = |url| http::request(url, &[
                "--noproxy", "*", "--location", "--max-redirs", "5", "--proto-redir", "=https",
                "--connect-timeout", "6", "--max-time", "25", "--max-filesize", &LIMIT.to_string(),
            ], None, LIMIT);
            pack_files(fetch(SITE_URL)?, fetch(IP_URL)?)?
        } else if proxy::active() {
            fetch_through_proxy(&proxy::active_probe()?)?
        } else {
            privilege::download_loyalsoldier()?
        };
        let catalog = Self { files };
        for kind in [Kind::Site, Kind::Ip] {
            index(catalog.file(kind)?)?;
        }
        let result = validate(&catalog)?;
        secure_write(&config_dir().join("loyalsoldier.dat"), &catalog.files)?;
        Ok(result)
    }

    fn file(&self, kind: Kind) -> Result<&[u8], String> {
        let (site, ip) = split_files(&self.files)?;
        Ok(match kind { Kind::Site => site, Kind::Ip => ip })
    }

    pub fn lists(&self, kind: Kind) -> Result<Lists<'_>, String> {
        Ok(Lists { kind, entries: index(self.file(kind)?)? })
    }
}

fn pack_files(site: Vec<u8>, ip: Vec<u8>) -> Result<Vec<u8>, String> {
    if site.is_empty() || ip.is_empty() || site.len() > LIMIT || ip.len() > LIMIT {
        return Err("некорректный размер базы Loyalsoldier".into());
    }
    let mut files = Vec::with_capacity(4 + site.len() + ip.len());
    files.extend_from_slice(&(site.len() as u32).to_le_bytes());
    files.extend(site);
    files.extend(ip);
    Ok(files)
}

fn split_files(files: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let bad = "повреждена локальная копия баз Loyalsoldier";
    let (header, bytes) = files.split_at_checked(4).ok_or(bad)?;
    let size = u32::from_le_bytes(header.try_into().unwrap()) as usize;
    let (site, ip) = bytes.split_at_checked(size).ok_or(bad)?;
    if site.is_empty() || ip.is_empty() || site.len() > LIMIT || ip.len() > LIMIT {
        return Err(bad.into());
    }
    Ok((site, ip))
}

pub fn fetch_through_proxy(probe: &proxy::Probe) -> Result<Vec<u8>, String> {
    let fetch = |url| subscription::fetch_through_proxy_limited(url, probe, LIMIT);
    pack_files(fetch(SITE_URL)?, fetch(IP_URL)?)
}

pub struct Lists<'a> {
    kind: Kind,
    entries: BTreeMap<String, &'a [u8]>,
}

impl Lists<'_> {
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn rule(&self, name: &str) -> Result<Value, String> {
        let bytes = self.entries.get(name).ok_or_else(|| format!("в каталоге нет {}:{name}", self.kind.label()))?;
        let mut rule = serde_json::Map::new();
        let mut fields = Message(bytes);
        let mut inverse = false;
        while let Some((number, field)) = fields.field()? {
            match (number, field, self.kind) {
                (2, Field::Bytes(data), Kind::Site) => {
                    let (key, value) = domain(data)?;
                    append(&mut rule, key, value);
                }
                (2, Field::Bytes(data), Kind::Ip) => append(&mut rule, "ip_cidr", cidr(data)?),
                (3, Field::Number(value), Kind::Ip) => inverse = value != 0,
                _ => {}
            }
        }
        if rule.is_empty() {
            return Err(format!("список {}:{name} пуст", self.kind.label()));
        }
        if inverse {
            rule.insert("invert".into(), json!(true));
        }
        Ok(Value::Object(rule))
    }
}

fn append(rule: &mut serde_json::Map<String, Value>, key: &str, value: String) {
    if let Value::Array(values) = rule.entry(key).or_insert_with(|| Value::Array(Vec::new())) {
        values.push(Value::String(value));
    }
}

// V2Ray GeoSiteList and GeoIPList share the same protobuf envelope and list name field.
fn index(data: &[u8]) -> Result<BTreeMap<String, &[u8]>, String> {
    let mut entries = BTreeMap::new();
    let mut lists = Message(data);
    while let Some((number, field)) = lists.field()? {
        if let (1, Field::Bytes(entry)) = (number, field) {
            let mut fields = Message(entry);
            let mut name = None;
            let mut records = 0;
            while let Some((number, field)) = fields.field()? {
                match (number, field) {
                    (1, Field::Bytes(value)) => name = Some(text(value)?.to_ascii_lowercase()),
                    (2, Field::Bytes(_)) => records += 1,
                    _ => {}
                }
            }
            if let Some(name) = name.filter(|name| !name.is_empty() && name.len() <= 100) {
                if records > 0 && entries.insert(name, entry).is_some() {
                    return Err("в базе Loyalsoldier повторяется имя списка".into());
                }
            }
        }
    }
    if entries.is_empty() {
        return Err("в базе Loyalsoldier нет списков правил".into());
    }
    Ok(entries)
}

fn domain(data: &[u8]) -> Result<(&'static str, String), String> {
    let mut fields = Message(data);
    let mut kind = 0;
    let mut value = "";
    while let Some((number, field)) = fields.field()? {
        match (number, field) {
            (1, Field::Number(number)) => kind = number,
            (2, Field::Bytes(bytes)) => value = text(bytes)?,
            _ => {}
        }
    }
    if value.is_empty() {
        return Err("в geosite встретилась пустая запись".into());
    }
    let key = match kind {
        0 => "domain_keyword",
        1 => "domain_regex",
        2 => "domain_suffix",
        3 => "domain",
        _ => return Err("неподдерживаемый тип записи geosite".into()),
    };
    Ok((key, if kind == 1 { value.to_owned() } else { value.to_ascii_lowercase() }))
}

fn cidr(data: &[u8]) -> Result<String, String> {
    let mut fields = Message(data);
    let mut address = &[][..];
    let mut prefix = 0;
    while let Some((number, field)) = fields.field()? {
        match (number, field) {
            (1, Field::Bytes(bytes)) => address = bytes,
            (2, Field::Number(value)) => prefix = value,
            _ => {}
        }
    }
    match address {
        [a, b, c, d] if prefix <= 32 => Ok(format!("{}/{prefix}", Ipv4Addr::new(*a, *b, *c, *d))),
        bytes if bytes.len() == 16 && prefix <= 128 => {
            let bytes: [u8; 16] = bytes.try_into().unwrap();
            Ok(format!("{}/{prefix}", Ipv6Addr::from(bytes)))
        }
        _ => Err("некорректная запись CIDR в geoip".into()),
    }
}

fn text(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|_| "некорректная строка в базе Loyalsoldier".into())
}

struct Message<'a>(&'a [u8]);

enum Field<'a> { Number(u64), Bytes(&'a [u8]), Ignored }

impl<'a> Message<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let (head, tail) = self.0.split_at_checked(length).ok_or("оборвана запись protobuf")?;
        self.0 = tail;
        Ok(head)
    }

    fn number(&mut self) -> Result<u64, String> {
        let mut result = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            if shift == 63 && byte > 1 {
                break;
            }
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 { return Ok(result); }
        }
        Err("некорректное число protobuf".into())
    }

    fn field(&mut self) -> Result<Option<(u64, Field<'a>)>, String> {
        if self.0.is_empty() { return Ok(None); }
        let key = self.number()?;
        let number = key >> 3;
        if number == 0 || number > 0x1fff_ffff { return Err("некорректное поле protobuf".into()); }
        let field = match key & 7 {
            0 => Field::Number(self.number()?),
            1 => { self.take(8)?; Field::Ignored }
            2 => {
                let length = usize::try_from(self.number()?).map_err(|_| "некорректная длина protobuf")?;
                Field::Bytes(self.take(length)?)
            }
            5 => { self.take(4)?; Field::Ignored }
            _ => return Err("неподдерживаемый тип поля protobuf".into()),
        };
        Ok(Some((number, field)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(number: u8, data: &[u8]) -> Vec<u8> {
        assert!(data.len() < 128);
        let mut bytes = vec![number << 3 | 2, data.len() as u8];
        bytes.extend(data);
        bytes
    }

    fn item(name: &[u8], records: &[Vec<u8>]) -> Vec<u8> {
        let mut entry = field(1, name);
        for record in records {
            entry.extend(field(2, record));
        }
        field(1, &entry)
    }

    #[test]
    fn converts_domains_and_networks_with_v2ray_matching_types() {
        let domain = |kind, value: &[u8]| [vec![8, kind], field(2, value)].concat();
        let site = item(b"TEST", &[
            domain(0, b"example"), domain(1, br"^api\."), domain(2, b"example.net"), domain(3, b"exact.example.net"),
        ]);
        let network = [field(1, &[192, 0, 2, 0]), vec![16, 24]].concat();
        let ipv6 = [field(1, &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), vec![16, 32]].concat();
        let ip = item(b"TEST", &[network, ipv6]);
        let catalog = Catalog { files: pack_files(site, ip).unwrap() };
        let sites = catalog.lists(Kind::Site).unwrap();
        assert_eq!(sites.names().collect::<Vec<_>>(), ["test"]);
        assert_eq!(sites.rule("test").unwrap(), json!({
            "domain_keyword":["example"], "domain_regex":[r"^api\."],
            "domain_suffix":["example.net"], "domain":["exact.example.net"]
        }));
        let networks = catalog.lists(Kind::Ip).unwrap();
        assert_eq!(networks.rule("test").unwrap(), json!({"ip_cidr":["192.0.2.0/24","2001:db8::/32"]}));
        assert!(networks.rule("unknown").is_err());
    }

    #[test]
    fn rejects_truncated_and_overflowing_wire_data() {
        assert!(index(&[10, 4, 1, 2]).is_err());
        let mut data = [0xff; 10];
        data[9] = 2;
        assert!(index(&data).is_err());
        assert!(split_files(&[3, 0, 0, 0, 1]).is_err());
        assert!(cidr(&[10, 4, 0, 0, 0, 0, 16, 33]).is_err());
    }
}
