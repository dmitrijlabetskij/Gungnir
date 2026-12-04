use super::{Account, endpoint, field, key, profile_path};
use crate::{
    effective_uid, ensure_config_dir, find_engine, find_system_tool, privilege, read_private_file_as,
    require_root, secure_write,
};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const OFFICIAL_DIR: &str = "/var/lib/cloudflare-warp";

pub fn automatic() -> Result<(), String> {
    let _lock = lock_registration()?;
    let path = profile_path();
    if path.exists() {
        super::read_account(&path, effective_uid())?;
        return Ok(());
    }
    let directory = crate::config_dir().join("warp-wgcf");
    let wgcf = find_engine("wgcf", crate::executable_dir().as_deref())
        .ok_or("wgcf не найден. Запустите обновлённый AppImage или установите wgcf 2.3.1")?;
    register_with(&wgcf, &directory, &path)
}

fn lock_registration() -> Result<fs::File, String> {
    ensure_config_dir()?;
    let lock = OpenOptions::new().write(true).create(true).truncate(false)
        .mode(0o600).custom_flags(0o400000).open(crate::config_dir().join("warp-register.lock"))
        .map_err(|e| format!("не удалось открыть lock-файл регистрации: {e}"))?;
    lock.lock().map_err(|e| format!("не удалось заблокировать регистрацию: {e}"))?;
    Ok(lock)
}

fn open_private_dir(directory: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("не удалось создать каталог регистрации: {e}")),
    }
    let stat = fs::symlink_metadata(directory).map_err(|e| e.to_string())?;
    if !stat.is_dir() || stat.uid() != effective_uid() || stat.permissions().mode() & 0o077 != 0 {
        return Err("каталог регистрации должен принадлежать текущему пользователю и иметь права 0700".into());
    }
    Ok(())
}

use std::os::unix::fs::DirBuilderExt;

fn register_with(wgcf: &Path, directory: &Path, path: &Path) -> Result<(), String> {
    open_private_dir(directory)?;
    let directory = std::path::absolute(directory).map_err(|e| e.to_string())?;
    let account = directory.join("account.toml");
    let profile = directory.join("wireguard.conf");

    // wgcf writes its own files. The directory is private even if wgcf uses a permissive file mode.
    if !account.try_exists().map_err(|e| e.to_string())? {
        wgcf_command(wgcf, &account, "регистрация", &["register", "--accept-tos"])?;
    }
    // A previous attempt may already have registered a device. Retry the profile download first.
    let profile_arg = profile.to_str().ok_or("путь к конфигу wgcf должен быть UTF-8")?;
    wgcf_command(wgcf, &account, "получение параметров WireGuard", &["generate", "--profile", profile_arg])?;
    let metadata = fs::symlink_metadata(&profile).map_err(|e| format!("wgcf не создал профиль: {e}"))?;
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err("wgcf должен создать обычный профиль текущего пользователя".into());
    }
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    let data = read_private_file_as(&profile, effective_uid())?;
    let text = std::str::from_utf8(&data).map_err(|_| "wgcf вернул профиль в неизвестной кодировке")?;
    save_account(path, from_wgcf(text)?)?;
    // The exported profile contains everything needed to connect. Keep the token only across retries.
    let _ = fs::remove_file(profile);
    let _ = fs::remove_file(account);
    let _ = fs::remove_dir(directory);
    Ok(())
}

fn wgcf_command(binary: &Path, account: &Path, stage: &str, args: &[&str]) -> Result<(), String> {
    let timeout = find_system_tool("timeout").ok_or("для регистрации нужна команда timeout")?;
    let output = Command::new(timeout).args(["--kill-after=2s", "30s"]).arg(binary)
        .arg("--config").arg(account).args(args)
        .env_remove("WGCF_DEVICE_ID").env_remove("WGCF_ACCESS_TOKEN")
        .env_remove("WGCF_PRIVATE_KEY").env_remove("WGCF_LICENSE_KEY")
        .stdin(Stdio::null()).output()
        .map_err(|e| format!("не удалось запустить wgcf: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let code = if matches!(output.status.code(), Some(124 | 137)) {
        "истекло время ожидания Cloudflare"
    } else if text.contains("429") || text.contains("too many requests") {
        "Cloudflare ограничил запросы (HTTP 429)"
    } else if text.contains("403") || text.contains("forbidden") {
        "Cloudflare отклонил запрос (HTTP 403)"
    } else if text.contains("401") || text.contains("unauthorized") {
        "Cloudflare не принял авторизацию (HTTP 401)"
    } else if text.contains("400") || text.contains("bad request") {
        "Cloudflare отклонил параметры (HTTP 400)"
    } else if text.contains("no such host") || text.contains("lookup ") {
        "DNS не смог разрешить адрес Cloudflare"
    } else if text.contains("tls") || text.contains("certificate") {
        "не удалось установить TLS-соединение с Cloudflare"
    } else if text.contains("connect") || text.contains("timeout") || text.contains("deadline") {
        "не удалось связаться с Cloudflare"
    } else {
        "wgcf завершился с ошибкой"
    };
    Err(format!("{stage}: {code}. Можно использовать «Импорт из warp-cli» в разделе WARP"))
}

fn save_account(path: &Path, value: Value) -> Result<(), String> {
    Account::parse(&value)?;
    secure_write(path, &serde_json::to_vec(&value).map_err(|e| e.to_string())?)
}

fn from_wgcf(text: &str) -> Result<Value, String> {
    let (mut private, mut peer, mut server) = (None, None, None);
    let (mut v4, mut v6) = (None, None);
    let mut section = "";
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((name, value)) = line.split_once('=') else { continue; };
        let value = value.trim();
        match (section, name.trim()) {
            ("[Interface]", "PrivateKey") => private = Some(key(value)?),
            ("[Peer]", "PublicKey") => peer = Some(key(value)?),
            ("[Peer]", "Endpoint") => server = endpoint(value),
            ("[Interface]", "Address") => {
                for address in value.split(',') {
                    let address = address.trim().split('/').next().unwrap_or("");
                    if let Ok(address) = address.parse::<Ipv4Addr>() { v4 = Some(address); }
                    if let Ok(address) = address.parse::<Ipv6Addr>() { v6 = Some(address); }
                }
            }
            _ => {}
        }
    }
    let result = json!({
        "private_key": private, "peer_key": peer,
        "v4": v4.map(|address| address.to_string()), "v6": v6.map(|address| address.to_string()),
        "endpoint": server.map(|address| address.to_string())
    });
    Account::parse(&result)?;
    Ok(result)
}

pub fn import_official() -> Result<(), String> {
    let _lock = lock_registration()?;
    let bytes = privilege::official_warp_profile()?;
    let value = serde_json::from_slice(&bytes).map_err(|_| "не удалось прочитать профиль из warp-cli")?;
    save_account(&profile_path(), value)?;
    println!("Регистрация warp-cli сохранена. Отключите официальный туннель перед подбором WARP.");
    Ok(())
}

pub fn root_official() -> Result<(), String> {
    require_root()?;
    if io::stdout().is_terminal() {
        return Err("используйте warp-import-cli или меню «Импорт из warp-cli»".into());
    }
    let root = Path::new(OFFICIAL_DIR);
    let read = |file: &str| -> Result<Value, String> {
        let bytes = read_private_file_as(&root.join(file), 0).map_err(|error| {
            format!("нет доступного профиля warp-cli ({error}). Выполните warp-cli registration new для нового устройства")
        })?;
        serde_json::from_slice(&bytes).map_err(|_| format!("файл {file} не является корректным JSON"))
    };
    let reg = read("reg.json")?;
    let config = read("conf.json")?;
    let value = from_official(&reg, &config, public_key)?;
    serde_json::to_writer(io::stdout().lock(), &value).map_err(|e| e.to_string())
}

fn from_official(
    reg: &Value, config: &Value, derive_public: impl FnOnce(&str) -> Result<String, String>,
) -> Result<Value, String> {
    let private = ["wireguard_private_key", "secret_key", "private_key"]
        .iter().filter_map(|name| reg[*name].as_str()).find_map(|value| key(value).ok())
        .ok_or("в регистрации warp-cli отсутствует ключ WireGuard. Выберите протокол WireGuard в официальном клиенте")?;
    let payload = config.get("config").unwrap_or(config);
    let interface = payload["interface"].get("addresses").unwrap_or(&payload["interface"]);
    let peer = &payload["peers"][0];
    let peer_key = payload["public_key"].as_str().or_else(|| peer["public_key"].as_str())
        .ok_or("в конфигурации warp-cli нет WireGuard-пира. Обновите профиль в режиме WireGuard")?;
    let registration_id = reg["registration_id"].as_str().filter(|id| !id.is_empty());
    let config_id = config["registration_id"].as_str().filter(|id| !id.is_empty());
    if let (Some(registration_id), Some(config_id)) = (registration_id, config_id) {
        if registration_id != config_id {
            return Err("файлы warp-cli относятся к разным регистрациям. Обновите конфигурацию WireGuard".into());
        }
    }
    let own_key = payload["own_public_key"].as_str().or_else(|| config["own_public_key"].as_str());
    if let Some(own_key) = own_key {
        if key(own_key)? != derive_public(private)? {
            return Err("ключ не совпадает с регистрацией warp-cli. Обновите конфигурацию WireGuard".into());
        }
    } else {
        if registration_id.is_none() || config_id.is_none() {
            return Err("не удалось сопоставить регистрацию и профиль WireGuard".into());
        }
        if let Some(public) = reg["public_key"].as_str() {
            if key(public)? != derive_public(private)? {
                return Err("ключ не совпадает с регистрацией warp-cli".into());
            }
        }
    }
    let server = payload["endpoints"].as_array().into_iter().flatten()
        .chain(std::iter::once(&peer["endpoint"]))
        .flat_map(|item| ["v4", "v6"].into_iter().filter_map(move |ip| item[ip].as_str()))
        .find_map(endpoint).map(|address| address.to_string());
    let result = json!({
        "private_key": private, "peer_key": key(peer_key)?,
        "v4": field(interface, "v4")?, "v6": field(interface, "v6")?, "endpoint": server
    });
    Account::parse(&result)?;
    Ok(result)
}

fn public_key(private: &str) -> Result<String, String> {
    let awg = find_system_tool("awg").ok_or("для проверки ключа WireGuard нужна команда awg")?;
    let mut child = Command::new(awg).arg("pubkey").stdin(Stdio::piped())
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| e.to_string())?;
    let write = child.stdin.take().unwrap().write_all(format!("{private}\n").as_bytes());
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if write.is_err() || !output.status.success() {
        return Err("не удалось проверить закрытый ключ WireGuard".into());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| "awg вернул некорректный ключ")?;
    Ok(key(text.trim())?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, time::{SystemTime, UNIX_EPOCH}};

    fn test_key(letter: char) -> String {
        format!("{}=", letter.to_string().repeat(43))
    }

    fn fixture() -> String {
        format!("[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 162.159.192.2:2408\n",
            test_key('A'), test_key('B'))
    }

    #[test]
    fn imports_wireguard_parameters_without_api_credentials() {
        let reg = json!({
            "registration_id": "device",
            "secret_key": test_key('A'),
            "api_token": "must-not-export"
        });
        let config = json!({
            "registration_id": "device",
            "own_public_key": test_key('C'),
            "public_key": test_key('B'),
            "interface": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"},
            "endpoints": [{"v4": "162.159.192.2:2408"}],
            "account": {"license": "must-not-export"}
        });
        let profile = from_official(&reg, &config, |_| Ok(test_key('C'))).unwrap();
        assert_eq!(profile, from_wgcf(&fixture()).unwrap());
        assert!(!profile.to_string().contains("must-not-export"));
        assert!(from_official(&reg, &config, |_| Ok(test_key('D'))).unwrap_err().contains("не совпадает"));
        let mut stale = config.clone();
        stale["registration_id"] = json!("stale");
        assert!(from_official(&reg, &stale, |_| Ok(test_key('C'))).unwrap_err().contains("разным регистрациям"));
        assert!(from_official(&json!({"key_id":"masque"}), &config, |_| unreachable!()).unwrap_err().contains("WireGuard"));
    }

    #[test]
    fn retries_profile_download_without_repeating_registration() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let base = std::env::temp_dir().join(format!("warp-register-test-{}-{stamp}", std::process::id()));
        open_private_dir(&base).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Clean(base.clone());
        let stub = base.join("wgcf");
        fs::write(&stub, format!(r#"#!/bin/sh
set -eu
[ "$1" = --config ]
case "$3" in
  register)
    [ "$4" = --accept-tos ]
    [ ! -e "$2" ]
    printf 'account-state' >"$2"
    ;;
  generate)
    [ -s "$2" ]
    [ "$4" = --profile ]
    if [ ! -e "$2.attempted" ]; then
        : >"$2.attempted"
        printf '403 Forbidden: private-credential-in-upstream-log\n' >&2
        exit 1
    fi
    rm "$2.attempted"
    cat >"$5" <<'TEST_PROFILE'
{}
TEST_PROFILE
    ;;
  *) exit 2 ;;
esac
"#, fixture())).unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
        let state = base.join("intermediate");
        let profile = base.join("result.json");
        let error = register_with(&stub, &state, &profile).unwrap_err();
        assert!(error.contains("получение параметров WireGuard"));
        assert!(error.contains("HTTP 403"));
        assert!(!error.contains("private-credential"));
        assert!(state.join("account.toml").is_file());
        assert!(!profile.exists());
        register_with(&stub, &state, &profile).unwrap();
        let profile = read_private_file_as(&profile, effective_uid()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&profile).unwrap(), from_wgcf(&fixture()).unwrap());
        assert!(!state.exists());
    }
}
