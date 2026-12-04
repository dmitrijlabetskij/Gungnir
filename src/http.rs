use crate::find_system_tool;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

pub fn validate_url(url: &str) -> Result<(), String> {
    let (scheme, rest) = url.split_once("://").unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || url.len() > 8192
        || url.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\'))
    {
        return Err("введите полный URL HTTP(S) без пробелов".into());
    }
    Ok(())
}

pub fn request(url: &str, args: &[&str], proxy_user: Option<&str>, limit: usize) -> Result<Vec<u8>, String> {
    let credentials = proxy_user.map(|user| format!("proxy-user = {}\n", serde_json::json!(user))).unwrap_or_default();
    request_config(url, args, &credentials, limit)
}

pub fn request_config(url: &str, args: &[&str], extra: &str, limit: usize) -> Result<Vec<u8>, String> {
    validate_url(url)?;
    let curl = find_system_tool("curl").ok_or("установите системный curl для сетевых запросов")?;
    let config = format!("url = \"{url}\"\n{extra}");
    let mut child = Command::new(curl)
        .args(["--disable", "--config", "-", "--silent", "--fail", "--globoff", "--proto", "=http,https"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("не удалось запустить curl: {error}"))?;

    let result = (|| {
        child.stdin.take().unwrap().write_all(config.as_bytes()).map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        child.stdout.take().unwrap().take(limit as u64 + 1).read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > limit {
            return Err("ответ сервера превышает допустимый размер".into());
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        if status.success() {
            return Ok(bytes);
        }
        Err(match status.code() {
            Some(5 | 6) => "DNS не смог разрешить адрес",
            Some(7) => "не удалось установить соединение",
            Some(22) => "сервер ответил ошибкой HTTP",
            Some(28) => "истекло время ожидания ответа",
            Some(35 | 60) => "ошибка TLS или проверки сертификата",
            Some(63) => "ответ сервера превышает допустимый размер",
            Some(97) => "ошибка соединения или авторизации SOCKS5",
            _ => return Err(format!("запрос завершился ошибкой ({status})")),
        }.into())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
