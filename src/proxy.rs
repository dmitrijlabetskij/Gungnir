use crate::{RUN_DIR, config_dir, connection_active, effective_uid, http, read_private_file_as, secure_write};
use std::fs;
use std::io::{self, Read};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::chown;
use std::path::Path;

pub const USER: &str = "warp-vps";
pub const PREVIEW_PASSWORD: &str = "generated-on-connect";
pub const PREVIEW_PORT: u16 = 10809;
pub const ACCESS_FILE: &str = "probe-access";
pub const DEFAULT_URL: &str = "https://connectivitycheck.gstatic.com/generate_204";

pub struct Probe {
    pub port: u16,
    pub password: String,
}

impl Probe {
    pub fn prepare() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("не удалось выделить порт для SOCKS5: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let mut bytes = [0; 32];
        fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|e| format!("не удалось сгенерировать ключ SOCKS5: {e}"))?;
        let password = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self { port, password })
    }

    pub fn listening(&self) -> bool {
        TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).is_ok()
    }

    pub fn publish(&self, run_dir: &Path, uid: u32) -> Result<(), String> {
        let path = run_dir.join(ACCESS_FILE);
        secure_write(&path, format!("{}\n{}\n", self.port, self.password).as_bytes())?;
        chown(path, Some(uid), None).map_err(|e| format!("не удалось выдать доступ к пингу: {e}"))
    }

    fn parse(data: &str) -> Result<Self, String> {
        let invalid = "некорректные данные локального SOCKS5. Переподключитесь";
        let mut fields = data.lines();
        let port: u16 = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
        let password = fields.next().ok_or(invalid)?;
        if port == 0 || password.len() != 64 || !password.bytes().all(|c| c.is_ascii_hexdigit()) || fields.next().is_some() {
            return Err(invalid.into());
        }
        Ok(Self { port, password: password.to_owned() })
    }
}

pub fn url() -> Result<String, String> {
    let path = config_dir().join("ping-url");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let url = String::from_utf8(read_private_file_as(&path, effective_uid())?)
                .map_err(|_| "URL пинга должен быть в UTF-8")?;
            http::validate_url(&url)?;
            Ok(url)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DEFAULT_URL.into()),
        Err(e) => Err(format!("не удалось прочитать URL пинга: {e}")),
    }
}

pub fn set_url(url: &str) -> Result<(), String> {
    http::validate_url(url)?;
    secure_write(&config_dir().join("ping-url"), url.as_bytes())
}

pub(crate) fn active() -> bool {
    fs::read_to_string(Path::new(RUN_DIR).join("state")).is_ok_and(|state| connection_active(&state))
}

pub(crate) fn active_probe() -> Result<Probe, String> {
    if !active() {
        return Err("сначала поднимите рабочее подключение WARP → VPS в приложении".into());
    }
    let access = read_private_file_as(&Path::new(RUN_DIR).join(ACCESS_FILE), effective_uid())
        .map_err(|_| "переподключитесь через приложение под текущей учётной записью для доступа к SOCKS5")?;
    let access = std::str::from_utf8(&access).map_err(|_| "некорректные данные локального SOCKS5")?;
    Probe::parse(access)
}

pub fn ping() -> Result<(), String> {
    let probe = active_probe()?;
    let (milliseconds, code) = measure(&url()?, &probe)?;
    println!("{milliseconds:.0} мс через SOCKS5 (HTTP {code})");
    Ok(())
}

pub(crate) fn measure(url: &str, probe: &Probe) -> Result<(f64, u16), String> {
    let address = format!("socks5h://127.0.0.1:{}", probe.port);
    let credentials = format!("{USER}:{}", probe.password);
    let bytes = http::request(url, &[
        "--proxy", &address, "--noproxy", "",
        "--connect-timeout", "6", "--max-time", "12", "--max-filesize", "1048576",
        "--output", "/dev/null", "--write-out", "%{time_starttransfer} %{http_code}",
    ], Some(&credentials), 128)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "некорректный результат замера curl")?;
    let (seconds, code) = text.split_once(' ').ok_or("curl не вернул результат замера")?;
    let seconds: f64 = seconds.parse().map_err(|_| "curl не вернул время ответа")?;
    let code: u16 = code.parse().map_err(|_| "curl не вернул код HTTP")?;
    if !seconds.is_finite() || !(200..400).contains(&code) {
        return Err("через SOCKS5 не получен успешный ответ HTTP".into());
    }
    Ok((seconds * 1000.0, code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    fn read(stream: &mut TcpStream, size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    }

    #[test]
    #[ignore = "requires curl and a local TCP socket"]
    fn ping_authenticates_and_sends_the_destination_to_socks5() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let password = "a".repeat(64);
        let probe = Probe { port: listener.local_addr().unwrap().port(), password: password.clone() };
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let greeting = read(&mut client, 2);
            assert_eq!(greeting[0], 5);
            assert!(read(&mut client, greeting[1].into()).contains(&2));
            client.write_all(&[5, 2]).unwrap();

            let auth = read(&mut client, 2);
            assert_eq!(auth[0], 1);
            assert_eq!(read(&mut client, auth[1].into()), USER.as_bytes());
            let length = read(&mut client, 1)[0];
            assert_eq!(read(&mut client, length.into()), password.as_bytes());
            client.write_all(&[1, 0]).unwrap();

            let target = read(&mut client, 5);
            assert_eq!(&target[..4], &[5, 1, 0, 3]);
            assert_eq!(read(&mut client, target[4].into()), b"probe.invalid");
            assert_eq!(read(&mut client, 2), [0, 80]);
            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(read(&mut client, 1)[0]);
            }
            assert!(request.starts_with(b"GET /ping HTTP/1.1\r\n"));
            client.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
        });
        let (milliseconds, code) = measure("http://probe.invalid/ping", &probe).unwrap();
        assert!(milliseconds >= 0.0);
        assert_eq!(code, 204);
        server.join().unwrap();
    }
}
