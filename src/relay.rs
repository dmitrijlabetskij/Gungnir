use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const BINARY: &str = "masque-relay";
pub const CONSUMER_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const TEAM_SNI: &str = "zt-masque.cloudflareclient.com";
const MAX_HELLO: usize = 64 * 1024;
const MAX_RECORD: usize = 16 * 1024;
const SPLIT_DELAY: Duration = Duration::from_millis(25);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    Tcp,
    TlsRecords,
}

impl Split {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::TlsRecords => "tls-records",
        }
    }
}

pub fn spawn(binary: &Path, endpoint: SocketAddr, sni: &str, split: Split, log: &Path)
    -> Result<(Child, u16), String>
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("не удалось открыть локальный ретранслятор MASQUE: {error}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let fd = OwnedFd::from(listener);
    let child = Command::new(binary).args(["--masque-relay", &endpoint.to_string(), sni, split.name()])
        .process_group(0).stdin(Stdio::from(fd)).stdout(Stdio::null())
        .stderr(Stdio::from(crate::open_append(log)?)).spawn()
        .map_err(|error| format!("не удалось запустить ретранслятор MASQUE: {error}"))?;
    Ok((child, port))
}

pub fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    crate::require_root()?;
    let endpoint: SocketAddr = args.next().and_then(|arg| arg.parse().ok()).filter(|addr: &SocketAddr| {
        addr.port() == 443 && !addr.ip().is_loopback() && !addr.ip().is_unspecified()
    }).ok_or("некорректный адрес ретранслятора MASQUE")?;
    let sni = match args.next().as_deref() {
        Some(CONSUMER_SNI) => CONSUMER_SNI,
        Some(TEAM_SNI) => TEAM_SNI,
        _ => return Err("некорректное имя Cloudflare".into()),
    };
    let split = match args.next().as_deref() {
        Some("tcp") => Split::Tcp,
        Some("tls-records") => Split::TlsRecords,
        _ => return Err("неизвестный способ разделения ClientHello".into()),
    };
    let listener = TcpListener::from(io::stdin().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?);
    if !listener.local_addr().is_ok_and(|addr| addr.ip() == Ipv4Addr::LOCALHOST) {
        return Err("ретранслятор MASQUE требует слушающий сокет 127.0.0.1".into());
    }
    let connections = Arc::new(AtomicUsize::new(0));
    loop {
        let client = match listener.accept() {
            Ok((client, _)) => client,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.to_string()),
        };
        if Arc::strong_count(&connections) >= 5 {
            continue;
        }
        let guard = Arc::clone(&connections);
        if let Err(error) = thread::Builder::new().spawn(move || {
            let connected = guard;
            if let Err(error) = forward(client, endpoint, sni, split) {
                if connected.fetch_add(1, Ordering::Relaxed) < 20 {
                    eprintln!("MASQUE relay: {error}");
                }
            }
        }) {
            eprintln!("MASQUE relay: {error}");
        }
    }
}

fn forward(client: TcpStream, endpoint: SocketAddr, sni: &str, split: Split) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let hello = read_hello(TimedReader { stream: &client, deadline }, sni)?;
    client.set_read_timeout(None)?;
    client.set_nodelay(true)?;

    let mut upstream = TcpStream::connect_timeout(&endpoint, Duration::from_secs(3))
        .map_err(|error| io::Error::new(error.kind(), format!("TCP 443: {error}")))?;
    upstream.set_nodelay(true)?;
    upstream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let (first, second) = hello.split(split);
    upstream.write_all(&first)?;
    thread::sleep(SPLIT_DELAY);
    upstream.write_all(&second)?;

    // An error in either direction closes both sockets and unblocks the other copy.
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut client = client;
    thread::scope(|scope| {
        let send = thread::Builder::new().spawn_scoped(scope, || {
            copy_direction(&mut client_read, &mut upstream_write)
        })?;
        let receive = copy_direction(&mut upstream, &mut client);
        let sent = send.join().map_err(|_| io::Error::other("relay worker ended unexpectedly"))?;
        receive.and(sent)
    })
}

fn copy_direction(input: &mut TcpStream, output: &mut TcpStream) -> io::Result<()> {
    let result = io::copy(input, output);
    if result.is_err() {
        let _ = input.shutdown(Shutdown::Both);
        let _ = output.shutdown(Shutdown::Both);
    } else {
        let _ = output.shutdown(Shutdown::Write);
    }
    result.map(|_| ())
}

struct TimedReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for TimedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "ClientHello timeout"));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

struct Hello {
    wire: Vec<u8>,
    record: Option<std::ops::Range<usize>>,
    cut: usize,
}

impl Hello {
    fn split(self, strategy: Split) -> (Vec<u8>, Vec<u8>) {
        let Some(record) = self.record.filter(|_| strategy == Split::TlsRecords) else {
            let mut first = self.wire;
            let second = first.split_off(self.cut);
            return (first, second);
        };
        let start = record.start;
        let end = record.end;
        let mut first = self.wire[..self.cut].to_vec();
        first[start + 3..start + 5].copy_from_slice(&((self.cut - start - 5) as u16).to_be_bytes());
        let mut second = self.wire[start..start + 3].to_vec();
        second.extend_from_slice(&((end - self.cut) as u16).to_be_bytes());
        second.extend_from_slice(&self.wire[self.cut..]);
        (first, second)
    }
}

fn read_hello(mut input: impl Read, expected_sni: &str) -> io::Result<Hello> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "некорректный ClientHello или SNI");
    let mut wire = Vec::new();
    let mut handshake = Vec::new();
    let mut records = Vec::new();
    loop {
        let mut header = [0; 5];
        input.read_exact(&mut header)?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 22 || header[1] != 3 || !(1..=MAX_RECORD).contains(&length)
            || wire.len() + 5 + length > MAX_HELLO {
            return Err(invalid());
        }
        let start = wire.len();
        wire.extend_from_slice(&header);
        wire.resize(start + 5 + length, 0);
        input.read_exact(&mut wire[start + 5..])?;
        records.push((handshake.len(), start..wire.len()));
        handshake.extend_from_slice(&wire[start + 5..]);
        if handshake.len() < 4 {
            continue;
        }
        if handshake[0] != 1 {
            return Err(invalid());
        }
        let size = usize::from(handshake[1]) << 16 | usize::from(handshake[2]) << 8 | usize::from(handshake[3]);
        if size + 4 > MAX_HELLO {
            return Err(invalid());
        }
        if handshake.len() >= 4 + size {
            let split = 4 + sni_split(&handshake[4..4 + size], expected_sni).ok_or_else(invalid)?;
            let (offset, record) = records.into_iter().find(|(offset, record)| {
                (*offset..(*offset + record.len() - 5)).contains(&split)
            }).ok_or_else(invalid)?;
            if split == offset {
                return Ok(Hello { cut: record.start, wire, record: None });
            }
            return Ok(Hello { cut: record.start + 5 + split - offset, wire, record: Some(record) });
        }
    }
}

fn sni_split(body: &[u8], expected: &str) -> Option<usize> {
    let mut cursor = 34; // legacy_version, random
    vector(body, &mut cursor, 1)?; // session ID
    vector(body, &mut cursor, 2)?; // cipher suites
    vector(body, &mut cursor, 1)?; // compression methods
    let extensions = vector(body, &mut cursor, 2)?;
    let mut next = extensions.start;
    while next < extensions.end {
        let kind = body.get(next..next + 2)?;
        next += 2;
        let extension = vector(&body[..extensions.end], &mut next, 2)?;
        if kind == [0, 0] {
            let mut entry = extension.start;
            let names = vector(&body[..extension.end], &mut entry, 2)?;
            entry = names.start;
            while entry < names.end {
                let kind = *body.get(entry)?;
                entry += 1;
                let name = vector(&body[..names.end], &mut entry, 2)?;
                if kind == 0 && body[name.clone()].eq_ignore_ascii_case(expected.as_bytes()) {
                    return Some(name.start + name.len() / 2);
                }
            }
        }
    }
    None
}

fn vector(bytes: &[u8], cursor: &mut usize, width: usize) -> Option<std::ops::Range<usize>> {
    let len = bytes.get(*cursor..*cursor + width)?.iter().fold(0, |acc, &byte| (acc << 8) | usize::from(byte));
    let start = *cursor + width;
    let end = start + len;
    bytes.get(start..end)?;
    *cursor = end;
    Some(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(bytes: &[u8]) -> Vec<u8> {
        let mut result = vec![22, 3, 1];
        result.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        result.extend_from_slice(bytes);
        result
    }

    fn client_hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([42; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        let name = CONSUMER_SNI.as_bytes();
        let size = name.len() as u8;
        body.extend([0, size + 9, 0, 0, 0, size + 5, 0, size + 3, 0, 0, size]);
        body.extend_from_slice(name);
        let mut hello = vec![1, 0, 0, body.len() as u8];
        hello.extend(body);
        hello
    }

    #[test]
    fn splits_inside_sni_and_preserves_wire_for_tcp() {
        let hello = client_hello();
        let mut wire = record(&hello[..40]);
        wire.extend(record(&hello[40..]));
        let parsed = read_hello(wire.as_slice(), CONSUMER_SNI).unwrap();
        let (first, second) = parsed.split(Split::Tcp);
        let middle = CONSUMER_SNI.len() / 2;
        assert!(first.ends_with(&CONSUMER_SNI.as_bytes()[..middle]));
        assert!(second.starts_with(&CONSUMER_SNI.as_bytes()[middle..]));
        assert_eq!([first, second].concat(), wire);
    }

    #[test]
    fn tls_records_preserve_handshake_transcript_and_following_data() {
        let hello = client_hello();
        let wire = record(&hello);
        let sentinel = [23, 3, 3, 0, 1, 42];
        let input = [wire.as_slice(), &sentinel].concat();
        let mut input = input.as_slice();
        let parsed = read_hello(&mut input, CONSUMER_SNI).unwrap();
        let (first, second) = parsed.split(Split::TlsRecords);
        assert_eq!(input, sentinel);
        assert_eq!([first[5..].to_vec(), second[5..].to_vec()].concat(), hello);
        assert_eq!(record(&first[5..]), first);
        assert_eq!(record(&second[5..]), second);
    }

    #[test]
    fn reuses_an_existing_record_boundary_inside_sni() {
        let hello = client_hello();
        let boundary = hello.len() - CONSUMER_SNI.len() + CONSUMER_SNI.len() / 2;
        let first = record(&hello[..boundary]);
        let second = record(&hello[boundary..]);
        let wire = [first.as_slice(), second.as_slice()].concat();
        let parsed = read_hello(wire.as_slice(), CONSUMER_SNI).unwrap();
        assert_eq!(parsed.split(Split::TlsRecords), (first, second));
    }

    #[test]
    #[ignore = "requires local TCP sockets"]
    fn forwards_handshake_and_bidirectional_data_for_both_splits() {
        for strategy in [Split::Tcp, Split::TlsRecords] {
            let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let server_addr = server.local_addr().unwrap();
            let mut client = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
            let (incoming, _) = client_listener.accept().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let payload = client_hello();
            let expected = read_hello(record(&payload).as_slice(), CONSUMER_SNI).unwrap();
            let (first, second) = expected.split(strategy);
            let forwarded = [first, second].concat();

            thread::scope(|scope| {
                let relay = scope.spawn(|| forward(incoming, server_addr, CONSUMER_SNI, strategy));
                let server = scope.spawn(|| {
                    let (mut downstream, _) = server.accept().unwrap();
                    downstream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut data = Vec::new();
                    downstream.read_to_end(&mut data).unwrap();
                    assert_eq!(&data[..forwarded.len()], forwarded);
                    assert_eq!(&data[forwarded.len()..], b"request");
                    downstream.write_all(b"response").unwrap();
                });
                client.write_all(&record(&payload)).unwrap();
                client.write_all(b"request").unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).unwrap();
                assert_eq!(reply, b"response");
                server.join().unwrap();
                relay.join().unwrap().unwrap();
            });
        }
    }

    #[test]
    fn rejects_other_names_and_truncated_hello() {
        let wire = record(&client_hello());
        assert!(read_hello(wire.as_slice(), TEAM_SNI).is_err());
        assert!(read_hello(&wire[..wire.len() - 1], CONSUMER_SNI).is_err());
    }
}
