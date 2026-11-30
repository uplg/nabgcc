//! The rabbit's TLS client against the servers it will meet, over real
//! TCP on this machine: OpenSSL's `s_server`, Go's crypto/tls (Caddy's
//! stack) and Caddy itself, each serving an ordinary self-signed
//! certificate around a P-256 key, and OpenSSL a raw public key. Each
//! test is skipped, saying so, when its program is not installed;
//! `NABEMU_REQUIRE_IMAGES` makes a missing one a failure.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use lapin_core::tls::{self, Tls};

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A key and certificate in a fresh directory, and the pin.
fn material(dir: &Path) -> [u8; 32] {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), made.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), made.signing_key.serialize_pem()).unwrap();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&made.signing_key);
    lapin_core::sha256::sha256(&[&spki])
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lapin-tls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn installed(program: &str) -> bool {
    let found = Command::new(program)
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !found {
        assert!(
            std::env::var_os("NABEMU_REQUIRE_IMAGES").is_none(),
            "{program} is not installed"
        );
        eprintln!("skipped: {program} is not installed");
    }
    found
}

fn spawn(mut cmd: Command, port: u16) -> Server {
    let child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server = Server { child, port };
    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the server never listened"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    server
}

/// Connect, shake hands, send `request`, and read until the server
/// closes or `until` shows up: the plain text received, and the state.
fn exchange(port: u16, sni: &[u8], pin: &[u8; 32], request: &[u8], until: &[u8]) -> (Vec<u8>, i32) {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut c = Box::new(Tls::new());
    let mut random = [0u8; 64];
    for (i, b) in random.iter_mut().enumerate() {
        *b = (i as u8) ^ 0x5A ^ port as u8;
    }
    assert!(c.start(sni, &[*pin, [0; 32]], &random));
    let (mut pending, mut got) = (Vec::new(), Vec::new());
    let mut asked = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        while c.busy() {
            c.work(12);
        }
        let out = c.output().to_vec();
        if !out.is_empty() {
            tcp.write_all(&out).unwrap();
            c.sent(out.len());
        }
        if c.state() == tls::OPEN && !asked {
            assert_eq!(c.write(request), request.len());
            asked = true;
            continue;
        }
        if c.state() < 0 || c.state() == tls::CLOSED {
            break;
        }
        if !until.is_empty() && got.windows(until.len()).any(|w| w == until) {
            break;
        }
        let mut buf = [0u8; 4096];
        match tcp.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
        loop {
            let n = c.input(&pending);
            pending.drain(..n);
            let data = c.read().to_vec();
            c.consumed(data.len());
            got.extend(data);
            if n == 0 && !c.busy() {
                break;
            }
            while c.busy() {
                c.work(12);
            }
        }
    }
    (got, c.state())
}

fn openssl_server(dir: &Path, port: u16, extra: &[&str]) -> Server {
    let mut cmd = Command::new("openssl");
    cmd.args(["s_server", "-accept", &port.to_string(), "-www", "-tls1_3"])
        .args(["-cert", "cert.pem", "-key", "key.pem"])
        .args(extra)
        .current_dir(dir);
    spawn(cmd, port)
}

#[test]
fn openssl_s_server() {
    if !installed("openssl") {
        return;
    }
    let dir = scratch("openssl");
    let pin = material(&dir);
    let server = openssl_server(&dir, free_port(), &[]);
    let (got, state) = exchange(
        server.port,
        b"localhost",
        &pin,
        b"GET / HTTP/1.0\r\n\r\n",
        b"",
    );
    assert!(
        got.starts_with(b"HTTP/1.0 200"),
        "{state} {}",
        String::from_utf8_lossy(&got)
    );
    assert!(String::from_utf8_lossy(&got).contains("TLS_AES_128_GCM_SHA256"));
    // Another pin: refused.
    let (got, state) = exchange(server.port, b"", &[7; 32], b"GET / HTTP/1.0\r\n\r\n", b"");
    assert_eq!(state, -(tls::BAD_CERTIFICATE as i32));
    assert!(got.is_empty());
}

/// The IoT profile's suites, the only ones OpenSSL is let offer, and a
/// server that wants a cookie first (a HelloRetryRequest, RFC 8446
/// 4.2.2): the client answers it.
#[test]
fn openssl_s_server_with_ccm_and_a_cookie() {
    if !installed("openssl") {
        return;
    }
    let dir = scratch("openssl-ccm");
    let pin = material(&dir);
    for (suite, extra) in [
        // OpenSSL counts an 8-byte tag below its default security
        // level: it is to be let down for it to offer CCM_8.
        (
            "TLS_AES_128_CCM_8_SHA256",
            &["-cipher", "ALL:@SECLEVEL=0"][..],
        ),
        ("TLS_AES_128_CCM_SHA256", &[][..]),
        ("TLS_AES_128_GCM_SHA256", &["-stateless"][..]),
    ] {
        let mut args = vec!["-ciphersuites", suite];
        args.extend_from_slice(extra);
        let server = openssl_server(&dir, free_port(), &args);
        let (got, state) = exchange(server.port, b"", &pin, b"GET / HTTP/1.0\r\n\r\n", b"");
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.0 200"), "{suite} {state} {text}");
        assert!(text.contains(suite), "{suite}: {text}");
    }
}

/// OpenSSL 3.2 and later can show the key bare (RFC 7250) when the
/// client offers it, as the rabbit does.
#[test]
fn openssl_s_server_with_a_raw_public_key() {
    if !installed("openssl") {
        return;
    }
    // Raw public keys came with OpenSSL 3.2.
    let version = Command::new("openssl")
        .arg("version")
        .output()
        .unwrap()
        .stdout;
    let version = String::from_utf8_lossy(&version);
    let mut n = version.split(' ').nth(1).unwrap_or("0").split('.');
    let (major, minor): (u32, u32) = (
        n.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        n.next().and_then(|v| v.parse().ok()).unwrap_or(0),
    );
    if (major, minor) < (3, 2) {
        eprintln!("skipped: {version} has no raw public keys");
        return;
    }
    let dir = scratch("openssl-rpk");
    let pin = material(&dir);
    let server = openssl_server(&dir, free_port(), &["-enable_server_rpk"]);
    let (got, state) = exchange(server.port, b"", &pin, b"GET / HTTP/1.0\r\n\r\n", b"");
    assert!(got.starts_with(b"HTTP/1.0 200"), "{state}");
    // (Its status page does not say which type it chose; rustls, which
    // shows nothing but the bare key, is in tests/tls.rs.)
}

/// Go's crypto/tls, which Caddy is built on, at its defaults but for
/// TLS 1.3 only.
#[test]
fn go_crypto_tls() {
    if !installed("go") {
        return;
    }
    let dir = scratch("go");
    let pin = material(&dir);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go/server.go");
    let port = free_port();
    let mut cmd = Command::new("go");
    cmd.args(["run", source.to_str().unwrap(), &port.to_string()])
        .current_dir(&dir);
    answers(
        spawn(cmd, port),
        &pin,
        "TLS 1.3 TLS_AES_128_GCM_SHA256 CurveP256",
    );
}

/// An HTTP/1.1 request over the rabbit's TLS to `server`, its answer a
/// 200 that says `says`.
fn answers(server: Server, pin: &[u8; 32], says: &str) {
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (got, state) = exchange(server.port, b"localhost", pin, request, b"");
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 200"), "{state} {text}");
    assert!(text.contains(says), "{text}");
}

/// Caddy, given the certificate and key as files, as it would hold a
/// renewed Let's Encrypt certificate around a key it keeps.
#[test]
fn caddy() {
    if !installed("caddy") {
        return;
    }
    let dir = scratch("caddy");
    let pin = material(&dir);
    let port = free_port();
    let admin = free_port();
    std::fs::write(
        dir.join("Caddyfile"),
        format!(
            "{{\n\tadmin localhost:{admin}\n\tauto_https off\n\tstorage file_system {}\n}}\n\
             https://localhost:{port} {{\n\ttls cert.pem key.pem {{\n\t\tprotocols tls1.3\n\t}}\n\
             \trespond \"lapin via {{tls_version}} {{tls_cipher}}\"\n}}\n",
            dir.join("storage").display()
        ),
    )
    .unwrap();
    let mut cmd = Command::new("caddy");
    cmd.args(["run", "--config", "Caddyfile", "--adapter", "caddyfile"])
        .env("HOME", &dir)
        .current_dir(&dir);
    answers(
        spawn(cmd, port),
        &pin,
        "lapin via tls1.3 TLS_AES_128_GCM_SHA256",
    );
}
