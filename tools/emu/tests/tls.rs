//! lapin's TLS (its natives, `docs/lapin-natives.md`) on the emulated
//! rabbit, against real TLS servers on this machine: rustls, as clapier
//! serves, in the test's own process, and OpenSSL's `s_server` when it
//! is installed. The rabbit runs `tls/probe.mtl` (served as its
//! bytecode), which carries the connection's bytes over raw frames to
//! the emulated network's host (`Lan::local`), handed here to the
//! server. What is measured, on the emulated ARM7 at 32 MHz: the
//! handshake from the probe's `tlsStart` to the connection open, the
//! first bytes of the application back, the watchdog, the stacks and
//! the sound playing all along. What is refused: a server without the
//! pinned key, a record tampered with, a TLS 1.2 server; a handshake cut
//! short never opens.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use common::{IRQ_FLOOR, PROGRAM_FLOOR, STACK_TOP, SYSTEM, lapin, ms, on_network, wpa2};
use nabemu::Machine;
use nabemu::metal;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use sha2::{Digest, Sha256};

const PROBE: &[u8] = include_bytes!("tls/probe.bc");

/// lapin's keys block pinning `pins`, no program key.
fn keys_block(pins: [[u8; 32]; 2]) -> Vec<u8> {
    common::keys::block(0, pins, &[0; 64], 0)
}

struct Identity {
    cert: rustls::pki_types::CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pin: [u8; 32],
    dir: std::path::PathBuf,
}

fn identity(name: &str) -> Identity {
    let made = rcgen::generate_simple_self_signed(vec!["clapier.test".into()]).unwrap();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&made.signing_key);
    let dir = std::env::temp_dir().join(format!("nabemu-tls-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cert.pem"), made.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), made.signing_key.serialize_pem()).unwrap();
    Identity {
        cert: made.cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()),
        pin: Sha256::digest(&spki).into(),
        dir,
    }
}

fn rustls_server(id: &Identity, versions: &[&'static rustls::SupportedProtocolVersion]) -> Server {
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![id.cert.clone()],
                PrivateKeyDer::Pkcs8(id.key.clone_key()),
            )
            .unwrap();
    let mut s = ServerConnection::new(Arc::new(config)).unwrap();
    // The stream test hands it more than its default 64 KB at once.
    s.set_buffer_limit(None);
    Server::Rustls(Box::new(s), 0)
}

/// The server on the other side of the raw frames.
enum Server {
    /// rustls, and how many bytes more it sends after its answer.
    Rustls(Box<ServerConnection>, usize),
    Tcp(TcpStream, std::process::Child),
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Server::Tcp(_, child) = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Server {
    /// Bytes from the rabbit in, the server's answer out.
    fn exchange(&mut self, from_rabbit: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Server::Rustls(s, bulk) => {
                let mut at = from_rabbit;
                while !at.is_empty() {
                    s.read_tls(&mut at).unwrap();
                }
                let _ = s.process_new_packets();
                // The application: the probe's request answered.
                let mut req = Vec::new();
                let _ = s.reader().read_to_end(&mut req);
                if req.starts_with(b"GET /probe") {
                    s.writer()
                        .write_all(b"HTTP/1.0 200 OK\r\n\r\nlapin hears rustls")
                        .unwrap();
                    // Then a stream, as a sound fetched over TLS: rustls
                    // cuts it in records of 16 KB.
                    s.writer().write_all(&vec![0x55u8; *bulk]).unwrap();
                }
                while s.wants_write() {
                    s.write_tls(&mut out).unwrap();
                }
            }
            Server::Tcp(tcp, _) => {
                if !from_rabbit.is_empty() {
                    let _ = tcp.write_all(from_rabbit);
                }
                let mut b = [0u8; 16384];
                // A real server answers in real time: a moment for it.
                tcp.set_read_timeout(Some(std::time::Duration::from_millis(
                    if from_rabbit.is_empty() { 1 } else { 30 },
                )))
                .unwrap();
                while let Ok(n) = tcp.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&b[..n]);
                    tcp.set_read_timeout(Some(std::time::Duration::from_millis(5)))
                        .unwrap();
                }
            }
        }
        out
    }
}

/// What a run saw.
#[derive(Debug, Default)]
struct Run {
    start: Option<u64>,
    /// Each state the probe printed, with its time.
    states: Vec<(i32, u64)>,
    /// When the server's answer was printed.
    data_at: Option<u64>,
    data: String,
    /// The bytes of a stream read so far, and when, as the probe says.
    bulk: Vec<(usize, u64)>,
    /// The codec's gaps once the sound runs, and the least it held.
    gaps: Vec<(u64, u64)>,
    low: usize,
}

impl Run {
    fn opened_in(&self) -> Option<u64> {
        let open = self.states.iter().find(|(s, _)| *s == 2)?.1;
        Some(open - self.start?)
    }

    fn last_state(&self) -> Option<i32> {
        self.states.last().map(|(s, _)| *s)
    }
}

/// The probe, through `tamper` on its way from the server, until
/// `until` ms after the probe started or the answer came.
fn run(
    m: &mut Machine,
    server: &mut Server,
    tamper: &mut dyn FnMut(&mut Vec<u8>),
    until: u64,
) -> Run {
    let expect = match server {
        Server::Rustls(_, bulk) => *bulk,
        Server::Tcp(..) => 0,
    };
    let mut r = Run {
        low: usize::MAX,
        ..Run::default()
    };
    let mut seen = 0;
    let mut sound_from = None;
    let (mut queue, mut next_frame, mut sent) = (Vec::<u8>::new(), 0u64, 0usize);
    loop {
        let now = m.soc.millis() + 1;
        m.run_until_ms(now);
        let lan = m.lan.as_mut().unwrap();
        let mut up = Vec::new();
        while let Some(p) = lan.local.pop_front() {
            up.extend(p);
        }
        let mut down = if up.is_empty() && matches!(server, Server::Rustls(..)) {
            Vec::new()
        } else {
            server.exchange(&up)
        };
        if !down.is_empty() {
            tamper(&mut down);
        }
        // Paced, a frame every 5 ms at most (280 KB/s, more than the
        // rabbit deciphers): raw frames have no retransmission, and a
        // burst would overflow the stick's queue or the firmware's inbox.
        queue.extend(down);
        // And a window, as TCP would keep: no more than 24 KB beyond what
        // the probe says it has read (raw frames have no flow control,
        // and the probe holds what it has not taken yet in its heap).
        let read = r.bulk.last().map_or(0, |b| b.0);
        if now >= next_frame && !queue.is_empty() && sent < read + 24 * 1024 + 4096 {
            let n = queue.len().min(1400);
            assert!(lan.send_local(&queue[..n]));
            queue.drain(..n);
            sent += n;
            next_frame = now + 5;
        }
        // The probe's lines, whole ones only, as they come.
        let console = m.console();
        let end = console.rfind('\n').map_or(0, |i| i + 1);
        for line in console[seen.min(end)..end].lines() {
            if let Some(rest) = line.strip_prefix("TLS START ") {
                r.start = rest.split(' ').nth(1).and_then(|t| t.trim().parse().ok());
            } else if let Some(rest) = line.strip_prefix("TLS STATE ") {
                let mut f = rest.split(' ');
                let s = f.next().unwrap().parse().unwrap();
                let t = f.next().unwrap().trim().parse().unwrap();
                r.states.push((s, t));
            } else if line.starts_with("TLS DATA ") {
                r.data_at.get_or_insert(now);
            } else if let Some(rest) = line.strip_prefix("TLS BULK ") {
                r.data_at.get_or_insert(now);
                let mut f = rest.split(' ');
                let n = f.next().unwrap().parse().unwrap();
                let t = f.next().unwrap().trim().parse().unwrap();
                r.bulk.push((n, t));
            }
        }
        seen = seen.max(end);
        if let Some(i) = console.find("TLS DATA ") {
            r.data = console[i + 9..].to_string();
        }
        let codec = &m.soc.board.codec;
        if codec.current.is_some() && sound_from.is_none() {
            sound_from = Some(now + 500);
        }
        if sound_from.is_some_and(|f| now > f) {
            r.low = r.low.min(codec.buffered);
        }
        let streamed = r.bulk.last().map_or(0, |b| b.0) >= expect;
        let done = r.data_at.is_some_and(|t| now > t + 300) && streamed
            || r.last_state().is_some_and(|s| s < 0);
        if done || r.start.is_some_and(|s| now > s + until) || now > 120_000 {
            break;
        }
    }
    let from = sound_from.unwrap_or(u64::MAX);
    r.gaps = m
        .soc
        .board
        .codec
        .gaps
        .iter()
        .copied()
        .filter(|(at, _)| *at >= from)
        .collect();
    r
}

/// The rabbit on its network, its keys pinning `pins`, the probe served.
fn rabbit(image: &[u8], pins: [[u8; 32]; 2]) -> Machine {
    let mut m = on_network(image, wpa2());
    let at = nabemu::config::OFFSET + 0xD00;
    let block = keys_block(pins);
    m.soc.flash[at..at + block.len()].copy_from_slice(&block);
    common::serve(&mut m, metal::boot_response(PROBE));
    m
}

/// The stacks' and the watchdog's marks against their budgets.
fn limits(m: &Machine) -> (u32, u32, u64) {
    let program = IRQ_FLOOR.saturating_sub(m.stack_low[SYSTEM]);
    let irq = STACK_TOP.saturating_sub(m.stack_low[common::IRQ]);
    let unfed = ms(m.soc.watchdog_longest.max(m.soc.watchdog_unfed()));
    assert!(
        m.stack_low[SYSTEM] >= PROGRAM_FLOOR,
        "program stack {program} bytes"
    );
    assert!(
        unfed <= common::WATCHDOG_BUDGET_MS,
        "watchdog unfed {unfed} ms"
    );
    (program, irq, unfed)
}

/// The probe's connection opens, and the server's answer says `says`:
/// what was seen, and how long after `tlsStart` it opened.
fn opens(m: &mut Machine, server: &mut Server, says: &str) -> (Run, u64) {
    let r = run(m, server, &mut |_| {}, 20_000);
    let opened = r
        .opened_in()
        .unwrap_or_else(|| panic!("never opened: {r:?}"));
    assert!(r.data.contains(says), "{r:?}");
    (r, opened)
}

/// The budget of a handshake on the rabbit, from `tlsStart` to the
/// connection open, its three scalar multiplications and the signature's
/// check included: a rabbit back on its line after a drop is not to wait
/// longer than this for its line to be secure again.
const HANDSHAKE_BUDGET_MS: u64 = 2500;

#[test]
fn a_handshake_with_rustls_on_the_rabbit() {
    let Some(image) = lapin() else { return };
    let id = identity("rustls");
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&id, &[&rustls::version::TLS13]);
    let (r, opened) = opens(&mut m, &mut server, "lapin hears rustls");
    let first_byte = r.data_at.unwrap() - r.start.unwrap();
    let (program, irq, unfed) = limits(&m);
    eprintln!(
        "rustls: open {opened} ms after tlsStart, the answer {first_byte} ms after; program \
         stack {program} B, interrupt stack {irq} B, watchdog unfed {unfed} ms at most; sound \
         gaps {:?}, at least {} bytes in the codec",
        r.gaps, r.low
    );
    assert!(opened <= HANDSHAKE_BUDGET_MS, "handshake {opened} ms");
    assert_eq!(r.gaps, [], "the sound stopped during the handshake");
}

/// A sound's worth of data over TLS, in full records (16 KB, opened in
/// steps of `OPEN_STEP`), while a sound plays: no gap, and the rate.
#[test]
fn a_stream_over_tls_keeps_the_sound_playing() {
    let Some(image) = lapin() else { return };
    let id = identity("stream");
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&id, &[&rustls::version::TLS13]);
    if let Server::Rustls(_, bulk) = &mut server {
        *bulk = 128 * 1024;
    }
    let r = run(&mut m, &mut server, &mut |_| {}, 60_000);
    let (Some(first), Some(last)) = (r.bulk.first(), r.bulk.last()) else {
        let c = m.console();
        let at = c.find("TLS STATE 2").unwrap_or(0);
        panic!(
            "{r:?}\n{:?}\n{}",
            m.events,
            &c[at..(at + 2500).min(c.len())]
        );
    };
    assert!(last.0 >= 128 * 1024, "{r:?}");
    let rate = (last.0 - first.0) as f64 / ((last.1 - first.1) as f64 / 1000.0);
    let (program, irq, unfed) = limits(&m);
    eprintln!(
        "stream: {} bytes, {rate:.0} bytes a second; sound gaps {:?}, at least {} bytes in \
         the codec; program stack {program} B, interrupt stack {irq} B, watchdog unfed {unfed} ms",
        last.0, r.gaps, r.low
    );
    assert_eq!(r.gaps, [], "the sound stopped while the stream came");
    // A 32 kb/s MP3 needs 4 KB a second.
    assert!(rate > 8000.0, "{rate} bytes a second");
}

/// The server switched to the key a rotation announced: the rabbit,
/// pinning it as the next one, opens the connection, makes that pin
/// the current one and forgets the old.
#[test]
fn a_connection_opened_with_the_next_pin_makes_it_current() {
    let Some(image) = lapin() else { return };
    let (old, next) = (identity("old"), identity("next"));
    let mut m = rabbit(&image, [old.pin, next.pin]);
    let mut server = rustls_server(&next, &[&rustls::version::TLS13]);
    opens(&mut m, &mut server, "lapin hears rustls");
    let at = nabemu::config::OFFSET + 0xD00;
    let promoted = keys_block([next.pin, [0; 32]]);
    common::until(&mut m, 5_000, "the next pin made current", |m| {
        m.soc.flash[at..at + promoted.len()] == promoted[..]
    });
    assert!(m.console().contains("lapin: next pin now current"));
    // Opened with the current pin, nothing is written.
    let mut m = rabbit(&image, [next.pin, old.pin]);
    let mut server = rustls_server(&next, &[&rustls::version::TLS13]);
    opens(&mut m, &mut server, "lapin hears rustls");
    assert_eq!(m.soc.flash_sector_erases[31], 0, "the settings rewritten");
}

#[test]
fn a_server_without_the_pinned_key_is_refused() {
    let Some(image) = lapin() else { return };
    let (id, other) = (identity("pin"), identity("other"));
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&other, &[&rustls::version::TLS13]);
    let r = run(&mut m, &mut server, &mut |_| {}, 20_000);
    assert_eq!(r.last_state(), Some(-42), "{r:?}");
    assert!(r.data.is_empty());
}

#[test]
fn a_tampered_record_is_refused() {
    let Some(image) = lapin() else { return };
    let id = identity("tamper");
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&id, &[&rustls::version::TLS13]);
    // The server's whole first flight, one byte of its encrypted part.
    let mut done = false;
    let r = run(
        &mut m,
        &mut server,
        &mut |b| {
            if !done && b.len() > 200 {
                let n = b.len();
                b[n - 30] ^= 1;
                done = true;
            }
        },
        20_000,
    );
    assert_eq!(r.last_state(), Some(-20), "{r:?}");
}

#[test]
fn a_handshake_cut_short_never_opens() {
    let Some(image) = lapin() else { return };
    let id = identity("cut");
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&id, &[&rustls::version::TLS13]);
    let r = run(
        &mut m,
        &mut server,
        &mut |b| b.truncate(b.len().saturating_sub(40)),
        8_000,
    );
    assert_eq!(r.last_state(), Some(1), "{r:?}");
    assert!(r.data.is_empty());
}

#[test]
fn a_tls12_server_is_refused() {
    let Some(image) = lapin() else { return };
    let id = identity("tls12");
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let mut server = rustls_server(&id, &[&rustls::version::TLS12]);
    let r = run(&mut m, &mut server, &mut |_| {}, 20_000);
    assert_eq!(r.last_state(), Some(-(256 + 70)), "{r:?}");
}

/// OpenSSL's server, over a real TCP connection on this machine.
#[test]
fn a_handshake_with_openssl_on_the_rabbit() {
    let Some(image) = lapin() else { return };
    let id = identity("openssl");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let Ok(child) = std::process::Command::new("openssl")
        .args(["s_server", "-accept", &port.to_string(), "-www", "-tls1_3"])
        .args(["-cert", "cert.pem", "-key", "key.pem"])
        .current_dir(&id.dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        assert!(
            std::env::var_os("NABEMU_REQUIRE_IMAGES").is_none(),
            "openssl is not installed"
        );
        eprintln!("skipped: openssl is not installed");
        return;
    };
    let start = std::time::Instant::now();
    let tcp = loop {
        if let Ok(t) = TcpStream::connect(("127.0.0.1", port)) {
            break t;
        }
        assert!(start.elapsed().as_secs() < 30, "s_server never listened");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let mut server = Server::Tcp(tcp, child);
    let mut m = rabbit(&image, [id.pin, [0; 32]]);
    let r = run(&mut m, &mut server, &mut |_| {}, 20_000);
    let opened = r
        .opened_in()
        .unwrap_or_else(|| panic!("never opened: {r:?}"));
    // s_server's page is long: the probe counts it rather than prints it.
    assert!(r.bulk.last().is_some_and(|b| b.0 > 1000), "{r:?}");
    eprintln!("openssl: open {opened} ms after tlsStart");
}
