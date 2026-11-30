//! The rabbit's TLS client against rustls, the stack clapier serves
//! with, in memory: a real server, real handshakes, and what an
//! attacker on the path can do to them.

use std::io::{Read, Write};
use std::sync::Arc;

use lapin_core::tls::{self, Tls};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};

/// A server key and its self-signed certificate, as rcgen makes them
/// (P-256 by default), its SubjectPublicKeyInfo, and what the rabbit is
/// given to pin: the SHA-256 of that.
struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    spki: Vec<u8>,
    pin: [u8; 32],
}

fn identity() -> Identity {
    let made = rcgen::generate_simple_self_signed(vec!["clapier.test".into()]).unwrap();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&made.signing_key);
    assert_eq!(spki.len(), 91);
    Identity {
        cert: made.cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()),
        pin: lapin_core::sha256::sha256(&[&spki]),
        spki,
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config(id: &Identity) -> ServerConfig {
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![id.cert.clone()],
            PrivateKeyDer::Pkcs8(id.key.clone_key()),
        )
        .unwrap()
}

/// A client and a server and the wire between them, which a test may
/// tamper with.
struct Pair {
    client: Box<Tls>,
    server: ServerConnection,
    /// Bytes from the server not taken by the client yet.
    to_client: Vec<u8>,
    /// The work units the client was given.
    units: usize,
}

impl Pair {
    fn new(config: ServerConfig, pin: &[u8; 32], sni: &[u8]) -> Pair {
        Pair::with_pins(config, &[*pin, [0; 32]], sni)
    }

    fn with_pins(config: ServerConfig, pins: &[[u8; 32]; 2], sni: &[u8]) -> Pair {
        let mut client = Box::new(Tls::new());
        let mut random = [0u8; 64];
        for (i, b) in random.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        assert!(client.start(sni, pins, &random));
        Pair {
            client,
            server: ServerConnection::new(Arc::new(config)).unwrap(),
            to_client: Vec::new(),
            units: 0,
        }
    }

    /// One exchange each way; `tamper` sees what the server sends.
    fn turn(&mut self, tamper: &mut dyn FnMut(&mut Vec<u8>)) {
        while self.client.busy() {
            self.client.work(12);
            self.units += 12;
        }
        let out = self.client.output().to_vec();
        self.client.sent(out.len());
        if !out.is_empty() {
            let mut at = &out[..];
            while !at.is_empty() {
                self.server.read_tls(&mut at).unwrap();
            }
            // A server that refuses says so in its own alert.
            let _ = self.server.process_new_packets();
        }
        let mut from_server = Vec::new();
        while self.server.wants_write() {
            self.server.write_tls(&mut from_server).unwrap();
        }
        tamper(&mut from_server);
        self.to_client.extend(from_server);
        loop {
            let n = self.client.input(&self.to_client);
            self.to_client.drain(..n);
            if self.client.busy() {
                self.client.work(12);
                self.units += 12;
                continue;
            }
            if n == 0 {
                break;
            }
        }
    }

    fn run(&mut self, turns: usize) {
        for _ in 0..turns {
            self.turn(&mut |_| {});
        }
    }

    /// Everything the client has received for the application.
    fn received(&mut self) -> Vec<u8> {
        let mut all = Vec::new();
        loop {
            let got = self.client.read().to_vec();
            if got.is_empty() {
                let n = self.client.input(&self.to_client);
                self.to_client.drain(..n);
                while self.client.busy() {
                    self.client.work(12);
                }
                if n == 0 && self.client.read().is_empty() {
                    return all;
                }
                continue;
            }
            self.client.consumed(got.len());
            all.extend(got);
        }
    }
}

#[test]
fn a_handshake_with_rustls_and_data_both_ways() {
    let id = identity();
    let mut p = Pair::new(server_config(&id), &id.pin, b"clapier.test");
    p.run(3);
    assert_eq!(p.client.state(), tls::OPEN);
    assert!(!p.server.is_handshaking());
    assert_eq!(p.server.server_name(), Some("clapier.test"));
    // Four scalar multiplications (the key share, the shared secret,
    // the signature's two) of seven steps of twelve units each, and the
    // signature's inversion in six (48 bits of its exponent a step);
    // and the records, opened in steps too.
    assert!(p.units > (4 * 7 + 6) * 12, "{} units", p.units);

    // Rabbit to server, in several records.
    let message = vec![b'r'; 6000];
    let mut at = 0;
    while at < message.len() {
        at += p.client.write(&message[at..]);
        p.run(1);
    }
    let mut got = vec![0u8; message.len()];
    p.server.reader().read_exact(&mut got).unwrap();
    assert_eq!(got, message);

    // Server to rabbit: a full record, and small ones.
    let big = vec![7u8; tls::PLAIN_MAX + 100];
    p.server.writer().write_all(&big).unwrap();
    p.server.writer().write_all(b"order: color 7c5cff").unwrap();
    p.run(1);
    let mut expected = big.clone();
    expected.extend_from_slice(b"order: color 7c5cff");
    assert_eq!(p.received(), expected);

    // The server renews its keys, and asks us to (RFC 8446, 4.6.3).
    p.server.refresh_traffic_keys().unwrap();
    p.server.writer().write_all(b"after the update").unwrap();
    p.run(1);
    assert_eq!(p.received(), b"after the update");
    p.client.write(b"ours too");
    p.run(1);
    let mut got = [0u8; 8];
    p.server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ours too");

    // The server closes: the client hears it, and closes in turn.
    p.server.send_close_notify();
    p.run(1);
    assert_eq!(p.client.state(), tls::CLOSED);
    p.client.close();
    assert!(!p.client.free(), "its close_notify is still to be sent");
    p.run(1);
    assert!(p.client.free());
}

/// clapier's own listener: its key shown bare (RFC 7250), no
/// certificate at all.
#[test]
fn a_server_showing_a_raw_public_key() {
    let id = identity();
    let signer = provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(id.key.clone_key()))
        .unwrap();
    let bare = CertifiedKey::new(vec![CertificateDer::from(id.spki.clone())], signer);
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::new(bare)),
        ));
    let mut p = Pair::new(config, &id.pin, b"clapier.test");
    p.run(3);
    assert_eq!(p.client.state(), tls::OPEN);
    p.server.writer().write_all(b"bare").unwrap();
    p.run(1);
    assert_eq!(p.received(), b"bare");
    // And another bare key is refused.
    let mut q = Pair::new(server_config(&id), &identity().pin, b"");
    q.run(3);
    assert_eq!(q.client.state(), -(tls::BAD_CERTIFICATE as i32));
}

/// During a rotation the rabbit holds two pins: either key opens, and
/// it knows which; an empty pin matches nothing.
#[test]
fn either_of_two_pins_opens() {
    let (old, new) = (identity(), identity());
    for (server, used) in [(&old, 0), (&new, 1)] {
        let mut p = Pair::with_pins(server_config(server), &[old.pin, new.pin], b"");
        p.run(3);
        assert_eq!(p.client.state(), tls::OPEN);
        assert_eq!(p.client.pin_used(), Some(used));
    }
    let mut p = Pair::with_pins(server_config(&new), &[old.pin, [0; 32]], b"");
    p.run(3);
    assert_eq!(p.client.state(), -(tls::BAD_CERTIFICATE as i32));
}

#[test]
fn no_server_name_is_sent_when_none_is_given() {
    let id = identity();
    let mut p = Pair::new(server_config(&id), &id.pin, b"");
    p.run(3);
    assert_eq!(p.client.state(), tls::OPEN);
    assert_eq!(p.server.server_name(), None);
}

#[test]
fn a_server_without_the_pinned_key_is_refused() {
    let id = identity();
    let other = identity();
    let mut p = Pair::new(server_config(&other), &id.pin, b"clapier.test");
    p.run(3);
    assert_eq!(p.client.state(), -(tls::BAD_CERTIFICATE as i32));
    assert!(p.server.is_handshaking());
    assert!(p.received().is_empty());
}

/// A server that shows the pinned key's certificate but holds another
/// key: what someone who copied the certificate (it is public) would
/// do. Its signature does not verify.
#[derive(Debug)]
struct Impostor(Arc<CertifiedKey>);

impl ResolvesServerCert for Impostor {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[test]
fn a_server_that_shows_the_certificate_but_lacks_the_key_is_refused() {
    let id = identity();
    let thief = identity();
    let signer = provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(thief.key.clone_key()))
        .unwrap();
    let stolen = CertifiedKey::new(vec![id.cert.clone()], signer);
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Impostor(Arc::new(stolen))));
    let mut p = Pair::new(config, &id.pin, b"clapier.test");
    p.run(3);
    assert_eq!(p.client.state(), -(tls::DECRYPT_ERROR as i32));
    assert!(p.server.is_handshaking());
}

#[test]
fn a_tampered_record_ends_the_connection() {
    let id = identity();
    // During the handshake: a byte of the encrypted flight.
    let mut p = Pair::new(server_config(&id), &id.pin, b"");
    p.turn(&mut |bytes| {
        let n = bytes.len();
        bytes[n - 20] ^= 1;
    });
    p.run(2);
    assert_eq!(p.client.state(), -(tls::BAD_RECORD_MAC as i32));

    // Once open: a byte of application data.
    let mut p = Pair::new(server_config(&id), &id.pin, b"");
    p.run(3);
    p.server.writer().write_all(b"play /vl/hello.mp3").unwrap();
    p.turn(&mut |bytes| bytes[7] ^= 0x40);
    assert_eq!(p.client.state(), -(tls::BAD_RECORD_MAC as i32));
    assert!(p.received().is_empty());
    // A record replayed is out of sequence: refused as well.
    let mut p = Pair::new(server_config(&id), &id.pin, b"");
    p.run(3);
    p.server.writer().write_all(b"once").unwrap();
    let mut copy = Vec::new();
    p.turn(&mut |bytes| copy = bytes.clone());
    assert_eq!(p.received(), b"once");
    p.to_client.extend(copy);
    p.run(1);
    assert_eq!(p.client.state(), -(tls::BAD_RECORD_MAC as i32));
}

#[test]
fn a_truncated_handshake_never_opens() {
    let id = identity();
    let mut p = Pair::new(server_config(&id), &id.pin, b"");
    p.turn(&mut |bytes| bytes.truncate(bytes.len() - 1));
    p.run(2);
    assert_eq!(p.client.state(), tls::HANDSHAKING);
    assert_eq!(p.client.write(b"secret"), 0);
}

#[test]
fn a_tls12_server_is_refused() {
    let id = identity();
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![id.cert.clone()],
            PrivateKeyDer::Pkcs8(id.key.clone_key()),
        )
        .unwrap();
    let mut p = Pair::new(config, &id.pin, b"");
    p.run(2);
    // rustls itself finds no version in common and says so.
    assert_eq!(
        p.client.state(),
        -(tls::PEER_ALERT + tls::PROTOCOL_VERSION as i32)
    );
}

/// Hand-made server messages, for what rustls will not send.
fn plain_handshake(body: &[u8]) -> Vec<u8> {
    let mut r = vec![22, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
    r.extend_from_slice(body);
    r
}

fn server_hello(random: [u8; 32], extensions: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend_from_slice(&random);
    b.extend_from_slice(&[0, 0x13, 0x01, 0]);
    b.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    b.extend_from_slice(extensions);
    let mut m = vec![2, 0, (b.len() >> 8) as u8, b.len() as u8];
    m.extend(b);
    plain_handshake(&m)
}

fn started() -> Box<Tls> {
    let id = identity();
    let mut c = Box::new(Tls::new());
    assert!(c.start(b"", &[id.pin, [0; 32]], &[9; 64]));
    while c.busy() {
        c.work(100);
    }
    assert!(!c.output().is_empty());
    c
}

#[test]
fn a_downgrade_to_tls12_is_refused() {
    // A TLS 1.2 ServerHello, its random carrying the downgrade sentinel
    // and the extensions a TLS 1.2 server sends.
    let mut random = [5u8; 32];
    random[24..].copy_from_slice(b"DOWNGRD\x01");
    let mut c = started();
    c.input(&server_hello(random, &[0xFF, 0x01, 0, 1, 0, 0, 0x17, 0, 0]));
    assert_eq!(c.state(), -(tls::PROTOCOL_VERSION as i32));
    // Its alert, in clear.
    assert_eq!(c.output()[c.output().len() - 7..], [21, 3, 3, 0, 2, 2, 70]);
}

#[test]
fn a_hello_retry_request_for_a_cookie_and_only_that() {
    let hrr = lapin_core::sha256::sha256(&[b"HelloRetryRequest"]);
    let version = [0, 0x2B, 0, 2, 3, 4];
    // Asking for our one group again: no change, refused.
    let mut c = started();
    c.input(&server_hello(
        hrr,
        &[&version[..], &[0, 0x33, 0, 2, 0, 0x17]].concat(),
    ));
    assert_eq!(c.state(), -(tls::ILLEGAL_PARAMETER as i32));
    // Asking for nothing: no change either.
    let mut c = started();
    c.input(&server_hello(hrr, &version));
    assert_eq!(c.state(), -(tls::ILLEGAL_PARAMETER as i32));
    // A cookie: a second ClientHello, which carries it.
    let cookie = [0, 0x2C, 0, 6, 0, 4, 0xC0, 0x0C, 0x1E, 0x55];
    let mut c = started();
    let first = c.output().to_vec();
    c.sent(first.len());
    c.input(&server_hello(hrr, &[&version[..], &cookie].concat()));
    assert_eq!(c.state(), tls::HANDSHAKING);
    let second = c.output().to_vec();
    assert!(second.windows(10).any(|w| w == cookie), "{second:02x?}");
    // Its key share is the first one's.
    assert_eq!(second[second.len() - 64..], first[first.len() - 64..]);
    // A second HelloRetryRequest is one too many.
    c.input(&server_hello(hrr, &[&version[..], &cookie].concat()));
    assert_eq!(c.state(), -(tls::UNEXPECTED_MESSAGE as i32));
}

#[test]
fn a_server_hello_out_of_bounds_is_refused() {
    let point = lapin_core::p256::Point::generator().to_bytes().unwrap();
    let mut share = vec![0, 0x33, 0, 69, 0, 0x17, 0, 65, 4];
    share.extend_from_slice(&point);
    let version = [0, 0x2B, 0, 2, 3, 4];
    let ok = [&version[..], &share].concat();
    // A point off the curve.
    let mut off = ok.clone();
    *off.last_mut().unwrap() ^= 1;
    let cases: Vec<(Vec<u8>, u8)> = vec![
        (off, tls::ILLEGAL_PARAMETER),
        // An extension not offered (pre_shared_key).
        (
            [&ok[..], &[0, 41, 0, 2, 0, 0]].concat(),
            tls::UNSUPPORTED_EXTENSION,
        ),
        // No key share.
        (version.to_vec(), tls::MISSING_EXTENSION),
        // TLS 1.3's draft number, not the version.
        (
            [&[0, 0x2B, 0, 2, 0x7F, 0x1C][..], &share].concat(),
            tls::ILLEGAL_PARAMETER,
        ),
        // Another group.
        (
            [&version[..], &[0, 0x33, 0, 36, 0, 0x1D, 0, 32], &[1; 32]].concat(),
            tls::ILLEGAL_PARAMETER,
        ),
        // An extension's length past the end.
        ([&ok[..], &[0, 9, 0, 9]].concat(), tls::DECODE_ERROR),
    ];
    for (extensions, alert) in cases {
        let mut c = started();
        c.input(&server_hello([3; 32], &extensions));
        assert_eq!(c.state(), -(alert as i32), "{extensions:02x?}");
    }
    // The one that is right: on to the shared secret.
    let mut c = started();
    let hello = server_hello([3; 32], &ok);
    assert_eq!(c.input(&hello), hello.len());
    assert!(c.busy());
    // Nothing more is taken while it works.
    assert_eq!(c.input(&[23, 3, 3, 0, 20]), 0);
}

#[test]
fn records_out_of_place_are_refused() {
    // Application data before the handshake.
    let mut c = started();
    c.input(&[23, 3, 3, 0, 1, 0]);
    assert_eq!(c.state(), -(tls::UNEXPECTED_MESSAGE as i32));
    // A record longer than the protocol allows, refused at its header.
    let mut c = started();
    assert_eq!(c.input(&[22, 3, 3, 0x40, 0x01]), 5);
    assert_eq!(c.state(), -(tls::RECORD_OVERFLOW as i32));
    // A change_cipher_spec that is not the compatibility one.
    let mut c = started();
    c.input(&[20, 3, 3, 0, 1, 2]);
    assert_eq!(c.state(), -(tls::UNEXPECTED_MESSAGE as i32));
    // The compatibility one is dropped.
    let mut c = started();
    c.input(&[20, 3, 3, 0, 1, 1]);
    assert_eq!(c.state(), tls::HANDSHAKING);
    // An empty handshake record.
    let mut c = started();
    c.input(&[22, 3, 3, 0, 0]);
    assert_eq!(c.state(), -(tls::UNEXPECTED_MESSAGE as i32));
    // A message other than ServerHello first.
    let mut c = started();
    c.input(&plain_handshake(&[8, 0, 0, 2, 0, 0]));
    assert_eq!(c.state(), -(tls::UNEXPECTED_MESSAGE as i32));
    // A server's alert.
    let mut c = started();
    c.input(&[21, 3, 3, 0, 2, 2, 40]);
    assert_eq!(c.state(), -(tls::PEER_ALERT + 40));
    // Bytes one at a time are as good as a whole record.
    let mut c = started();
    for b in [21, 3, 3, 0, 2, 2, 49] {
        assert_eq!(c.input(&[b]), 1);
    }
    assert_eq!(c.state(), -(tls::PEER_ALERT + 49));
}

#[test]
fn a_bad_pin_or_name_is_refused_at_the_start() {
    let mut c = Box::new(Tls::new());
    assert!(c.free());
    let pins = [identity().pin, [0; 32]];
    assert!(!c.start(&[b'a'; 65], &pins, &[1; 64]));
    // A scalar of zero, or of n (zero once reduced).
    let mut random = [0u8; 64];
    assert!(!c.start(b"", &pins, &random));
    random[32..].copy_from_slice(&lapin_core::p256::to_bytes(&lapin_core::p256::N));
    assert!(!c.start(b"", &pins, &random));
    assert!(c.free());
}
