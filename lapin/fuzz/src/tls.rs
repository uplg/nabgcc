//! A TLS 1.3 server written for the fuzzer, opposite the rabbit's
//! client: it holds the keys, so that what the fuzzer chooses goes past
//! the record protection and into the handshake's parsers and the
//! state machine behind them.
//!
//! Each run reads its choices from the input: a ServerHello right or
//! fuzzed, then each of the server's encrypted messages either the
//! right one (a raw public key or a certificate around it, a signature
//! over the transcript, the Finished) or fuzzed bytes, the records cut
//! where the input says, with padding, other content types, the
//! compatibility change_cipher_spec; once open, records of any type
//! and content under the application keys (KeyUpdate, tickets, alerts,
//! data). The bytes reach the client in chunks of any size. What must
//! hold: nothing panics, the output and what is read stay within their
//! bounds, and the client is open only when the server's flight was
//! the right one.

use std::sync::OnceLock;

use lapin_core::aes::{Aes, ccm_tag};
use lapin_core::gcm::Gcm;
use lapin_core::p256::{self, Mul, Point};
use lapin_core::sha256::{Sha256, hmac, sha256};
use lapin_core::tls::{self, Tls};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use crate::input::Input;

const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The server's signing key and its SubjectPublicKeyInfo, for the run
/// of the process.
pub struct Identity {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    pub spki: Vec<u8>,
    pub pin: [u8; 32],
}

pub fn identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let mut spki = SPKI_P256.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        let pin = sha256(&[&spki]);
        Identity {
            pair,
            rng,
            spki,
            pin,
        }
    })
}

/// One direction's protection, as the server sees it.
struct Seal {
    gcm: Gcm,
    aes: Aes,
    /// The suite: GCM, or CCM with a 16- or 8-byte tag.
    tag: usize,
    gcm_suite: bool,
    iv: [u8; 12],
    seq: u64,
    secret: [u8; 32],
}

fn label(secret: &[u8; 32], name: &[u8], context: &[u8], out: &mut [u8]) {
    tls::expand_label(secret, name, context, out);
}

fn derive(secret: &[u8; 32], name: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    label(secret, name, hash, &mut out);
    out
}

fn next(secret: &[u8; 32], ikm: &[u8; 32]) -> [u8; 32] {
    hmac(&derive(secret, b"derived", &sha256(&[])), &[ikm])
}

impl Seal {
    fn new(secret: [u8; 32], suite: u16) -> Seal {
        let (mut key, mut iv) = ([0u8; 16], [0u8; 12]);
        label(&secret, b"key", &[], &mut key);
        label(&secret, b"iv", &[], &mut iv);
        Seal {
            gcm: Gcm::new(&key),
            aes: Aes::new(&key),
            tag: if suite == tls::AES_128_CCM_8 { 8 } else { 16 },
            gcm_suite: suite == tls::AES_128_GCM,
            iv,
            seq: 0,
            secret,
        }
    }

    /// A protected record: `body`, its inner type, `pad` zeros.
    fn record(&mut self, kind: u8, body: &[u8], pad: usize) -> Vec<u8> {
        let mut text = body.to_vec();
        text.push(kind);
        text.extend(std::iter::repeat_n(0, pad));
        let len = text.len() + self.tag;
        let head = [23, 3, 3, (len >> 8) as u8, len as u8];
        let mut nonce = self.iv;
        for (a, b) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        self.seq += 1;
        let mut tag = vec![0u8; self.tag];
        if self.gcm_suite {
            tag.copy_from_slice(&self.gcm.seal(&nonce, &head, &mut text));
        } else {
            ccm_tag(&self.aes, &nonce, &head, &mut text, false, &mut tag);
        }
        let mut r = head.to_vec();
        r.extend(text);
        r.extend(tag);
        r
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut m = vec![kind, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend_from_slice(body);
    m
}

fn vector(bytes: usize, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut v = n.to_be_bytes()[8 - bytes..].to_vec();
    v.extend_from_slice(body);
    v
}

/// What one run came to.
pub struct Outcome {
    pub state: i32,
    /// The server's flight was the right one, unaltered.
    pub flight_right: bool,
}

/// The client, given everything as the input cuts it, after each piece
/// as much work as it wants; the invariants checked on the way.
fn feed(c: &mut Tls, input: &mut Input<'_>, bytes: &[u8]) {
    let mut at = 0;
    let mut stalls = 0;
    while at < bytes.len() && stalls < 4 {
        let n = (input.u8() as usize % 64 + 1).min(bytes.len() - at);
        let n = if input.u8() & 7 == 7 {
            n
        } else {
            bytes.len() - at
        };
        let took = c.input(&bytes[at..at + n]);
        assert!(took <= n);
        at += took;
        while c.busy() {
            c.work(12 + input.u8() as usize % 80);
        }
        assert!(c.output().len() <= tls::OUTPUT_MAX);
        let got = c.read().len();
        assert!(got <= tls::PLAIN_MAX);
        c.consumed(got);
        let out = c.output().len();
        c.sent(out);
        if took == 0 {
            stalls += 1;
        }
    }
}

pub fn run(data: &[u8]) -> Outcome {
    let id = identity();
    let mut input = Input::new(data);
    let mut c = Box::new(Tls::new());
    let mut random = [7u8; 64];
    random[..2].copy_from_slice(&input.array::<2>());
    let pins = if input.u8() & 15 == 0 {
        [[1; 32], id.pin]
    } else {
        [id.pin, [0; 32]]
    };
    assert!(c.start(b"clapier.test", &pins, &random));
    while c.busy() {
        c.work(78);
    }
    let hello = c.output().to_vec();
    c.sent(hello.len());
    let mut flight_right = true;

    // Raw bytes before anything: the record layer and the ServerHello's
    // parser on their own.
    if input.u8() % 5 == 4 {
        let raw = input.bytes(4096).to_vec();
        feed(&mut c, &mut input, &raw);
        return Outcome {
            state: c.state(),
            flight_right: false,
        };
    }

    // The ServerHello, right but for what the input changes in it.
    let client_point = Point::from_bytes(hello[hello.len() - 64..].try_into().unwrap()).unwrap();
    let scalar = p256::reduce(&p256::from_bytes(&input.array()), &p256::N);
    if p256::is_zero(&scalar) {
        return Outcome {
            state: c.state(),
            flight_right: false,
        };
    }
    let share = Point::generator().mul(&scalar).to_bytes().unwrap();
    let mut ext = vec![0, 0x2B, 0, 2, 3, 4, 0, 0x33, 0, 69, 0, 0x17, 0, 65, 4];
    ext.extend_from_slice(&share);
    let mut body = vec![3, 3];
    body.extend_from_slice(&input.array::<32>());
    let suite = [tls::AES_128_GCM, tls::AES_128_CCM, tls::AES_128_CCM_8][input.u8() as usize % 3];
    body.push(0);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    body.extend(vector(2, &ext));
    if input.u8() & 7 == 7 {
        // A byte of it changed.
        let i = input.u16() as usize % body.len();
        body[i] ^= input.u8() | 1;
        flight_right = false;
    }
    let server_hello = message(2, &body);
    let mut plain = vec![22, 3, 3, 0, server_hello.len() as u8];
    plain.extend_from_slice(&server_hello);
    if input.bool() {
        // The compatibility change_cipher_spec after it.
        plain.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    }
    feed(&mut c, &mut input, &plain);

    // The key schedule, from the client's share.
    let mut transcript = Sha256::new();
    transcript.update(&hello[5..]);
    transcript.update(&server_hello);
    let shared = Mul::new(&client_point, &scalar);
    let mut shared = shared;
    let point = loop {
        if let Some(p) = shared.step(78) {
            break p;
        }
    };
    let x = p256::shared_x(&point).unwrap();
    let early = hmac(&[0; 32], &[&[0; 32]]);
    let hs = next(&early, &x);
    let hash = transcript.clone().finish();
    let s_hs = derive(&hs, b"s hs traffic", &hash);
    let mut seal = Seal::new(s_hs, suite);

    // The flight: each message right, or fuzzed bytes.
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut take = |transcript: &mut Sha256, right: Vec<u8>, input: &mut Input<'_>| {
        let m = if input.u8() & 7 == 7 {
            flight_right = false;
            let kind = input.u8();
            message(kind, input.chunk(true))
        } else {
            right
        };
        transcript.update(&m);
        messages.push(m);
    };
    take(&mut transcript, message(8, &[0, 0]), &mut input);
    let cert = if input.bool() {
        // A raw public key.
        id.spki.clone()
    } else {
        // A certificate-shaped blob around it.
        let mut c = vec![0x30, 0x82, 1, 0];
        c.extend_from_slice(input.chunk(false));
        c.extend_from_slice(&id.spki);
        c
    };
    let mut entry = vector(3, &cert);
    entry.extend(vector(2, &[]));
    let mut body = vec![0];
    body.extend(vector(3, &entry));
    take(&mut transcript, message(11, &body), &mut input);
    let signed = [
        &[0x20u8; 64][..],
        b"TLS 1.3, server CertificateVerify\0",
        &transcript.clone().finish(),
    ]
    .concat();
    let sig = id.pair.sign(&id.rng, &signed).unwrap();
    let mut body = vec![4, 3];
    body.extend(vector(2, sig.as_ref()));
    take(&mut transcript, message(15, &body), &mut input);
    let mut fk = [0u8; 32];
    label(&s_hs, b"finished", &[], &mut fk);
    let fin = hmac(&fk, &[&transcript.clone().finish()]);
    take(&mut transcript, message(20, &fin), &mut input);

    // Cut into records where the input says, some of another type.
    let flight: Vec<u8> = messages.concat();
    let mut records = Vec::new();
    let mut at = 0;
    while at < flight.len() {
        let n = (input.u16() as usize % 1200 + 1).min(flight.len() - at);
        let kind = if input.u8() == 0xFF {
            flight_right = false;
            input.u8()
        } else {
            22
        };
        let pad = input.u8() as usize % 4;
        records.extend(seal.record(kind, &flight[at..at + n], pad));
        at += n;
    }
    feed(&mut c, &mut input, &records);
    let opened = c.state() == tls::OPEN;
    if flight_right {
        assert!(opened, "the right flight did not open it: {}", c.state());
    }

    // Then anything, under the application keys.
    let hash = transcript.finish();
    let master = next(&hs, &[0; 32]);
    let mut app = Seal::new(derive(&master, b"s ap traffic", &hash), suite);
    for _ in 0..input.u8() % 8 {
        let kind = [23, 22, 21, 20, 0, 24][input.u8() as usize % 6];
        let body = match input.u8() % 4 {
            // A KeyUpdate, asked for or not, whose keys follow.
            0 => vec![24, 0, 0, 1, input.u8() & 1],
            // A NewSessionTicket.
            1 => message(4, input.chunk(false)),
            _ => input.chunk(true).to_vec(),
        };
        let record = app.record(kind, &body, input.u8() as usize % 3);
        feed(&mut c, &mut input, &record);
        if kind == 22 && body.len() == 5 && body[0] == 24 && body[4] <= 1 {
            let mut s = [0u8; 32];
            label(&app.secret, b"traffic upd", &[], &mut s);
            app = Seal::new(s, suite);
        }
    }
    let out = [0u8; 300];
    let n = c.write(&out);
    assert!(n == 0 || c.state() == tls::OPEN || c.state() == tls::CLOSED);
    c.close();
    Outcome {
        state: c.state(),
        flight_right,
    }
}
