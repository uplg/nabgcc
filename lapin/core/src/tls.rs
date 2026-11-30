//! A TLS 1.3 client (RFC 8446), as small as a rabbit can carry: one
//! version, one cipher suite (TLS_AES_128_GCM_SHA256), one group
//! (secp256r1), one signature scheme (ecdsa_secp256r1_sha256), and the
//! server authenticated by a public key the rabbit was given at setup
//! (pinned: the SHA-256 of its SubjectPublicKeyInfo, as HPKP's
//! pin-sha256), not by a chain of certificates. The server may show its
//! key as a raw public key (RFC 7250, which the client offers first) or
//! inside an X.509 certificate.
//!
//! Sans-IO: the caller owns the TCP connection. It hands over the bytes
//! it received ([`Tls::input`]), sends what [`Tls::output`] holds, reads
//! the application's bytes from [`Tls::read`] and seals its own with
//! [`Tls::write`]. The public-key work (making the key share, the shared
//! secret, checking the server's signature: three scalar
//! multiplications, a second or so on the rabbit) is never done inside
//! those calls: they leave it pending, and [`Tls::work`] does it a few
//! units at a time, between which the firmware feeds the sound.
//!
//! What is checked of the server, exactly:
//! - its ServerHello: TLS 1.3 (supported_versions), the suite and group
//!   offered, a key share that is a point of the curve, our empty
//!   session id echoed, no extension that was not asked for; a
//!   HelloRetryRequest is refused (`handshake_failure`): the client
//!   offers one group and its share already;
//! - its EncryptedExtensions: nothing but an empty server_name, a
//!   supported_groups list, or the certificate type chosen among ours;
//! - its Certificate: well formed, at least one entry, and in the first
//!   entry's bytes a P-256 SubjectPublicKeyInfo (uncompressed point)
//!   whose SHA-256 is the pin: the whole entry for a raw public key,
//!   somewhere inside for a certificate. Nothing else of a certificate
//!   is parsed: no names, dates, issuers, extensions or signatures. The
//!   key found is the one the next message must be signed with;
//! - its CertificateVerify: ecdsa_secp256r1_sha256, a strict DER
//!   signature, valid under that key over the transcript. This is
//!   what authenticates the server;
//! - its Finished: the HMAC over the transcript, compared in constant
//!   time.
//!
//! Not implemented, as RFC 8446 lets a client leave them out: PSKs and
//! resumption (no psk_key_exchange_modes is offered, so the server
//! sends no tickets; any it sends anyway are skipped), 0-RTT, client
//! certificates (a CertificateRequest is answered with an empty
//! Certificate), post-handshake authentication, HelloRetryRequest,
//! TLS 1.2 and below, compression, record padding on send.

use crate::aes::{Aes, Block, ccm_begin, ccm_end, ccm_part, ccm_tag};
use crate::gcm::Gcm;
use crate::same;
use crate::sha256::{Sha256, hkdf_expand, hmac, sha256};
use lapin_p256::{self as p256, Mul, Point, Verify};

/// Plain text of a record, at most (RFC 8446, 5.1).
pub const PLAIN_MAX: usize = 1 << 14;
/// The longest record that may arrive, header included.
pub const RECORD_MAX: usize = 5 + PLAIN_MAX + 256;
/// Handshake bytes held at once: a server's Certificate must fit here
/// whole (a chain of a few certificates; Let's Encrypt's ECDSA leaf and
/// its intermediate take about 2.5 KB).
pub const HANDSHAKE_MAX: usize = 12 * 1024;
/// What waits to be sent: the handshake's messages, alerts, and the
/// application's sealed records.
pub const OUTPUT_MAX: usize = 4096;
/// A record's overhead on send, at most: header, inner content type,
/// tag.
pub const OVERHEAD: usize = 5 + 1 + 16;
/// The most of a record deciphered at once: a longer one is opened in
/// steps of this, one each time the firmware has work done (about 25 ms
/// of AES on the rabbit), so that a full record (16 KB, 0.8 s) does not
/// starve the sound.
pub const OPEN_STEP: usize = 512;

/// A HelloRetryRequest's cookie, the longest kept (RFC 8446 allows up
/// to 65 535 bytes; a server's are a few dozen).
pub const COOKIE_MAX: usize = 255;

/// The cipher suites, in the order offered: AES-128-GCM first (what
/// every server speaks), then AES-128-CCM and CCM_8 (the IoT profile's,
/// draft-ietf-uta-tls13-iot-profile, on the AES-CCM of CCMP).
pub const AES_128_GCM: u16 = 0x1301;
pub const AES_128_CCM: u16 = 0x1304;
pub const AES_128_CCM_8: u16 = 0x1305;

// Content types.
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION: u8 = 23;

// Alerts (RFC 8446, 6): what a failure is reported as, negated.
pub const CLOSE_NOTIFY: u8 = 0;
pub const UNEXPECTED_MESSAGE: u8 = 10;
pub const BAD_RECORD_MAC: u8 = 20;
pub const RECORD_OVERFLOW: u8 = 22;
pub const HANDSHAKE_FAILURE: u8 = 40;
pub const BAD_CERTIFICATE: u8 = 42;
pub const ILLEGAL_PARAMETER: u8 = 47;
pub const DECODE_ERROR: u8 = 50;
pub const DECRYPT_ERROR: u8 = 51;
pub const PROTOCOL_VERSION: u8 = 70;
pub const INTERNAL_ERROR: u8 = 80;
pub const USER_CANCELED: u8 = 90;
pub const MISSING_EXTENSION: u8 = 109;
pub const UNSUPPORTED_EXTENSION: u8 = 110;

/// What [`Tls::state`] says, besides a failure (negative: minus the
/// alert we sent, or minus 256 and the alert the server sent).
pub const FREE: i32 = 0;
pub const HANDSHAKING: i32 = 1;
pub const OPEN: i32 = 2;
/// The server said close_notify: nothing more will come from it.
pub const CLOSED: i32 = 3;
/// A failure that is the server's alert: `-(PEER_ALERT + alert)`.
pub const PEER_ALERT: i32 = 256;

/// SHA-256("HelloRetryRequest"), the random of a HelloRetryRequest.
const RETRY: [u8; 8] = [0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11];

/// A P-256 SubjectPublicKeyInfo up to the point itself (RFC 5480): what
/// is pinned is the SHA-256 of these bytes, 0x04 and the point's 64.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Free,
    /// Making our key share; the ClientHello once it is made.
    KeyGen,
    ServerHello,
    /// The shared secret, from the server's share.
    Ecdh,
    EncryptedExtensions,
    /// A CertificateRequest or the Certificate.
    Certificate,
    CertificateVerify,
    /// The server's signature being checked.
    Verifying,
    Finished,
    Open,
    /// The server closed; we may still send.
    Closed,
    Failed,
}

/// A suite's cipher.
enum Aead {
    Gcm(Gcm),
    /// AES-CCM, its tag 16 or 8 bytes.
    Ccm(Aes, usize),
}

/// A record being opened in steps: its nonce, the text's length, how
/// far it is, and the MAC so far (GHASH's for GCM, which reads the cipher
/// text through before deciphering any; CBC-MAC's for CCM).
struct Opening {
    nonce: [u8; 12],
    len: usize,
    at: usize,
    /// GCM: the tag held, deciphering now.
    checked: bool,
    y: [u32; 4],
    x: Block,
}

/// One direction's protection.
struct Keys {
    aead: Aead,
    suite: u16,
    iv: [u8; 12],
    seq: u64,
    secret: [u8; 32],
}

impl Keys {
    fn new(secret: [u8; 32], suite: u16) -> Keys {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        expand_label(&secret, b"key", &[], &mut key);
        expand_label(&secret, b"iv", &[], &mut iv);
        Keys {
            aead: match suite {
                AES_128_GCM => Aead::Gcm(Gcm::new(&key)),
                AES_128_CCM => Aead::Ccm(Aes::new(&key), 16),
                _ => Aead::Ccm(Aes::new(&key), 8),
            },
            suite,
            iv,
            seq: 0,
            secret,
        }
    }

    fn tag_len(&self) -> usize {
        match self.aead {
            Aead::Gcm(_) => 16,
            Aead::Ccm(_, t) => t,
        }
    }

    /// Encrypt `text` in place under the next nonce, `head` the record's
    /// header; the tag into `tag`.
    fn seal(&mut self, head: &[u8], text: &mut [u8], tag: &mut [u8]) {
        let nonce = self.nonce();
        match &self.aead {
            Aead::Gcm(g) => tag.copy_from_slice(&g.seal(&nonce, head, text)),
            Aead::Ccm(a, _) => ccm_tag(a, &nonce, head, text, false, tag),
        }
    }

    /// Start opening a record of `len` bytes of text in steps.
    fn begin(&mut self, head: &[u8], len: usize) -> Opening {
        let nonce = self.nonce();
        let mut o = Opening {
            nonce,
            len,
            at: 0,
            checked: false,
            y: [0; 4],
            x: [0; 16],
        };
        match &self.aead {
            Aead::Gcm(g) => g.ghash(&mut o.y, head),
            Aead::Ccm(a, t) => o.x = ccm_begin(a, &nonce, head, len, *t),
        }
        o
    }

    /// A step of `o` over the whole `text` and its `tag`: `None` while
    /// it goes on, then whether the tag held (the text deciphered; wiped
    /// if not, for CCM, which deciphers first).
    fn step(&self, o: &mut Opening, text: &mut [u8], tag: &[u8]) -> Option<bool> {
        let end = (o.at + OPEN_STEP).min(o.len);
        let part = &mut text[o.at..end];
        let first = o.at / 16;
        match &self.aead {
            Aead::Gcm(g) if o.checked => g.ctr(&o.nonce, part, first as u32),
            Aead::Gcm(g) => g.ghash(&mut o.y, part),
            Aead::Ccm(a, _) => ccm_part(a, &o.nonce, &mut o.x, part, true, first),
        }
        o.at = end;
        if end < o.len {
            return None;
        }
        let (good, t) = match &self.aead {
            Aead::Gcm(_) if o.checked => return Some(true),
            Aead::Gcm(g) => (g.tag_of(&o.nonce, &o.y, 5, o.len), 16),
            Aead::Ccm(a, t) => {
                let mut good = [0u8; 16];
                ccm_end(a, &o.nonce, &o.x, &mut good[..*t]);
                (good, *t)
            }
        };
        let ok = same(&good[..t], tag);
        if matches!(self.aead, Aead::Gcm(_)) && ok {
            // The tag holds: now decipher, from the start.
            o.checked = true;
            o.at = 0;
            return None;
        }
        if !ok {
            text.fill(0);
        }
        Some(ok)
    }

    /// The next record's nonce: the IV with the sequence number in its
    /// last eight bytes.
    fn nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        self.seq += 1;
        n
    }

    /// The next generation (KeyUpdate, RFC 8446 7.2).
    fn update(&mut self) {
        let mut next = [0u8; 32];
        expand_label(&self.secret, b"traffic upd", &[], &mut next);
        *self = Keys::new(next, self.suite);
    }
}

/// HKDF-Expand-Label (RFC 8446, 7.1), SHA-256.
pub fn expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = [0u8; 2 + 1 + 6 + 12 + 1 + 32];
    let n = out.len();
    info[0] = (n >> 8) as u8;
    info[1] = n as u8;
    info[2] = 6 + label.len() as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    let mut at = 9 + label.len();
    info[9..at].copy_from_slice(label);
    info[at] = context.len() as u8;
    info[at + 1..at + 1 + context.len()].copy_from_slice(context);
    at += 1 + context.len();
    hkdf_expand(secret, &info[..at], out);
}

/// Derive-Secret with a transcript hash already made.
fn derive(secret: &[u8; 32], label: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, hash, &mut out);
    out
}

/// The secret after `secret` in the schedule: Extract(Derive-Secret(
/// secret, "derived", ""), ikm).
fn next_secret(secret: &[u8; 32], ikm: &[u8; 32]) -> [u8; 32] {
    hmac(&derive(secret, b"derived", &sha256(&[])), &[ikm])
}

/// A cursor over a message; every read is checked against its end.
struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], u8> {
        if n > self.b.len() {
            return Err(DECODE_ERROR);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    fn number(&mut self, bytes: usize) -> Result<usize, u8> {
        Ok(self
            .take(bytes)?
            .iter()
            .fold(0, |n, b| n << 8 | *b as usize))
    }

    /// A vector with a length of `bytes` bytes in front.
    fn vector(&mut self, bytes: usize) -> Result<Reader<'a>, u8> {
        let n = self.number(bytes)?;
        Ok(Reader { b: self.take(n)? })
    }

    fn end(&self) -> Result<(), u8> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(DECODE_ERROR)
        }
    }
}

/// One connection. Big (about 37 KB, the buffers): the firmware keeps
/// its few in the external RAM.
pub struct Tls {
    phase: Phase,
    /// The alert that ended it, as [`Tls::state`] reports it.
    error: i32,
    /// After [`Tls::close`]: the slot is free once its output is gone.
    released: bool,
    /// A record coming in, then its plain text.
    rec: [u8; RECORD_MAX],
    rec_len: usize,
    /// The application's bytes in `rec`, not read yet.
    app_at: usize,
    app_len: usize,
    hs: [u8; HANDSHAKE_MAX],
    hs_len: usize,
    out: [u8; OUTPUT_MAX],
    out_len: usize,
    transcript: Sha256,
    random: [u8; 32],
    scalar: p256::Limbs,
    mul: Mul,
    verify: Verify,
    /// SHA-256 of the server's SubjectPublicKeyInfo: the current key's,
    /// and the next one's during a rotation (zeros: none).
    pins: [[u8; 32]; 2],
    /// Which of the two the server's key was.
    matched: usize,
    /// The server's key, once found in its Certificate.
    key: Option<Point>,
    sni: [u8; 64],
    sni_len: usize,
    certificate_requested: bool,
    /// The message just handled changed the keys: no byte of the same
    /// record may follow it.
    boundary: bool,
    /// The suite the server chose.
    suite: u16,
    /// A long record being opened in steps (`OPEN_STEP`), and its length.
    opening: Option<(Opening, usize)>,
    /// Our key share, x then y, for a second ClientHello.
    share: [u8; 64],
    /// A HelloRetryRequest came (one may).
    retried: bool,
    /// The most plain text a record of ours may carry: the server's
    /// record_size_limit (RFC 8449), less the content type.
    send_max: usize,
    handshake_secret: [u8; 32],
    client_hs: [u8; 32],
    server_hs: [u8; 32],
    read: Option<Keys>,
    write: Option<Keys>,
}

impl Default for Tls {
    fn default() -> Self {
        Self::new()
    }
}

impl Tls {
    pub const fn new() -> Tls {
        Tls {
            phase: Phase::Free,
            error: 0,
            released: true,
            rec: [0; RECORD_MAX],
            rec_len: 0,
            app_at: 0,
            app_len: 0,
            hs: [0; HANDSHAKE_MAX],
            hs_len: 0,
            out: [0; OUTPUT_MAX],
            out_len: 0,
            transcript: Sha256::new(),
            random: [0; 32],
            scalar: [0; 8],
            mul: Mul::IDLE,
            verify: Verify::IDLE,
            pins: [[0; 32]; 2],
            matched: 0,
            key: None,
            sni: [0; 64],
            sni_len: 0,
            certificate_requested: false,
            boundary: false,
            suite: 0,
            opening: None,
            share: [0; 64],
            retried: false,
            send_max: PLAIN_MAX,
            handshake_secret: [0; 32],
            client_hs: [0; 32],
            server_hs: [0; 32],
            read: None,
            write: None,
        }
    }

    /// Back to free, in place: what a buffer held is left there, unread
    /// (a new `Tls` is 37 KB, too big to build on the rabbit's stack
    /// and copy).
    pub fn clear(&mut self) {
        self.phase = Phase::Free;
        self.error = 0;
        self.released = true;
        self.rec_len = 0;
        self.app_at = 0;
        self.app_len = 0;
        self.hs_len = 0;
        self.out_len = 0;
        self.transcript = Sha256::new();
        self.random = [0; 32];
        self.scalar = [0; 8];
        self.pins = [[0; 32]; 2];
        self.matched = 0;
        self.key = None;
        self.sni_len = 0;
        self.certificate_requested = false;
        self.boundary = false;
        self.retried = false;
        self.opening = None;
        self.send_max = PLAIN_MAX;
        self.handshake_secret = [0; 32];
        self.client_hs = [0; 32];
        self.server_hs = [0; 32];
        self.read = None;
        self.write = None;
    }

    /// Whether [`Tls::start`] may take this one: never used, or closed
    /// or failed and released, its last bytes sent.
    pub fn free(&self) -> bool {
        self.released && self.out_len == 0
    }

    /// Begin a connection to the server whose key's SubjectPublicKeyInfo
    /// hashes to one of `pins` (a pin of zeros is none), naming `server` (sent as SNI when not empty, at
    /// most 64 bytes), with 64 fresh random bytes: the ClientHello's
    /// random and the scalar of our key share. False if the name is too
    /// long or the scalar zero.
    pub fn start(&mut self, server: &[u8], pins: &[[u8; 32]; 2], random: &[u8; 64]) -> bool {
        self.clear();
        self.phase = Phase::Failed;
        self.error = -(INTERNAL_ERROR as i32);
        self.released = true;
        let scalar = p256::reduce(
            &p256::from_bytes(random[32..].try_into().unwrap()),
            &p256::N,
        );
        if server.len() > self.sni.len() || p256::is_zero(&scalar) {
            return false;
        }
        self.pins = *pins;
        self.sni[..server.len()].copy_from_slice(server);
        self.sni_len = server.len();
        self.random.copy_from_slice(&random[..32]);
        self.scalar = scalar;
        self.mul.reset(&Point::generator(), &scalar);
        self.phase = Phase::KeyGen;
        self.error = 0;
        self.released = false;
        true
    }

    pub fn state(&self) -> i32 {
        match self.phase {
            Phase::Free => FREE,
            Phase::Open => OPEN,
            Phase::Closed => CLOSED,
            Phase::Failed => self.error,
            _ => HANDSHAKING,
        }
    }

    /// Which pin the server's key matched (0 the current, 1 the next),
    /// once the connection is open.
    pub fn pin_used(&self) -> Option<usize> {
        matches!(self.phase, Phase::Open | Phase::Closed).then_some(self.matched)
    }

    /// Whether public-key work is waiting for [`Tls::work`].
    pub fn busy(&self) -> bool {
        matches!(self.phase, Phase::KeyGen | Phase::Ecdh | Phase::Verifying)
            || self.opening.is_some()
    }

    /// Up to `units` units of the pending public-key work (a unit is
    /// four doublings and an addition on the curve, or a table entry);
    /// what follows it (the ClientHello, the key schedule, the next
    /// handshake messages) once it is done.
    pub fn work(&mut self, units: usize) {
        if let Some((mut o, len)) = self.opening.take() {
            let Some(keys) = self.read.as_ref() else {
                return;
            };
            let t = keys.tag_len();
            let (text, tag) = self.rec[5..len].split_at_mut(len - 5 - t);
            match keys.step(&mut o, text, tag) {
                None => self.opening = Some((o, len)),
                Some(true) => {
                    if let Err(alert) = self.plain(len - t) {
                        self.fail(alert);
                    }
                }
                Some(false) => self.fail(BAD_RECORD_MAC),
            }
            return;
        }
        match self.phase {
            Phase::KeyGen => {
                if let Some(share) = self.mul.step(units) {
                    match share.to_bytes() {
                        Some(xy) => {
                            self.share = xy;
                            self.client_hello(&[]);
                        }
                        None => self.fail(INTERNAL_ERROR),
                    }
                }
            }
            Phase::Ecdh => {
                if let Some(shared) = self.mul.step(units) {
                    match p256::shared_x(&shared) {
                        Some(x) => self.handshake_keys(&x),
                        None => self.fail(ILLEGAL_PARAMETER),
                    }
                }
            }
            Phase::Verifying => match self.verify.step(units) {
                Some(true) => {
                    self.phase = Phase::Finished;
                    self.handshake();
                }
                Some(false) => self.fail(DECRYPT_ERROR),
                None => {}
            },
            _ => {}
        }
        self.scalar_forgotten();
    }

    /// The ephemeral scalar is not kept past its last use.
    fn scalar_forgotten(&mut self) {
        if !matches!(self.phase, Phase::KeyGen | Phase::ServerHello | Phase::Ecdh) {
            self.scalar = [0; 8];
        }
    }

    /// Received bytes, from the TCP stream: how many were taken (the
    /// rest is to be offered again later: while public-key work is
    /// pending, or the application's bytes from a record wait to be
    /// read, nothing is taken). Once failed, nothing is taken either:
    /// [`Tls::state`] says why.
    pub fn input(&mut self, mut data: &[u8]) -> usize {
        let mut taken = 0;
        while !data.is_empty() && self.accepts() {
            // The header first, then as much of the body as it says.
            let want = if self.rec_len < 5 {
                5
            } else {
                5 + ((self.rec[3] as usize) << 8 | self.rec[4] as usize)
            };
            let n = (want - self.rec_len).min(data.len());
            self.rec[self.rec_len..self.rec_len + n].copy_from_slice(&data[..n]);
            self.rec_len += n;
            data = &data[n..];
            taken += n;
            if self.rec_len >= 5 {
                let len = (self.rec[3] as usize) << 8 | self.rec[4] as usize;
                // A protected record may carry 256 bytes more than its
                // plain text (RFC 8446, 5.2).
                let max = if self.read.is_some() {
                    PLAIN_MAX + 256
                } else {
                    PLAIN_MAX
                };
                if len > max {
                    self.fail(RECORD_OVERFLOW);
                } else if self.rec_len == 5 + len {
                    self.rec_len = 0;
                    self.record(5 + len);
                }
            }
        }
        taken
    }

    fn accepts(&self) -> bool {
        self.app_len == 0
            && !self.busy()
            && matches!(
                self.phase,
                Phase::ServerHello
                    | Phase::EncryptedExtensions
                    | Phase::Certificate
                    | Phase::CertificateVerify
                    | Phase::Finished
                    | Phase::Open
            )
    }

    /// A whole record of `len` bytes, header included, in `rec`.
    fn record(&mut self, len: usize) {
        if let Err(alert) = self.record_inner(len) {
            self.fail(alert);
        }
    }

    fn record_inner(&mut self, len: usize) -> Result<(), u8> {
        let kind = self.rec[0];
        // A change_cipher_spec of one byte 1 is dropped during the
        // handshake (RFC 8446, 5): middlebox compatibility.
        if kind == CHANGE_CIPHER_SPEC {
            return if len == 6 && self.rec[5] == 1 && self.phase != Phase::Open {
                Ok(())
            } else {
                Err(UNEXPECTED_MESSAGE)
            };
        }
        if let Some(keys) = self.read.as_mut() {
            let t = keys.tag_len();
            if kind != APPLICATION || len < 5 + 1 + t {
                return Err(UNEXPECTED_MESSAGE);
            }
            // Opened in steps, through `work`, however short.
            let o = keys.begin(&self.rec[..5], len - 5 - t);
            self.opening = Some((o, len));
            return Ok(());
        }
        self.content(kind, len)
    }

    /// A protected record opened, its text up to `end` in `rec`: its
    /// inner content type found, and handled.
    fn plain(&mut self, mut end: usize) -> Result<(), u8> {
        {
            // The inner type is the last byte that is not zero.
            loop {
                end -= 1;
                if end < 5 {
                    return Err(UNEXPECTED_MESSAGE);
                }
                if self.rec[end] != 0 {
                    break;
                }
            }
            if end - 5 > PLAIN_MAX {
                return Err(RECORD_OVERFLOW);
            }
        }
        self.content(self.rec[end], end)
    }

    /// A record's content of `kind`, in `rec` up to `end`.
    fn content(&mut self, kind: u8, end: usize) -> Result<(), u8> {
        let body_len = end - 5;
        match kind {
            HANDSHAKE if body_len > 0 => {
                if self.hs_len + body_len > HANDSHAKE_MAX {
                    return Err(INTERNAL_ERROR);
                }
                self.hs[self.hs_len..self.hs_len + body_len].copy_from_slice(&self.rec[5..end]);
                self.hs_len += body_len;
                self.handshake();
                Ok(())
            }
            ALERT if body_len == 2 => {
                let alert = self.rec[6];
                if alert == CLOSE_NOTIFY && self.phase == Phase::Open {
                    self.phase = Phase::Closed;
                } else if alert != USER_CANCELED {
                    self.phase = Phase::Failed;
                    self.error = -(PEER_ALERT + alert as i32);
                    self.released = true;
                }
                Ok(())
            }
            ALERT => Err(DECODE_ERROR),
            APPLICATION if self.phase == Phase::Open => {
                self.app_at = 5;
                self.app_len = body_len;
                Ok(())
            }
            _ => Err(UNEXPECTED_MESSAGE),
        }
    }

    /// The complete handshake messages held, one after the other, until
    /// one leaves work pending or the held bytes end in the middle of
    /// one.
    fn handshake(&mut self) {
        while !self.busy() && self.phase != Phase::Failed && self.hs_len >= 4 {
            let len =
                (self.hs[1] as usize) << 16 | (self.hs[2] as usize) << 8 | self.hs[3] as usize;
            if 4 + len > HANDSHAKE_MAX {
                return self.fail(INTERNAL_ERROR);
            }
            if self.hs_len < 4 + len {
                return;
            }
            // The message is copied out of `hs` so that `hs` can move on
            // (one at a time, on the stack would be too big: moved in
            // place instead, after it is handled).
            let result = self.message(len);
            crate::shift(&mut self.hs, 4 + len..self.hs_len, 0);
            self.hs_len -= 4 + len;
            if let Err(alert) = result {
                return self.fail(alert);
            }
            // Keys change after ServerHello, the server's Finished and
            // a KeyUpdate: nothing may follow them in the same record
            // (RFC 8446, 5.1).
            if self.boundary && self.hs_len != 0 {
                return self.fail(UNEXPECTED_MESSAGE);
            }
            self.boundary = false;
        }
    }

    /// One whole handshake message, `len` bytes after its header, at
    /// the front of `hs`.
    fn message(&mut self, len: usize) -> Result<(), u8> {
        let end = 4 + len;
        let body = &self.hs[4..end];
        match (self.phase, self.hs[0]) {
            (Phase::ServerHello, 2) => {
                let mut share = [0u8; 64];
                let hello = server_hello(body, &mut share)?;
                if self.retried && hello.suite != self.suite {
                    return Err(ILLEGAL_PARAMETER);
                }
                self.suite = hello.suite;
                if hello.retry {
                    // A HelloRetryRequest (RFC 8446, 4.1.4): one only, and
                    // for a cookie only (our one group's share was sent).
                    let cookie = hello.cookie.ok_or(ILLEGAL_PARAMETER)?;
                    if self.retried {
                        return Err(UNEXPECTED_MESSAGE);
                    }
                    self.retried = true;
                    // The first ClientHello becomes its hash (4.4.1).
                    let first = self.transcript.clone().finish();
                    self.transcript = Sha256::new();
                    self.transcript.update(&[254, 0, 0, 32]);
                    self.transcript.update(&first);
                    self.transcript.update(&self.hs[..end]);
                    let mut c = [0u8; COOKIE_MAX];
                    c[..cookie.len()].copy_from_slice(cookie);
                    let n = cookie.len();
                    self.client_hello(&c[..n]);
                    self.boundary = true;
                    return Ok(());
                }
                let point = Point::from_bytes(&share).ok_or(ILLEGAL_PARAMETER)?;
                self.transcript.update(&self.hs[..end]);
                self.mul.reset(&point, &self.scalar);
                self.phase = Phase::Ecdh;
                self.boundary = true;
            }
            (Phase::EncryptedExtensions, 8) => {
                let mut r = Reader { b: body };
                let mut list = r.vector(2)?;
                r.end()?;
                while !list.b.is_empty() {
                    let kind = list.number(2)?;
                    let data = list.vector(2)?;
                    // Our server_name acknowledged, the server's groups
                    // (which it may tell; nothing to do with them), or
                    // the certificate type it chose of the two offered.
                    let ok = match (kind, data.b) {
                        (0, []) => true,
                        (10, _) => true,
                        (20, [2] | [0]) => true,
                        // record_size_limit: at least 64 (RFC 8449, 4),
                        // the content type counted in it.
                        (0x1C, [hi, lo]) if (*hi as usize) << 8 | *lo as usize >= 64 => {
                            let limit = (*hi as usize) << 8 | *lo as usize;
                            self.send_max = (limit - 1).min(PLAIN_MAX);
                            true
                        }
                        _ => false,
                    };
                    if !ok {
                        return Err(UNSUPPORTED_EXTENSION);
                    }
                }
                self.transcript.update(&self.hs[..end]);
                self.phase = Phase::Certificate;
            }
            (Phase::Certificate, 13) if !self.certificate_requested => {
                let mut r = Reader { b: body };
                if !r.vector(1)?.b.is_empty() {
                    return Err(ILLEGAL_PARAMETER);
                }
                extensions(r.vector(2)?)?;
                r.end()?;
                self.transcript.update(&self.hs[..end]);
                self.certificate_requested = true;
            }
            (Phase::Certificate, 11) => {
                let (key, matched) = certificate(body, &self.pins)?;
                self.key = Some(key);
                self.matched = matched;
                self.transcript.update(&self.hs[..end]);
                self.phase = Phase::CertificateVerify;
            }
            (Phase::CertificateVerify, 15) => {
                let (r, s) = certificate_verify(body)?;
                let digest = sha256(&[
                    &[0x20; 64],
                    b"TLS 1.3, server CertificateVerify\0",
                    &self.transcript.clone().finish(),
                ]);
                let key = self.key.as_ref().ok_or(INTERNAL_ERROR)?;
                if !self.verify.reset(key, &digest, &r, &s) {
                    return Err(DECRYPT_ERROR);
                }
                self.transcript.update(&self.hs[..end]);
                self.phase = Phase::Verifying;
            }
            (Phase::Finished, 20) => {
                let expected = finished(&self.server_hs, &self.transcript);
                if !same(&expected, body) {
                    return Err(DECRYPT_ERROR);
                }
                self.transcript.update(&self.hs[..end]);
                self.application_keys();
            }
            (Phase::Open | Phase::Closed, 4) => {
                // A NewSessionTicket: never asked for, never used.
            }
            (Phase::Open | Phase::Closed, 24) => {
                let request = match body {
                    [0] => false,
                    [1] => true,
                    _ => {
                        return Err(if len == 1 {
                            ILLEGAL_PARAMETER
                        } else {
                            DECODE_ERROR
                        });
                    }
                };
                self.read.as_mut().ok_or(INTERNAL_ERROR)?.update();
                if request {
                    self.send(HANDSHAKE, &[24, 0, 0, 1, 0]);
                    self.write.as_mut().ok_or(INTERNAL_ERROR)?.update();
                }
                self.boundary = true;
            }
            _ => return Err(UNEXPECTED_MESSAGE),
        }
        Ok(())
    }

    /// Our key share is made: the ClientHello; again after a
    /// HelloRetryRequest, with its `cookie`.
    fn client_hello(&mut self, cookie: &[u8]) {
        let n = self.sni_len;
        let mut m = [0u8; 192 + 64 + 4 + COOKIE_MAX];
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            m[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        // Lengths filled in below, once known.
        put(&[1, 0, 0, 0, 3, 3]);
        put(&self.random);
        // No session id, three suites, no compression.
        put(&[0, 0, 6, 0x13, 0x01, 0x13, 0x04, 0x13, 0x05, 1, 0, 0, 0]);
        if n > 0 {
            put(&[0, 0, 0, n as u8 + 5, 0, n as u8 + 3, 0, 0, n as u8]);
            put(&self.sni[..n]);
        }
        // supported_versions: TLS 1.3.
        put(&[0, 0x2B, 0, 3, 2, 3, 4]);
        // supported_groups: secp256r1.
        put(&[0, 0x0A, 0, 4, 0, 2, 0, 0x17]);
        // signature_algorithms: ecdsa_secp256r1_sha256.
        put(&[0, 0x0D, 0, 4, 0, 2, 4, 3]);
        // server_certificate_type (RFC 7250): a raw public key, or X.509.
        put(&[0, 0x14, 0, 3, 2, 2, 0]);
        // record_size_limit (RFC 8449): the protocol's own, 2^14 + 1.
        put(&[0, 0x1C, 0, 2, 0x40, 0x01]);
        if !cookie.is_empty() {
            let c = cookie.len() as u8;
            put(&[0, 0x2C, 0, c + 2, 0, c]);
            put(cookie);
        }
        // key_share: one, secp256r1, uncompressed.
        put(&[0, 0x33, 0, 71, 0, 69, 0, 0x17, 0, 65, 4]);
        put(&self.share);
        let total = at;
        m[3] = (total - 4) as u8;
        m[2] = ((total - 4) >> 8) as u8;
        let extensions = total - 51;
        m[49] = (extensions >> 8) as u8;
        m[50] = extensions as u8;
        self.transcript.update(&m[..total]);
        self.send(HANDSHAKE, &m[..total]);
        self.phase = Phase::ServerHello;
    }

    /// The shared secret is known: the handshake's keys.
    fn handshake_keys(&mut self, shared: &[u8; 32]) {
        let hash = self.transcript.clone().finish();
        let early = hmac(&[0; 32], &[&[0; 32]]);
        self.handshake_secret = next_secret(&early, shared);
        self.client_hs = derive(&self.handshake_secret, b"c hs traffic", &hash);
        self.server_hs = derive(&self.handshake_secret, b"s hs traffic", &hash);
        self.read = Some(Keys::new(self.server_hs, self.suite));
        self.write = Some(Keys::new(self.client_hs, self.suite));
        self.phase = Phase::EncryptedExtensions;
        self.handshake();
    }

    /// The server's Finished holds: ours, then the application's keys.
    fn application_keys(&mut self) {
        let hash = self.transcript.clone().finish();
        let master = next_secret(&self.handshake_secret, &[0; 32]);
        let client = derive(&master, b"c ap traffic", &hash);
        let server = derive(&master, b"s ap traffic", &hash);
        if self.certificate_requested {
            // No certificate of ours (RFC 8446, 4.4.2.4): an empty list.
            let empty = [11, 0, 0, 4, 0, 0, 0, 0];
            self.transcript.update(&empty);
            self.send(HANDSHAKE, &empty);
        }
        let mut done = [0u8; 36];
        done[..4].copy_from_slice(&[20, 0, 0, 32]);
        done[4..].copy_from_slice(&finished(&self.client_hs, &self.transcript));
        self.send(HANDSHAKE, &done);
        self.read = Some(Keys::new(server, self.suite));
        self.write = Some(Keys::new(client, self.suite));
        self.handshake_secret = [0; 32];
        self.client_hs = [0; 32];
        self.server_hs = [0; 32];
        self.phase = Phase::Open;
        self.boundary = true;
    }

    /// A record of `kind` carrying `body` into the output, sealed once
    /// there are keys. False if there is no room for it.
    fn send(&mut self, kind: u8, body: &[u8]) -> bool {
        let n = body.len();
        let need = n + self.write.as_ref().map_or(5, |k| 5 + 1 + k.tag_len());
        if self.out_len + need > OUTPUT_MAX {
            return false;
        }
        let o = &mut self.out[self.out_len..self.out_len + need];
        let sealed = self.write.is_some();
        o[..3].copy_from_slice(&[if sealed { APPLICATION } else { kind }, 3, 3]);
        o[3..5].copy_from_slice(&((need - 5) as u16).to_be_bytes());
        o[5..5 + n].copy_from_slice(body);
        if let Some(keys) = self.write.as_mut() {
            o[5 + n] = kind;
            let (head, rest) = o.split_at_mut(5);
            let (text, tag) = rest.split_at_mut(n + 1);
            keys.seal(head, text, tag);
        }
        self.out_len += need;
        true
    }

    /// Give up with `alert`, told to the server if there is room.
    fn fail(&mut self, alert: u8) {
        if self.phase == Phase::Failed {
            return;
        }
        self.send(ALERT, &[2, alert]);
        self.phase = Phase::Failed;
        self.error = -(alert as i32);
        self.released = true;
        self.app_len = 0;
        self.opening = None;
        self.scalar = [0; 8];
    }

    /// What is to be sent to the server.
    pub fn output(&self) -> &[u8] {
        &self.out[..self.out_len]
    }

    /// The first `n` bytes of the output were sent.
    pub fn sent(&mut self, n: usize) {
        let n = n.min(self.out_len);
        crate::shift(&mut self.out, n..self.out_len, 0);
        self.out_len -= n;
    }

    /// The application's bytes received and not read yet.
    pub fn read(&self) -> &[u8] {
        &self.rec[self.app_at..self.app_at + self.app_len]
    }

    /// The first `n` of them were read.
    pub fn consumed(&mut self, n: usize) {
        let n = n.min(self.app_len);
        self.app_at += n;
        self.app_len -= n;
    }

    /// Seal the application's `data` for the server: how much of it
    /// was taken (what fits in the output; none before the handshake is
    /// over or after it failed).
    pub fn write(&mut self, data: &[u8]) -> usize {
        if !matches!(self.phase, Phase::Open | Phase::Closed) || self.released {
            return 0;
        }
        let room = (OUTPUT_MAX - self.out_len).saturating_sub(OVERHEAD);
        let n = data.len().min(room).min(self.send_max);
        if n > 0 {
            self.send(APPLICATION, &data[..n]);
        }
        n
    }

    /// End it: a close_notify to the server if the connection is up;
    /// otherwise what was waiting to be sent is dropped. The slot is
    /// free again once the output is sent.
    pub fn close(&mut self) {
        if matches!(self.phase, Phase::Open | Phase::Closed) && !self.released {
            self.send(ALERT, &[1, CLOSE_NOTIFY]);
        } else {
            self.out_len = 0;
        }
        self.phase = Phase::Free;
        self.released = true;
        self.app_len = 0;
        self.opening = None;
        self.scalar = [0; 8];
        self.read = None;
        self.write = None;
    }
}

/// The verify_data of a Finished (RFC 8446, 4.4.4) by the side whose
/// handshake traffic secret is `secret`, over the transcript so far.
fn finished(secret: &[u8; 32], transcript: &Sha256) -> [u8; 32] {
    let mut key = [0u8; 32];
    expand_label(secret, b"finished", &[], &mut key);
    hmac(&key, &[&transcript.clone().finish()])
}

/// A list of extensions, only checked to be well formed.
fn extensions(mut list: Reader<'_>) -> Result<(), u8> {
    while !list.b.is_empty() {
        list.number(2)?;
        list.vector(2)?;
    }
    Ok(())
}

/// What a ServerHello (or a HelloRetryRequest) says.
struct Hello<'a> {
    suite: u16,
    retry: bool,
    cookie: Option<&'a [u8]>,
}

/// A ServerHello's body: the server's key share, x then y, into `xy`;
/// or a HelloRetryRequest's.
fn server_hello<'a>(body: &'a [u8], xy: &mut [u8; 64]) -> Result<Hello<'a>, u8> {
    let mut r = Reader { b: body };
    if r.number(2)? != 0x0303 {
        return Err(PROTOCOL_VERSION);
    }
    let random = r.take(32)?;
    let retry = random[..8] == RETRY && random == sha256(&[b"HelloRetryRequest"]);
    if !r.vector(1)?.b.is_empty() {
        return Err(ILLEGAL_PARAMETER);
    }
    let suite = r.number(2)? as u16;
    if !matches!(suite, AES_128_GCM | AES_128_CCM | AES_128_CCM_8) || r.number(1)? != 0 {
        return Err(ILLEGAL_PARAMETER);
    }
    let mut list = r.vector(2)?;
    r.end()?;
    let (mut version, mut share, mut other, mut cookie) = (false, None, false, None);
    while !list.b.is_empty() {
        let kind = list.number(2)?;
        let mut data = list.vector(2)?;
        match kind {
            0x2B if !version => {
                if data.number(2)? != 0x0304 {
                    return Err(ILLEGAL_PARAMETER);
                }
                version = true;
            }
            // A HelloRetryRequest's: the one group we offered and sent a
            // share of is no change at all (4.2.8).
            0x33 if retry => return Err(ILLEGAL_PARAMETER),
            0x2C if retry && cookie.is_none() => {
                let c = data.vector(2)?;
                if c.b.is_empty() || c.b.len() > COOKIE_MAX {
                    return Err(ILLEGAL_PARAMETER);
                }
                cookie = Some(c.b);
            }
            0x33 if share.is_none() => {
                if data.number(2)? != 0x17 {
                    return Err(ILLEGAL_PARAMETER);
                }
                let mut key = data.vector(2)?;
                if key.number(1)? != 4 || key.b.len() != 64 {
                    return Err(ILLEGAL_PARAMETER);
                }
                share = Some(key.take(64)?);
            }
            _ => {
                other = true;
                continue;
            }
        }
        data.end()?;
    }
    // A TLS 1.2 answer (no supported_versions) is a downgrade, whatever
    // else it carries.
    if !version {
        return Err(PROTOCOL_VERSION);
    }
    if other {
        return Err(UNSUPPORTED_EXTENSION);
    }
    if !retry {
        xy.copy_from_slice(share.ok_or(MISSING_EXTENSION)?);
    }
    Ok(Hello {
        suite,
        retry,
        cookie,
    })
}

/// A Certificate's body: well formed, and in its first entry a P-256
/// SubjectPublicKeyInfo whose SHA-256 is one of the `pins` (not zero):
/// the server's key, and which pin it is.
fn certificate(body: &[u8], pins: &[[u8; 32]; 2]) -> Result<(Point, usize), u8> {
    let mut r = Reader { b: body };
    if !r.vector(1)?.b.is_empty() {
        return Err(ILLEGAL_PARAMETER);
    }
    let mut list = r.vector(3)?;
    r.end()?;
    let mut first = None;
    while !list.b.is_empty() {
        let data = list.vector(3)?;
        extensions(list.vector(2)?)?;
        first.get_or_insert(data.b);
    }
    let cert = first.ok_or(DECODE_ERROR)?;
    // Every place the bytes of such a key start: the one that hashes to
    // the pin is the server's (anything else in a certificate that looks
    // like one does not hash to it).
    for w in cert.windows(SPKI_P256.len() + 65) {
        if w[..26] != SPKI_P256 || w[26] != 4 {
            continue;
        }
        let hash = sha256(&[w]);
        if let Some(i) = pins.iter().position(|p| *p == hash && *p != [0; 32])
            && let Some(key) = Point::from_bytes(w[27..].try_into().unwrap())
        {
            return Ok((key, i));
        }
    }
    Err(BAD_CERTIFICATE)
}

/// A CertificateVerify's body: the signature's r and s, from its DER.
fn certificate_verify(body: &[u8]) -> Result<([u8; 32], [u8; 32]), u8> {
    let mut r = Reader { b: body };
    if r.number(2)? != 0x0403 {
        return Err(ILLEGAL_PARAMETER);
    }
    let sig = r.vector(2)?;
    r.end()?;
    signature(sig.b)
}

/// An ECDSA signature as DER (SEQUENCE of two INTEGERs, strictly
/// encoded): its r and s.
pub fn signature(der_bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), u8> {
    let mut sig = Reader { b: der_bytes };
    let mut seq = der(&mut sig, 0x30)?;
    sig.end()?;
    let rr = integer(&mut seq)?;
    let ss = integer(&mut seq)?;
    seq.end()?;
    Ok((rr, ss))
}

/// A DER element of `tag`, short length only (an ECDSA P-256 signature
/// is at most 72 bytes).
fn der<'a>(r: &mut Reader<'a>, tag: u8) -> Result<Reader<'a>, u8> {
    if r.number(1)? != tag as usize {
        return Err(DECODE_ERROR);
    }
    let len = r.number(1)?;
    if len > 127 {
        return Err(DECODE_ERROR);
    }
    Ok(Reader { b: r.take(len)? })
}

/// A positive DER INTEGER below 2^256, minimally encoded, as 32 bytes.
fn integer(r: &mut Reader<'_>) -> Result<[u8; 32], u8> {
    let v = der(r, 2)?.b;
    let minimal = match v {
        [] => false,
        [b, ..] if b & 0x80 != 0 => false,
        [0, b, ..] => b & 0x80 != 0,
        _ => true,
    };
    // 33 bytes only for a zero in front of a top bit set (which
    // `minimal` checked): any other first byte is a number past 2^256.
    let v = match v {
        [0, rest @ ..] if rest.len() == 32 => rest,
        _ => v,
    };
    if !minimal || v.len() > 32 {
        return Err(DECODE_ERROR);
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok(out)
}

#[cfg(test)]
#[path = "tls_rfc8448.rs"]
mod rfc8448;

/// The key schedule, the record protection and the Finished of RFC
/// 8448's simple handshake (X25519 and RSA there, which the rabbit does
/// not speak: what is checked is everything after the shared secret and
/// besides the signature, with the RFC's own messages).
#[cfg(test)]
mod trace {
    use super::rfc8448::*;
    use super::*;
    use crate::hex;
    use std::vec::Vec;

    fn h32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    /// Open a whole record with `keys`: its inner content type and text.
    fn open(keys: &mut Keys, record: &str) -> (u8, Vec<u8>) {
        let mut r = hex(record);
        let (head, body) = r.split_at_mut(5);
        let n = body.len() - 16;
        let (text, tag) = body.split_at_mut(n);
        let mut o = keys.begin(head, n);
        let ok = loop {
            if let Some(ok) = keys.step(&mut o, text, tag) {
                break ok;
            }
        };
        assert!(ok);
        let mut text = text.to_vec();
        while text.last() == Some(&0) {
            text.pop();
        }
        let kind = text.pop().unwrap();
        (kind, text)
    }

    /// Seal `body` as a record of `kind` with `keys`, as `Tls::send` does.
    fn seal(keys: Keys, kind: u8, body: &str) -> Vec<u8> {
        let mut t = Tls::new();
        t.write = Some(keys);
        assert!(t.send(kind, &hex(body)));
        t.output().to_vec()
    }

    #[test]
    fn the_rfc8448_simple_handshake() {
        let mut transcript = Sha256::new();
        transcript.update(&hex(CLIENT_HELLO));
        transcript.update(&hex(SERVER_HELLO));
        let hash = transcript.clone().finish();

        let early = hmac(&[0; 32], &[&[0; 32]]);
        assert_eq!(early, h32(EARLY));
        let handshake = next_secret(&early, &h32(SHARED));
        assert_eq!(handshake, h32(HANDSHAKE_SECRET));
        let c_hs = derive(&handshake, b"c hs traffic", &hash);
        let s_hs = derive(&handshake, b"s hs traffic", &hash);
        assert_eq!(c_hs, h32(C_HS));
        assert_eq!(s_hs, h32(S_HS));
        let mut server = Keys::new(s_hs, AES_128_GCM);
        let (mut key, mut iv) = ([0u8; 16], [0u8; 12]);
        expand_label(&s_hs, b"key", &[], &mut key);
        expand_label(&s_hs, b"iv", &[], &mut iv);
        assert_eq!(key.to_vec(), hex(S_HS_KEY));
        assert_eq!(server.iv.to_vec(), hex(S_HS_IV));

        // The server's encrypted flight, opened: its four messages.
        let (kind, flight) = open(&mut server, SERVER_FLIGHT);
        assert_eq!(kind, HANDSHAKE);
        let parts = [ENCRYPTED_EXTENSIONS, CERTIFICATE, CERTIFICATE_VERIFY];
        let before: Vec<u8> = parts.iter().flat_map(|p| hex(p)).collect();
        assert_eq!(flight[..before.len()], before[..]);
        for p in parts {
            transcript.update(&hex(p));
        }
        let server_finished = finished(&s_hs, &transcript);
        assert_eq!(server_finished, h32(SERVER_FINISHED));
        assert_eq!(flight[before.len() + 4..], server_finished);
        transcript.update(&flight[before.len()..]);

        let hash = transcript.clone().finish();
        let master = next_secret(&handshake, &[0; 32]);
        assert_eq!(master, h32(MASTER));
        let c_ap = derive(&master, b"c ap traffic", &hash);
        let s_ap = derive(&master, b"s ap traffic", &hash);
        assert_eq!(c_ap, h32(C_AP));
        assert_eq!(s_ap, h32(S_AP));

        // Ours: the Finished, sealed under the client's handshake key.
        let client_finished = finished(&c_hs, &transcript);
        assert_eq!(client_finished, h32(CLIENT_FINISHED));
        let mut message = std::vec![20, 0, 0, 32];
        message.extend_from_slice(&client_finished);
        let record = seal(
            Keys::new(c_hs, AES_128_GCM),
            HANDSHAKE,
            &crate::tests_hex(&message),
        );
        assert_eq!(record, hex(CLIENT_FINISHED_RECORD));

        // The application's records: the ticket, then data, each way.
        let mut server = Keys::new(s_ap, AES_128_GCM);
        assert_eq!(server.iv.to_vec(), hex(S_AP_IV));
        for (secret, expected) in [(s_ap, S_AP_KEY), (c_ap, C_AP_KEY)] {
            expand_label(&secret, b"key", &[], &mut key);
            assert_eq!(key.to_vec(), hex(expected));
        }
        assert_eq!(open(&mut server, TICKET_RECORD), (HANDSHAKE, hex(TICKET)));
        assert_eq!(
            open(&mut server, SERVER_DATA_RECORD),
            (APPLICATION, hex(SERVER_DATA))
        );
        let mut client = Keys::new(c_ap, AES_128_GCM);
        assert_eq!(client.iv.to_vec(), hex(C_AP_IV));
        let sealed = seal(Keys::new(c_ap, AES_128_GCM), APPLICATION, CLIENT_DATA);
        assert_eq!(sealed, hex(CLIENT_DATA_RECORD));
        assert_eq!(
            open(&mut client, CLIENT_DATA_RECORD),
            (APPLICATION, hex(CLIENT_DATA))
        );
        // The alerts that end it: close_notify, each its next record.
        assert_eq!(
            open(&mut client, CLIENT_ALERT_RECORD),
            (ALERT, std::vec![1, 0])
        );
        assert_eq!(
            open(&mut server, SERVER_ALERT_RECORD),
            (ALERT, std::vec![1, 0])
        );
    }
}
