//! The rabbit's 802.11 side: a station that scans, authenticates
//! (open, shared key, SAE), associates and runs the key handshakes of
//! WPA, WPA2 and WPA3, and the small access point the setup mode
//! raises. It follows the C firmware (`src/net/ieee80211.c`, `eapol.c`)
//! in what the bytecode can see: the same states, the same timers, the
//! same scan, the same frames handed up; it departs from it where the
//! C was wrong, and adds WPA3.
//!
//! Everything that touches the stick goes through [`Link`].

use crate::aes;
use crate::ccmp;
use crate::md5::{hmac_md5, rc4};
use crate::p256::Point;
use crate::sae;
use crate::sha1::{hmac_sha1, prf};
use crate::sha256;

pub type Mac = [u8; 6];

pub const BROADCAST: Mac = [0xFF; 6];

/// The ciphers the stick runs itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwCipher {
    None = 0,
    Wep40 = 1,
    Wep104 = 2,
    Tkip = 3,
    Ccmp = 4,
}

/// How the stick is to send a frame.
#[derive(Debug, Clone, Copy)]
pub struct Tx {
    /// The stick's rate number, 0 (1 Mb/s) to 11 (54 Mb/s).
    pub rate: u8,
    pub ack: bool,
    pub cipher: HwCipher,
    pub key: u8,
    pub iv: u32,
    pub eiv: u32,
    /// The stick fills in the timestamp (probe responses).
    pub timestamp: bool,
}

/// A received frame, as the stick reports it.
#[derive(Debug, Clone, Copy)]
pub struct Rx {
    pub len: usize,
    pub rssi: i8,
    /// The stick decrypted it.
    pub decrypted: bool,
    /// The IV and extended IV of a frame the stick decrypted, as its
    /// receive descriptor gives them (words 2 and 3): the packet number
    /// is in them, and the stick checks none.
    pub iv: u32,
    pub eiv: u32,
}

/// What the station needs from the stick and the board.
pub trait Link {
    fn mac(&self) -> Mac;
    fn millis(&self) -> u32;
    fn transmit(&mut self, frame: &[u8], tx: &Tx) -> bool;
    fn receive(&mut self, buffer: &mut [u8]) -> Option<Rx>;
    fn set_channel(&mut self, channel: u8);
    fn set_bssid(&mut self, bssid: &Mac);
    fn set_key(
        &mut self,
        index: u8,
        cipher: HwCipher,
        key: &[u8],
        tx_mic: &[u8; 8],
        rx_mic: &[u8; 8],
    );
    fn set_beacon(&mut self, frame: Option<&[u8]>);
    /// Rates the stick's automatic answers (acknowledgements) may use,
    /// as a mask of its rate numbers.
    fn set_answer_rates(&mut self, mask: u16);
    /// Called during long computations and waits: feed the watchdog.
    fn pause(&mut self);
    /// Wait until the frames handed over have left the stick: it
    /// encrypts a frame as it sends it, with the key in its table then,
    /// so a key changed before would reach a frame queued under the old
    /// one.
    fn flush(&mut self) {}
    /// How many frames the stick opened, and handed over, wait to be
    /// taken by `receive`: they were opened with the keys of then. None
    /// for a link that opens a frame as it is taken.
    fn queued(&self) -> u32 {
        0
    }
    fn random(&mut self, out: &mut [u8]);
    /// Say something on the console, once in a while (not in a loop).
    fn note(&mut self, _text: &[u8]) {}
}

// The states and modes the bytecode reads through `netState`.
pub const S_BROKEN: i32 = 0;
pub const S_IDLE: i32 = 1;
pub const S_SCAN: i32 = 2;
pub const S_CONNECTING: i32 = 3;
pub const S_CONNECTED: i32 = 4;
pub const S_MASTER: i32 = 5;

// Encryption as the bytecode names it (scan results, `netAuth`).
pub const CRYPT_NONE: u8 = 0x00;
pub const CRYPT_WEP: u8 = 0x10;
pub const CRYPT_WPA: u8 = 0x20;
pub const CRYPT_WPA2: u8 = 0x40;
pub const CRYPT_UNSUPPORTED: u8 = 0xFF;

const AUTH_TIMEOUT: u32 = 10;
/// How many times an unanswered authentication goes again when the
/// access point's beacon is heard, within the attempt's time.
const AUTH_RESENDS: u8 = 3;
const ASSOC_TIMEOUT: u32 = 10;
const EAPOL_TIMEOUT: u32 = 600;
const STA_ASSOC_TIMEOUT: u32 = 200;
const STA_MAX_IDLE: u32 = 3000;
/// The longest association comeback time waited for, in time units
/// (1.024 ms): access points ask for one second.
const MAX_COMEBACK_TU: u32 = 10_000;
const MAX_STATIONS: usize = 5;
/// How long the key of a password exchange is kept for the next
/// association: hostapd's and wpa_supplicant's default, twelve hours.
/// (The clock wraps after 49 days: a key that old may pass for new, and
/// the access point then refuses it, status 53.)
const PMKSA_LIFETIME_MS: u32 = 12 * 3600 * 1000;
const RSSI_SAMPLES: usize = 15;
/// How long the scan listens on each channel: one beacon interval
/// (102.4 ms) and the time to switch. The C driver stayed 350 ms, which
/// made every scan last 4.9 s.
pub const SCAN_DWELL_MS: u32 = 120;

pub const LLC_EAPOL: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];
const MULTICAST: [u8; 3] = [0x01, 0x00, 0x5E];

/// The rates every frame we send advertises: the supported rates
/// element, then the extended one.
const RATES: [u8; 16] = [
    1, 8, 0x02, 0x04, 0x0B, 0x16, 0x24, 0x30, 0x48, 0x6C, 50, 4, 0x0C, 0x12, 0x18, 0x60,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Managed,
    Master,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Scan,
    Auth,
    Assoc,
    Eapol,
    Run,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyState {
    Msg1,
    Msg3,
    Group,
    Run,
}

/// A suite of the RSN element: TKIP (2) or CCMP (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Tkip = 2,
    Ccmp = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Security {
    Open,
    Wep {
        key: [u8; 13],
        long: bool,
    },
    /// WPA (vendor element) or WPA2 (RSN element), with the pre-shared
    /// key; the stick encrypts.
    Psk {
        wpa2: bool,
        group: Cipher,
        pairwise: Option<Cipher>,
    },
    /// WPA3: SAE, protected management frames, CCMP in software.
    Sae {
        h2e: bool,
    },
}

/// The link as the firmware's identity card tells it (`Station::card`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkCard {
    /// Associated, its keys in place.
    pub up: bool,
    /// What the last join chose: "open", "wep", "wpa", "wpa2", "wpa3".
    pub security: &'static str,
    /// Whether the settings handed a password over (WPA3 needs it).
    pub password: bool,
    /// The key management suites the network's RSN element offered, a
    /// bit each (2 the pre-shared key, 8 SAE); None when nothing was
    /// known of the network when it was joined, or it has no RSN element.
    pub offered: Option<u16>,
    /// The key managements of the network's RSN override element, if it
    /// sent one: WPA3 kept for the stations that read that element.
    pub overridden: Option<u16>,
    /// The RSN selection this join told the access point: 0 its RSN
    /// element, 1 its RSN override element; None without overriding.
    pub selection: Option<u8>,
    /// Joins by the override elements that never got their keys.
    pub override_failed: u8,
    /// WPA3 links that came up and never held, since the start.
    pub unproven: u8,
    /// A WPA3 link has held since the start.
    pub proven: bool,
}

/// A network as the scan reports it to the bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanResult {
    pub ssid: [u8; 33],
    pub ssid_len: usize,
    pub mac: Mac,
    pub bssid: Mac,
    pub rssi: i16,
    pub channel: u8,
    pub rateset: u16,
    pub encryption: u8,
}

/// What the scan saw of a network beyond what the bytecode is told:
/// the parts of its security offer `auth` needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Offer {
    bssid: Mac,
    /// RSN: group cipher, pairwise ciphers (bit per suite), key
    /// managements (bit 2 PSK, bit 8 SAE), capabilities.
    rsn: Option<(u8, u8, u16, u16)>,
    /// WPA (vendor element): group cipher, pairwise ciphers.
    wpa: Option<(u8, u8)>,
    /// SAE by hash to element offered (RSNX element, bit 5).
    h2e: bool,
    /// SHA-256 of the RSN element and the RSN extension element (or of
    /// the WPA element, without RSN), as the network announced them:
    /// message 3 has to bring the same.
    digest: [u8; 32],
    /// The same of the WPA element alone, which message 3 brings on a
    /// WPA link.
    wpa_digest: [u8; 32],
    /// WPA's key managements (bit 2 PSK).
    wpa_akm: u16,
    /// An RSN element was there, whether this firmware could read it.
    rsn_seen: bool,
    /// RSN overriding (WPA3 specification, "WPA3 compatibility"): an
    /// access point that keeps old stations announces the pre-shared
    /// key alone in its RSN element, and WPA3 in vendor elements of the
    /// Wi-Fi Alliance (50-6F-9A) only the stations that know them
    /// read. What they say, in the `OVER_` bits; kept small, an offer
    /// is copied on the stack at every announcement of a scan.
    over: u8,
    /// The key managements of the RSN override element (type 0x29), a
    /// bit each as `rsn`'s.
    over_akm: u16,
    /// The start of the SHA-256 of the override elements, the first of
    /// each kind, in the order of their types: message 3 has to bring
    /// the same.
    over_digest: [u8; 16],
}

/// An RSN override element was there, of either kind (0x29, or 0x2A for
/// the suites this firmware has none of): the access point expects a
/// station that reads them to say which it chose.
const OVER_SEEN: u8 = 1;
/// The RSN override element offers SAE with CCMP: WPA3 as this firmware
/// does it.
const OVER_SAE: u8 = 2;
/// An RSN extension override element (type 0x2B) was there, and says
/// hash to element is understood.
const OVER_RSNX: u8 = 4;
const OVER_H2E: u8 = 8;

impl Offer {
    const NONE: Offer = Offer {
        bssid: [0; 6],
        rsn: None,
        wpa: None,
        h2e: false,
        digest: [0; 32],
        wpa_digest: [0; 32],
        wpa_akm: 0,
        rsn_seen: false,
        over: 0,
        over_akm: 0,
        over_digest: [0; 16],
    };

    /// The offer in a list of elements: a beacon's, a probe response's,
    /// or message 3's key data.
    fn from_elements(bssid: Mac, ies: &[u8]) -> Offer {
        let mut o = Offer {
            bssid,
            ..Offer::default()
        };
        let (mut rsne, mut rsnxe, mut wpa) = (None, None, None);
        let mut overriding = false;
        for (id, e) in elements(ies) {
            match id {
                48 if rsne.is_none() => {
                    o.rsn = suites(e, [0x00, 0x0F, 0xAC]);
                    rsne = Some(e);
                }
                221 if wpa.is_none() && e.len() >= 6 && e[..4] == [0x00, 0x50, 0xF2, 0x01] => {
                    o.wpa = suites(&e[4..], [0x00, 0x50, 0xF2]).map(|(g, p, _, _)| (g, p));
                    wpa = Some(e);
                }
                221 if override_kind(e).is_some() => overriding = true,
                244 if rsnxe.is_none() && !e.is_empty() => {
                    o.h2e = e[0] & 0x20 != 0;
                    rsnxe = Some(e);
                }
                _ => {}
            }
        }
        let mut h = sha256::Sha256::new();
        let mut add = |id: u8, e: &[u8]| {
            h.update(&[id, e.len() as u8]);
            h.update(e);
        };
        match (rsne, wpa) {
            (Some(r), _) => {
                add(48, r);
                if let Some(x) = rsnxe {
                    add(244, x);
                }
            }
            (None, Some(w)) => add(221, w),
            // Nothing to hash (an open network's beacon: a third of a
            // millisecond each, many times over in a crowded band).
            (None, None) => return o,
        }
        o.digest = h.finish();
        o.rsn_seen = rsne.is_some();
        if rsne.is_some() && overriding {
            let mut h = sha256::Sha256::new();
            for kind in RSN_OVERRIDE..=RSNX_OVERRIDE {
                let first =
                    elements(ies).find(|(id, e)| *id == 221 && override_kind(e) == Some(kind));
                let Some((_, e)) = first else { continue };
                h.update(&[e.len() as u8]);
                h.update(e);
                match (kind, suites(&e[4..], [0x00, 0x0F, 0xAC])) {
                    (RSN_OVERRIDE, Some((group, pairwise, akm, _))) => {
                        o.over |= OVER_SEEN;
                        o.over_akm = akm;
                        if group == 4 && pairwise & 1 << 4 != 0 && akm & 1 << 8 != 0 {
                            o.over |= OVER_SAE;
                        }
                    }
                    (RSNX_OVERRIDE, _) => {
                        o.over |= OVER_RSNX | if e[4] & 0x20 != 0 { OVER_H2E } else { 0 };
                    }
                    _ => o.over |= OVER_SEEN,
                }
            }
            o.over_digest.copy_from_slice(&h.finish()[..16]);
        }
        if let Some(w) = wpa {
            let mut h = sha256::Sha256::new();
            h.update(&[221, w.len() as u8]);
            h.update(w);
            o.wpa_digest = h.finish();
            o.wpa_akm = suites(&w[4..], [0x00, 0x50, 0xF2]).map_or(0, |(_, _, akm, _)| akm);
        }
        o
    }

    /// The code the bytecode is told for this offer, as the C driver
    /// worked it out (`ieee80211_input`), or None without RSN nor WPA
    /// element: an RSN element offering CCMP or TKIP with PSK (or SAE)
    /// is WPA2 with its ciphers; else a WPA element offering them with
    /// PSK is WPA; else the network is one the rabbit cannot join.
    fn scan_code(&self) -> Option<u8> {
        if let Some((group, pairwise, akm, _)) = self.rsn {
            // PSK or SAE: both are "WPA2" to the bytecode, which hands
            // over the derived key and lets the firmware choose.
            let g = match group {
                2 => 0x04,
                4 => 0x08,
                _ => 0,
            };
            let p = (if pairwise & 1 << 2 != 0 { 1 } else { 0 })
                | (if pairwise & 1 << 4 != 0 { 2 } else { 0 });
            if g != 0 && p != 0 && akm & (1 << 2 | 1 << 8) != 0 {
                return Some(CRYPT_WPA2 | g | p);
            }
        }
        if let Some((group, pairwise)) = self.wpa {
            // The C driver checked the group cipher's OUI alone: a WEP
            // group key, which neither firmware's handshake installs,
            // passed for WPA.
            if matches!(group, 2 | 4)
                && pairwise & (1 << 2 | 1 << 4) != 0
                && self.wpa_akm & 1 << 2 != 0
            {
                return Some(CRYPT_WPA);
            }
            return Some(CRYPT_UNSUPPORTED);
        }
        self.rsn_seen.then_some(CRYPT_UNSUPPORTED)
    }
}

const OFFERS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Peer {
    state: State,
    timer: u32,
    mac: Mac,
}

/// What `input` hands up: a frame body (from its LLC header on) for
/// the bytecode, at `frame[start..start + len]`, from `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    pub start: usize,
    pub len: usize,
    pub source: Mac,
    pub destination: Mac,
}

/// The keys of a link the firmware protects itself (WPA3).
#[derive(Clone)]
struct SoftKeys {
    tk: [u8; 16],
    igtk: Option<(u16, [u8; 16])>,
    mgmt_rx_pn: u64,
    igtk_ipn: u64,
}

/// The SA Query procedure (802.11-2020 11.13): the transaction
/// identifiers sent (`sent` of them; none, no procedure), when it began,
/// when the next request is due, when the last one began.
#[derive(Clone, Copy)]
struct SaQuery {
    ids: [[u8; 2]; 5],
    sent: u8,
    start: u32,
    next: u32,
    last: Option<u32>,
}

/// wpa_supplicant's timings: a request every 201 time units, an answer
/// within 1000 (in milliseconds here), and no new procedure within ten
/// seconds of the last.
const SA_QUERY_RETRY_MS: u32 = 206;
const SA_QUERY_MAX_MS: u32 = 1024;
const SA_QUERY_QUIET_MS: u32 = 10_000;
/// How long a WPA3 link must have been up, with nothing from the
/// access point opened under its pairwise key, to count as one that
/// never held (see `Station::sae_proven`): the boot bytecode asks for
/// an address every three seconds, and joins again after twenty.
const SAE_PROOF_MS: u32 = 10_000;

/// Ticks (200 ms) of a running link without a frame from the access
/// point, about ten of its beacons, before it is asked whether it is
/// still there; then a probe request every other tick, [`LOSS_PROBES`]
/// of them, and the link is given up if none is answered. mac80211's
/// beacon loss (seven beacons, then probes before the disconnection,
/// net/mac80211/mlme.c), counted in the main loop's ticks: a scan, or
/// anything that keeps the loop from turning, is not taken for silence.
/// (The C gave a running link up after two minutes without a beacon.)
const LOSS_TICKS: u8 = 5;
const LOSS_PROBES: u8 = 3;

/// A password exchange under way.
#[derive(Clone)]
struct SaeRun {
    session: sae::Session,
    /// The commit, to send again (with the anti-clogging token, if the
    /// access point asked for one).
    commit: [u8; 6 + sae::COMMIT_LEN],
    token: [u8; 64],
    token_len: u8,
    /// Our confirm went, with this send-confirm counter.
    confirmed: bool,
    send_confirm: u16,
    /// Frames sent again so far (802.11's Sync), and ticks since the
    /// last went without an answer.
    sync: u8,
    quiet: u8,
}

/// The password exchange's arithmetic, more than a second of it on the
/// rabbit: done a bounded step per `poll`, so that the main loop keeps
/// the sound (and the watchdog) fed between steps. The multiplications
/// run in the station's `sae_mul`.
#[derive(Clone)]
enum SaeStage {
    /// The password element by hunting and pecking.
    Hunt(sae::Hunt),
    /// The network's point for hash-to-element, to keep under its key.
    Point(sae::PointHunt, [u8; 32]),
    /// The password element from that point.
    Element,
    /// Our commit.
    Commit(sae::Starting),
    /// The shared secret, from the access point's commit.
    Shared(sae::Shared),
}

/// What a step of the exchange's arithmetic came to: built and taken
/// apart at once, so its size does not matter (and nothing is boxed
/// here).
#[allow(clippy::large_enum_variant)]
enum SaeOutcome {
    Busy,
    Failed,
    Point([u8; 32], Point),
    Element(Point),
    Commit(sae::Session),
    Shared(Point),
}

/// How many times a commit or confirm is sent again (hostapd's
/// dot11RSNASAESync).
const SAE_SYNC: u8 = 5;

/// In a scan result's rate set, above the twelve rates: the network
/// offers WPA3 as this firmware joins it. The scan's code says "WPA2"
/// for it, as it must (the machine joins by that code, as the C
/// firmware's does, and the bytecode knows no other): the setup page
/// reads this bit to say "WPA3" in its list. `auth` takes it off.
pub const RATES_WPA3: u16 = 0x8000;

/// The Wi-Fi Alliance's vendor elements of RSN overriding, by their
/// type after its OUI: the RSN override element, the second one (for
/// the suites of Wi-Fi 7), the RSN extension override element, and the
/// RSN selection element a station answers with.
const WFA: [u8; 3] = [0x50, 0x6F, 0x9A];

/// The kind of an override element, if this vendor element is one.
fn override_kind(e: &[u8]) -> Option<u8> {
    (e.len() > 4 && e[..3] == WFA && (RSN_OVERRIDE..=RSNX_OVERRIDE).contains(&e[3])).then(|| e[3])
}

const RSN_OVERRIDE: u8 = 0x29;
const RSNX_OVERRIDE: u8 = 0x2B;
const RSN_SELECTION: u8 = 0x2C;

/// The end of a nonce that tells the access point this station reads
/// the override elements (wpa_supplicant's `rsn_set_snonce_cookie`):
/// message 3 then brings them, to be checked against the beacon's.
const SNONCE_COOKIE: [u8; 6] = [0x50, 0x6F, 0x9A, 0x00, 0x00, 0x29];

/// Joins by the override elements in a row that never came up, before
/// the network is joined by its RSN element alone until the next
/// start (see `Station::override_failed`).
const OVERRIDE_TRIES: u8 = 3;

/// WPA3 links in a row that never held (see `Station::sae_proven`)
/// before a network that offers WPA2 as well is joined with it.
const SAE_TRIES: u8 = 3;

#[derive(Clone)]
pub struct Station {
    pub mode: Mode,
    pub state: State,
    timeout: u32,
    ap: Mac,
    bssid: Mac,
    ssid: [u8; 33],
    ssid_len: usize,
    channel: u8,
    rateset: u16,
    txrate: u16,
    lowest_txrate: u16,
    rssi: [i16; RSSI_SAMPLES],
    rssi_index: usize,
    pub rssi_average: i16,
    shared_auth: bool,
    security: Security,
    pmk: [u8; 32],
    password: [u8; 64],
    password_len: usize,
    keys: KeyState,
    replay_active: bool,
    replay: [u8; 8],
    anonce: [u8; 32],
    ptk: [u8; 64],
    /// Packet number (or TKIP sequence counter) of the next frame.
    tx_pn: u64,
    /// The last packet number received under the pairwise key, and
    /// under each group key (by key identifier): a frame that does not
    /// exceed it is a replay.
    rx_pn: u64,
    group_rsc: [u64; 4],
    /// After a pairwise rekey, the frames the stick had opened under the
    /// old key and still queued then (counted down as they are taken),
    /// and the old key's last packet number, which they are checked
    /// against: the new key's numbers start again from 1.
    old_frames: u32,
    old_rx_pn: u64,
    /// The group keys installed, by identifier (bit `i` of `gtk_set`
    /// says key `i` is): the same key handed over again is not
    /// installed again, which would wind its counter back.
    gtks: [[u8; 32]; 4],
    gtk_set: u8,
    soft: Option<SoftKeys>,
    sae: Option<SaeRun>,
    /// The exchange's arithmetic under way, a step per `poll`.
    sae_job: Option<SaeStage>,
    /// Whether the exchange under way hashes to the curve.
    sae_h2e: bool,
    /// Where its scalar multiplications run (1.6 KB, kept in place).
    sae_mul: crate::p256::Mul,
    /// The hash-to-element password point of the last network, kept:
    /// computing it takes an eighth of a second.
    pt: Option<([u8; 32], Point)>,
    retry_assoc_at: Option<u32>,
    /// A new pairwise key, between messages 1 and 3 of a handshake on a
    /// running link: the current key stays in use until message 4.
    next_ptk: Option<[u8; 64]>,
    /// The key of the last password exchange, for the network it was
    /// made with (BSSID, PMK, PMKID, when it was made): joining it again
    /// within its lifetime needs no SAE.
    pmksa: Option<(Mac, [u8; 32], [u8; 16], u32)>,
    /// The current attempt uses that cached key.
    cached: bool,
    peers: [Peer; MAX_STATIONS],
    offers: [Offer; OFFERS],
    next_offer: usize,
    /// The offer of the network being joined, as known when joining
    /// (`bss_known`: the scan saw it); and the one an authenticated
    /// message 3 showed, which beats the scan's for that network
    /// (`learned_used`: the attempt under way went by it, and has seen
    /// no checked message 3 yet).
    bss: Offer,
    bss_known: bool,
    learned: Option<Offer>,
    learned_used: bool,
    /// The replay counter of the message 1 being answered: not the
    /// last one checked (`replay`), message 1 carries no integrity code.
    msg1_replay: [u8; 8],
    /// Our nonce, kept for every message 1 of a handshake.
    snonce: [u8; 32],
    renew_snonce: bool,
    /// The access point has shown it holds the pairwise key (a frame
    /// from it opened with it): from then on nothing comes in clear,
    /// handshake messages included.
    ap_keyed: bool,
    /// The stick was seen to give no packet numbers (see `input_data`).
    pn_unreported: bool,
    /// The cached key led to a checked message 3.
    pmksa_proven: bool,
    /// A WPA3 link has worked since the start: a data frame from the
    /// access point to this station was opened under the pairwise key
    /// (an address handed out, an answer to anything it sent), so the
    /// frames this firmware protects itself pass through the stick.
    /// Until one has, a WPA3 link that came up (`sae_up`: when) and is
    /// joined anew [`SAE_PROOF_MS`] later or more, having opened none,
    /// is counted (`sae_unproven`), and after [`SAE_TRIES`] of them a
    /// network that offers WPA2 too is joined with it, the stick
    /// encrypting as it does under the C firmware: a stick that will
    /// not carry what it has no key for leaves a rabbit on WPA2, not
    /// one off its network. Only a link that came up counts: before
    /// its keys, an attempt is ended by anyone's frame in clear, and
    /// three of those must not be a way down to WPA2. Once a link has
    /// worked, nothing falls back.
    sae_proven: bool,
    sae_unproven: u8,
    /// RSN overriding in this join: the variant the RSN selection
    /// element names (0 the RSN element, 1 the RSN override element),
    /// None on a network without override elements or once they are
    /// given up. With it the nonce ends on the cookie and message 3's
    /// override elements are checked.
    overriding: Option<u8>,
    /// Joins by the override elements that never got their keys, in a
    /// row. No real access point had been joined that way when this
    /// was written, and a rabbit has no screen to say so: after
    /// `OVERRIDE_TRIES` of them the network is joined as a station that
    /// knows nothing of them would, by its RSN element, until the next
    /// start. Unlike `sae_unproven` this counts attempts ended before
    /// their keys, which anyone's frame can do: the price is that three
    /// forged refusals at a start bring a rabbit down to what the
    /// network offers every old station anyway.
    override_failed: u8,
    override_held: bool,
    sae_up: Option<u32>,
    sa_query: SaQuery,
    /// Ticks of the running link since the access point was last heard
    /// (see [`LOSS_TICKS`]).
    quiet: u8,
    /// The attempt's time left when its authentication last went, and
    /// how many times a beacon sent it again (see [`AUTH_RESENDS`]).
    auth_sent_at: u32,
    auth_resends: u8,
    tx: [u8; 2400],
}

impl Default for Station {
    fn default() -> Self {
        Self::new()
    }
}

/// The little-endian 16-bit word at `at`.
pub fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

/// The big-endian (network order) 16-bit word at `at`.
pub fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Whether two addresses are the same: a call, not six comparisons
/// at each of the many places that ask.
#[inline(never)]
fn same(a: &Mac, b: &Mac) -> bool {
    a == b
}

/// Put `bytes` in a frame being built, at `at`; returns where they end.
#[inline(never)]
fn put(frame: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    frame[at..at + bytes.len()].copy_from_slice(bytes);
    at + bytes.len()
}

/// Put an element (identifier, length, body); returns where it ends.
#[inline(never)]
fn put_element(frame: &mut [u8], at: usize, id: u8, body: &[u8]) -> usize {
    let at = put(frame, at, &[id, body.len() as u8]);
    put(frame, at, body)
}

fn mac_at(b: &[u8], at: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&b[at..at + 6]);
    m
}

/// The rates of the C driver's mask, bit by bit: in 500 kb/s units,
/// and the stick's number for each.
const MASK_UNITS: [u8; 12] = [2, 4, 11, 12, 18, 22, 24, 36, 48, 72, 96, 108];
const MASK_STICK: [u8; 12] = [0, 1, 2, 4, 5, 3, 6, 7, 8, 9, 10, 11];

/// Rate in 500 kb/s units to the rate mask of the C driver.
fn rate_to_mask(rate: u8) -> u16 {
    MASK_UNITS
        .iter()
        .position(|u| *u == rate)
        .map_or(0, |i| 1 << i)
}

/// One rate of the mask to its 500 kb/s units and the stick's number
/// (anything else: 1 Mb/s).
fn mask_rate(mask: u16) -> (u8, u8) {
    match (0..12).find(|i| mask == 1 << i) {
        Some(i) => (MASK_UNITS[i], MASK_STICK[i]),
        None => (2, 0),
    }
}

/// The stick's mask (by its rate numbers) for a rate mask.
fn stick_rates(mask: u16) -> u16 {
    (0..12)
        .filter(|b| mask & (1 << b) != 0)
        .fold(0, |m, b| m | 1 << mask_rate(1 << b).1)
}

/// Air time of a frame, in microseconds, as the C driver counts it.
fn txtime(len: usize, rate: u8) -> u16 {
    let bits = 11 + len as u32 * 4;
    let rate = rate as u32;
    (26 + 4 * (bits / rate) + if !bits.is_multiple_of(rate) { 4 } else { 0 }) as u16
}

/// The pairwise keys of a handshake (IEEE 802.11-2020 12.7.1.3) from
/// the PMK, both addresses and both nonces, each pair in either order:
/// PRF-512, or the SHA-256 KDF (48 bytes) after SAE. The access point
/// the fuzzer plays derives them with this too.
pub fn pairwise_keys(
    pmk: &[u8; 32],
    a: &Mac,
    b: &Mac,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    sae: bool,
) -> [u8; 64] {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let (n_lo, n_hi) = if snonce < anonce {
        (snonce, anonce)
    } else {
        (anonce, snonce)
    };
    let mut seed = [0u8; 76];
    seed[..6].copy_from_slice(lo);
    seed[6..12].copy_from_slice(hi);
    seed[12..44].copy_from_slice(n_lo);
    seed[44..].copy_from_slice(n_hi);
    let mut ptk = [0u8; 64];
    if sae {
        sha256::kdf(pmk, b"Pairwise key expansion", &seed, &mut ptk[..48]);
    } else {
        prf(pmk, b"Pairwise key expansion", &seed, &mut ptk);
    }
    ptk
}

/// Walk the elements of a frame body.
fn elements(mut ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    core::iter::from_fn(move || {
        let [id, len, rest @ ..] = ies else {
            return None;
        };
        let body = rest.get(..*len as usize)?;
        ies = &rest[*len as usize..];
        Some((*id, body))
    })
}

/// Suites of an RSN or WPA element: (group, pairwise bits, AKM bits,
/// capabilities). `oui` is 00-0F-AC (RSN) or 00-50-F2 (WPA).
fn suites(body: &[u8], oui: [u8; 3]) -> Option<(u8, u8, u16, u16)> {
    if body.len() < 2 + 4 {
        return None;
    }
    let mut at = 2;
    let suite = |b: &[u8], at: usize| -> Option<u8> {
        let s = b.get(at..at + 4)?;
        (s[..3] == oui).then_some(s[3])
    };
    let group = suite(body, at)?;
    at += 4;
    let list = |at: &mut usize| -> Option<u16> {
        let n = le16(body.get(*at..*at + 2)?, 0) as usize;
        *at += 2;
        let mut bits = 0u16;
        for _ in 0..n {
            // Suites past 15 are none of ours, and must not alias one
            // that is (SAE-EXT-KEY, 24, is not SAE, 8).
            if let Some(s) = suite(body, *at).filter(|s| *s < 16) {
                bits |= 1 << s;
            }
            *at += 4;
            if *at > body.len() {
                return None;
            }
        }
        Some(bits)
    };
    let pairwise = list(&mut at)? as u8;
    let akm = list(&mut at)?;
    let caps = body.get(at..at + 2).map_or(0, |c| le16(c, 0));
    Some((group, pairwise, akm, caps))
}

impl Station {
    pub const fn new() -> Self {
        Station {
            mode: Mode::Managed,
            state: State::Idle,
            timeout: 0,
            ap: [0; 6],
            bssid: [0; 6],
            ssid: [0; 33],
            ssid_len: 0,
            channel: 1,
            rateset: 1,
            txrate: 1,
            lowest_txrate: 1,
            rssi: [0; RSSI_SAMPLES],
            rssi_index: 0,
            rssi_average: 0,
            shared_auth: false,
            security: Security::Open,
            pmk: [0; 32],
            password: [0; 64],
            password_len: 0,
            keys: KeyState::Msg1,
            replay_active: false,
            replay: [0; 8],
            anonce: [0; 32],
            ptk: [0; 64],
            tx_pn: 1,
            rx_pn: 0,
            group_rsc: [0; 4],
            old_frames: 0,
            old_rx_pn: 0,
            gtks: [[0; 32]; 4],
            gtk_set: 0,
            soft: None,
            sae: None,
            sae_job: None,
            sae_h2e: false,
            sae_mul: crate::p256::Mul::IDLE,
            pt: None,
            retry_assoc_at: None,
            next_ptk: None,
            pmksa: None,
            cached: false,
            peers: [Peer {
                state: State::Idle,
                timer: 0,
                mac: [0; 6],
            }; MAX_STATIONS],
            offers: [Offer::NONE; OFFERS],
            bss: Offer::NONE,
            bss_known: false,
            learned: None,
            learned_used: false,
            msg1_replay: [0; 8],
            snonce: [0; 32],
            renew_snonce: true,
            ap_keyed: false,
            pn_unreported: false,
            pmksa_proven: false,
            sae_proven: false,
            sae_unproven: 0,
            overriding: None,
            override_failed: 0,
            override_held: false,
            sae_up: None,
            sa_query: SaQuery {
                ids: [[0; 2]; 5],
                sent: 0,
                start: 0,
                next: 0,
                last: None,
            },
            next_offer: 0,
            quiet: 0,
            auth_sent_at: 0,
            auth_resends: 0,
            tx: [0; 2400],
        }
    }

    /// What `netState` returns.
    pub fn net_state(&self) -> i32 {
        if self.mode == Mode::Master {
            return S_MASTER;
        }
        match self.state {
            State::Idle => S_IDLE,
            State::Scan => S_SCAN,
            State::Auth | State::Assoc | State::Eapol => S_CONNECTING,
            State::Run => S_CONNECTED,
        }
    }

    /// Whether the link runs WPA3 (the firmware encrypts).
    pub fn is_wpa3(&self) -> bool {
        matches!(self.security, Security::Sae { .. })
    }

    /// What the link runs on, for the firmware's identity card
    /// (`fw/src/host.rs`): a rabbit has no console anyone reads.
    pub fn card(&self) -> LinkCard {
        // What was known of the network when it was joined.
        let bss = self.bss_known.then_some(self.bss);
        LinkCard {
            up: self.state == State::Run,
            security: match self.security {
                Security::Open => "open",
                Security::Wep { .. } => "wep",
                Security::Psk { wpa2: false, .. } => "wpa",
                Security::Psk { wpa2: true, .. } => "wpa2",
                Security::Sae { .. } => "wpa3",
            },
            password: self.password_len > 0,
            offered: bss.and_then(|b| b.rsn).map(|(_, _, akm, _)| akm),
            overridden: bss.filter(|b| b.over & OVER_SEEN != 0).map(|b| b.over_akm),
            selection: self.overriding,
            override_failed: self.override_failed,
            unproven: self.sae_unproven,
            proven: self.sae_proven,
        }
    }

    /// Whether WPA3 has failed often enough, with no link of it ever
    /// working, for WPA2 to be used where a network offers both.
    fn sae_given_up(&self) -> bool {
        self.sae_unproven >= SAE_TRIES
    }

    /// Whether the link runs WPA (its vendor element, TKIP's MD5 and
    /// RC4, the group key in a handshake of its own).
    fn is_wpa1(&self) -> bool {
        matches!(self.security, Security::Psk { wpa2: false, .. })
    }

    // ---- frames out ------------------------------------------------

    /// Start a management frame in the transmit buffer; returns the
    /// header length.
    fn header(&mut self, own: &Mac, fc0: u8, fc1: u8, a1: &Mac, a3: &Mac) -> usize {
        let h = &mut self.tx[..24];
        h[0] = fc0;
        h[1] = fc1;
        h[2] = 0;
        h[3] = 0;
        h[4..10].copy_from_slice(a1);
        h[10..16].copy_from_slice(own);
        h[16..22].copy_from_slice(a3);
        h[22] = 0;
        h[23] = 0;
        24
    }

    /// The same, from the station to the access point.
    fn header_to_ap(&mut self, link: &impl Link, fc0: u8, fc1: u8) -> usize {
        let (own, ap, bssid) = (link.mac(), self.ap, self.bssid);
        self.header(&own, fc0, fc1, &ap, &bssid)
    }

    /// Fill in the duration and send `tx[..len]` as a management frame
    /// at the lowest rate, protected in software if `protect`.
    fn send_management(&mut self, link: &mut impl Link, len: usize, protect: bool) -> bool {
        let mut len = len;
        if protect {
            let Some(soft) = &self.soft else { return false };
            let tk = soft.tk;
            len = ccmp::protect(&tk, 0, self.tx_pn, &mut self.tx, len);
            self.tx_pn += 1;
        }
        self.transmit_management(link, len, HwCipher::None, 0)
    }

    /// The same, `tx[..len]` as it is, the stick encrypting it with key
    /// 0 (`cipher`, `iv`) if asked.
    fn transmit_management(
        &mut self,
        link: &mut impl Link,
        len: usize,
        cipher: HwCipher,
        iv: u32,
    ) -> bool {
        let (units, rate) = mask_rate(self.lowest_txrate);
        let d = txtime(len, units) + 10;
        self.tx[2..4].copy_from_slice(&d.to_le_bytes());
        let tx = Tx {
            rate,
            ack: true,
            cipher,
            key: 0,
            iv,
            eiv: 0,
            timestamp: false,
        };
        link.transmit(&self.tx[..len], &tx)
    }

    fn send_auth(&mut self, link: &mut impl Link, to: &Mac, algorithm: u16, seq: u16, status: u16) {
        let own = link.mac();
        let bssid = self.bssid;
        let at = self.header(&own, 0xB0, 0, to, &bssid);
        let [a0, a1] = algorithm.to_le_bytes();
        let [q0, q1] = seq.to_le_bytes();
        let [s0, s1] = status.to_le_bytes();
        let at = put(&mut self.tx, at, &[a0, a1, q0, q1, s0, s1]);
        self.send_management(link, at, false);
    }

    /// The RSN (or WPA) element we offer, the same in the association
    /// request and in message 2: the access point compares them. After
    /// a hash-to-element exchange the RSN extension element follows,
    /// which says so (802.11-2020 12.4.2): without it, the access point
    /// cannot tell a downgrade to hunting and pecking.
    fn own_element(&self, out: &mut [u8; 56]) -> usize {
        let n = self.own_security(out);
        // On a network with override elements, which of its elements
        // this join goes by (RSN selection element).
        match self.overriding {
            Some(variant) if n > 0 && !self.is_wpa1() => {
                out[n..n + 2].copy_from_slice(&[0xDD, 5]);
                out[n + 2..n + 5].copy_from_slice(&WFA);
                out[n + 5..n + 7].copy_from_slice(&[RSN_SELECTION, variant]);
                n + 7
            }
            _ => n,
        }
    }

    /// The WPA or RSN element, and the RSN extension element after it.
    fn own_security(&self, out: &mut [u8; 56]) -> usize {
        const WPA: [u8; 24] = [
            0xDD, 22, 0x00, 0x50, 0xF2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xF2, 0, 1, 0, 0x00, 0x50,
            0xF2, 0, 1, 0, 0x00, 0x50, 0xF2, 2,
        ];
        const RSN: [u8; 22] = [
            48, 20, 1, 0, 0x00, 0x0F, 0xAC, 0, 1, 0, 0x00, 0x0F, 0xAC, 0, 1, 0, 0x00, 0x0F, 0xAC,
            2, 0, 0,
        ];
        // Management frames protected, and required.
        const SAE: [u8; 22] = [
            48, 20, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC,
            8, 0xC0, 0x00,
        ];
        match self.security {
            Security::Psk {
                wpa2: false,
                group,
                pairwise,
            } => {
                out[..24].copy_from_slice(&WPA);
                out[11] = group as u8;
                out[17] = pairwise.unwrap_or(Cipher::Tkip) as u8;
                24
            }
            Security::Psk {
                group, pairwise, ..
            } => {
                out[..22].copy_from_slice(&RSN);
                out[7] = group as u8;
                out[13] = pairwise.unwrap_or(Cipher::Ccmp) as u8;
                22
            }
            Security::Sae { h2e } => {
                out[..22].copy_from_slice(&SAE);
                let n = match self.pmksa.filter(|_| self.cached) {
                    // The cached exchange, named by its PMKID.
                    Some((_, _, pmkid, _)) => {
                        out[1] = 38;
                        out[22..24].copy_from_slice(&[1, 0]);
                        out[24..40].copy_from_slice(&pmkid);
                        40
                    }
                    None => 22,
                };
                if !h2e {
                    return n;
                }
                out[n..n + 3].copy_from_slice(&[244, 1, 0x20]);
                n + 3
            }
            _ => 0,
        }
    }

    fn associate(&mut self, link: &mut impl Link) {
        let at = self.header_to_ap(link, 0x00, 0);
        // Capabilities (ESS), listen interval 100.
        let at = put(&mut self.tx, at, &[0x01, 0x00, 0x64, 0x00]);
        let at = put_element(&mut self.tx, at, 0, &self.ssid[..self.ssid_len]);
        let at = put(&mut self.tx, at, &RATES);
        let mut e = [0u8; 56];
        let n = self.own_element(&mut e);
        let at = put(&mut self.tx, at, &e[..n]);
        if !self.send_management(link, at, false) {
            self.state = State::Idle;
            return;
        }
        self.state = State::Assoc;
        self.timeout = ASSOC_TIMEOUT;
    }

    // ---- what the bytecode calls -------------------------------------

    /// `netSetmode`: 0 joins networks, 1 is an access point named `ssid`
    /// on `channel`.
    #[inline(never)]
    pub fn set_mode(&mut self, link: &mut impl Link, master: bool, ssid: &[u8], channel: u8) {
        if !master {
            self.state = State::Idle;
            self.mode = Mode::Managed;
            link.set_beacon(None);
            return;
        }
        self.state = State::Run;
        self.mode = Mode::Master;
        self.set_ssid(ssid);
        self.bssid = link.mac();
        self.channel = channel;
        for p in self.peers.iter_mut() {
            p.state = State::Idle;
        }
        self.security = Security::Open;
        self.soft = None;
        // Nothing of a network joined before stays: its keys would open
        // or refuse what the visitors of this one send in clear.
        let none = [0u8; 8];
        for slot in 0..4 {
            link.set_key(slot, HwCipher::None, &[], &none, &none);
        }
        self.gtk_set = 0;
        self.ap_keyed = false;
        self.rateset = 1;
        self.txrate = 1;
        self.lowest_txrate = 1;
        link.set_bssid(&self.bssid.clone());
        // The access point only does 1 Mb/s; so do its acknowledgements.
        link.set_answer_rates(1);
        link.set_channel(channel);
        let n = self.beacon_like(link, 0x80, &BROADCAST);
        link.set_beacon(Some(&self.tx[..n]));
    }

    fn set_ssid(&mut self, ssid: &[u8]) {
        let n = ssid
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(ssid.len())
            .min(32);
        self.ssid = [0; 33];
        self.ssid[..n].copy_from_slice(&ssid[..n]);
        self.ssid_len = n;
    }

    /// A beacon (0x80) or probe response (0x50) of our access point.
    fn beacon_like(&mut self, link: &mut impl Link, fc0: u8, to: &Mac) -> usize {
        let own = link.mac();
        let bssid = self.bssid;
        let at = self.header(&own, fc0, 0, to, &bssid);
        let at = put(
            &mut self.tx,
            at,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0, 0x01, 0],
        );
        let at = put_element(&mut self.tx, at, 0, &self.ssid[..self.ssid_len]);
        put(&mut self.tx, at, &[1, 1, 0x82, 3, 1, self.channel])
    }

    /// `netScan`: go through the fourteen channels, asking (for `ssid`,
    /// or anyone) and listening a while on each; `found` gets every
    /// beacon and probe response heard, as the C driver gave them.
    ///
    /// A link held before the scan is held after it: the station goes
    /// back to its network's channel and address, keys and state as they
    /// were. (The C driver left the state idle whatever it was, and
    /// joined again only when the bytecode said so, with a second
    /// handshake; the access point never heard it leave. With protected
    /// management frames the access point keeps such a station's
    /// association, and turns a fresh one away for a while: 802.11-2020
    /// 11.13.)
    #[inline(never)]
    pub fn scan(
        &mut self,
        link: &mut impl Link,
        ssid: Option<&[u8]>,
        buffer: &mut [u8],
        found: &mut dyn FnMut(&ScanResult),
    ) {
        if self.mode != Mode::Managed {
            return;
        }
        let held = self.state;
        self.state = State::Scan;
        link.set_bssid(&[0; 6]);
        let own = link.mac();
        let began = link.millis();
        for channel in 1..=14 {
            link.set_channel(channel);
            let at = self.header(&own, 0x40, 0, &BROADCAST, &BROADCAST);
            // The network's name, or the wildcard: an empty one. (The C
            // driver left the element out, which the standard forbids.)
            let name = ssid.map_or(&[][..], |s| {
                &s[..s.iter().position(|b| *b == 0).unwrap_or(s.len()).min(32)]
            });
            let at = put_element(&mut self.tx, at, 0, name);
            let at = put(&mut self.tx, at, &RATES);
            let tx = Tx {
                rate: 0,
                ack: true,
                cipher: HwCipher::None,
                key: 0,
                iv: 0,
                eiv: 0,
                timestamp: false,
            };
            // Channel 14 is Japan's alone, and only for listening
            // elsewhere: no probe there.
            if channel != 14 {
                link.transmit(&self.tx[..at], &tx);
            }
            let start = link.millis();
            while link.millis().wrapping_sub(start) < SCAN_DWELL_MS {
                link.pause();
                let Some(rx) = link.receive(buffer) else {
                    continue;
                };
                self.old_frames = self.old_frames.saturating_sub(1);
                let f = &buffer[..rx.len];
                if f.len() >= 24
                    && (f[0] == 0x80 || f[0] == 0x50)
                    && f[1] & 3 == 0
                    && let Some(result) = self.heard(f, rx.rssi as i16)
                {
                    found(&result);
                }
            }
        }
        self.state = held;
        // An SA Query under way: its answer, if any, was thrown away
        // with what was not an announcement, and the time off the
        // channel is not the access point's silence: the procedure's
        // clock stood still for the scan, and a request goes at once.
        let now = link.millis();
        self.sa_query.start = self.sa_query.start.wrapping_add(now.wrapping_sub(began));
        self.sa_query.next = now;
        if held != State::Idle {
            let bssid = self.bssid;
            link.set_bssid(&bssid);
            link.set_channel(self.channel);
        }
    }

    /// The network the station is on or joining, if any: whose
    /// announcements matter.
    pub fn followed(&self) -> Option<&Mac> {
        (self.mode == Mode::Managed && self.state != State::Idle).then_some(&self.bssid)
    }

    /// A beacon or probe response heard during a scan: what to tell the
    /// bytecode, and what to remember of the network's offer.
    #[inline(never)]
    fn heard(&mut self, f: &[u8], rssi: i16) -> Option<ScanResult> {
        let body = &f[24..];
        if body.len() < 12 {
            return None;
        }
        let capabilities = le16(body, 10);
        let mut r = ScanResult {
            ssid: [0; 33],
            ssid_len: 0,
            mac: mac_at(f, 10),
            bssid: mac_at(f, 16),
            rssi,
            channel: 0,
            rateset: 0,
            encryption: if capabilities & 0x10 != 0 {
                CRYPT_WEP
            } else {
                CRYPT_NONE
            },
        };
        let offer = Offer::from_elements(r.bssid, &body[12..]);
        for (id, e) in elements(&body[12..]) {
            match id {
                0 if e.len() <= 32 => {
                    r.ssid[..e.len()].copy_from_slice(e);
                    r.ssid_len = e.len();
                }
                3 if !e.is_empty() => r.channel = e[0],
                1 | 50 => {
                    for rate in e {
                        r.rateset |= rate_to_mask(rate & 0x7F);
                    }
                }
                _ => {}
            }
        }
        if r.rateset == 0 {
            r.rateset = 1;
        }
        if let Some(code) = offer.scan_code() {
            r.encryption = code;
            // WPA3 on offer, by the RSN element or its override: said
            // beside the code, which stays the C firmware's "WPA2".
            let by_rsn = offer.rsn.is_some_and(|(_, _, akm, _)| akm & 1 << 8 != 0);
            if code & 0xF0 == CRYPT_WPA2 && (by_rsn || offer.over & OVER_SAE != 0) {
                r.rateset |= RATES_WPA3;
            }
        }
        if offer.rsn.is_some() || offer.wpa.is_some() {
            let slot = self
                .offers
                .iter()
                .position(|o| same(&o.bssid, &offer.bssid))
                .unwrap_or_else(|| {
                    self.next_offer = (self.next_offer + 1) % OFFERS;
                    self.next_offer
                });
            self.offers[slot] = offer;
        }
        Some(r)
    }

    /// `netAuth`: join the network a scan found. `encryption` is the
    /// scan's byte, `key` the WEP key or the pre-shared key the
    /// bytecode derived; `password`, when the settings have one, lets
    /// the firmware use WPA3 where the network offers it.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn auth(
        &mut self,
        link: &mut impl Link,
        ssid: &[u8],
        mac: &Mac,
        bssid: &Mac,
        channel: u8,
        rateset: u16,
        shared_auth: bool,
        encryption: u8,
        key: &[u8],
        password: &[u8],
    ) {
        if self.mode != Mode::Managed {
            return;
        }
        let rateset = rateset & !RATES_WPA3;
        // The last WPA3 link stayed up long enough, and brought nothing.
        if let Some(up) = self.sae_up.take()
            && !self.sae_proven
            && link.millis().wrapping_sub(up) >= SAE_PROOF_MS
        {
            self.sae_unproven = self.sae_unproven.saturating_add(1);
            if self.sae_unproven == SAE_TRIES {
                link.note(b"wifi: WPA3 never held, WPA2 where offered\n");
            }
        }
        // The last join by the override elements never got its keys.
        if self.overriding.take().is_some() && !core::mem::take(&mut self.override_held) {
            self.override_failed = self.override_failed.saturating_add(1);
            if self.override_failed == OVERRIDE_TRIES {
                link.note(b"wifi: RSN override never joined, the RSN element alone\n");
            }
        }
        // The cached key of the last attempt never led to a checked
        // message 3: the access point does not hold it (any more).
        if self.cached && !self.pmksa_proven {
            self.pmksa = None;
        }
        if let Some((.., made)) = self.pmksa
            && link.millis().wrapping_sub(made) >= PMKSA_LIFETIME_MS
        {
            self.pmksa = None;
        }
        self.pmksa_proven = false;
        self.renew_snonce = true;
        self.sa_query.sent = 0;
        self.sa_query.last = None;
        self.state = State::Idle;
        self.ap = *mac;
        self.bssid = *bssid;
        self.set_ssid(ssid);
        self.channel = channel;
        self.rateset = rateset;
        self.shared_auth = false;
        self.soft = None;
        self.sae = None;
        self.sae_job = None;
        self.retry_assoc_at = None;
        // What an authenticated message 3 showed of this network beats
        // what a scan heard, which anyone can forge or crowd out; until
        // an attempt that went by it gets no checked message 3: the
        // network has changed its offer (WPA3 dropped, say), and a
        // downgrade the scan was made to show would still show in the
        // next message 3.
        if self.learned_used {
            self.learned = None;
        }
        let learned = self.learned.filter(|o| same(&o.bssid, bssid));
        self.learned_used = learned.is_some();
        let offer = learned.or_else(|| self.offers.iter().find(|o| same(&o.bssid, bssid)).copied());
        self.bss_known = offer.is_some();
        self.bss = offer.unwrap_or(Offer {
            bssid: *bssid,
            ..Offer::default()
        });
        let none = [0u8; 8];
        // Every key of the last network goes, the group keys too: one
        // left in its slot would open the next network's broadcasts.
        for slot in 0..4 {
            link.set_key(slot, HwCipher::None, &[], &none, &none);
        }
        self.gtk_set = 0;
        self.group_rsc = [0; 4];
        self.rx_pn = 0;
        self.old_frames = 0;
        self.security = match encryption & 0xF0 {
            CRYPT_NONE => Security::Open,
            CRYPT_WEP => {
                // The key's own length decides (the C driver measured the
                // pointer, and cut every 104-bit key to 40).
                let long = key.len() >= 13;
                let mut k = [0u8; 13];
                let n = if long { 13 } else { 5.min(key.len()) };
                k[..n].copy_from_slice(&key[..n]);
                self.shared_auth = shared_auth;
                let cipher = if long {
                    HwCipher::Wep104
                } else {
                    HwCipher::Wep40
                };
                link.set_key(0, cipher, &k[..if long { 13 } else { 5 }], &none, &none);
                Security::Wep { key: k, long }
            }
            CRYPT_WPA | CRYPT_WPA2 => {
                self.pmk = [0; 32];
                let n = key.len().min(32);
                self.pmk[..n].copy_from_slice(&key[..n]);
                self.keys = KeyState::Msg1;
                self.replay_active = false;
                // Kept whatever the network offers, for `same_offer`.
                let n = password.len().min(64);
                self.password[..n].copy_from_slice(&password[..n]);
                self.password_len = n;
                let rsn = offer.and_then(|o| o.rsn);
                // The override elements, unless they were given up: SAE
                // with CCMP there is WPA3 as this firmware does it.
                let overrides = offer
                    .filter(|o| o.over & OVER_SEEN != 0 && self.override_failed < OVERRIDE_TRIES);
                let by_rsn = rsn.is_some_and(|(_, _, akm, _)| akm & 1 << 8 != 0);
                let by_override = overrides.is_some_and(|o| o.over & OVER_SAE != 0);
                let psk_offered = rsn.is_none_or(|(_, _, akm, _)| akm & 1 << 2 != 0);
                let sae = encryption & 0xF0 == CRYPT_WPA2
                    && (by_rsn || by_override)
                    && (!password.is_empty() || !psk_offered)
                    && !(psk_offered && self.sae_given_up());
                if encryption & 0xF0 == CRYPT_WPA2 {
                    // Which element this join goes by, said in the RSN
                    // selection element.
                    self.overriding = overrides.map(|_| (sae && !by_rsn) as u8);
                }
                if sae {
                    let by_override = self.overriding == Some(1);
                    Security::Sae {
                        h2e: offer.is_some_and(|o| {
                            if by_override && o.over & OVER_RSNX != 0 {
                                o.over & OVER_H2E != 0
                            } else {
                                o.h2e
                            }
                        }),
                    }
                } else if encryption & 0xF0 == CRYPT_WPA2 {
                    let group = if encryption & 0x08 != 0 {
                        Cipher::Ccmp
                    } else {
                        Cipher::Tkip
                    };
                    let pairwise = if encryption & 0x02 != 0 || encryption & 0x03 == 0 {
                        Cipher::Ccmp
                    } else {
                        Cipher::Tkip
                    };
                    Security::Psk {
                        wpa2: true,
                        group: if encryption & 0x0C == 0 {
                            Cipher::Ccmp
                        } else {
                            group
                        },
                        pairwise: Some(pairwise),
                    }
                } else {
                    let (group, pairwise) = offer.and_then(|o| o.wpa).unwrap_or((2, 1 << 2));
                    Security::Psk {
                        wpa2: false,
                        group: if group == 4 {
                            Cipher::Ccmp
                        } else {
                            Cipher::Tkip
                        },
                        // The cipher of message 1 decides when both are
                        // offered, as the C driver did.
                        pairwise: match pairwise & (1 << 2 | 1 << 4) {
                            0x04 => Some(Cipher::Tkip),
                            0x10 => Some(Cipher::Ccmp),
                            _ => None,
                        },
                    }
                }
            }
            _ => return,
        };
        self.lowest_txrate = self.closest_rate(1);
        self.txrate = self.lowest_txrate;
        link.set_bssid(bssid);
        link.set_answer_rates(stick_rates(self.rateset));
        link.set_channel(channel);
        self.state = State::Auth;
        self.timeout = AUTH_TIMEOUT;
        self.auth_sent_at = AUTH_TIMEOUT;
        self.auth_resends = 0;
        self.cached = false;
        if let Security::Sae { h2e } = self.security {
            match self.pmksa.filter(|(b, ..)| b == bssid) {
                // A key from an earlier exchange with this network: open
                // authentication, and the PMKID in the association.
                Some((_, pmk, ..)) => {
                    self.cached = true;
                    self.pmk = pmk;
                    self.send_auth(link, &mac.clone(), 0, 1, 0);
                }
                None => self.sae_commit(link, h2e),
            }
        } else {
            let algorithm = self.shared_auth as u16;
            self.send_auth(link, &mac.clone(), algorithm, 1, 0);
        }
    }

    fn closest_rate(&self, wanted: u16) -> u16 {
        let mut i = wanted;
        while self.rateset & i == 0 && i != 1 {
            i >>= 1;
        }
        if self.rateset & i != 0 {
            return i;
        }
        if self.rateset == 0 {
            return 1;
        }
        let mut i = 1;
        while self.rateset & i == 0 {
            i <<= 1;
        }
        i
    }

    /// A frame from the access point: its signal, and it is still there.
    fn rssi_sample(&mut self, rssi: i16) {
        self.quiet = 0;
        self.rssi[self.rssi_index] = rssi;
        self.rssi_index += 1;
        if self.rssi_index < RSSI_SAMPLES {
            return;
        }
        self.rssi_index = 0;
        let sum: i32 = self.rssi.iter().map(|r| *r as i32).sum();
        self.rssi_average = (sum / RSSI_SAMPLES as i32) as i16;
        let a = self.rssi_average;
        // The fastest rate (its bit in the mask) the signal allows: the
        // first threshold it reaches, the C driver's ladder as a table.
        const LADDER: [(i8, u8); 9] = [
            (-65, 11),
            (-66, 10),
            (-70, 9),
            (-74, 8),
            (-77, 7),
            (-79, 6),
            (-81, 5),
            (-84, 2),
            (-85, 1),
        ];
        let bit = LADDER
            .iter()
            .find(|(floor, _)| a >= *floor as i16)
            .map_or(0, |(_, bit)| *bit);
        let wanted = 1 << bit;
        self.txrate = self.closest_rate(wanted);
    }

    /// `netSend`: an Ethernet payload from its LLC header on, to
    /// `destination`; an empty one sends a null frame. False if it
    /// could not go: on a WPA link, until the handshake has put the
    /// keys in place (the C sent the bytecode's frames in clear then).
    #[inline(never)]
    pub fn send(
        &mut self,
        link: &mut impl Link,
        data: &[u8],
        destination: &Mac,
        low_rate: bool,
    ) -> bool {
        let keyed = matches!(self.security, Security::Psk { .. } | Security::Sae { .. });
        let handshake = matches!(self.keys, KeyState::Msg1 | KeyState::Msg3);
        if keyed && handshake && !data.is_empty() {
            return false;
        }
        self.transmit_data(link, data, destination, low_rate, false)
    }

    /// A data frame; in clear if `clear` (handshake messages to an
    /// access point that holds no key yet).
    fn transmit_data(
        &mut self,
        link: &mut impl Link,
        data: &[u8],
        destination: &Mac,
        low_rate: bool,
        clear: bool,
    ) -> bool {
        if self.state != State::Eapol && self.state != State::Run {
            return false;
        }
        if 24 + data.len() + ccmp::OVERHEAD > self.tx.len() {
            return false;
        }
        let own = link.mac();
        let managed = self.mode == Mode::Managed;
        let multicast = destination[0] & 1 != 0;
        // Handshake frames may go in clear, and so does the null frame.
        let handshake = clear;
        let cipher = match self.security {
            _ if data.is_empty() => HwCipher::None,
            Security::Open | Security::Sae { .. } => HwCipher::None,
            Security::Wep { long, .. } => {
                if long {
                    HwCipher::Wep104
                } else {
                    HwCipher::Wep40
                }
            }
            Security::Psk { .. } if handshake => HwCipher::None,
            Security::Psk { pairwise, .. } => match pairwise {
                Some(Cipher::Tkip) => HwCipher::Tkip,
                _ => HwCipher::Ccmp,
            },
        };
        let soft = self.soft.is_some() && !data.is_empty() && !handshake;
        let t = &mut self.tx;
        t[0] = if data.is_empty() { 0x48 } else { 0x08 };
        t[1] = if managed { 0x01 } else { 0x02 } | if cipher != HwCipher::None { 0x40 } else { 0 };
        if managed {
            t[4..10].copy_from_slice(&self.bssid);
            t[10..16].copy_from_slice(&own);
            t[16..22].copy_from_slice(destination);
        } else {
            t[4..10].copy_from_slice(destination);
            t[10..16].copy_from_slice(&self.bssid);
            t[16..22].copy_from_slice(&own);
        }
        t[22] = 0;
        t[23] = 0;
        t[24..24 + data.len()].copy_from_slice(data);
        let mut len = 24 + data.len();
        let overhead = match cipher {
            HwCipher::None => 0,
            HwCipher::Wep40 | HwCipher::Wep104 => 8,
            HwCipher::Tkip => 20,
            HwCipher::Ccmp => 16,
        };
        let mask = if low_rate {
            self.lowest_txrate
        } else {
            self.txrate
        };
        let (units, rate) = mask_rate(mask);
        let d = if !managed && multicast {
            0
        } else {
            txtime(len + overhead, units) + 10
        };
        t[2..4].copy_from_slice(&d.to_le_bytes());
        let mut tx = Tx {
            rate,
            ack: managed || !multicast,
            cipher,
            key: 0,
            iv: 0,
            eiv: 0,
            timestamp: false,
        };
        match cipher {
            HwCipher::Wep40 | HwCipher::Wep104 => {
                let mut iv = [0u8; 3];
                link.random(&mut iv);
                tx.iv = u32::from_le_bytes([iv[0], iv[1], iv[2], 0]);
            }
            HwCipher::Tkip => {
                let p = self.tx_pn.to_le_bytes();
                tx.iv = u32::from_le_bytes([p[1], (p[1] | 0x20) & 0x7F, p[0], 0x20]);
                tx.eiv = u32::from_le_bytes([p[2], p[3], p[4], p[5]]);
                self.tx_pn += 1;
            }
            HwCipher::Ccmp => {
                let p = self.tx_pn.to_le_bytes();
                tx.iv = u32::from_le_bytes([p[0], p[1], 0, 0x20]);
                tx.eiv = u32::from_le_bytes([p[2], p[3], p[4], p[5]]);
                self.tx_pn += 1;
            }
            HwCipher::None => {}
        }
        if soft {
            let tk = self.soft.as_ref().map(|s| s.tk).unwrap_or([0; 16]);
            len = ccmp::protect(&tk, 0, self.tx_pn, &mut self.tx, len);
            self.tx_pn += 1;
        }
        link.transmit(&self.tx[..len], &tx)
    }

    /// Every couple of hundred milliseconds, from the main loop: time
    /// out what did not answer, age the stations of the access point.
    #[inline(never)]
    pub fn tick(&mut self, link: &mut impl Link) {
        if self.mode == Mode::Managed {
            if self.state == State::Auth
                && self.sae_job.is_none()
                && let Some(run) = self.sae.as_mut()
            {
                // No answer for a tick (802.11's retransmission timer):
                // send it again, a few times. Not while the answer is
                // being worked on.
                run.quiet += 1;
                if run.quiet >= 2 && run.sync < SAE_SYNC {
                    run.sync += 1;
                    run.quiet = 0;
                    self.sae_send_again(link);
                }
            }
            if self.state == State::Run {
                // A running link is watched by what comes from the
                // access point (the C gave it up after two minutes
                // without a beacon): unheard, ask it, then give it up.
                self.quiet += 1;
                if self.quiet > LOSS_TICKS + 2 * LOSS_PROBES {
                    self.state = State::Idle;
                } else if self.quiet > LOSS_TICKS && (self.quiet - LOSS_TICKS) & 1 != 0 {
                    let at = self.header_to_ap(link, 0x40, 0);
                    let at = put_element(&mut self.tx, at, 0, &self.ssid[..self.ssid_len]);
                    let at = put(&mut self.tx, at, &RATES);
                    self.send_management(link, at, false);
                }
                return;
            }
            self.quiet = 0;
            if self.timeout > 0 {
                self.timeout -= 1;
            }
            if self.timeout == 0 {
                self.state = State::Idle;
            }
            return;
        }
        for i in 0..MAX_STATIONS {
            if self.peers[i].state == State::Idle {
                continue;
            }
            self.peers[i].timer = self.peers[i].timer.saturating_sub(1);
            if self.peers[i].timer == 0 {
                // Authentication expired.
                self.peers[i].state = State::Idle;
                let to = self.peers[i].mac;
                let own = link.mac();
                let bssid = self.bssid;
                let at = self.header(&own, 0xC0, 0, &to, &bssid);
                let at = put(&mut self.tx, at, &2u16.to_le_bytes());
                self.send_management(link, at, false);
            }
        }
    }

    /// Whether the password exchange has arithmetic under way, which
    /// `poll` advances a step at a time.
    pub fn working(&self) -> bool {
        self.sae_job.is_some()
    }

    /// As often as possible: what waits on a clock (an association to
    /// try again after the access point said to come back), and a step
    /// of the password exchange's arithmetic.
    #[inline(never)]
    pub fn poll(&mut self, link: &mut impl Link) {
        if self.sae_job.is_some() {
            self.sae_step(link);
        }
        if self.sa_query.sent != 0 {
            let now = link.millis();
            if self.state != State::Run {
                self.sa_query.sent = 0;
            } else if now.wrapping_sub(self.sa_query.start) >= SA_QUERY_MAX_MS {
                // No answer under the keys: the access point no longer
                // holds the association. Join again.
                self.sa_query.sent = 0;
                self.state = State::Idle;
            } else if (now.wrapping_sub(self.sa_query.next) as i32) >= 0 {
                self.sa_query_round(link);
            }
        }
        if let Some(at) = self.retry_assoc_at
            && (link.millis().wrapping_sub(at) as i32) >= 0
        {
            self.retry_assoc_at = None;
            if self.state == State::Assoc {
                self.associate(link);
            }
        }
    }

    // ---- frames in -----------------------------------------------------

    /// A frame from the stick, in `frame[..rx.len]` (the buffer may be
    /// changed). Returns the data to hand up, if any.
    #[inline(never)]
    pub fn input(&mut self, link: &mut impl Link, frame: &mut [u8], rx: Rx) -> Option<Delivery> {
        let old_key = self.old_frames > 0;
        self.old_frames = self.old_frames.saturating_sub(1);
        if self.state == State::Idle || rx.len < 10 {
            return None;
        }
        match frame[0] & 0x0C {
            0x00 => {
                self.input_management(link, frame, rx);
                None
            }
            0x08 => self.input_data(link, frame, rx, old_key),
            _ => None,
        }
    }

    #[inline(never)]
    fn input_management(&mut self, link: &mut impl Link, frame: &mut [u8], rx: Rx) {
        let len = rx.len;
        if len < 24 || frame[1] & 3 != 0 {
            return;
        }
        let own = link.mac();
        let (a1, a2, a3) = (mac_at(frame, 4), mac_at(frame, 10), mac_at(frame, 16));
        let managed = self.mode == Mode::Managed;
        // Each address compared once (nothing below changes them).
        let to_us = same(&a1, &own);
        let sent_by_ap = same(&a2, &self.ap);
        let our_bss = same(&a3, &self.bssid);
        let from_ap = to_us && sent_by_ap && our_bss;
        let subtype = frame[0] & 0xF0;
        if managed
            && self.state == State::Run
            && sent_by_ap
            && our_bss
            && matches!(subtype, 0x50 | 0x80)
        {
            // The access point's announcements, which a running link's
            // loss count and rate go by (with what its keys opened, see
            // `input_data`): any other management frame in clear may be
            // anyone's.
            self.rssi_sample(rx.rssi as i16);
        }
        match subtype {
            0x40 if !managed => {
                // Probe request: answer if for us or for anyone.
                let mut name: &[u8] = &[];
                for (id, e) in elements(&frame[24..len]) {
                    if id == 0 && e.len() <= 32 {
                        name = e;
                    }
                }
                let ours = &self.ssid[..self.ssid_len];
                if name.is_empty() || name == ours {
                    let n = self.beacon_like(link, 0x50, &a2);
                    let d = txtime(n, 2) + 10;
                    self.tx[2..4].copy_from_slice(&d.to_le_bytes());
                    let tx = Tx {
                        rate: 0,
                        ack: false,
                        cipher: HwCipher::None,
                        key: 0,
                        iv: 0,
                        eiv: 0,
                        timestamp: true,
                    };
                    link.transmit(&self.tx[..n], &tx);
                }
            }
            0x50 | 0x80
                if managed
                    && sent_by_ap
                    && our_bss
                    && self.state == State::Auth
                    && self.timeout < self.auth_sent_at
                    && self.auth_resends < AUTH_RESENDS
                    && !self.shared_auth
                    && !self.is_wpa3() =>
            {
                // Joining, unanswered for a tick (the access point was
                // off, and is back): ask again now, not at the timeout,
                // once a tick at most and a few times in all. The
                // attempt's time is not put back: an access point that
                // beacons and never answers would keep it going for ever.
                self.auth_sent_at = self.timeout;
                self.auth_resends += 1;
                let ap = self.ap;
                self.send_auth(link, &ap, 0, 1, 0);
            }
            0xB0 if len >= 30 => {
                let algorithm = le16(frame, 24);
                let seq = le16(frame, 26);
                let status = le16(frame, 28);
                if managed {
                    if self.state != State::Auth || !from_ap {
                        return;
                    }
                    if let Security::Sae { h2e } = self.security {
                        if !self.cached {
                            self.input_sae(link, algorithm, seq, status, frame, len);
                        } else if algorithm == 0 && seq == 2 && status == 0 {
                            self.associate(link);
                        } else {
                            self.forget_cached(link, h2e);
                        }
                    } else if !self.shared_auth {
                        if algorithm == 0 && seq == 2 && status == 0 {
                            self.associate(link);
                        } else {
                            self.state = State::Idle;
                        }
                    } else {
                        self.input_shared_auth(link, algorithm, seq, status, frame, len);
                    }
                } else if to_us && our_bss {
                    self.accept_auth(link, &a2, algorithm, seq, status);
                }
            }
            0x00 if !managed => {
                if !to_us || !our_bss {
                    return;
                }
                if let Some(i) = self.peer(&a2) {
                    self.send_association_response(link, &a2, i as u16 + 1);
                    self.peers[i].state = State::Run;
                    self.peers[i].timer = STA_MAX_IDLE;
                }
            }
            0x10 if managed && self.state == State::Assoc && from_ap && len >= 30 => {
                let status = le16(frame, 26);
                if status == 30 && self.is_wpa3() {
                    // Refused for now: the access point is asking our
                    // old association whether it is still alive (after a
                    // restart, say). Come back when it says, within ten
                    // seconds: a longer wait (up to fifty days, and the
                    // frame is unprotected) counts as a refusal.
                    let tu = elements(&frame[30..len])
                        .find(|(id, e)| *id == 56 && e.len() == 5 && e[0] == 3)
                        .map(|(_, e)| u32::from_le_bytes([e[1], e[2], e[3], e[4]]))
                        .filter(|tu| *tu <= MAX_COMEBACK_TU);
                    match tu {
                        Some(tu) => {
                            let ms = (tu * 1024).div_ceil(1000);
                            self.retry_assoc_at = Some(link.millis().wrapping_add(ms));
                            self.timeout = ASSOC_TIMEOUT + ms / 200;
                        }
                        None => self.state = State::Idle,
                    }
                    return;
                }
                if status != 0 {
                    match self.security {
                        // The access point no longer has the cached key
                        // (status 53): the whole exchange, then.
                        Security::Sae { h2e } if self.cached => self.forget_cached(link, h2e),
                        _ => self.state = State::Idle,
                    }
                    return;
                }
                self.rssi_index = 0;
                self.rssi_average = -100;
                if let Security::Psk { .. } | Security::Sae { .. } = self.security {
                    self.state = State::Eapol;
                    self.timeout = EAPOL_TIMEOUT;
                    self.keys = KeyState::Msg1;
                    self.ap_keyed = false;
                    self.replay_active = false;
                } else {
                    self.state = State::Run;
                }
            }
            0xA0 | 0xC0 => {
                if managed {
                    if self.state == State::Idle || !sent_by_ap || !our_bss {
                        return;
                    }
                    // Protected management frames once message 4 is out:
                    // before, the access point holds no key to protect a
                    // deauthentication with, and one in clear counts.
                    let protected =
                        self.soft.is_some() && matches!(self.keys, KeyState::Group | KeyState::Run);
                    if protected && !self.trusted_management(frame, len, to_us) {
                        // Forged, or from an access point that lost our
                        // keys (it restarted, or never got message 4)
                        // and says the frames it gets are from nobody it
                        // knows (reasons 6 and 7): ask it, under the
                        // keys (802.11-2020 11.13, as wpa_supplicant).
                        if to_us
                            && frame[1] & 0x40 == 0
                            && len >= 26
                            && matches!(le16(frame, 24), 6 | 7)
                        {
                            self.start_sa_query(link);
                        }
                        return;
                    }
                    if to_us || protected {
                        self.state = State::Idle;
                    }
                } else if to_us
                    && our_bss
                    && let Some(i) = self.peer(&a2)
                {
                    if subtype == 0xA0 {
                        self.peers[i].state = State::Auth;
                        self.peers[i].timer = STA_ASSOC_TIMEOUT;
                    } else {
                        self.peers[i].state = State::Idle;
                    }
                }
            }
            0xD0 if managed && from_ap => self.input_action(link, frame, len),
            _ => {}
        }
    }

    /// On a WPA3 link, a disassociation or deauthentication is believed
    /// only if the access point's keys vouch for it.
    #[inline(never)]
    fn trusted_management(&mut self, frame: &mut [u8], len: usize, unicast: bool) -> bool {
        let Some(soft) = self.soft.as_mut() else {
            return true;
        };
        if !unicast {
            let Some((id, igtk)) = soft.igtk else {
                return false;
            };
            match ccmp::bip_check(&igtk, &frame[..len]) {
                Some((key_id, ipn)) if key_id == id && ipn > soft.igtk_ipn => {
                    soft.igtk_ipn = ipn;
                    true
                }
                _ => false,
            }
        } else {
            if frame[1] & 0x40 == 0 {
                return false;
            }
            let tk = soft.tk;
            match ccmp::unprotect(&tk, &mut frame[..len]) {
                Some((_, pn)) if pn > soft.mgmt_rx_pn => {
                    soft.mgmt_rx_pn = pn;
                    self.ap_keyed = true;
                    true
                }
                _ => false,
            }
        }
    }

    /// An action frame from the access point: an SA Query gets its
    /// answer.
    #[inline(never)]
    fn input_action(&mut self, link: &mut impl Link, frame: &mut [u8], len: usize) {
        if self.soft.is_none() || frame[1] & 0x40 == 0 || !self.trusted_management(frame, len, true)
        {
            return;
        }
        let body = &frame[24..len - ccmp::OVERHEAD];
        match *body {
            [8, 0, a, b, ..] => {
                let at = self.header_to_ap(link, 0xD0, 0);
                let at = put(&mut self.tx, at, &[8, 1, a, b]);
                self.send_management(link, at, true);
            }
            // The access point still holds our association.
            [8, 1, a, b, ..]
                if self.sa_query.ids[..self.sa_query.sent as usize].contains(&[a, b]) =>
            {
                self.sa_query.sent = 0;
            }
            _ => {}
        }
    }

    /// Begin the SA Query procedure, unless it runs or ran less than ten
    /// seconds ago (forged deauthentications must not keep the radio
    /// busy).
    fn start_sa_query(&mut self, link: &mut impl Link) {
        let now = link.millis();
        let q = &mut self.sa_query;
        if q.sent != 0
            || q.last
                .is_some_and(|at| now.wrapping_sub(at) < SA_QUERY_QUIET_MS)
        {
            return;
        }
        q.last = Some(now);
        q.start = now;
        self.sa_query_round(link);
    }

    /// One SA Query request, under the pairwise key, with a new
    /// transaction identifier: an answer to any of them will do.
    fn sa_query_round(&mut self, link: &mut impl Link) {
        let mut id = [0u8; 2];
        link.random(&mut id);
        let q = &mut self.sa_query;
        if (q.sent as usize) < q.ids.len() {
            q.ids[q.sent as usize] = id;
            q.sent += 1;
        } else {
            // The last ones asked are the ones an answer may name.
            q.ids.rotate_left(1);
            q.ids[q.ids.len() - 1] = id;
        }
        q.next = link.millis().wrapping_add(SA_QUERY_RETRY_MS);
        let at = self.header_to_ap(link, 0xD0, 0);
        let at = put(&mut self.tx, at, &[8, 0, id[0], id[1]]);
        self.send_management(link, at, true);
    }

    #[inline(never)]
    fn input_shared_auth(
        &mut self,
        link: &mut impl Link,
        algorithm: u16,
        seq: u16,
        status: u16,
        frame: &[u8],
        len: usize,
    ) {
        if algorithm != 1 || status != 0 {
            self.state = State::Idle;
            return;
        }
        match seq {
            2 => {
                let challenge = elements(&frame[30..len])
                    .find(|(id, _)| *id == 16)
                    .map(|(_, e)| e);
                let Some(challenge) = challenge.filter(|c| c.len() == 128) else {
                    self.state = State::Idle;
                    return;
                };
                let at = self.header_to_ap(link, 0xB0, 0x40);
                let at = put(&mut self.tx, at, &[1, 0, 3, 0, 0, 0]);
                let n = put_element(&mut self.tx, at, 16, challenge);
                let Security::Wep { long, .. } = self.security else {
                    return;
                };
                let mut iv = [0u8; 3];
                link.random(&mut iv);
                let cipher = if long {
                    HwCipher::Wep104
                } else {
                    HwCipher::Wep40
                };
                let iv = u32::from_le_bytes([iv[0], iv[1], iv[2], 0]);
                if !self.transmit_management(link, n, cipher, iv) {
                    self.state = State::Idle;
                }
            }
            4 => self.associate(link),
            _ => self.state = State::Idle,
        }
    }

    // ---- the access point ----------------------------------------------

    fn peer(&self, mac: &Mac) -> Option<usize> {
        self.peers
            .iter()
            .position(|p| p.state != State::Idle && same(&p.mac, mac))
    }

    #[inline(never)]
    fn accept_auth(
        &mut self,
        link: &mut impl Link,
        sta: &Mac,
        algorithm: u16,
        seq: u16,
        status: u16,
    ) {
        let refuse = if algorithm != 0 {
            Some(13)
        } else if seq != 1 {
            Some(14)
        } else if status != 0 {
            Some(12)
        } else {
            None
        };
        if let Some(code) = refuse {
            return self.send_auth(link, sta, algorithm, seq.wrapping_add(1), code);
        }
        let slot = self
            .peer(sta)
            .or_else(|| self.peers.iter().position(|p| p.state == State::Idle));
        let Some(slot) = slot else {
            return self.send_auth(link, sta, 0, 2, 22);
        };
        self.peers[slot] = Peer {
            state: State::Assoc,
            timer: STA_ASSOC_TIMEOUT,
            mac: *sta,
        };
        self.send_auth(link, sta, 0, 2, 0);
    }

    fn send_association_response(&mut self, link: &mut impl Link, sta: &Mac, id: u16) {
        let own = link.mac();
        let bssid = self.bssid;
        let at = self.header(&own, 0x10, 0, sta, &bssid);
        let at = put(
            &mut self.tx,
            at,
            &[0x01, 0, 0, 0, id as u8, (id >> 8) as u8],
        );
        let at = put(&mut self.tx, at, &RATES);
        self.send_management(link, at, false);
    }

    /// `old_key`: the stick opened it before a pairwise rekey's switch.
    #[inline(never)]
    fn input_data(
        &mut self,
        link: &mut impl Link,
        frame: &mut [u8],
        rx: Rx,
        old_key: bool,
    ) -> Option<Delivery> {
        if self.state != State::Eapol && self.state != State::Run {
            return None;
        }
        let mut len = rx.len;
        if len < 24 {
            return None;
        }
        let own = link.mac();
        let (a1, a2, a3) = (mac_at(frame, 4), mac_at(frame, 10), mac_at(frame, 16));
        let direction = frame[1] & 3;
        let (source, destination) = if direction == 2 && self.mode == Mode::Managed {
            if !same(&a1, &own) && !same(&a1, &BROADCAST) && a1[..3] != MULTICAST {
                return None;
            }
            if !same(&a2, &self.bssid) {
                return None;
            }
            (a3, a1)
        } else if direction == 1 && self.mode == Mode::Master {
            if !same(&a1, &self.bssid) {
                return None;
            }
            let i = self
                .peer(&a2)
                .filter(|i| self.peers[*i].state == State::Run)?;
            self.peers[i].timer = STA_MAX_IDLE;
            if !same(&a3, &own) && !same(&a3, &BROADCAST) && a3[..3] != MULTICAST {
                return None;
            }
            (a2, a3)
        } else {
            return None;
        };
        let mut decrypted = rx.decrypted;
        let group = destination[0] & 1 != 0;
        if frame[1] & 0x40 != 0 && self.soft.is_some() && !decrypted {
            // WPA3: the stick holds no key, the frame is opened here.
            let soft = self.soft.as_mut()?;
            let (pn, key_id) = ccmp::header(&frame[..len])?;
            let key = if group {
                // Any group key held, the one before the newest too: the
                // access point keeps using it until every station has
                // the new one (the stick keeps a key per identifier).
                let i = key_id as usize & 3;
                if self.gtk_set & 1 << i == 0 {
                    return None;
                }
                let mut k = [0u8; 16];
                k.copy_from_slice(&self.gtks[i][..16]);
                k
            } else {
                soft.tk
            };
            let (n, _) = ccmp::unprotect(&key, &mut frame[..len])?;
            if !self.fresh(group, key_id, pn, false) {
                return None;
            }
            if !group {
                // Under the pairwise key, in software: WPA3 holds.
                self.ap_keyed = true;
                self.sae_proven = true;
                self.sae_unproven = 0;
            }
            len = n;
            decrypted = true;
        } else if decrypted
            && let Security::Psk {
                pairwise, group: g, ..
            } = self.security
        {
            // What the stick opened: its packet number, from the IV
            // words of the descriptor, must be new (the C driver never
            // looked, and a frame recorded on the air went up again).
            let cipher = if group {
                g
            } else {
                pairwise.unwrap_or(Cipher::Ccmp)
            };
            let (iv, eiv) = (rx.iv, rx.eiv as u64);
            let pn = match cipher {
                Cipher::Ccmp => eiv << 16 | (iv & 0xFFFF) as u64,
                Cipher::Tkip => eiv << 16 | ((iv & 0xFF) << 8 | (iv >> 16) & 0xFF) as u64,
            };
            // Every TKIP and CCMP header has its extended IV bit set: IV
            // words without it are not the frame's, the stick does not
            // report them. Nothing has shown that the RT2573 does (the
            // C driver never read them): rather than drop every frame
            // after the first as a replay, the check is left out for
            // the frames it opens, and the console says so once. No
            // sender can make a frame's descriptor say this; the frames
            // this firmware opens itself (WPA3) are always checked.
            if iv & 1 << 29 == 0 {
                if !self.pn_unreported {
                    self.pn_unreported = true;
                    link.note(b"wifi: the stick reports no packet numbers, no replay check\n");
                }
            } else if !self.fresh(group, (iv >> 30) as u8, pn, old_key) {
                return None;
            }
            self.ap_keyed |= !group;
        }
        if frame[1] & 0x40 != 0 && !decrypted {
            // Still sealed: the stick had no key for it (it hands such
            // frames up as they came). What follows the header is
            // whatever the sender wrote, in clear: not to be believed.
            return None;
        }
        let subtype = frame[0] & 0xF0;
        let body = &frame[24..len];
        let eapol = subtype == 0x00 && body.len() >= 8 && body[..8] == LLC_EAPOL;
        let keyed = matches!(self.security, Security::Psk { .. } | Security::Sae { .. });
        if self.mode == Mode::Managed && keyed && !decrypted && !eapol {
            // In clear on a keyed link: not from the key holder. A null
            // frame too: never protected, it cannot be told from a
            // forged one, and its answer would go at anyone's asking
            // (the stick's acknowledgement is what an access point's
            // poll waits for).
            return None;
        }
        if self.ap_keyed && !decrypted {
            // The access point uses the pairwise key: nothing comes in
            // clear from it any more, not even the handshake. (Until
            // then a message 3 sent again in clear, message 4 lost, is
            // let in and answered.)
            return None;
        }
        if self.mode == Mode::Managed && (decrypted || matches!(self.security, Security::Open)) {
            // From the access point: its keys opened it, its number was
            // new (on an open link nothing can tell).
            self.rssi_sample(rx.rssi as i16);
        }
        match subtype {
            0x00 => {
                // EAPOL is the firmware's, never the bytecode's, in any
                // mode (`rt2501_receive`); and answered only on a link
                // that has keys to agree on.
                if eapol {
                    if self.mode == Mode::Managed && keyed {
                        let mut copy = [0u8; 400];
                        let n = (len - 24).min(copy.len());
                        copy[..n].copy_from_slice(&frame[24..24 + n]);
                        self.input_eapol(link, &mut copy[..n], decrypted);
                    }
                    return None;
                }
                Some(Delivery {
                    start: 24,
                    len: len - 24,
                    source,
                    destination,
                })
            }
            0x40 => {
                if self.mode == Mode::Managed && same(&source, &self.ap) {
                    let ap = self.ap;
                    self.send(link, &[], &ap, true);
                }
                None
            }
            _ => None,
        }
    }

    /// Whether a packet number is past the last one of its key, which
    /// it then becomes.
    fn fresh(&mut self, group: bool, key_id: u8, pn: u64, old_key: bool) -> bool {
        let last = if group {
            &mut self.group_rsc[key_id as usize & 3]
        } else if old_key {
            &mut self.old_rx_pn
        } else {
            &mut self.rx_pn
        };
        if pn <= *last {
            return false;
        }
        *last = pn;
        true
    }

    // ---- WPA and WPA2: the key handshakes ---------------------------------

    fn version(&self) -> u16 {
        match self.security {
            Security::Sae { .. } => 0,
            Security::Psk {
                pairwise: Some(Cipher::Ccmp),
                ..
            } => 2,
            _ => 1,
        }
    }

    /// The keys the handshake under way signs and encrypts with.
    fn handshake_ptk(&self) -> &[u8; 64] {
        self.next_ptk.as_ref().unwrap_or(&self.ptk)
    }

    /// Drop the cached key and run the password exchange after all.
    fn forget_cached(&mut self, link: &mut impl Link, h2e: bool) {
        self.pmksa = None;
        self.cached = false;
        self.state = State::Auth;
        self.timeout = AUTH_TIMEOUT;
        self.sae_commit(link, h2e);
    }

    fn mic(&self, data: &[u8]) -> [u8; 16] {
        let kck = &self.handshake_ptk()[..16];
        match self.version() {
            0 => {
                let mut k = [0u8; 16];
                k.copy_from_slice(kck);
                aes::cmac(&k, &[data])
            }
            2 => {
                let full = hmac_sha1(kck, &[data]);
                let mut out = [0u8; 16];
                out.copy_from_slice(&full[..16]);
                out
            }
            _ => hmac_md5(kck, &[data]),
        }
    }

    /// Build, sign and send an EAPOL-Key frame with replay counter
    /// `counter`; in clear if `clear` (the access point has no key yet).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn send_key(
        &mut self,
        link: &mut impl Link,
        info: u16,
        counter: &[u8; 8],
        nonce: &[u8; 32],
        data: &[u8],
        clear: bool,
    ) {
        let mut e = [0u8; 99 + 48];
        e[0] = 1;
        e[1] = 3;
        e[2..4].copy_from_slice(&((95 + data.len()) as u16).to_be_bytes());
        e[4] = if self.is_wpa1() { 0xFE } else { 0x02 };
        e[5..7].copy_from_slice(&(info | self.version()).to_be_bytes());
        e[9..17].copy_from_slice(counter);
        e[17..49].copy_from_slice(nonce);
        e[97..99].copy_from_slice(&(data.len() as u16).to_be_bytes());
        e[99..99 + data.len()].copy_from_slice(data);
        let n = 99 + data.len();
        let mic = self.mic(&e[..n]);
        e[81..97].copy_from_slice(&mic);
        let mut body = [0u8; 8 + 99 + 48];
        body[..8].copy_from_slice(&LLC_EAPOL);
        body[8..8 + n].copy_from_slice(&e[..n]);
        let ap = self.ap;
        self.transmit_data(link, &body[..8 + n], &ap, true, clear);
    }

    /// An EAPOL-Key frame from the access point; `sealed` if it came
    /// under the pairwise key.
    #[inline(never)]
    fn input_eapol(&mut self, link: &mut impl Link, body: &mut [u8], sealed: bool) {
        let f = &mut body[8..];
        // 802.1X's versions 1 (2001), 2 (2004) and 3 (2010) alike, as
        // wpa_supplicant takes them.
        if f.len() < 99 || !(1..=3).contains(&f[0]) || f[1] != 3 || (f[4] != 0xFE && f[4] != 0x02) {
            return;
        }
        let declared = be16(f, 2) as usize + 4;
        // The length it declares may cut the frame short, but not
        // before the end of its fixed fields.
        if declared < 99 || declared > f.len() {
            return;
        }
        let f = &mut f[..declared];
        if self.replay_active && f[9..17] <= self.replay[..] {
            return;
        }
        let info = be16(f, 5);
        let pairwise = info & 0x0008 != 0;
        let index = (info >> 4) & 3;
        let (ack, mic, secure, error, request) = (
            info & 0x80 != 0,
            info & 0x100 != 0,
            info & 0x200 != 0,
            info & 0x400 != 0,
            info & 0x800 != 0,
        );
        if !ack || error || request {
            return;
        }
        if pairwise && index == 0 && !mic && !secure {
            self.message_1(link, f, info);
        } else if pairwise && index == 0 && mic {
            self.message_3(link, f, sealed);
        } else if !pairwise && mic && secure {
            self.group_message(link, f, info, sealed);
        }
    }

    #[inline(never)]
    fn message_1(&mut self, link: &mut impl Link, f: &[u8], info: u16) {
        // On a running link: a new pairwise key (the access point's
        // periodic rekey), used once the handshake is through.
        let rekey =
            matches!(self.keys, KeyState::Group | KeyState::Run) && self.state == State::Run;
        if !rekey && self.keys != KeyState::Msg1 && self.keys != KeyState::Msg3 {
            return;
        }
        if !rekey {
            self.keys = KeyState::Msg1;
            // A rekey left half done (the link went down between its
            // messages 1 and 3) is over: its keys would sign this
            // handshake, and every one after it.
            self.next_ptk = None;
        }
        // Message 2 answers with this counter. Message 1 carries no
        // integrity code: its counter is not taken as the last one
        // seen (a forged one, huge, would make every genuine frame
        // after it look replayed, the access point's own message 1
        // retransmitted included); only a checked frame moves that.
        self.msg1_replay.copy_from_slice(&f[9..17]);
        if let Security::Psk {
            wpa2: false,
            pairwise: ref mut p @ None,
            ..
        } = self.security
        {
            *p = Some(if info & 7 == 2 {
                Cipher::Ccmp
            } else {
                Cipher::Tkip
            });
        }
        self.anonce.copy_from_slice(&f[17..49]);
        // One nonce for the whole handshake, whatever the number of
        // messages 1 (as wpa_supplicant): a new one is drawn once a
        // message 3 has been answered.
        if self.renew_snonce {
            let mut snonce = [0u8; 32];
            link.random(&mut snonce);
            if self.overriding.is_some() {
                snonce[26..].copy_from_slice(&SNONCE_COOKIE);
            }
            self.snonce = snonce;
            self.renew_snonce = false;
        }
        let snonce = self.snonce;
        let ptk = pairwise_keys(
            &self.pmk,
            &link.mac(),
            &self.ap,
            &self.anonce,
            &snonce,
            self.is_wpa3(),
        );
        if rekey {
            self.next_ptk = Some(ptk);
        } else {
            self.ptk = ptk;
        }
        let mut e = [0u8; 56];
        let n = self.own_element(&mut e);
        let counter = self.msg1_replay;
        self.send_key(link, 0x0008 | 0x0100, &counter, &snonce, &e[..n], !rekey);
        if rekey {
            return;
        }
        // The pairwise key goes in now, as the C driver did: message 4
        // still leaves in clear, what follows does not.
        self.install_pairwise(link, false);
        self.ap_keyed = false;
        self.keys = KeyState::Msg3;
    }

    /// Put `self.ptk`'s temporal key to use: in the stick, or (WPA3) in
    /// the firmware's own keys, keeping the group keys on a rekey.
    fn install_pairwise(&mut self, link: &mut impl Link, keep_group: bool) {
        let none = [0u8; 8];
        let mut tk = [0u8; 16];
        tk.copy_from_slice(&self.ptk[32..48]);
        match self.security {
            Security::Sae { .. } => {
                let old = self.soft.take().filter(|_| keep_group);
                self.soft = Some(SoftKeys {
                    tk,
                    igtk: old.as_ref().and_then(|o| o.igtk),
                    mgmt_rx_pn: 0,
                    igtk_ipn: old.as_ref().map_or(0, |o| o.igtk_ipn),
                });
            }
            Security::Psk {
                pairwise: Some(Cipher::Tkip),
                ..
            } => {
                let mut tx_mic = [0u8; 8];
                let mut rx_mic = [0u8; 8];
                tx_mic.copy_from_slice(&self.ptk[56..64]);
                rx_mic.copy_from_slice(&self.ptk[48..56]);
                link.set_key(0, HwCipher::Tkip, &tk, &tx_mic, &rx_mic);
            }
            _ => link.set_key(0, HwCipher::Ccmp, &tk, &none, &none),
        }
        // The first frame is numbered 1 (the C driver started at 0, and
        // access points dropped it as a replay); the access point's
        // numbers start again too.
        self.tx_pn = 1;
        self.rx_pn = 0;
    }

    fn check_mic(&self, f: &mut [u8]) -> bool {
        let mut got = [0u8; 16];
        got.copy_from_slice(&f[81..97]);
        f[81..97].fill(0);
        let want = self.mic(f);
        f[81..97].copy_from_slice(&got);
        ccmp::constant_eq(&want, &got)
    }

    /// The key data of a message, decrypted into `out`; its length.
    #[inline(never)]
    fn key_data(&self, f: &[u8], out: &mut [u8]) -> Option<usize> {
        let n = be16(f, 97) as usize;
        let data = f.get(99..99 + n)?;
        let mut kek = [0u8; 16];
        kek.copy_from_slice(&self.handshake_ptk()[16..32]);
        if self.version() == 1 {
            // RC4 under the key IV and the KEK.
            if n > out.len() {
                return None;
            }
            let mut key = [0u8; 32];
            key[..16].copy_from_slice(&f[49..65]);
            key[16..].copy_from_slice(&kek);
            out[..n].copy_from_slice(data);
            rc4(&key, 256, &mut out[..n]);
            Some(n)
        } else {
            if n < 24 || n - 8 > out.len() {
                return None;
            }
            aes::unwrap(&kek, data, &mut out[..n - 8]).then_some(n - 8)
        }
    }

    /// The key data of message 3, in clear in `out`: WPA's carries the
    /// access point's element as is, the others are encrypted.
    fn message_3_data(&self, f: &[u8], out: &mut [u8; 256]) -> Option<usize> {
        if !self.is_wpa1() {
            return self.key_data(f, out);
        }
        let n = be16(f, 97) as usize;
        let data = f.get(99..99 + n)?;
        out.get_mut(..n)?.copy_from_slice(data);
        Some(n)
    }

    /// Whether message 3's key data brings everything the link needs:
    /// the group key (WPA2 and WPA3), whole for its cipher, and with
    /// WPA3 the integrity group key. Checked before message 4 goes:
    /// after it, the access point takes the station for ready.
    fn group_keys_present(&self, plain: &[u8]) -> bool {
        if self.is_wpa1() {
            return true;
        }
        let tkip = matches!(
            self.security,
            Security::Psk {
                group: Cipher::Tkip,
                ..
            }
        );
        let gtk_len = if tkip { 32 } else { 16 };
        let kde = |kind: u8, len: usize| {
            elements(plain)
                .any(|(id, e)| id == 0xDD && e.len() >= len && e[..4] == [0x00, 0x0F, 0xAC, kind])
        };
        let gtk = elements(plain).any(|(id, e)| {
            id == 0xDD && e.len() >= 6 + gtk_len && e[..4] == [0x00, 0x0F, 0xAC, 1] && e[4] & 3 != 0
        });
        gtk && (!self.is_wpa3() || kde(9, 28))
    }

    /// Whether the elements of message 3 are those the network
    /// announced (802.11-2020 12.7.6.4): its RSN element, and RSN
    /// extension element, byte for byte (or WPA's element). An attacker
    /// can change a beacon, not message 3: a network that offered WPA3
    /// and was made to look as if it did not shows here. When they
    /// differ, what message 3 says is kept for the next attempt (see
    /// `auth`). When nothing was known of the network (its beacon
    /// crowded out of the offers a scan remembers), or what was known
    /// came from an earlier message 3, message 3, whose
    /// integrity is checked, is what it offers: the attempt goes on,
    /// unless it shows WPA3 that this attempt would have used over PSK.
    fn same_offer(&mut self, plain: &[u8]) -> bool {
        let offer = Offer::from_elements(self.bssid, plain);
        // An attempt that went by what an earlier message 3 showed
        // believed no beacon: both are the access point's word, and one
        // that differs from the other is an offer that moved, no
        // downgrade by a forger. Checked as when nothing was known.
        let announced = self.bss_known && !self.learned_used;
        self.learned = Some(offer);
        self.learned_used = false;
        if announced {
            let announced = if self.is_wpa1() {
                self.bss.wpa_digest
            } else {
                self.bss.digest
            };
            // With the cookie in the nonce the access point brings
            // its override elements too: those it announced.
            let overrides = self.overriding.is_none() || offer.over_digest == self.bss.over_digest;
            return offer.digest == announced && overrides;
        }
        let akm = offer.rsn.map_or(0, |(_, _, akm, _)| akm);
        let sae_offered = akm & 1 << 8 != 0;
        let psk_offered = offer.rsn.is_none() || akm & 1 << 2 != 0;
        let would_be_sae = !self.is_wpa1()
            && sae_offered
            && (self.password_len > 0 || !psk_offered)
            && !(psk_offered && self.sae_given_up());
        self.is_wpa3() || !would_be_sae
    }

    #[inline(never)]
    fn message_3(&mut self, link: &mut impl Link, f: &mut [u8], sealed: bool) {
        if self.next_ptk.is_some() && matches!(self.keys, KeyState::Group | KeyState::Run) {
            return self.rekey_message_3(link, f);
        }
        // Msg3: the first. Group or Run: the same one again (message 4
        // was lost, the access point sends message 3 again), to be
        // answered, nothing installed again.
        if self.keys == KeyState::Msg1 {
            return;
        }
        let mut plain = [0u8; 256];
        // Message 4 goes as message 3 came: in clear while the access
        // point holds no key (it would drop it otherwise).
        let Some(n) = self.answer_message_3(link, f, &mut plain, !sealed) else {
            return;
        };
        let plain = &plain[..n];
        self.replay_active = true;
        self.pmksa_proven = true;
        if self.is_wpa1() {
            // The group key follows in its own handshake; the link is
            // up once it is in (before, broadcasts would go unheard,
            // and the bytecode's first frames raced the group key).
            if self.keys == KeyState::Msg3 {
                self.keys = KeyState::Group;
            }
            return;
        }
        self.state = State::Run;
        self.override_held = true;
        self.install_group_keys(link, plain, Self::key_rsc(f));
        self.keys = KeyState::Run;
        if self.is_wpa3() && self.sae_up.is_none() {
            self.sae_up = Some(link.millis());
        }
    }

    /// Message 3 of a rekey: checked whole, message 4 leaves under the
    /// current key, then the new one takes over.
    fn rekey_message_3(&mut self, link: &mut impl Link, f: &mut [u8]) {
        let mut plain = [0u8; 256];
        let Some(n) = self.answer_message_3(link, f, &mut plain, false) else {
            return;
        };
        let plain = &plain[..n];
        if !self.is_wpa3() {
            // Message 4 must leave under the current key: the stick
            // encrypts as it sends, not as it is given the frame.
            link.flush();
        }
        if let Some(ptk) = self.next_ptk.take() {
            self.ptk = ptk;
        }
        let old_rx_pn = self.rx_pn;
        self.install_pairwise(link, true);
        if !self.is_wpa3() {
            // What the stick opened before the switch, and still queued,
            // went by the old key's numbers (counted once the new key is
            // in: nothing opened after that is the old key's).
            self.old_frames = link.queued();
            self.old_rx_pn = old_rx_pn;
        }
        if !self.is_wpa1() {
            self.install_group_keys(link, plain, Self::key_rsc(f));
        }
    }

    /// What a first message 3 and a rekey's have in common: the nonce,
    /// the integrity code, the offer and the group keys checked, then
    /// message 4 sent (`clear`: unencrypted). The length of the key
    /// data, in clear in `plain`; None if the message goes unanswered.
    fn answer_message_3(
        &mut self,
        link: &mut impl Link,
        f: &mut [u8],
        plain: &mut [u8; 256],
        clear: bool,
    ) -> Option<usize> {
        if f[17..49] != self.anonce || !self.check_mic(f) {
            return None;
        }
        let n = self.message_3_data(f, plain)?;
        if !self.same_offer(&plain[..n]) {
            // Not the network the scan saw: no further with it.
            self.state = State::Idle;
            return None;
        }
        if !self.group_keys_present(&plain[..n]) {
            return None;
        }
        self.replay.copy_from_slice(&f[9..17]);
        let secure = if self.is_wpa1() { 0 } else { 0x200 };
        let counter = self.replay;
        self.send_key(
            link,
            0x0008 | 0x0100 | secure,
            &counter,
            &[0; 32],
            &[],
            clear,
        );
        self.renew_snonce = true;
        Some(n)
    }

    /// The key receive sequence counter of an EAPOL-Key frame: where the
    /// group key it brings stands.
    fn key_rsc(f: &[u8]) -> u64 {
        let mut rsc = [0u8; 8];
        rsc[..6].copy_from_slice(&f[65..71]);
        u64::from_le_bytes(rsc)
    }

    /// Install the group key (and, on WPA3, the integrity group key)
    /// from a list of key data elements, the group key's counter at
    /// `rsc`. False if there was none.
    #[inline(never)]
    fn install_group_keys(&mut self, link: &mut impl Link, plain: &[u8], rsc: u64) -> bool {
        let mut found = false;
        for (id, e) in elements(plain) {
            if id != 0xDD || e.len() < 4 || e[..3] != [0x00, 0x0F, 0xAC] {
                continue;
            }
            match e[3] {
                1 if e.len() >= 6 + 16 => {
                    let index = e[4] & 3;
                    if index == 0 {
                        continue;
                    }
                    found |= self.install_gtk(link, index, &e[6..], rsc);
                }
                9 if e.len() >= 28 => {
                    if let Some(soft) = self.soft.as_mut() {
                        let mut k = [0u8; 16];
                        k.copy_from_slice(&e[12..28]);
                        let igtk = Some((le16(e, 4), k));
                        // The same key again keeps its counter.
                        if soft.igtk != igtk {
                            soft.igtk = igtk;
                            soft.igtk_ipn =
                                u64::from_le_bytes([e[6], e[7], e[8], e[9], e[10], e[11], 0, 0]);
                        }
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// Install group key `index`, its counter at `rsc`; the key it
    /// already holds is left alone, counter and all (a retransmitted
    /// message 3 or group message, or a replayed one, must not wind the
    /// counter back: CVE-2017-13080).
    fn install_gtk(&mut self, link: &mut impl Link, index: u8, key: &[u8], rsc: u64) -> bool {
        let group = match self.security {
            Security::Psk { group, .. } => group,
            _ => Cipher::Ccmp,
        };
        let len = if group == Cipher::Tkip && self.soft.is_none() {
            32
        } else {
            16
        };
        if key.len() < len {
            return false;
        }
        let i = index as usize & 3;
        let mut k = [0u8; 32];
        k[..len].copy_from_slice(&key[..len]);
        if self.gtk_set & 1 << i != 0 && ccmp::constant_eq(&self.gtks[i], &k) {
            return true;
        }
        self.gtks[i] = k;
        self.gtk_set |= 1 << i;
        self.group_rsc[i] = rsc;
        if self.soft.is_some() {
            // The firmware opens the frames, with `gtks`.
            return true;
        }
        let none = [0u8; 8];
        match group {
            Cipher::Tkip => {
                let mut tx_mic = [0u8; 8];
                let mut rx_mic = [0u8; 8];
                tx_mic.copy_from_slice(&key[24..32]);
                rx_mic.copy_from_slice(&key[16..24]);
                link.set_key(index, HwCipher::Tkip, &key[..16], &tx_mic, &rx_mic);
            }
            Cipher::Ccmp => link.set_key(index, HwCipher::Ccmp, &key[..16], &none, &none),
        }
        true
    }

    /// A group message is signed with the keys in use: a rekey under
    /// way (perhaps begun by a forged message 1) has not replaced them.
    #[inline(never)]
    fn group_message(&mut self, link: &mut impl Link, f: &mut [u8], info: u16, sealed: bool) {
        let pending = self.next_ptk.take();
        self.group_message_current(link, f, info, sealed);
        self.next_ptk = pending;
    }

    fn group_message_current(
        &mut self,
        link: &mut impl Link,
        f: &mut [u8],
        info: u16,
        sealed: bool,
    ) {
        if self.keys != KeyState::Group && self.keys != KeyState::Run {
            return;
        }
        if !self.check_mic(f) {
            return;
        }
        self.replay.copy_from_slice(&f[9..17]);
        self.replay_active = true;
        let index = (info >> 4) & 3;
        let mut plain = [0u8; 256];
        let n = self.key_data(f, &mut plain);
        let rsc = Self::key_rsc(f);
        // The key goes in before the answer: an access point told the
        // key is in place while it is not would leave the rabbit deaf
        // to every broadcast.
        let ok = match (n, self.security) {
            (Some(n), Security::Psk { wpa2: false, .. }) => {
                // WPA: the bare key, in the slot the key information names.
                index != 0 && self.install_gtk(link, index as u8, &plain[..n], rsc)
            }
            (Some(n), _) => {
                self.group_keys_present(&plain[..n])
                    && self.install_group_keys(link, &plain[..n], rsc)
            }
            (None, _) => false,
        };
        if !ok {
            // Better start over.
            self.keys = KeyState::Msg1;
            self.state = State::Idle;
            return;
        }
        let counter = self.replay;
        self.send_key(
            link,
            (index << 4) | 0x0100 | 0x0200,
            &counter,
            &[0; 32],
            &[],
            !sealed,
        );
        self.keys = KeyState::Run;
        self.state = State::Run;
    }

    // ---- WPA3: the password exchange --------------------------------------

    /// Start the exchange: the work towards our commit, done in steps
    /// by `poll`, which sends the commit at the end.
    #[inline(never)]
    fn sae_commit(&mut self, link: &mut impl Link, h2e: bool) {
        let own = link.mac();
        let password = &self.password[..self.password_len];
        let stage = if h2e {
            let mut id = [0u8; 32];
            id.copy_from_slice(&sha256::sha256(&[
                &self.ssid[..self.ssid_len],
                &[0],
                password,
            ]));
            match &self.pt {
                Some((k, p)) if *k == id => {
                    sae::element_from_point(p, &own, &self.ap, &mut self.sae_mul);
                    SaeStage::Element
                }
                _ => SaeStage::Point(
                    sae::PointHunt::new(&self.ssid[..self.ssid_len], password, &[]),
                    id,
                ),
            }
        } else {
            SaeStage::Hunt(sae::Hunt::new(&own, &self.ap))
        };
        // Whatever the last exchange left is over.
        self.sae = None;
        self.sae_h2e = h2e;
        self.sae_job = Some(stage);
        self.timeout = AUTH_TIMEOUT;
    }

    /// One bounded step of the exchange's arithmetic, and what follows
    /// when a stage is done.
    #[inline(never)]
    fn sae_step(&mut self, link: &mut impl Link) {
        if self.mode != Mode::Managed || self.state != State::Auth {
            self.sae_job = None;
            return;
        }
        // Work on our side: the access point is not the one late.
        self.timeout = AUTH_TIMEOUT;
        let Some(stage) = self.sae_job.as_mut() else {
            return;
        };
        let mul = &mut self.sae_mul;
        let outcome = match stage {
            SaeStage::Hunt(hunt) => {
                match hunt.step(&self.password[..self.password_len], sae::STEP_ROUNDS) {
                    sae::Progress::Busy => SaeOutcome::Busy,
                    sae::Progress::Done(e) => SaeOutcome::Element(e),
                    sae::Progress::Failed => SaeOutcome::Failed,
                }
            }
            SaeStage::Point(hunt, id) => match hunt.step() {
                sae::Progress::Busy => SaeOutcome::Busy,
                sae::Progress::Done(p) => SaeOutcome::Point(*id, p),
                sae::Progress::Failed => SaeOutcome::Failed,
            },
            SaeStage::Element => mul
                .step(sae::STEP_UNITS)
                .map_or(SaeOutcome::Busy, SaeOutcome::Element),
            SaeStage::Commit(starting) => starting
                .step(mul, sae::STEP_UNITS)
                .map_or(SaeOutcome::Busy, SaeOutcome::Commit),
            SaeStage::Shared(shared) => shared
                .step(mul, sae::STEP_UNITS)
                .map_or(SaeOutcome::Busy, SaeOutcome::Shared),
        };
        link.pause();
        match outcome {
            SaeOutcome::Busy => {}
            SaeOutcome::Failed => {
                self.sae_job = None;
                self.state = State::Idle;
            }
            SaeOutcome::Point(id, p) => {
                self.pt = Some((id, p));
                let own = link.mac();
                sae::element_from_point(&p, &own, &self.ap, &mut self.sae_mul);
                self.sae_job = Some(SaeStage::Element);
            }
            SaeOutcome::Element(element) => {
                // The element found: our commit, with two fresh numbers.
                let mut rand = [0u8; 32];
                let mut mask = [0u8; 32];
                link.random(&mut rand);
                link.random(&mut mask);
                let starting = sae::Session::start(element, &rand, &mask, &mut self.sae_mul);
                self.sae_job = Some(SaeStage::Commit(starting));
            }
            SaeOutcome::Commit(session) => {
                self.sae_job = None;
                self.sae_send_commit(link, session, self.sae_h2e);
            }
            SaeOutcome::Shared(point) => {
                if let Some(SaeStage::Shared(shared)) = self.sae_job.take() {
                    self.sae_send_confirm(link, &shared, &point);
                }
            }
        }
    }
    /// Our confirm, once the shared secret is known.
    fn sae_send_confirm(&mut self, link: &mut impl Link, shared: &sae::Shared, point: &Point) {
        let Some(run) = self.sae.as_mut() else {
            return;
        };
        if run.session.finish_commit(shared, point).is_err() {
            return;
        }
        let Some(confirm) = run.session.confirm(1) else {
            return;
        };
        run.confirmed = true;
        run.send_confirm = 1;
        run.quiet = 0;
        self.send_confirm(link, 1, &confirm);
        self.timeout = AUTH_TIMEOUT;
    }

    /// Our commit, computed: send it.
    fn sae_send_commit(&mut self, link: &mut impl Link, session: sae::Session, h2e: bool) {
        let mut commit = [0u8; 6 + sae::COMMIT_LEN];
        commit[..6].copy_from_slice(&[3, 0, 1, 0, if h2e { 126 } else { 0 }, 0]);
        commit[6..].copy_from_slice(&session.commit().to_bytes());
        self.sae = Some(SaeRun {
            session,
            commit,
            token: [0; 64],
            token_len: 0,
            confirmed: false,
            send_confirm: 0,
            sync: 0,
            quiet: 0,
        });
        self.send_sae(link, &commit, &[]);
        self.timeout = AUTH_TIMEOUT;
    }

    /// An authentication frame with `body`; `token` goes where the
    /// access point wants it (after the group, or in a container).
    fn send_sae(&mut self, link: &mut impl Link, body: &[u8], token: &[u8]) {
        let at = self.header_to_ap(link, 0xB0, 0);
        let h2e = matches!(self.security, Security::Sae { h2e: true });
        let n = if token.is_empty() || h2e {
            let n = put(&mut self.tx, at, body);
            if token.is_empty() {
                n
            } else {
                let n = put(&mut self.tx, n, &[255, 1 + token.len() as u8, 93]);
                put(&mut self.tx, n, token)
            }
        } else {
            let n = put(&mut self.tx, at, &body[..8]);
            let n = put(&mut self.tx, n, token);
            put(&mut self.tx, n, &body[8..])
        };
        self.send_management(link, n, false);
    }

    /// Our commit again, and once confirmed our confirm after it, under
    /// the next send-confirm counter (802.11-2020 12.4.8.6.5).
    fn sae_send_again(&mut self, link: &mut impl Link) {
        let Some(run) = self.sae.as_mut() else { return };
        let (commit, token, n) = (run.commit, run.token, run.token_len as usize);
        let confirm = if run.confirmed {
            run.send_confirm = run.send_confirm.saturating_add(1);
            let sc = run.send_confirm;
            run.session.confirm(sc).map(|c| (sc, c))
        } else {
            None
        };
        self.send_sae(link, &commit, &token[..n]);
        if let Some((sc, c)) = confirm {
            self.send_confirm(link, sc, &c);
        }
    }

    fn send_confirm(&mut self, link: &mut impl Link, sc: u16, value: &[u8; 32]) {
        let mut reply = [0u8; 8 + 32];
        let [s0, s1] = sc.to_le_bytes();
        reply[..8].copy_from_slice(&[3, 0, 2, 0, 0, 0, s0, s1]);
        reply[8..].copy_from_slice(value);
        self.send_sae(link, &reply, &[]);
    }

    /// A frame of the password exchange from the access point. What does
    /// not fit (another algorithm, our own commit reflected, values out
    /// of range, a confirm that does not check) is dropped silently:
    /// going idle on it let anyone end the exchange. A commit whose
    /// status is not ours (a refusal, or an answer in the other method)
    /// still ends it, and nothing proves who sent it: anyone in range
    /// can end an exchange that way, until the bytecode tries again.
    #[inline(never)]
    fn input_sae(
        &mut self,
        link: &mut impl Link,
        algorithm: u16,
        seq: u16,
        status: u16,
        frame: &[u8],
        len: usize,
    ) {
        if algorithm != 3 {
            return;
        }
        let Some(run) = self.sae.as_mut() else { return };
        run.quiet = 0;
        let body = &frame[30..len];
        // Our commit's status: 126 when hashing to the curve.
        let ours = run.commit[4] as u16;
        match seq {
            1 if status == 76 && !run.confirmed => {
                // Anti-clogging: the same commit again, with the token.
                let h2e = matches!(self.security, Security::Sae { h2e: true });
                let t: &[u8] = if h2e {
                    match body.get(2..) {
                        Some([255, l, 93, rest @ ..])
                            if *l >= 1 && rest.len() >= *l as usize - 1 =>
                        {
                            &rest[..*l as usize - 1]
                        }
                        _ => return,
                    }
                } else {
                    body.get(2..).unwrap_or(&[])
                };
                let n = t.len().min(64);
                run.token[..n].copy_from_slice(&t[..n]);
                run.token_len = n as u8;
                let (commit, token) = (run.commit, run.token);
                self.send_sae(link, &commit, &token[..n]);
            }
            1 if status != ours => {
                // Refused (wrong group, unknown identifier...), or an
                // answer in the other method: hunting and pecking to a
                // hash-to-element commit is a downgrade.
                self.state = State::Idle;
            }
            1 if run.confirmed => {
                // The access point sends its commit again: it missed our
                // confirm. Both go again, a few times.
                if run.sync < SAE_SYNC {
                    run.sync += 1;
                    self.sae_send_again(link);
                }
            }
            // Its commit again, while ours is worked out from the first.
            1 if self.sae_job.is_some() => {}
            1 => {
                let Some(theirs) = sae::Commit::from_bytes(body) else {
                    return;
                };
                let Ok(shared) = run.session.begin_commit(&theirs, &mut self.sae_mul) else {
                    return;
                };
                // The confirm goes once `poll` has the shared secret.
                self.sae_job = Some(SaeStage::Shared(shared));
                self.timeout = AUTH_TIMEOUT;
            }
            2 if run.confirmed => {
                let ok = status == 0
                    && body.len() >= 34
                    && run.session.check_confirm(le16(body, 0), &body[2..34]);
                if !ok {
                    return;
                }
                self.pmk = run.session.pmk;
                self.pmksa = Some((
                    self.bssid,
                    run.session.pmk,
                    run.session.pmkid,
                    link.millis(),
                ));
                self.sae = None;
                self.associate(link);
            }
            _ => {}
        }
    }
}

/// Frames found by fuzzing (`lapin/fuzz`), each of which halted the
/// rabbit or got past a check; the station set up by hand in the state
/// each one needs.
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const AP: Mac = [0x02, 0, 0, 0, 0, 0xA1];
    const OWN: Mac = [0x00, 0x19, 0xDB, 0x9C, 0x28, 0x15];

    #[derive(Default)]
    struct Air {
        now: u32,
        sent: Vec<Vec<u8>>,
        keys: Vec<(u8, Vec<u8>)>,
        /// The packet number of the last frame handed in.
        pn: u64,
        /// Random numbers drawn.
        drawn: u8,
        /// Frames sent (t), keys set (k), waits for the stick (f).
        calls: Vec<char>,
        /// Frames opened by the stick that wait to be taken.
        queued: u32,
        /// How far the clock goes at each pause (a scan's waits).
        pause_ms: u32,
    }

    impl Link for Air {
        fn mac(&self) -> Mac {
            OWN
        }
        fn millis(&self) -> u32 {
            self.now
        }
        fn transmit(&mut self, frame: &[u8], _: &Tx) -> bool {
            self.sent.push(frame.to_vec());
            self.calls.push('t');
            true
        }
        fn flush(&mut self) {
            self.calls.push('f');
        }
        fn queued(&self) -> u32 {
            self.queued
        }
        fn receive(&mut self, _: &mut [u8]) -> Option<Rx> {
            None
        }
        fn set_channel(&mut self, _: u8) {}
        fn set_bssid(&mut self, _: &Mac) {}
        fn set_key(&mut self, i: u8, _: HwCipher, key: &[u8], _: &[u8; 8], _: &[u8; 8]) {
            self.keys.push((i, key.to_vec()));
            self.calls.push('k');
        }
        fn set_beacon(&mut self, _: Option<&[u8]>) {}
        fn set_answer_rates(&mut self, _: u16) {}
        fn pause(&mut self) {
            self.now += self.pause_ms;
        }
        fn random(&mut self, out: &mut [u8]) {
            // Never twice the same.
            self.drawn += 1;
            out.fill(0x33);
            out[0] = self.drawn;
        }
    }

    /// A station on a running link to `AP`.
    fn running(security: Security) -> Station {
        let mut s = Station::new();
        s.ap = AP;
        s.bssid = AP;
        s.security = security;
        s.state = State::Run;
        s.keys = KeyState::Run;
        s
    }

    const WPA2: Security = Security::Psk {
        wpa2: true,
        group: Cipher::Ccmp,
        pairwise: Some(Cipher::Ccmp),
    };

    /// A frame of frame control `fc`, its three addresses, sequence 0.
    fn frame(fc: [u8; 2], a1: &Mac, a2: &Mac, a3: &Mac, body: &[u8]) -> Vec<u8> {
        [&fc[..], &[0, 0], a1, a2, a3, &[0, 0], body].concat()
    }

    /// A data frame from the access point, `fc1` its flags beyond
    /// "from the network".
    fn from_ap(fc1: u8, to: &Mac, body: &[u8]) -> Vec<u8> {
        frame([0x08, 0x02 | fc1], to, &AP, &AP, body)
    }

    /// An IP datagram's first bytes, behind their LLC header.
    const IP: [u8; 12] = [0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00, 0x45, 0, 0, 20];

    /// A frame from the access point carrying the EAPOL frame `e`.
    fn eapol_frame(e: &[u8]) -> Vec<u8> {
        let mut body = LLC_EAPOL.to_vec();
        body.extend_from_slice(e);
        from_ap(0, &OWN, &body)
    }

    /// An EAPOL-Key frame by hand (802.1X version 2, descriptor 2, no
    /// key data): its length field says `declared`, then `info`, the
    /// replay counter and the nonce, every byte `nonce`.
    fn raw_key(declared: u16, info: u16, counter: u64, nonce: u8) -> Vec<u8> {
        let mut e = std::vec![0u8; 99];
        e[..2].copy_from_slice(&[2, 3]);
        e[2..4].copy_from_slice(&declared.to_be_bytes());
        e[4] = 2;
        e[5..7].copy_from_slice(&info.to_be_bytes());
        e[9..17].copy_from_slice(&counter.to_be_bytes());
        e[17..49].fill(nonce);
        e
    }

    /// The group key, index 1, as its KDE carries it (sixteen 0x47).
    fn gtk_kde() -> Vec<u8> {
        let mut kde = std::vec![0xDD, 22, 0x00, 0x0F, 0xAC, 1, 1, 0];
        kde.extend_from_slice(&[0x47; 16]);
        kde
    }

    /// Message 3's key data: the RSN element `rsn`, then the group key.
    fn with_gtk(rsn: &[u8]) -> Vec<u8> {
        let mut data = rsn.to_vec();
        data.extend_from_slice(&gtk_kde());
        data
    }

    fn input(s: &mut Station, air: &mut Air, f: &[u8], decrypted: bool) -> Option<Delivery> {
        air.pn += 1;
        let pn = air.pn;
        input_numbered(s, air, f, decrypted, pn)
    }

    /// A frame the stick opened (if `decrypted`) under packet number
    /// `pn`, with CCMP's IV words.
    fn input_numbered(
        s: &mut Station,
        air: &mut Air,
        f: &[u8],
        decrypted: bool,
        pn: u64,
    ) -> Option<Delivery> {
        let iv = pn as u32 & 0xFFFF | 0x2000_0000 | (f[4] as u32 & 1) << 30;
        input_words(s, air, f, decrypted, iv, (pn >> 16) as u32)
    }

    /// A frame as the stick hands it up, with the two IV words of its
    /// descriptor.
    fn input_words(
        s: &mut Station,
        air: &mut Air,
        f: &[u8],
        decrypted: bool,
        iv: u32,
        eiv: u32,
    ) -> Option<Delivery> {
        let mut buf = [0u8; 2400];
        buf[..f.len()].copy_from_slice(f);
        let rx = Rx {
            len: f.len(),
            rssi: -40,
            decrypted,
            iv,
            eiv,
        };
        s.input(air, &mut buf, rx)
    }

    /// An EAPOL-Key frame whose length field says less than its fixed
    /// fields take: it was cut there, and every field read past the cut
    /// panicked. In clear, and before any integrity check: anyone near
    /// the rabbit could halt it.
    #[test]
    fn an_eapol_frame_shorter_than_its_fields_is_dropped() {
        for declared in [0u16, 8, 50, 94] {
            let mut s = running(WPA2);
            s.replay_active = true;
            // Message 3: pairwise, ack, MIC, secure.
            let e = raw_key(declared, 0x038A, u64::MAX, 0);
            let mut air = Air::default();
            assert_eq!(input(&mut s, &mut air, &eapol_frame(&e), false), None);
            assert_eq!(s.state, State::Run);
            assert!(air.sent.is_empty());
        }
    }

    /// A frame with its protected bit set that the stick could not open
    /// (no key in the slot its header names: the stick hands it up as
    /// it came) was handed to the bytecode: whoever sent it could
    /// write, in clear, what the rabbit received on a WPA2 link.
    #[test]
    fn a_frame_still_sealed_is_not_handed_up() {
        // The CCMP header names key 3; then an IP datagram, in clear.
        let mut body = std::vec![0, 0, 0, 0xE0, 0, 0, 0, 0];
        body.extend_from_slice(&IP);
        for security in [
            WPA2,
            Security::Open,
            Security::Wep {
                key: [7; 13],
                long: true,
            },
        ] {
            let mut s = running(security);
            let mut air = Air::default();
            let sealed = from_ap(0x40, &BROADCAST, &body);
            assert_eq!(input(&mut s, &mut air, &sealed, false), None);
            // What the stick did open still goes up.
            let opened = from_ap(0, &BROADCAST, &body[8..]);
            assert!(input(&mut s, &mut air, &opened, true).is_some());
        }
    }

    /// A group message (key 1) of replay counter `counter`, signed and
    /// its key data encrypted as version 1 does it (MD5, RC4).
    fn group_message(s: &Station, counter: u64, key: &[u8]) -> Vec<u8> {
        group_message_at(s, counter, key, 0)
    }

    /// The same, the group key's counter at `rsc`.
    fn group_message_at(s: &Station, counter: u64, key: &[u8], rsc: u64) -> Vec<u8> {
        let descriptor = if s.is_wpa1() { 0xFE } else { 2 };
        // Group, key 1, ack, MIC, secure.
        key_frame(s, descriptor, 0x0390, counter, &[0; 32], rsc, key)
    }

    /// The stick opens frames and checks none of their packet numbers
    /// (its descriptor gives them); the station did not either: a frame
    /// recorded on the air and sent again went up twice.
    #[test]
    fn frames_the_stick_opened_are_not_taken_twice() {
        let mut s = running(WPA2);
        let mut air = Air::default();
        let unicast = from_ap(0, &OWN, &IP);
        let group = from_ap(0, &BROADCAST, &IP);
        for (f, pn, up) in [
            (&unicast, 5, true),
            (&unicast, 5, false),
            (&unicast, 4, false),
            (&unicast, 6, true),
            // Group frames count apart, by key.
            (&group, 3, true),
            (&group, 3, false),
            (&group, 7, true),
        ] {
            let got = input_numbered(&mut s, &mut air, f, true, pn);
            assert_eq!(got.is_some(), up, "{pn}");
        }
    }

    /// A group message handed over again (the access point retransmits
    /// it when the answer is lost; anyone can replay it) installed the
    /// same key again, its counter back at zero: every broadcast frame
    /// recorded since went up again (CVE-2017-13080). And the counter
    /// the message gave for the key was ignored.
    #[test]
    fn a_group_key_handed_over_again_keeps_its_counter() {
        let mut s = running(WPA2_TKIP);
        s.ptk = [0x5C; 64];
        let kde = gtk_kde();
        let mut air = Air::default();
        let f = group_message_at(&s, 1, &kde, 100);
        input(&mut s, &mut air, &f, true);
        assert_eq!(air.keys, [(1, std::vec![0x47; 16])]);
        let group = from_ap(0, &BROADCAST, &IP);
        // At or below the counter the access point gave: old frames.
        assert!(input_numbered(&mut s, &mut air, &group, true, 100).is_none());
        assert!(input_numbered(&mut s, &mut air, &group, true, 101).is_some());
        // The same key again.
        let f = group_message_at(&s, 2, &kde, 0);
        input(&mut s, &mut air, &f, true);
        assert_eq!(air.keys.len(), 1, "installed again");
        assert!(input_numbered(&mut s, &mut air, &group, true, 101).is_none());
        assert_eq!(s.state, State::Run);
    }

    /// WPA with a CCMP group key: a group message whose key data is
    /// shorter than a key had the station read sixteen bytes of it.
    #[test]
    fn a_group_key_too_short_is_refused() {
        let mut s = running(Security::Psk {
            wpa2: false,
            group: Cipher::Ccmp,
            pairwise: Some(Cipher::Tkip),
        });
        s.ptk = [0x5C; 64];
        let f = group_message(&s, 1, &[0xAB; 8]);
        let mut air = Air::default();
        assert_eq!(input(&mut s, &mut air, &f, true), None);
        // Not installed, and not answered either (the access point
        // would take the key for in place): the link starts over.
        assert!(air.sent.is_empty());
        assert!(air.keys.is_empty());
        assert_eq!(s.state, State::Idle);
    }

    /// A message 1 on a running link (anyone can send one: it carries
    /// no integrity code) with the largest replay counter. The station
    /// took the counter as the newest, and refused every genuine frame
    /// after it as replayed; and it checked the next group message
    /// with the keys of the rekey that message 1 began, which the
    /// access point knew nothing of. Either way the next group rekey
    /// failed and the link went down.
    #[test]
    fn a_forged_message_1_does_not_move_the_replay_counter() {
        let mut s = running(WPA2_TKIP);
        s.ptk = [0x5C; 64];
        s.replay = 5u64.to_be_bytes();
        s.replay_active = true;
        let e = raw_key(95, 0x0089, u64::MAX, 0x77);
        let mut air = Air::default();
        input(&mut s, &mut air, &eapol_frame(&e), true);
        // Answered, with its counter.
        assert_eq!(air.sent.len(), 1);
        assert_eq!(air.sent[0][24 + 8 + 9..24 + 8 + 17], [0xFF; 8]);
        // The access point's next group key still goes in.
        let f = group_message(&s, 6, &gtk_kde());
        input(&mut s, &mut air, &f, true);
        assert_eq!(air.keys, [(1, std::vec![0x47; 16])]);
        assert_eq!(s.state, State::Run);
    }

    /// A rekey begun (message 1 on a running link, which anyone can
    /// send) and never finished: its keys stayed, and signed every
    /// handshake after it. The link went down and never came back up
    /// until the rabbit restarted.
    #[test]
    fn a_rekey_left_half_done_does_not_sign_the_next_handshake() {
        let mut s = running(WPA2_TKIP);
        let msg1 = |anonce: u8| eapol_frame(&raw_key(95, 0x0089, 1, anonce));
        let mut air = Air::default();
        input(&mut s, &mut air, &msg1(0x77), true);
        assert!(s.next_ptk.is_some());
        // The link goes down; a new association, a new handshake.
        s.state = State::Eapol;
        s.keys = KeyState::Msg1;
        s.replay_active = false;
        s.ap_keyed = false;
        air.sent.clear();
        input(&mut s, &mut air, &msg1(0x66), false);
        let mut msg2 = air.sent[0][24 + 8..].to_vec();
        let mic: [u8; 16] = msg2[81..97].try_into().unwrap();
        msg2[81..97].fill(0);
        assert_eq!(mic, hmac_md5(&s.ptk[..16], &[&msg2]));
        assert_eq!(s.keys, KeyState::Msg3);
    }

    /// `f` protected with CCMP under `key` (identifier `id`), packet
    /// number `pn`, as the access point sends it on a WPA3 link.
    fn sealed(mut f: Vec<u8>, key: &[u8; 16], id: u8, pn: u64) -> Vec<u8> {
        let len = f.len();
        f.resize(len + ccmp::OVERHEAD, 0);
        let n = ccmp::protect(key, id, pn, &mut f, len);
        f.truncate(n);
        f
    }

    /// A group rekey on a WPA3 link, where the firmware opens the frames
    /// itself: it kept the newest group key alone, and dropped every
    /// broadcast the access point still sent under the one before (it
    /// does until every station has the new one). The stick keeps a key
    /// per identifier; the firmware now does too.
    #[test]
    fn a_wpa3_link_keeps_the_group_key_before_the_newest() {
        let mut s = running(Security::Sae { h2e: false });
        let mut air = Air::default();
        s.install_pairwise(&mut air, false);
        let keys = [(1, [0x47; 16]), (2, [0x48; 16])];
        for (i, k) in keys {
            assert!(s.install_gtk(&mut air, i, &k, 0));
        }
        for (pn, (i, k)) in [(1, keys[0]), (1, keys[1]), (2, keys[0]), (2, keys[1])] {
            let f = sealed(from_ap(0, &BROADCAST, &IP), &k, i, pn);
            assert!(
                input(&mut s, &mut air, &f, false).is_some(),
                "key {i}, {pn}"
            );
        }
    }

    /// A null frame from the access point's address got an answer on
    /// any link, while the check of what comes in clear on a keyed link
    /// looked at the other data frames alone: anyone could have the
    /// rabbit send, under its keys, as often as they liked. A null frame
    /// is never protected, so on a keyed link one from the access point
    /// cannot be told from a forged one: answered on an open link alone
    /// (the stick acknowledges it anyway, which is what an access
    /// point's poll waits for).
    #[test]
    fn a_null_frame_in_clear_is_answered_on_an_open_link_alone() {
        for (security, answers) in [(Security::Open, 1), (WPA2, 0)] {
            let mut s = running(security);
            let mut air = Air::default();
            let f = frame([0x48, 0x02], &OWN, &AP, &AP, &[]);
            input(&mut s, &mut air, &f, false);
            assert_eq!(air.sent.len(), answers, "{:?}", s.security);
        }
    }

    /// 802.1X-2010 numbers its frames version 3, and wpa_supplicant takes
    /// any version: the station took 1 and 2 alone, and never answered
    /// an access point that speaks 3.
    #[test]
    fn an_eapol_frame_of_version_3_is_answered() {
        let mut s = running(WPA2_TKIP);
        s.state = State::Eapol;
        s.keys = KeyState::Msg1;
        let mut e = raw_key(95, 0x0089, 1, 0x77);
        e[0] = 3;
        let mut air = Air::default();
        input(&mut s, &mut air, &eapol_frame(&e), false);
        assert_eq!(air.sent.len(), 1, "message 2");
        assert_eq!(s.keys, KeyState::Msg3);
    }

    /// Message 1 on an open or a WEP link: the station answered it in
    /// clear and put a key in the stick's first slot (a WEP link's own
    /// key, there). The C driver handled EAPOL on WPA links alone.
    #[test]
    fn message_1_on_an_open_or_wep_link_is_ignored() {
        let wep = Security::Wep {
            key: [7; 13],
            long: false,
        };
        for security in [Security::Open, wep] {
            let mut s = running(security);
            let mut air = Air::default();
            let f = eapol_key(&s, 0x008A, 1, &[0x77; 32], &[]);
            assert_eq!(input(&mut s, &mut air, &f, false), None);
            assert!(air.sent.is_empty(), "answered");
            assert!(air.keys.is_empty(), "keyed");
        }
    }

    /// The setup network (master mode) handed EAPOL frames from its
    /// stations to the bytecode; the C driver keeps them, in any mode.
    #[test]
    fn eapol_never_reaches_the_bytecode_in_master_mode() {
        const PHONE: Mac = [2, 0, 0, 0, 0, 0xB2];
        let mut s = running(Security::Open);
        s.mode = Mode::Master;
        s.bssid = OWN;
        s.peers[0] = Peer {
            state: State::Run,
            timer: STA_MAX_IDLE,
            mac: PHONE,
        };
        let mut air = Air::default();
        let mut f = frame([0x08, 0x01], &OWN, &PHONE, &OWN, &LLC_EAPOL);
        f.extend_from_slice(&[2, 1, 0, 0]);
        let before = input(&mut s, &mut air, &f, false);
        f[24..32].copy_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00]);
        assert_eq!(before, None);
        assert!(input(&mut s, &mut air, &f, false).is_some(), "IP goes up");
    }

    /// WPA3: an association refused for now, "come back in" fifty days
    /// (a time interval of 2^32 - 1 units). The multiplication wrapped,
    /// and the station waited in the association state for as long as
    /// the access point (or anyone using its address) asked.
    #[test]
    fn a_comeback_time_too_long_is_a_refusal() {
        for (tu, waits) in [
            (1000u32, true),
            (10_000, true),
            (10_001, false),
            (u32::MAX, false),
        ] {
            let mut s = running(Security::Sae { h2e: false });
            s.state = State::Assoc;
            s.timeout = ASSOC_TIMEOUT;
            let mut f = frame([0x10, 0], &OWN, &AP, &AP, &[0x01, 0, 30, 0, 1, 0xC0]);
            f.extend_from_slice(&[56, 5, 3]);
            f.extend_from_slice(&tu.to_le_bytes());
            let mut air = Air::default();
            input(&mut s, &mut air, &f, false);
            if waits {
                assert_eq!(s.state, State::Assoc);
                assert!(s.timeout <= ASSOC_TIMEOUT + 52);
                assert!(s.retry_assoc_at.is_some());
            } else {
                assert_eq!(s.state, State::Idle);
            }
        }
    }

    /// What `suites` reads in an RSN element's body of CCMP for both
    /// keys, then `akm`: its key management suites and capabilities.
    /// An access point in "WPA3 compatibility": the pre-shared key alone
    /// in its RSN element, SAE in its RSN override element. The offer
    /// the station joins by is the RSN element's; the override's is
    /// kept for the identity card to tell.
    #[test]
    fn an_rsn_override_element_is_read() {
        let suites = [1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0];
        let mut ies = std::vec![48, 20];
        ies.extend_from_slice(&suites);
        ies.extend_from_slice(&[0x00, 0x0F, 0xAC, 2, 0, 0]);
        ies.extend_from_slice(&[221, 24, 0x50, 0x6F, 0x9A, 0x29]);
        ies.extend_from_slice(&suites);
        ies.extend_from_slice(&[0x00, 0x0F, 0xAC, 8, 0xC0, 0]);
        let offer = Offer::from_elements(AP, &ies);
        assert_eq!(offer.rsn.map(|(_, _, akm, _)| akm), Some(1 << 2));
        assert_eq!(offer.over_akm, 1 << 8);
        assert_eq!(offer.over, OVER_SEEN | OVER_SAE);
        assert_eq!(Offer::from_elements(AP, &ies[..22]).over, 0);
    }

    fn rsn_suites(akm: &[u8]) -> Option<(u8, u8, u16, u16)> {
        let mut rsn = std::vec![1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4];
        rsn.extend_from_slice(akm);
        suites(&rsn, [0x00, 0x0F, 0xAC])
    }

    /// An RSN element offering SAE-EXT-KEY (suite 24) alone: the bit of
    /// the suite modulo 16 was set, 8, and the station took the network
    /// for one offering SAE (and 18 for PSK, 2).
    #[test]
    fn a_key_management_suite_past_15_aliases_none() {
        let rsn = rsn_suites(&[2, 0, 0x00, 0x0F, 0xAC, 24, 0x00, 0x0F, 0xAC, 18, 0, 0]);
        let (_, _, akm, _) = rsn.unwrap();
        assert_eq!(akm, 0);
    }

    /// `netAuth` on "Terrier", `AP` on channel 6, with `encryption` as
    /// the scan's byte, the key the setup page derived, and `password`.
    fn joins(s: &mut Station, air: &mut Air, encryption: u8, password: &[u8]) {
        let key: &[u8] = if encryption == CRYPT_NONE {
            &[]
        } else {
            &[0; 32]
        };
        s.auth(
            air, b"Terrier", &AP, &AP, 6, 1, false, encryption, key, password,
        );
    }

    /// Joining a network cleared the stick's key 0 alone: the group
    /// keys of the last network stayed in slots 1 to 3, and the stick
    /// kept opening frames with them.
    #[test]
    fn joining_clears_every_key_slot() {
        let mut s = running(WPA2);
        s.state = State::Idle;
        let mut air = Air::default();
        joins(&mut s, &mut air, CRYPT_NONE, &[]);
        let mut cleared: Vec<u8> = air.keys.iter().map(|(i, _)| *i).collect();
        cleared.sort();
        assert_eq!(cleared, [0, 1, 2, 3]);
        assert!(air.keys.iter().all(|(_, k)| k.is_empty()));
    }

    /// WPA2 with TKIP: key descriptor version 1 (MD5, RC4), which the
    /// tests can build by hand.
    const WPA2_TKIP: Security = Security::Psk {
        wpa2: true,
        group: Cipher::Ccmp,
        pairwise: Some(Cipher::Tkip),
    };

    /// The access point's RSN element (CCMP group, TKIP pairwise, PSK).
    const AP_RSN: [u8; 22] = [
        48, 20, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 1, 0, 0x00, 0x0F, 0xAC, 2, 0,
        0,
    ];

    /// An EAPOL-Key frame from the access point, version 1: `info`
    /// (pairwise, ack, ...), its replay counter, nonce and key data,
    /// which is encrypted (RC4) and signed (MD5) if `s` has keys.
    fn eapol_key(s: &Station, info: u16, counter: u64, nonce: &[u8; 32], data: &[u8]) -> Vec<u8> {
        key_frame(s, 2, info, counter, nonce, 0, data)
    }

    /// The same, of any descriptor type, the group key's counter at
    /// `rsc`.
    fn key_frame(
        s: &Station,
        descriptor: u8,
        info: u16,
        counter: u64,
        nonce: &[u8; 32],
        rsc: u64,
        data: &[u8],
    ) -> Vec<u8> {
        let mut e = std::vec![0u8; 99];
        e[..2].copy_from_slice(&[1, 3]);
        e[4] = descriptor;
        e[5..7].copy_from_slice(&(info | 1).to_be_bytes());
        e[9..17].copy_from_slice(&counter.to_be_bytes());
        e[17..49].copy_from_slice(nonce);
        e[65..73].copy_from_slice(&rsc.to_le_bytes());
        e[97..99].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let mut data = data.to_vec();
        if info & 0x100 != 0 {
            let mut k = [0u8; 32];
            k[16..].copy_from_slice(&s.ptk[16..32]);
            rc4(&k, 256, &mut data);
        }
        e.extend_from_slice(&data);
        let n = e.len() as u16 - 4;
        e[2..4].copy_from_slice(&n.to_be_bytes());
        if info & 0x100 != 0 {
            let mic = hmac_md5(&s.ptk[..16], &[&e]);
            e[81..97].copy_from_slice(&mic);
        }
        eapol_frame(&e)
    }

    /// A station between messages 1 and 3 of its first handshake with
    /// `AP`, which it scanned (`AP_RSN`).
    fn in_handshake() -> (Station, Air) {
        let mut s = running(WPA2_TKIP);
        s.state = State::Eapol;
        s.keys = KeyState::Msg1;
        let air = message_1(&mut s, 0x77, false);
        assert_eq!(s.keys, KeyState::Msg3);
        (s, air)
    }

    /// `s` having scanned `AP` (`AP_RSN`), its message 1 of nonce
    /// `anonce`, `sealed` if the stick opened it.
    fn message_1(s: &mut Station, anonce: u8, sealed: bool) -> Air {
        s.bss = Offer::from_elements(AP, &AP_RSN);
        s.bss_known = true;
        let mut air = Air::default();
        let msg1 = eapol_key(s, 0x0088, 1, &[anonce; 32], &[]);
        input(s, &mut air, &msg1, sealed);
        air
    }

    const MSG3: u16 = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;

    /// Message 3 of the handshake `in_handshake` began, replay counter
    /// `counter`, key data `data`, handed to the station.
    fn message_3(s: &mut Station, air: &mut Air, counter: u64, data: &[u8]) {
        let f = eapol_key(s, MSG3, counter, &[0x77; 32], data);
        input(s, air, &f, false);
    }

    /// Message 3 with `rsn_with_sae`, which the station does not answer:
    /// it stops there.
    fn message_3_offering_wpa3_ends_the_attempt(s: &mut Station, air: &mut Air) {
        air.sent.clear();
        message_3(s, air, 2, &with_gtk(&rsn_with_sae()));
        assert!(air.sent.is_empty(), "answered");
        assert_eq!(s.state, State::Idle);
    }

    /// `AP_RSN` as the genuine element of a network that offers SAE as
    /// well (and protection), which a forged beacon would hide.
    fn rsn_with_sae() -> Vec<u8> {
        let mut rsn = AP_RSN.to_vec();
        rsn[1] = 24;
        rsn[14] = 2;
        rsn.splice(20..20, [0x00, 0x0F, 0xAC, 8]);
        rsn[24] = 0x80;
        rsn
    }

    /// Message 3 without a group key: message 4 went first, the keys
    /// were taken as in place, and the key data was looked at after.
    /// The access point then took the station for ready, and the
    /// rabbit heard no broadcast. Now message 3 is checked whole before
    /// it is answered.
    #[test]
    fn message_3_without_a_group_key_is_not_answered() {
        let (mut s, mut air) = in_handshake();
        air.sent.clear();
        message_3(&mut s, &mut air, 2, &AP_RSN);
        assert!(air.sent.is_empty(), "answered");
        assert_eq!(s.keys, KeyState::Msg3);
        assert_eq!(s.state, State::Eapol);
        // With it, the same message goes through.
        message_3(&mut s, &mut air, 3, &with_gtk(&AP_RSN));
        assert_eq!(air.sent.len(), 1);
        assert_eq!(s.state, State::Run);
        assert!(air.keys.contains(&(1, std::vec![0x47; 16])));
    }

    /// Message 3 brings an RSN element other than the one the scan saw:
    /// the station went on (802.11 says to stop: the beacon may have
    /// been forged to hide the network's WPA3). It now stops, and keeps
    /// what message 3 said for the next attempt.
    #[test]
    fn message_3_with_another_element_ends_the_attempt() {
        let (mut s, mut air) = in_handshake();
        message_3_offering_wpa3_ends_the_attempt(&mut s, &mut air);
        let learned = s.learned.unwrap();
        assert_eq!(learned.bssid, AP);
        assert!(learned.rsn.is_some_and(|(_, _, akm, _)| akm & 1 << 8 != 0));
    }

    /// The network's beacon was crowded out of the offers the scan
    /// remembered (more than 16 secured networks around): its message
    /// 3 was judged a downgrade and the attempt ended, the access point
    /// gave up waiting for message 4 and the boot tried again 20 s
    /// later. Nothing known is no reason to stop...
    #[test]
    fn message_3_of_a_network_the_scan_forgot_is_answered() {
        let (mut s, mut air) = in_handshake();
        s.bss_known = false;
        air.sent.clear();
        message_3(&mut s, &mut air, 2, &with_gtk(&AP_RSN));
        assert_eq!(air.sent.len(), 1, "message 4");
        assert_eq!(s.state, State::Run);
    }

    /// ... unless message 3 shows WPA3, which this attempt would have
    /// used with the passphrase it holds: the next attempt uses it.
    #[test]
    fn message_3_of_a_forgotten_network_offering_wpa3_ends_the_attempt() {
        let (mut s, mut air) = in_handshake();
        s.bss_known = false;
        s.password_len = 8;
        message_3_offering_wpa3_ends_the_attempt(&mut s, &mut air);
        assert!(s.learned.is_some_and(|o| o.rsn.is_some()));
    }

    /// What a message 3 showed of a network (WPA2 and WPA3, here) beat
    /// the scan for ever: once the router offered WPA2 alone, the
    /// station kept running a password exchange no one answered, and
    /// never joined again. An attempt that used it and got no checked
    /// message 3 now forgets it: the next goes by the scan, whose
    /// downgrade message 3 would still show.
    #[test]
    fn what_message_3_showed_goes_once_an_attempt_with_it_fails() {
        let mut s = Station::new();
        s.learned = Some(Offer {
            bssid: AP,
            rsn: rsn_suites(&[1, 0, 0x00, 0x0F, 0xAC, 8, 0xC0, 0]),
            ..Offer::default()
        });
        s.offers[0] = Offer::from_elements(AP, &AP_RSN);
        let mut air = Air::default();
        let mut algorithms = Vec::new();
        for _ in 0..3 {
            air.sent.clear();
            s.state = State::Idle;
            joins(&mut s, &mut air, CRYPT_WPA2 | 0x09, b"carotte1");
            while air.sent.is_empty() {
                s.poll(&mut air);
            }
            algorithms.push(le16(&air.sent[0], 24));
            for _ in 0..=AUTH_TIMEOUT {
                s.tick(&mut air);
            }
            assert_eq!(s.state, State::Idle);
        }
        // SAE, as message 3 said, then the scan's PSK.
        assert_eq!(algorithms, [3, 0, 0]);
    }

    /// A message 3, the access point's own word, says it hashes the
    /// password to the curve, and its commit then comes by hunting and
    /// pecking: a downgrade, which ends the attempt that went by what
    /// message 3 said. The next goes by the scan again, and gets in.
    /// (The fuzzer's access point said so in a message 3's key data.)
    #[test]
    fn an_offer_message_3_said_and_the_access_point_does_not_keep_costs_one_attempt() {
        let mut s = Station::new();
        let sae = rsn_suites(&[1, 0, 0x00, 0x0F, 0xAC, 8, 0xC0, 0]);
        s.learned = Some(Offer {
            bssid: AP,
            rsn: sae,
            h2e: true,
            ..Offer::default()
        });
        s.offers[0] = Offer {
            bssid: AP,
            rsn: sae,
            ..Offer::default()
        };
        let mut air = Air::default();
        let mut statuses = Vec::new();
        for _ in 0..2 {
            air.sent.clear();
            s.state = State::Idle;
            joins(&mut s, &mut air, CRYPT_WPA2 | 0x0A, b"carotte1");
            while air.sent.is_empty() {
                s.poll(&mut air);
            }
            statuses.push(le16(&air.sent[0], 28));
            // The access point's commit, by hunting and pecking.
            let mut body = std::vec![3, 0, 1, 0, 0, 0];
            body.extend_from_slice(&air.sent[0][30..]);
            input(
                &mut s,
                &mut air,
                &frame([0xB0, 0], &OWN, &AP, &AP, &body),
                false,
            );
        }
        assert_eq!(statuses, [126, 0]);
        assert_eq!(s.state, State::Auth, "the exchange goes on");
    }

    /// A message 3 whose elements differ from the beacon's ends the
    /// attempt, and the next goes by what it showed. That one's message
    /// 3 was checked against it byte for byte too: once the access
    /// point's offer had moved again (or a single message 3 of it
    /// carried something more), the next attempt ended as well, though
    /// both messages 3 were the access point's own word and no beacon
    /// was believed. An attempt that went by what a message 3 showed now
    /// checks the next one as one of a network nothing is known of.
    #[test]
    fn a_network_that_changed_its_offer_is_joined_at_the_next_attempt() {
        let mut s = Station::new();
        s.offers[0] = Offer::from_elements(AP, &AP_RSN);
        let mut air = Air::default();
        let mut more = AP_RSN.to_vec();
        more.extend_from_slice(&[244, 1, 0]);
        let mut joined = Vec::new();
        for elements in [more, AP_RSN.to_vec()] {
            s.state = State::Idle;
            joins(&mut s, &mut air, CRYPT_WPA2 | 0x09, &[]);
            s.state = State::Eapol;
            s.keys = KeyState::Msg1;
            let msg1 = eapol_key(&s, 0x0088, 1, &[0x77; 32], &[]);
            input(&mut s, &mut air, &msg1, false);
            message_3(&mut s, &mut air, 2, &with_gtk(&elements));
            joined.push(s.state == State::Run);
        }
        // Not the beacon's: the attempt ends; then the access point's own.
        assert_eq!(joined, [false, true]);
    }

    /// The access point sends message 1 again (message 2 lost): the
    /// station drew a new nonce for each, as if each began a handshake.
    /// One nonce now serves the whole handshake, as in wpa_supplicant.
    #[test]
    fn every_message_1_of_a_handshake_gets_the_same_nonce() {
        let (mut s, mut air) = in_handshake();
        let msg1 = eapol_key(&s, 0x0088, 2, &[0x77; 32], &[]);
        input(&mut s, &mut air, &msg1, false);
        assert_eq!(air.sent.len(), 2);
        let nonce = |f: &Vec<u8>| f[24 + 8 + 17..24 + 8 + 49].to_vec();
        assert_eq!(nonce(&air.sent[0]), nonce(&air.sent[1]));
    }

    /// Between association and message 3 the bytecode's frames went out
    /// in clear, on a WPA link. Only the handshake may.
    #[test]
    fn nothing_but_the_handshake_goes_in_clear() {
        let (mut s, mut air) = in_handshake();
        air.sent.clear();
        assert!(!s.send(&mut air, &IP, &BROADCAST, false));
        assert!(air.sent.is_empty());
        // The null frame carries nothing: it may.
        assert!(s.send(&mut air, &[], &AP, false));
    }

    /// The access point refused the cached key in the 4-way handshake
    /// (it accepted the association, then the handshake failed): the
    /// station came back with the same key every time, forever. And it
    /// kept the key for ever, where access points keep theirs twelve
    /// hours.
    #[test]
    fn a_cached_key_that_fails_or_expires_is_forgotten() {
        let commit_sent = |s: &mut Station, air: &mut Air| {
            air.sent.clear();
            s.state = State::Idle;
            joins(s, air, CRYPT_WPA2 | 0x0A, b"carotte");
            // The commit goes once worked out, a step per poll.
            while air.sent.is_empty() {
                s.poll(air);
            }
            // Algorithm 3: SAE; 0: open, with the cached key.
            le16(&air.sent[0], 24) == 3
        };
        let mut s = Station::new();
        s.offers[0] = Offer {
            bssid: AP,
            rsn: rsn_suites(&[1, 0, 0x00, 0x0F, 0xAC, 8, 0xC0, 0]),
            ..Offer::default()
        };
        let mut air = Air::default();
        s.pmksa = Some((AP, [9; 32], [8; 16], 0));
        assert!(!commit_sent(&mut s, &mut air));
        // That attempt goes nowhere: the next one runs SAE.
        assert!(commit_sent(&mut s, &mut air));
        // A key that worked is kept, for twelve hours.
        s.pmksa = Some((AP, [9; 32], [8; 16], 0));
        s.cached = false;
        assert!(!commit_sent(&mut s, &mut air));
        s.pmksa_proven = true;
        air.now = PMKSA_LIFETIME_MS - 1;
        assert!(!commit_sent(&mut s, &mut air));
        s.pmksa_proven = true;
        air.now = PMKSA_LIFETIME_MS;
        assert!(commit_sent(&mut s, &mut air));
    }

    /// The rekey's message 4 was handed to the stick, and the new key
    /// put in its table straight after; the stick encrypts as it sends,
    /// so on a busy channel message 4 could leave under the new key,
    /// which the access point does not use yet. It now waits for the
    /// frame to leave.
    #[test]
    fn a_rekey_installs_its_key_once_message_4_has_left() {
        let (mut s, mut air, msg3) = rekeying();
        air.calls.clear();
        input(&mut s, &mut air, &msg3, true);
        assert_eq!(air.calls.first(), Some(&'t'), "{:?}", air.calls);
        let key = air.calls.iter().position(|c| *c == 'k').unwrap();
        assert!(air.calls[..key].contains(&'f'), "{:?}", air.calls);
    }

    /// A pairwise rekey on WPA2: the frames the stick opened under the
    /// old key, still queued behind message 3, set the new key's counter
    /// at the old key's numbers, and every frame of the new key, from 1,
    /// was a replay until the next rekey. They are now checked against
    /// the old key's counter (a frame recorded under it still goes once
    /// only), and what follows them against the new one's.
    #[test]
    fn frames_opened_under_the_old_key_leave_the_new_one_s_counter_alone() {
        let mut s = running(WPA2_TKIP);
        s.ptk = [0x5C; 64];
        let mut air = message_1(&mut s, 0x66, true);
        let unicast = from_ap(0, &OWN, &IP);
        assert!(input_numbered(&mut s, &mut air, &unicast, true, 199).is_some());
        let mut signer = s.clone();
        signer.ptk = s.next_ptk.unwrap();
        let msg3 = eapol_key(&signer, MSG3, 2, &[0x66; 32], &with_gtk(&AP_RSN));
        // Two frames behind message 3 in the queue, opened under the
        // old key: the second one the first again.
        air.queued = 2;
        input_numbered(&mut s, &mut air, &msg3, true, 201);
        assert!(s.next_ptk.is_none(), "rekey done");
        assert!(input_numbered(&mut s, &mut air, &unicast, true, 202).is_some());
        assert!(input_numbered(&mut s, &mut air, &unicast, true, 202).is_none());
        for pn in 1..=3 {
            let got = input_numbered(&mut s, &mut air, &unicast, true, pn);
            assert!(got.is_some(), "{pn}");
        }
        assert!(input_numbered(&mut s, &mut air, &unicast, true, 3).is_none());
    }

    /// A scan while an SA Query runs (a deauthentication in clear came,
    /// reason 7: forged, or the access point lost the keys): the scan,
    /// which reads announcements alone, threw the answer away, and its
    /// 1.7 s off the channel ran the procedure's second out. The link
    /// was given up though the access point held it: a forged
    /// deauthentication and a scan ended a protected link. The scan's
    /// time no longer counts, and a request goes again after it.
    #[test]
    fn a_scan_does_not_run_an_sa_query_out() {
        let mut s = running(Security::Sae { h2e: false });
        let mut air = Air::default();
        s.install_pairwise(&mut air, false);
        let deauth = frame([0xC0, 0], &OWN, &AP, &AP, &[7, 0]);
        input(&mut s, &mut air, &deauth, false);
        assert_eq!(s.sa_query.sent, 1);
        air.pause_ms = 1;
        let mut buffer = [0u8; 2400];
        s.scan(&mut air, None, &mut buffer, &mut |_| {});
        assert!(air.now > SA_QUERY_MAX_MS);
        s.poll(&mut air);
        assert_eq!((s.state, s.sa_query.sent), (State::Run, 2));
        // Its answer, under the keys, ends the procedure.
        let [a, b] = s.sa_query.ids[1];
        let answer = frame([0xD0, 0], &OWN, &AP, &AP, &[8, 1, a, b]);
        let f = sealed(answer, &s.soft.as_ref().unwrap().tk, 0, 1);
        input(&mut s, &mut air, &f, false);
        assert_eq!(s.sa_query.sent, 0);
        air.now += SA_QUERY_MAX_MS;
        s.poll(&mut air);
        assert_eq!(s.state, State::Run);
    }

    /// The access point mode answers an authentication of any sequence
    /// number with the next one, as the C did (in 16 bits).
    #[test]
    fn the_access_point_refuses_the_last_sequence_number() {
        let mut s = Station::new();
        let mut air = Air::default();
        s.set_mode(&mut air, true, b"Nabaztag", 4);
        air.sent.clear();
        let f = frame([0xB0, 0], &OWN, &AP, &OWN, &[0, 0, 0xFF, 0xFF, 0, 0]);
        input(&mut s, &mut air, &f, false);
        assert_eq!(air.sent.len(), 1);
        assert_eq!(air.sent[0][26..30], [0, 0, 14, 0]);
    }

    /// A beacon of `AP`: timestamp, interval, capabilities, no element.
    fn beacon() -> Vec<u8> {
        frame([0x80, 0], &BROADCAST, &AP, &AP, &[0; 12])
    }

    /// The access point unheard on a running link: five quiet ticks,
    /// then a probe request to it every other tick, three, and the link
    /// given up at the next; anything from it starts the count again.
    /// (The station kept a running link two minutes without a beacon.)
    #[test]
    fn a_running_link_is_given_up_when_its_access_point_is_gone() {
        let mut s = running(WPA2);
        let mut air = Air::default();
        let probes = |air: &Air| air.sent.iter().filter(|f| f[0] == 0x40).count();
        for _ in 0..5 {
            s.tick(&mut air);
        }
        assert_eq!((s.state, probes(&air)), (State::Run, 0));
        s.tick(&mut air);
        assert_eq!(probes(&air), 1);
        let probe = &air.sent[0];
        assert_eq!((&probe[4..10], &probe[16..22]), (&AP[..], &AP[..]));
        // A beacon: the count starts again.
        input(&mut s, &mut air, &beacon(), false);
        for _ in 0..5 {
            s.tick(&mut air);
        }
        assert_eq!((s.state, probes(&air)), (State::Run, 1));
        for _ in 0..6 {
            s.tick(&mut air);
        }
        assert_eq!((s.state, probes(&air)), (State::Run, 4));
        s.tick(&mut air);
        assert_eq!(s.state, State::Idle);
    }

    /// Frames in clear with the access point's address, which anyone can
    /// send, kept a keyed link "running" after its access point had
    /// gone (WPA3's protection of management frames included): each
    /// started the loss count again, and its strength moved the rate.
    /// Only the access point's announcements, and what its keys opened,
    /// count now.
    #[test]
    fn frames_in_clear_do_not_keep_a_gone_access_point_alive() {
        let forged = [
            from_ap(0, &OWN, &IP),
            frame([0x48, 0x02], &OWN, &AP, &AP, &[]),
            frame([0xD0, 0], &OWN, &AP, &AP, &[8, 0, 1, 2]),
            frame([0xB0, 0], &OWN, &AP, &AP, &[0, 0, 2, 0, 0, 0]),
        ];
        let ticks = LOSS_TICKS + 2 * LOSS_PROBES + 1;
        for security in [WPA2, Security::Sae { h2e: false }] {
            let mut s = running(security);
            let mut air = Air::default();
            for _ in 0..ticks {
                s.tick(&mut air);
                for f in &forged {
                    input(&mut s, &mut air, f, false);
                }
            }
            assert_eq!(s.state, State::Idle, "{security:?}");
        }
        // A frame the stick opened under the keys, its number new, does.
        let mut s = running(WPA2);
        let mut air = Air::default();
        for _ in 0..ticks {
            s.tick(&mut air);
            assert!(input(&mut s, &mut air, &from_ap(0, &OWN, &IP), true).is_some());
        }
        assert_eq!(s.state, State::Run);
    }

    /// Joining an access point that does not answer (it was off): its
    /// beacon heard again, the authentication goes out again, once a
    /// tick at most, without waiting out the two seconds of the attempt.
    #[test]
    fn an_unanswered_authentication_goes_again_when_the_beacon_comes_back() {
        let mut s = running(WPA2);
        s.state = State::Auth;
        s.timeout = AUTH_TIMEOUT;
        s.auth_sent_at = AUTH_TIMEOUT;
        let mut air = Air::default();
        let auths = |air: &Air| air.sent.iter().filter(|f| f[0] == 0xB0).count();
        input(&mut s, &mut air, &beacon(), false);
        assert_eq!(auths(&air), 0, "answered within a tick, maybe");
        s.tick(&mut air);
        input(&mut s, &mut air, &beacon(), false);
        input(&mut s, &mut air, &beacon(), false);
        assert_eq!(auths(&air), 1);
        assert_eq!((s.state, s.timeout), (State::Auth, AUTH_TIMEOUT - 1));
    }

    /// An access point that beacons and never answers: each beacon put
    /// the attempt's two seconds back to their start, and the station
    /// sent its authentication once a tick for ever, never giving up to
    /// try again. A few times now, within the attempt's own time.
    #[test]
    fn an_unanswered_authentication_times_out_while_beacons_come() {
        let mut s = running(WPA2);
        s.state = State::Idle;
        let mut air = Air::default();
        joins(&mut s, &mut air, CRYPT_WPA2 | 0x0A, &[]);
        air.sent.clear();
        for _ in 0..AUTH_TIMEOUT {
            s.tick(&mut air);
            input(&mut s, &mut air, &beacon(), false);
        }
        assert_eq!(s.state, State::Idle);
        let auths = air.sent.iter().filter(|f| f[0] == 0xB0).count();
        assert_eq!(auths, AUTH_RESENDS as usize);
    }

    /// The rate tables as the C driver's cases had them.
    #[test]
    fn the_rates_of_the_mask_are_the_c_driver_s() {
        let cases = [
            (2, 0),
            (4, 1),
            (11, 2),
            (12, 4),
            (18, 5),
            (22, 3),
            (24, 6),
            (36, 7),
            (48, 8),
            (72, 9),
            (96, 10),
            (108, 11),
        ];
        for (bit, (units, stick)) in cases.into_iter().enumerate() {
            assert_eq!(rate_to_mask(units), 1 << bit);
            assert_eq!(mask_rate(1 << bit), (units, stick));
        }
        assert_eq!(rate_to_mask(3), 0);
        assert_eq!(mask_rate(0x003), (2, 0));
        assert_eq!(mask_rate(0x1000), (2, 0));
        // The signal's ladder: every average, against the C's cases.
        let c = |a: i16| match a {
            _ if a >= -65 => 1 << 11,
            -66 => 1 << 10,
            -70..=-67 => 1 << 9,
            -74..=-71 => 1 << 8,
            -77..=-75 => 1 << 7,
            -79..=-78 => 1 << 6,
            -81..=-80 => 1 << 5,
            -84..=-82 => 1 << 2,
            -85 => 1 << 1,
            _ => 1,
        };
        for a in -128..=0i16 {
            let mut s = running(WPA2);
            s.rateset = 0xFFF;
            for _ in 0..RSSI_SAMPLES {
                s.rssi_sample(a);
            }
            assert_eq!(s.txrate, c(a), "{a}");
        }
    }

    // ---- what mutation testing showed no test would notice ----------

    /// A station on a running link that has answered message 1 of a
    /// rekey, and the message 3 the access point then signs with the
    /// new key.
    fn rekeying() -> (Station, Air, Vec<u8>) {
        let mut s = running(WPA2_TKIP);
        s.ptk = [0x5C; 64];
        let air = message_1(&mut s, 0x66, true);
        let mut signer = s.clone();
        signer.ptk = s.next_ptk.unwrap();
        let msg3 = eapol_key(&signer, MSG3, 2, &[0x66; 32], &with_gtk(&AP_RSN));
        (s, air, msg3)
    }

    /// Where an EAPOL-Key frame's integrity code starts in the 802.11
    /// frame `eapol_key` builds.
    const MIC_AT: usize = 24 + 8 + 81;

    /// The integrity code of a handshake message could be anything: no
    /// test sent one that did not check. A message 3 or a group message
    /// with one bit of it off is not answered, and brings no key.
    #[test]
    fn a_handshake_message_whose_integrity_code_is_off_is_dropped() {
        for byte in 0..16 {
            let (mut s, mut air) = in_handshake();
            air.sent.clear();
            air.keys.clear();
            let mut f = eapol_key(&s, MSG3, 2, &[0x77; 32], &with_gtk(&AP_RSN));
            f[MIC_AT + byte] ^= 0x10;
            input(&mut s, &mut air, &f, false);
            assert!(air.sent.is_empty(), "answered, byte {byte}");
            assert!(air.keys.is_empty(), "a key installed, byte {byte}");
            assert_eq!((s.state, s.keys), (State::Eapol, KeyState::Msg3));
            assert!(!s.replay_active);
        }
        let mut s = running(WPA2_TKIP);
        s.ptk = [0x5C; 64];
        let mut air = Air::default();
        let mut f = group_message(&s, 1, &gtk_kde());
        f[MIC_AT + 15] ^= 1;
        input(&mut s, &mut air, &f, true);
        assert!(air.sent.is_empty(), "answered");
        assert!(air.keys.is_empty(), "a group key installed");
        assert!(!s.replay_active);
        // The same message as the access point signed it goes through.
        let f = group_message(&s, 1, &gtk_kde());
        input(&mut s, &mut air, &f, true);
        assert_eq!((air.sent.len(), air.keys.len()), (1, 1));
    }

    /// The first message 4 leaves in clear, as message 3 came (the
    /// access point installs its key on receiving it: all four messages
    /// of a first handshake are unprotected); a rekey's message 4, and
    /// the answer to a group message, leave under the key in use.
    #[test]
    fn handshake_answers_are_sealed_only_on_a_keyed_link() {
        let (mut s, mut air) = in_handshake();
        air.sent.clear();
        message_3(&mut s, &mut air, 2, &with_gtk(&AP_RSN));
        assert_eq!(air.sent.len(), 1, "message 4");
        assert_eq!(air.sent[0][1] & 0x40, 0, "the first message 4 sealed");

        // A rekey: message 3 comes sealed, message 4 goes sealed.
        let (mut s, mut air, msg3) = rekeying();
        air.sent.clear();
        input(&mut s, &mut air, &msg3, true);
        assert_eq!(air.sent.len(), 1, "message 4 of the rekey");
        assert_ne!(air.sent[0][1] & 0x40, 0, "a rekey's message 4 in clear");

        // A group message on the running link: its answer sealed.
        let f = group_message(&s, 3, &gtk_kde());
        air.sent.clear();
        input(&mut s, &mut air, &f, true);
        assert_eq!(air.sent.len(), 1, "the group message's answer");
        assert_ne!(air.sent[0][1] & 0x40, 0, "a group answer in clear");
    }

    /// An association response is the answer to a request: on a running
    /// link, or from another address, it changes nothing. (Unprotected,
    /// anyone can send one: it would put the link back in its handshake
    /// and forget the replay counter.)
    #[test]
    fn an_association_response_nobody_asked_for_changes_nothing() {
        let accepted = [0x01, 0, 0, 0, 1, 0xC0];
        let mut s = running(WPA2);
        s.replay_active = true;
        s.ap_keyed = true;
        let mut air = Air::default();
        let f = frame([0x10, 0], &OWN, &AP, &AP, &accepted);
        input(&mut s, &mut air, &f, false);
        assert_eq!((s.state, s.keys), (State::Run, KeyState::Run));
        assert!(s.replay_active && s.ap_keyed);

        // Associating: one from someone else is not the answer, nor one
        // cut before its status; the access point's is.
        s.state = State::Assoc;
        let other = [0x02, 0, 0, 0, 0, 0xB2];
        let f = frame([0x10, 0], &OWN, &other, &AP, &accepted);
        input(&mut s, &mut air, &f, false);
        assert_eq!(s.state, State::Assoc);
        let f = frame([0x10, 0], &OWN, &AP, &AP, &accepted[..5]);
        input(&mut s, &mut air, &f, false);
        assert_eq!(s.state, State::Assoc);
        let f = frame([0x10, 0], &OWN, &AP, &AP, &accepted);
        input(&mut s, &mut air, &f, false);
        assert_eq!(s.state, State::Eapol);
    }

    /// A WPA3 station on a running link, its keys in place: the
    /// temporal key, and the integrity group key 4 at packet number 10.
    fn wpa3_running() -> (Station, Air, [u8; 16], [u8; 16]) {
        let mut s = running(Security::Sae { h2e: false });
        s.ptk = [0x3A; 64];
        let mut air = Air::default();
        s.install_pairwise(&mut air, false);
        let igtk = [0x19; 16];
        let soft = s.soft.as_mut().unwrap();
        soft.igtk = Some((4, igtk));
        soft.igtk_ipn = 10;
        let tk = soft.tk;
        (s, air, tk, igtk)
    }

    /// The packet number of a frame this firmware protected.
    fn sent_pn(f: &[u8]) -> u64 {
        ccmp::header(f).expect("a protected frame").0
    }

    /// Every frame protected under the pairwise key takes a number of
    /// its own, management frames and data alike: the same number twice
    /// under one key gives the key stream away.
    #[test]
    fn protected_management_and_data_frames_never_share_a_number() {
        let (mut s, mut air, tk, _) = wpa3_running();
        for pn in [1, 2] {
            let ask = frame([0xD0, 0], &OWN, &AP, &AP, &[8, 0, pn as u8, 9]);
            input(&mut s, &mut air, &sealed(ask, &tk, 0, pn), false);
            assert!(s.send(&mut air, &IP, &AP, false));
        }
        assert_eq!(air.sent.len(), 4);
        let numbers: Vec<u64> = air.sent.iter().map(|f| sent_pn(f)).collect();
        assert!(numbers.windows(2).all(|w| w[0] < w[1]), "{numbers:?}");
    }

    /// A protected management frame recorded on the air and sent again
    /// is not believed a second time: an SA Query request gets one
    /// answer, and a deauthentication whose number is not new leaves
    /// the link up.
    #[test]
    fn a_protected_management_frame_sent_again_is_dropped() {
        let (mut s, mut air, tk, _) = wpa3_running();
        let ask = sealed(frame([0xD0, 0], &OWN, &AP, &AP, &[8, 0, 1, 2]), &tk, 0, 5);
        for (again, answers) in [(false, 1), (true, 1)] {
            input(&mut s, &mut air, &ask, false);
            assert_eq!(air.sent.len(), answers, "sent again: {again}");
        }
        let deauth = |pn| sealed(frame([0xC0, 0], &OWN, &AP, &AP, &[3, 0]), &tk, 0, pn);
        for old in [4, 5] {
            input(&mut s, &mut air, &deauth(old), false);
            assert_eq!(s.state, State::Run, "number {old}");
        }
        input(&mut s, &mut air, &deauth(6), false);
        assert_eq!(s.state, State::Idle);
    }

    /// A broadcast deauthentication signed with the integrity group key
    /// `igtk` as key `id`, packet number `ipn`.
    fn group_deauthentication(igtk: &[u8; 16], id: u16, ipn: u64) -> Vec<u8> {
        let mut body = std::vec![3, 0, 76, 16];
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&ipn.to_le_bytes()[..6]);
        body.extend_from_slice(&[0; 8]);
        let mut f = frame([0xC0, 0], &BROADCAST, &AP, &AP, &body);
        let mic = ccmp::bip_mic(igtk, &f);
        let n = f.len();
        f[n - 8..].copy_from_slice(&mic);
        f
    }

    /// The same for the access point's broadcast deauthentications,
    /// signed with the integrity group key: one whose number is not past
    /// the last, or that names another key, is not believed.
    #[test]
    fn a_broadcast_deauthentication_sent_again_is_dropped() {
        let (mut s, mut air, _, igtk) = wpa3_running();
        for (id, ipn) in [(4, 10), (4, 9), (5, 11), (5, 10)] {
            input(
                &mut s,
                &mut air,
                &group_deauthentication(&igtk, id, ipn),
                false,
            );
            assert_eq!(s.state, State::Run, "key {id}, number {ipn}");
        }
        // Signed with another key altogether.
        input(
            &mut s,
            &mut air,
            &group_deauthentication(&[0x1A; 16], 4, 11),
            false,
        );
        assert_eq!(s.state, State::Run);
        input(
            &mut s,
            &mut air,
            &group_deauthentication(&igtk, 4, 11),
            false,
        );
        assert_eq!(s.state, State::Idle);
    }

    /// A packet number is 48 bits: the stick gives its low 16 in one
    /// word and the rest in the other (CCMP), or the TKIP sequence
    /// counter's two low bytes and its four high ones. Past 65 535 the
    /// high ones count: the link must go on, and a replay still be one.
    #[test]
    fn packet_numbers_past_sixteen_bits_keep_counting() {
        let mut s = running(WPA2);
        let mut air = Air::default();
        let f = from_ap(0, &OWN, &IP);
        for (pn, up) in [
            (0xFFFF, true),
            (0x1_0000, true),
            (0x1_0000, false),
            (0xFFFF, false),
            (0x1_0001, true),
            (0x12_3456_789A, true),
            (0x12_3456_7899, false),
            (0xFFFF_FFFF_FFFF, true),
        ] {
            let got = input_numbered(&mut s, &mut air, &f, true, pn);
            assert_eq!(got.is_some(), up, "CCMP {pn:#x}");
        }
        // TKIP: TSC1, WEP seed, TSC0, flags in the first word.
        let mut s = running(WPA2_TKIP);
        for (pn, up) in [
            (0x01FF_u64, true),
            (0x0200, true),
            (0xFFFF, true),
            (0x1_0000, true),
            (0x1_0000, false),
            (0x02FF, false),
            (0xAB_0001_0000, true),
        ] {
            let iv = ((pn >> 8) & 0xFF) as u32 | ((pn & 0xFF) as u32) << 16 | 0x2000_0000;
            let got = input_words(&mut s, &mut air, &f, true, iv, (pn >> 16) as u32);
            assert_eq!(got.is_some(), up, "TKIP {pn:#x}");
        }
    }

    // ---- frames cut short, from anyone: dropped, nothing read past them --

    /// An EAPOL-Key frame that says it is longer than what arrived.
    #[test]
    fn an_eapol_frame_longer_than_what_arrived_is_dropped() {
        for declared in [96u16, 100, 500, u16::MAX - 4, u16::MAX] {
            let mut s = running(WPA2);
            let e = raw_key(declared, 0x038A, 1, 0);
            let mut air = Air::default();
            assert_eq!(input(&mut s, &mut air, &eapol_frame(&e), false), None);
            assert_eq!(s.state, State::Run);
            assert!(air.sent.is_empty(), "declared {declared}");
        }
        // And one cut anywhere before the end of its fixed fields,
        // whatever its length field says.
        let whole = raw_key(95, 0x038A, 1, 0);
        for n in 0..whole.len() {
            let mut s = running(WPA2);
            let mut air = Air::default();
            let got = input(&mut s, &mut air, &eapol_frame(&whole[..n]), false);
            assert_eq!((got, s.state), (None, State::Run), "{n} bytes");
            assert!(air.sent.is_empty(), "{n} bytes");
        }
    }

    /// A beacon or probe response, heard in a scan, whose elements are
    /// empty, too long, or cut: each read only as far as it goes.
    #[test]
    fn a_beacon_with_elements_cut_short_is_read_as_far_as_it_goes() {
        let fixed = [0u8; 12];
        let beacon = |elements: &[u8]| {
            let mut body = fixed.to_vec();
            body.extend_from_slice(elements);
            frame([0x80, 0], &BROADCAST, &AP, &AP, &body)
        };
        let mut s = Station::new();
        // Shorter than its fixed fields: nothing to tell.
        for n in 0..12 {
            let f = frame([0x80, 0], &BROADCAST, &AP, &AP, &fixed[..n]);
            assert!(s.heard(&f, -50).is_none(), "{n} bytes");
        }
        // A name longer than a name can be is no name.
        for n in [33usize, 34, 200] {
            let mut e = std::vec![0, n as u8];
            e.extend(std::iter::repeat_n(b'x', n));
            let r = s.heard(&beacon(&e), -50).unwrap();
            assert_eq!(r.ssid_len, 0, "a name of {n} bytes");
        }
        let r = s.heard(&beacon(&[0, 32, b'x']), -50).unwrap();
        assert_eq!(r.ssid_len, 0, "a name cut short");
        // Empty where a byte is read: the channel, the RSN extension.
        let r = s.heard(&beacon(&[3, 0, 244, 0, 0, 3, b'a', b'b', b'c']), -50);
        let r = r.unwrap();
        assert_eq!((r.channel, r.ssid_len), (0, 3));
        // Vendor elements of every length short of WPA's, and one of
        // another vendor as long as WPA's: none is WPA's.
        for n in 0..=5 {
            let mut e = std::vec![221, n];
            e.extend_from_slice(&[0x00, 0x50, 0xF2, 0x01, 0x01][..n as usize]);
            let r = s.heard(&beacon(&e), -50).unwrap();
            assert_eq!(r.encryption, CRYPT_NONE, "{n} bytes");
        }
        let other = [221, 6, 0x00, 0x50, 0xF2, 0x02, 1, 0];
        assert_eq!(
            s.heard(&beacon(&other), -50).unwrap().encryption,
            CRYPT_NONE
        );
        assert!(s.offers.iter().all(|o| o.wpa.is_none() && o.rsn.is_none()));
        // An RSN element cut anywhere: seen, and not understood.
        let rsn = AP_RSN;
        for n in 0..rsn.len() - 2 {
            let mut e = std::vec![48, n as u8];
            e.extend_from_slice(&rsn[2..2 + n]);
            let r = s.heard(&beacon(&e), -50).unwrap();
            if n < 18 {
                assert_eq!(r.encryption, CRYPT_UNSUPPORTED, "{n} bytes");
            }
        }
    }

    /// A refusal "come back later" whose time element is empty, short
    /// or of another kind is a refusal; so is one behind an empty
    /// element.
    #[test]
    fn a_comeback_element_cut_short_is_a_refusal() {
        let cases: [&[u8]; 7] = [
            &[],
            &[56],
            &[56, 0],
            &[56, 4, 3, 1, 0, 0],
            &[56, 5, 4, 1, 0, 0, 0],
            &[1, 0, 56, 5, 2, 1, 0, 0, 0],
            &[56, 5, 3, 1, 0],
        ];
        for elements in cases {
            let mut s = running(Security::Sae { h2e: false });
            s.state = State::Assoc;
            let mut f = frame([0x10, 0], &OWN, &AP, &AP, &[0x01, 0, 30, 0, 1, 0xC0]);
            f.extend_from_slice(elements);
            let mut air = Air::default();
            input(&mut s, &mut air, &f, false);
            assert_eq!(s.state, State::Idle, "{elements:?}");
            assert!(s.retry_assoc_at.is_none());
        }
        // Behind an empty element, a whole one is still found.
        let mut s = running(Security::Sae { h2e: false });
        s.state = State::Assoc;
        let mut f = frame([0x10, 0], &OWN, &AP, &AP, &[0x01, 0, 30, 0, 1, 0xC0]);
        f.extend_from_slice(&[1, 0, 56, 5, 3, 100, 0, 0, 0]);
        input(&mut s, &mut Air::default(), &f, false);
        assert!(s.state == State::Assoc && s.retry_assoc_at.is_some());
    }

    /// A station that has sent its commit to `AP`, hashing to the curve
    /// or not, and waits for the answer.
    fn committed(h2e: bool) -> (Station, Air) {
        let mut s = Station::new();
        s.offers[0] = Offer {
            bssid: AP,
            rsn: rsn_suites(&[1, 0, 0x00, 0x0F, 0xAC, 8, 0xC0, 0]),
            h2e,
            ..Offer::default()
        };
        let mut air = Air::default();
        joins(&mut s, &mut air, CRYPT_WPA2 | 0x0A, b"carotte-violette");
        for _ in 0..100_000 {
            if s.sae.is_some() {
                break;
            }
            s.poll(&mut air);
        }
        assert!(s.sae.is_some() && s.state == State::Auth);
        assert_eq!(air.sent.len(), 1, "the commit");
        (s, air)
    }

    /// The access point's "send it again with this token" (status 76),
    /// group 19, then `rest`.
    fn token_request(rest: &[u8]) -> Vec<u8> {
        let mut body = std::vec![3, 0, 1, 0, 76, 0, 19, 0];
        body.extend_from_slice(rest);
        frame([0xB0, 0], &OWN, &AP, &AP, &body)
    }

    /// The anti-clogging token an access point under load asks to see
    /// again: in a container element when hashing to the curve, which
    /// anyone can send cut short, empty or lying about its length.
    #[test]
    fn a_token_request_cut_short_is_dropped_and_a_whole_one_answered() {
        let cut: [&[u8]; 7] = [
            &[],
            &[255],
            &[255, 0],
            &[255, 0, 93],
            &[255, 5, 93, 1, 2],
            &[255, 255, 93, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            &[255, 3, 92, 0xAA, 0xBB],
        ];
        for rest in cut {
            let (mut s, mut air) = committed(true);
            input(&mut s, &mut air, &token_request(rest), false);
            assert_eq!(air.sent.len(), 1, "answered {rest:?}");
            assert_eq!(s.state, State::Auth);
        }
        // Whole: the commit again, the token behind it as it came.
        let (mut s, mut air) = committed(true);
        input(
            &mut s,
            &mut air,
            &token_request(&[255, 3, 93, 0xAA, 0xBB]),
            false,
        );
        assert_eq!(air.sent.len(), 2);
        let (first, again) = (air.sent[0].clone(), air.sent[1].clone());
        assert_eq!(again[..first.len()][24..], first[24..]);
        assert_eq!(again[first.len()..], [255, 3, 93, 0xAA, 0xBB]);
        // An empty token is one too; a long one is cut to what is kept.
        input(&mut s, &mut air, &token_request(&[255, 1, 93]), false);
        assert_eq!(air.sent[2].len(), first.len());
        let mut long = std::vec![255, 101, 93];
        long.extend([0x5A; 100]);
        input(&mut s, &mut air, &token_request(&long), false);
        assert_eq!(air.sent[3].len(), first.len() + 3 + 64);

        // By hunting and pecking the token follows the group, bare.
        let (mut s, mut air) = committed(false);
        input(&mut s, &mut air, &token_request(&[1, 2, 3]), false);
        let (first, again) = (air.sent[0].clone(), air.sent[1].clone());
        assert_eq!(again[24..32], first[24..32]);
        assert_eq!(again[32..35], [1, 2, 3]);
        assert_eq!(again[35..], first[32..]);
        // Cut before the group: the commit again, no token.
        let mut f = token_request(&[]);
        f.truncate(30);
        input(&mut s, &mut air, &f, false);
        assert_eq!(air.sent[2].len(), first.len());
        // Once our confirm has gone, no token is asked any more.
        s.sae.as_mut().unwrap().confirmed = true;
        input(&mut s, &mut air, &token_request(&[1, 2, 3]), false);
        assert_eq!(s.state, State::Idle, "a refusal by then");
    }
}
