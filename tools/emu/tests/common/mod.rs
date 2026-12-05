//! What the acceptance tests share: the firmwares and where they are,
//! the rabbit's home network and the phone that visits it, the waits.
//! Each test binary compiles this on its own and uses a part of it.
#![allow(dead_code)]

pub mod bc;

use nabemu::air::{AccessPoint, ApEvent, Security, Wpa3};
use nabemu::config::{Config, Wifi};
use nabemu::lan::{GATEWAY_IP, GATEWAY_MAC, LEASE_IP, Lan, Request, Response};
use nabemu::visitor::Visitor;
use nabemu::vs1003::Format;
use nabemu::{DEFAULT_MAC, Machine, Snapshot, metal};

/// The home network: its name, its access point, its passphrase.
pub const SSID: &str = "Terrier";
pub const BSSID: [u8; 6] = [2, 0, 0, 0, 0, 0xA1];
pub const PASSPHRASE: &str = "carotte-violette";

/// The phone that joins the rabbit's own networks.
pub const PHONE: [u8; 6] = [2, 0, 0, 0, 0, 0xB2];

/// A tag held in front of the rabbit.
pub const UID: [u8; 8] = [0xD0, 0x02, 0x1A, 0x03, 0x52, 0xC4, 0x66, 0x7F];

/// lapin's rescue core: the first 20 KB of its image.
pub const RESCUE: usize = 20 * 1024;
/// The first sector of lapin's application, right after its rescue
/// core: erased, the application is gone.
pub const APPLICATION_HEAD: std::ops::Range<usize> = RESCUE..RESCUE + 4096;

/// Top of the internal RAM, where both stacks start (`lapin/fw/link.x`).
pub const STACK_TOP: u32 = 0x1000_4000;
/// The interrupt stack has 1 KB, the program the next 12 KB.
pub const IRQ_FLOOR: u32 = STACK_TOP - 0x400;
pub const PROGRAM_FLOOR: u32 = IRQ_FLOOR - 12 * 1024;
/// Half the watchdog's period: room for a real rabbit slower than this one.
pub const WATCHDOG_BUDGET_MS: u64 = 1045;
/// The processor modes whose stacks are watched (`Machine::stack_low`).
pub const IRQ: usize = 0x12;
pub const SYSTEM: usize = 0x1F;

pub const AMBER: [u8; 3] = [126, 16, 0];
pub const GREEN: [u8; 3] = [0, 126, 0];

/// What the loudspeaker plays a tone as: 16-bit samples at 8 kHz.
pub const PCM_8K: Format = Format::Wav {
    sample_rate: 8000,
    channels: 1,
    bits: 16,
    adpcm: false,
};

/// A file of `artifacts/`.
pub fn artifact(name: &str) -> Vec<u8> {
    let path = format!("{}/../../artifacts/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The C firmware the rabbits run, whichever one the tests are on.
pub fn r3() -> Vec<u8> {
    artifact("Nab-wpa23-gtk-r3.sim")
}

/// Violet's own firmware, the IAR build with its boot bytecode 0.0.0.12
/// (`Hardware/Outils/DemoFichiers/Boot/boot_v12.sim` of the sources
/// Violet published), when a copy is in `artifacts/`: it is not in the
/// repository, and the tests that want it skip without it, whatever
/// `NABEMU_REQUIRE_IMAGES` says.
pub const VIOLET: &str = "Violet-boot-v12.sim";
pub fn violet() -> Option<Vec<u8>> {
    let path = format!("{}/../../artifacts/{VIOLET}", env!("CARGO_MANIFEST_DIR"));
    let found = std::fs::read(&path).ok();
    if found.is_none() {
        eprintln!("skipped: no {path}");
    }
    found
}

/// A file of lapin's build (`lapin/build.sh`), when it is there: it
/// needs a nightly toolchain, and the tests that want it are skipped
/// without it (or fail, with `NABEMU_REQUIRE_IMAGES`:
/// [`nabemu::testing::missing`]).
pub fn lapin_target(file: &str) -> Option<Vec<u8>> {
    let path = format!("{}/../../lapin/target/{file}", env!("CARGO_MANIFEST_DIR"));
    let found = std::fs::read(&path).ok();
    if found.is_none() {
        nabemu::testing::missing(&format!("lapin is not built: no {path}"));
    }
    found
}

/// The address of the lapin application's static whose mangled name
/// ends with `suffix`, from its ELF.
pub fn lapin_static(suffix: &str) -> Option<u32> {
    let elf = lapin_target("thumbv4t-none-eabi/release/lapin")?;
    let elf = nabemu::elf::Elf::parse(&elf)?;
    elf.symbols
        .iter()
        .find(|(_, name)| name.ends_with(suffix))
        .map(|(addr, _)| *addr)
}

/// Move the lapin application's clock (`timer::MILLIS`, in the internal
/// RAM) `ms` on at once, as if that long had gone by unnoticed: for the
/// tests of what happens after minutes, without emulating them.
pub fn lapin_clock_forward(m: &mut nabemu::Machine, ms: u32) -> Option<()> {
    let at = (lapin_static("5timer6MILLIS")? - 0x1000_0000) as usize;
    let word: &mut [u8; 4] = (&mut m.soc.iram[at..at + 4]).try_into().ok()?;
    *word = u32::from_le_bytes(*word).wrapping_add(ms).to_le_bytes();
    Some(())
}

/// lapin's whole image: the rescue core, then the application.
pub fn lapin() -> Option<Vec<u8>> {
    lapin_target("lapin-full.bin")
}

/// The image of the firmware under test when that is lapin: the tests
/// of what r3 does not have skip on r3.
pub fn lapin_under_test() -> Option<Vec<u8>> {
    nabemu::testing::is_lapin().then(nabemu::testing::image)
}

/// Garenne, the rabbit's real application bytecode. It lives in another
/// repository: its build is `NABEMU_GARENNE` when that is set, else
/// `garenne/build/garenne.bin` in the checkout of clapier beside this
/// repository's main checkout (found from git's common directory, so
/// that a worktree finds it too); `scripts/garenne.sh` fetches the
/// release the CI uses. Without either, the tests that want it skip,
/// and say where they looked (or fail, with `NABEMU_REQUIRE_IMAGES`).
pub fn garenne() -> Option<Vec<u8>> {
    let path = match std::env::var_os("NABEMU_GARENNE") {
        Some(path) => std::path::PathBuf::from(path),
        None => main_checkout().join("../clapier/garenne/build/garenne.bin"),
    };
    let found = std::fs::read(&path).ok();
    if found.is_none() {
        nabemu::testing::missing(&format!("no garenne build at {}", path.display()));
    }
    found
}

/// This repository's main checkout: where git's common directory (the
/// `.git` a worktree points back to) lies, or, when git cannot say,
/// the repository this test was built in.
pub fn main_checkout() -> std::path::PathBuf {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let here = std::fs::canonicalize(here).unwrap_or_else(|_| here.into());
    let common = std::process::Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(&here)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| std::path::PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    match common.as_deref().and_then(std::path::Path::parent) {
        Some(main) => main.to_path_buf(),
        None => here.join("../.."),
    }
}

/// MPEG-1 layer III frames, 128 kb/s at 44.1 kHz, silent: what a
/// streamed sound looks like to the codec.
pub fn mp3(seconds: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..seconds * 38 {
        let mut frame = vec![0u8; 417];
        frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x64]);
        out.extend(frame);
    }
    out
}

/// Garenne's server, as the settings name it (`192.168.1.1/vl`, on the
/// home network): garenne for its bytecode, and four seconds of MP3 for
/// `stream.mp3`, which `grn1 play /vl/stream.mp3` asks for.
pub fn garenne_and_a_stream(m: &mut Machine, bytecode: Vec<u8>) {
    let mut config = Config::new(SSID, wpa2().0);
    config.server = "192.168.1.1/vl".into();
    config.install(&mut m.soc.flash);
    let sound = mp3(4);
    let mut lan = Lan::new();
    lan.handler = Box::new(move |r| {
        if r.target.contains("stream.mp3") {
            Response::ok(sound.clone())
        } else {
            Response::ok(bytecode.clone())
        }
    });
    m.lan = Some(lan);
}

/// What garenne broadcast on its log port, UDP 9999, a line each.
pub fn garenne_log(m: &Machine) -> Vec<String> {
    m.lan
        .as_ref()
        .unwrap()
        .datagrams
        .iter()
        .filter(|d| d.to_port == 9999)
        .map(|d| String::from_utf8_lossy(&d.payload).into_owned())
        .collect()
}

/// A board flashed with `image`, not started. A lapin there has held
/// a link before, as a rabbit long in use: the last word of its
/// settings sector says so (`lapin/fw/src/first.rs`), and it never
/// opens its setup network by itself. [`newly_flashed`] is the rabbit
/// that just took the image.
pub fn machine(image: &[u8]) -> Machine {
    let mut m = newly_flashed(image);
    let app = &m.soc.flash[RESCUE..RESCUE + 12];
    if app[..4] == *b"LAPA" {
        let crc: [u8; 4] = app[8..].try_into().unwrap();
        let settings = nabemu::config::OFFSET;
        m.soc.flash[settings + 4092..settings + 4096].copy_from_slice(&crc);
    }
    m
}

/// A board flashed with `image`, not started, its settings sector as
/// erased: a lapin there is at its first start.
pub fn newly_flashed(image: &[u8]) -> Machine {
    Machine::from_file(image).0
}

/// A board flashed with the firmware under test (`nabemu::testing`).
pub fn under_test() -> Machine {
    machine(&nabemu::testing::image())
}

/// A board flashed with `image`, that boots `bytecode` from the open
/// network (`Machine::serve`).
pub fn serving(image: &[u8], bytecode: &[u8]) -> Machine {
    let mut m = machine(image);
    m.serve(bytecode);
    m
}

/// The settings of a network and the access point's security for it,
/// the same passphrase or key on both sides.
pub fn open() -> (Wifi, Security) {
    (Wifi::Open, Security::Open)
}

pub fn wpa() -> (Wifi, Security) {
    let passphrase = PASSPHRASE.into();
    (Wifi::Wpa { passphrase }, Security::wpa(PASSPHRASE))
}

pub fn wpa2() -> (Wifi, Security) {
    let passphrase = PASSPHRASE.into();
    (Wifi::Wpa2 { passphrase }, Security::wpa2(PASSPHRASE))
}

pub fn wep(key: &str, shared_auth: bool) -> (Wifi, Security) {
    let wifi = Wifi::Wep {
        key: key.into(),
        shared_auth,
    };
    let security = Security::Wep {
        key: key.as_bytes().to_vec(),
        shared_auth,
    };
    (wifi, security)
}

/// The home network's access point, on channel 6.
pub fn terrier(security: Security) -> AccessPoint {
    AccessPoint::new(SSID, BSSID, 6, security)
}

/// A board flashed with `image`, set up for the home network, which
/// is in range: settings and access point from `network`.
pub fn on_network(image: &[u8], (wifi, security): (Wifi, Security)) -> Machine {
    let mut m = machine(image);
    Config::new(SSID, wifi).install(&mut m.soc.flash);
    m.air.push(terrier(security));
    m
}

/// The same with a WPA3-only access point: the settings say WPA2, the
/// passphrase is the same, and the rabbit finds WPA3 on the air.
pub fn on_wpa3_network(image: &[u8]) -> Machine {
    let mut m = on_network(image, wpa2());
    m.air[0].wpa3 = Wpa3::Only;
    m
}

/// A server that answers every request with `body`, as it is.
pub fn serve(m: &mut Machine, body: Vec<u8>) {
    let mut lan = Lan::new();
    lan.handler = Box::new(answering(body));
    m.lan = Some(lan);
}

/// That server's handler, as it starts: for a copy of a machine
/// (`Snapshot::resume_serving`).
pub fn answering(body: Vec<u8>) -> impl FnMut(&Request) -> Response {
    move |_| Response::ok(body.clone())
}

/// A server that answers the first request with `first` (a bytecode),
/// and every later one with a program that prints 4242.
pub fn serve_first(m: &mut Machine, first: &[u8]) {
    let mut lan = Lan::new();
    lan.handler = Box::new(first_then_4242(first));
    m.lan = Some(lan);
}

/// That server's handler, as it starts.
pub fn first_then_4242(first: &[u8]) -> impl FnMut(&Request) -> Response + use<> {
    let first = metal::boot_response(first);
    let later = metal::boot_response(&metal::print_number(4242));
    let mut served = false;
    move |_| {
        if std::mem::replace(&mut served, true) {
            Response::ok(later.clone())
        } else {
            Response::ok(first.clone())
        }
    }
}

/// Run the board `ms` milliseconds more.
pub fn wait(m: &mut Machine, ms: u64) {
    m.run_until_ms(m.soc.millis() + ms);
}

/// Run until `done`, looking every 20 ms, within `limit_ms` from now,
/// or fail with what the access point saw and the console; the time it
/// was done.
pub fn until(m: &mut Machine, limit_ms: u64, what: &str, done: impl Fn(&Machine) -> bool) -> u64 {
    until_every(m, 20, limit_ms, what, done)
}

/// The same, looking every `step_ms`: finer, for a test that times
/// what it waits for.
pub fn until_every(
    m: &mut Machine,
    step_ms: u64,
    limit_ms: u64,
    what: &str,
    done: impl Fn(&Machine) -> bool,
) -> u64 {
    let by = m.soc.millis() + limit_ms;
    until_by(m, by, step_ms, what, done)
}

/// The same, by a time on the board's clock.
pub fn until_by(
    m: &mut Machine,
    by_ms: u64,
    step_ms: u64,
    what: &str,
    done: impl Fn(&Machine) -> bool,
) -> u64 {
    while look(m, by_ms, step_ms, what, &done) {}
    m.soc.millis()
}

/// One look of `until_by`: false once `done`, else `step_ms` more, but
/// never past `by_ms`: the last look is at `by_ms` itself, so that what
/// is done later than that fails, however long the steps.
pub fn look(
    m: &mut Machine,
    by_ms: u64,
    step_ms: u64,
    what: &str,
    done: impl Fn(&Machine) -> bool,
) -> bool {
    if done(m) {
        return false;
    }
    let now = m.soc.millis();
    assert!(
        now < by_ms,
        "{what}: not by {by_ms} ms\nap: {:?}\n{}",
        m.air.first().map(|ap| &ap.events),
        m.console()
    );
    wait(m, step_ms.min(by_ms - now));
    true
}

/// Whether the rabbit restarted, for whatever reason.
pub fn restarted(m: &Machine) -> bool {
    !m.events.is_empty()
}

/// Whether the access point lets the rabbit's traffic through.
pub fn authorized(m: &Machine) -> bool {
    m.air[0].is_authorized(DEFAULT_MAC)
}

/// Whether the access point reported `event`.
pub fn ap_saw(m: &Machine, event: &ApEvent) -> bool {
    m.air[0].events.contains(event)
}

/// How many times the access point reported `event`.
pub fn ap_count(m: &Machine, event: &ApEvent) -> usize {
    m.air[0].events.iter().filter(|e| *e == event).count()
}

/// How many handshakes the rabbit completed with the access point.
pub fn handshakes(m: &Machine) -> usize {
    ap_count(m, &ApEvent::HandshakeComplete { sta: DEFAULT_MAC })
}

/// How many WPA3 password exchanges the access point completed.
pub fn sae_exchanges(m: &Machine) -> usize {
    m.air[0]
        .events
        .iter()
        .filter(|e| matches!(e, ApEvent::SaeComplete { .. }))
        .count()
}

/// Whether the rabbit's IP traffic reached the wire: its DHCP request
/// went through the access point, encryption working both ways.
pub fn ip_on_the_wire(m: &Machine) -> bool {
    m.air[0].uplink.iter().any(|f| f[12..14] == [0x08, 0x00])
}

/// An ARP request from the gateway for the rabbit's address, an
/// Ethernet frame sent to `to`.
pub fn arp_request(to: [u8; 6]) -> Vec<u8> {
    let mut f = to.to_vec();
    f.extend_from_slice(&GATEWAY_MAC);
    f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    f.extend_from_slice(&GATEWAY_MAC);
    f.extend_from_slice(&GATEWAY_IP);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&LEASE_IP);
    f
}

/// How many ARP replies the rabbit sent up through the access point.
pub fn arp_replies(m: &Machine) -> usize {
    m.air[0]
        .uplink
        .iter()
        .filter(|e| e.len() >= 22 && e[12..14] == [0x08, 0x06] && e[20..22] == [0, 2])
        .count()
}

/// Where `needle` first is in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Whether a program that prints 7770 first, then 8880 last, started.
pub fn program_started(m: &Machine) -> bool {
    find(&m.soc.uart_tx, b"7770").is_some()
}

/// Whether it ended.
pub fn program_ended(m: &Machine) -> bool {
    find(&m.soc.uart_tx, b"8880").is_some()
}

/// The numbers it printed between 7770 and 8880, in its last run.
pub fn printed(m: &Machine) -> Vec<i64> {
    let c = m.console();
    let from = c.rfind("7770").expect("the program ran") + 4;
    let to = c[from..].find("8880").map_or(c.len(), |i| from + i);
    c[from..to]
        .split_whitespace()
        .filter_map(|w| w.parse().ok())
        .collect()
}

/// An Ethernet frame for the rabbit of a kind no one handles (0x88B5),
/// `len` bytes of payload: for the bytecode's frame callback.
pub fn frame_for_the_bytecode(len: usize) -> Vec<u8> {
    let mut eth = DEFAULT_MAC.to_vec();
    eth.extend_from_slice(&[2, 0, 0, 0, 0, 0x55, 0x88, 0xB5]);
    eth.extend(std::iter::repeat_n(0x5A, len));
    eth
}

/// A WAV header for one channel: format `tag` (1 PCM, 0x11 IMA ADPCM),
/// `bits` a sample at `rate` hertz, `byte_rate` bytes a second, `align`
/// bytes a block, then `len` bytes of samples (`u32::MAX`: no end).
pub fn wav_header(tag: u16, bits: u16, rate: u32, byte_rate: u32, align: u16, len: u32) -> Vec<u8> {
    let mut h = b"RIFF".to_vec();
    h.extend(len.saturating_add(36).to_le_bytes());
    h.extend(b"WAVEfmt ");
    h.extend(16u32.to_le_bytes());
    h.extend(tag.to_le_bytes());
    h.extend(1u16.to_le_bytes());
    h.extend(rate.to_le_bytes());
    h.extend(byte_rate.to_le_bytes());
    h.extend(align.to_le_bytes());
    h.extend(bits.to_le_bytes());
    h.extend(b"data");
    h.extend(len.to_le_bytes());
    h
}

/// The same for 16-bit samples at 8 kHz: 16 KB a second.
pub fn pcm_8k_header(len: u32) -> Vec<u8> {
    wav_header(1, 16, 8000, 16_000, 2, len)
}

/// `run` for each of `items`, each on its own thread, all at once: one
/// test, every core. What each gave, in their order.
pub fn in_parallel<T: Send, R: Send>(
    items: impl IntoIterator<Item = T>,
    run: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    let run = &run;
    std::thread::scope(|s| {
        let runs: Vec<_> = items
            .into_iter()
            .map(|item| s.spawn(move || run(item)))
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    })
}

/// The cases of a sweep, each going on from its own point of one run,
/// none of them running again what leads there. The run is `m`, which
/// `turn` drives one turn of the test's own loop at a time (false once
/// that loop is over); a snapshot is taken before each turn, and a case
/// whose point a turn reaches (`reached`, after it) goes on from the
/// snapshot before that turn, with `case`, on a thread of its own: it
/// runs that turn again, as it would have from power-on, and then the
/// rest of its own. The points are in the order the run reaches them;
/// those it never reaches go on from before its last turn. What each
/// case gave, in the order of `points`.
pub fn from_each_point<P: Copy + Send, R: Send>(
    m: &mut Machine,
    points: &[P],
    mut turn: impl FnMut(&mut Machine) -> bool,
    reached: impl Fn(&Machine, P) -> bool,
    case: impl Fn(&Snapshot, P) -> R + Sync,
) -> Vec<R> {
    let case = &case;
    std::thread::scope(|s| {
        let mut cases = Vec::new();
        let mut before = std::sync::Arc::new(m.snapshot());
        while cases.len() < points.len() {
            let going = turn(m);
            while let Some(&point) = points.get(cases.len())
                && (!going || reached(m, point))
            {
                let from = before.clone();
                cases.push(s.spawn(move || case(&from, point)));
            }
            if going && cases.len() < points.len() {
                before = std::sync::Arc::new(m.snapshot());
            }
        }
        cases.into_iter().map(|c| c.join().unwrap()).collect()
    })
}

/// The last time a bytecode measured and printed: `time_ms` before,
/// minus `time_ms` after, so a negative number.
pub fn time_printed(m: &Machine) -> Option<u64> {
    m.console()
        .lines()
        .filter_map(|l| l.strip_prefix('-')?.parse::<u64>().ok())
        .next_back()
}

/// Processor cycles as milliseconds of the board's clock.
pub fn ms(cycles: u64) -> u64 {
    cycles * 1000 / nabemu::soc::CLOCK_HZ
}

/// Sample `i` of a 500 Hz note at 8 kHz, as whistled at the microphone.
pub fn note(i: usize) -> i16 {
    (12000.0 * (i as f64 * 500.0 * std::f64::consts::TAU / 8000.0).sin()) as i16
}

/// `heard` is the note again: loud, and sixteen samples to a period,
/// so each sample the opposite of the one 8 before.
pub fn assert_the_note(heard: &[i16]) {
    let loud = heard.iter().filter(|s| s.unsigned_abs() > 6000).count();
    assert!(
        loud > heard.len() / 4,
        "the note is there: {loud} loud samples of {}",
        heard.len()
    );
    let opposite = heard
        .windows(9)
        .filter(|w| (w[0] as i32 + w[8] as i32).abs() < 3000)
        .count();
    assert!(
        opposite > heard.len() * 3 / 4,
        "{opposite} of {} samples keep the period",
        heard.len()
    );
}

/// Press the head button for `held_ms`, then leave it for `then_ms`.
pub fn press(m: &mut Machine, held_ms: u64, then_ms: u64) {
    m.soc.board.button = true;
    wait(m, held_ms);
    m.soc.board.button = false;
    wait(m, then_ms);
}

/// A rabbit started with its button held for more than seven seconds
/// of its bytecode, in its factory test. (lapin's rescue core keeps
/// the first second and a half of a button held at power-on for its own
/// gesture: `hardening.rs`.)
pub fn in_factory_test(image: &[u8]) -> Machine {
    let mut m = machine(image);
    press(&mut m, 9500, 500);
    m
}

/// The rabbit started with its button held, in setup mode, until its
/// scan of the networks around is listed.
pub fn scan_in_setup_mode(m: &mut Machine) {
    press(m, 2000, 0);
    until(m, 30_000, "the scan listed", |m| {
        m.console().contains("-------------gomaster")
    });
}

/// A rabbit started with its button held, in setup mode, and a phone
/// looking for it.
pub fn in_setup_mode(image: &[u8]) -> Machine {
    let mut m = machine(image);
    press(&mut m, 2000, 0);
    phone_looks_for(&mut m, "Nabaztag");
    m
}

/// A board flashed with `image`, `prepare`d before it starts, started
/// with its button held, in setup mode, and a phone on its network with
/// an address.
pub fn in_setup_mode_with(image: &[u8], prepare: impl FnOnce(&mut Machine)) -> Machine {
    let mut m = machine(image);
    prepare(&mut m);
    press(&mut m, 2000, 0);
    phone_looks_for(&mut m, "Nabaztag");
    phone_gets_an_address(&mut m);
    m
}

/// The bytecode handed an image that the firmware refused went on (it
/// prints 4243 after `flashFirmware`): no restart, nothing written.
pub fn refused_and_went_on(m: &mut Machine, what: &str) {
    until(m, 60_000, "the bytecode going on", |m| {
        m.console().contains("4243")
    });
    assert_eq!(m.events, [], "{what}: restarted");
    let ops = m.soc.flash_erases + m.soc.flash_programs;
    assert_eq!(ops, 0, "{what}: something written");
}

/// Wait for the phone to get an address from the rabbit in setup mode.
pub fn phone_gets_an_address(m: &mut Machine) {
    until_by(m, 30_000, 20, "an address for the phone", |m| {
        phone(m).address.is_some()
    });
}

/// The whole first-time setup: the rabbit in setup mode, the home
/// network in range, its settings typed in the page from a phone. The
/// rabbit's answer to them, once it has joined the network.
pub fn set_up_from_the_page(image: &[u8]) -> (Machine, String) {
    let mut m = in_setup_mode(image);
    m.air.push(terrier(Security::wpa2(PASSPHRASE)));
    phone_gets_an_address(&mut m);
    let answer = page(&mut m, 30_000, |v| {
        v.get("/b?k=Terrier&m=64&n=carotte-violette&z=1")
    });
    until_by(&mut m, 120_000, 20, "the rabbit on its network", |m| {
        handshakes(m) > 0
    });
    (m, answer)
}

/// A lapin whose application is gone, as after a power cut that took
/// it, on its rescue network.
pub fn without_application(image: &[u8]) -> Machine {
    let mut m = machine(image);
    m.soc.flash[APPLICATION_HEAD].fill(0xFF);
    rescue_network_up(&mut m);
    m
}

/// Wait for lapin's rescue network.
pub fn rescue_network_up(m: &mut Machine) {
    until(m, 20_000, "the rescue network", |m| {
        m.console().contains("secours: network up")
    });
}

/// A phone on lapin's rescue network, with an address: the one there
/// already, or a new one.
pub fn phone_on_the_rescue_network(m: &mut Machine) {
    if m.visitor.is_none() {
        phone_looks_for(m, "Nabaztag-secours");
    }
    until(m, 60_000, "an address on the rescue network", |m| {
        phone(m).address.is_some()
    });
}

/// The phone, once there is one.
pub fn phone(m: &Machine) -> &Visitor {
    m.visitor.as_ref().unwrap()
}

/// A phone that looks for the network whose name starts with `network`.
pub fn phone_looks_for(m: &mut Machine, network: &str) {
    m.visitor = Some(Visitor::new(PHONE, network));
}

/// What the phone loads when it is asked to: the page, which has to
/// come within `limit_ms`.
pub fn page(m: &mut Machine, limit_ms: u64, ask: impl FnOnce(&mut Visitor)) -> String {
    let before = phone(m).pages.len();
    ask(m.visitor.as_mut().unwrap());
    until(m, limit_ms, "the page", |m| phone(m).pages.len() > before);
    phone(m).pages[before].text()
}

/// An 802.11 frame: frame control, the three addresses, then `rest`
/// from the sequence control on.
pub fn frame(control: [u8; 2], a1: [u8; 6], a2: [u8; 6], a3: [u8; 6], rest: &[u8]) -> Vec<u8> {
    let mut f = control.to_vec();
    f.extend([0, 0]);
    f.extend(a1);
    f.extend(a2);
    f.extend(a3);
    f.extend(rest);
    f
}

/// lapin 0.2's keys (`lapin/core/src/trust.rs`, `docs/lapin-natives.md`):
/// the block the settings hold them in, and bodies and statements signed
/// as a server signs them.
pub mod keys {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha256};

    /// Where the block is in the settings sector, and its length.
    pub const AT: usize = 0xD00;
    pub const LEN: usize = 144;
    /// A signed body's trailer: the sequence number, r, s, the mark.
    pub const TRAILER: usize = 72;

    /// A program key, from a seed.
    pub fn signer(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    /// Its public half as the block holds it: x then y.
    pub fn public(k: &SigningKey) -> [u8; 64] {
        k.verifying_key().to_sec1_point(false).as_bytes()[1..]
            .try_into()
            .unwrap()
    }

    /// The block: "LKY1", the generation, the two pins, the program
    /// key, the highest sequence number taken, the first four bytes of
    /// the SHA-256 of all that.
    pub fn block(generation: u32, pins: [[u8; 32]; 2], program: &[u8; 64], seq: u32) -> Vec<u8> {
        let mut b = b"LKY1".to_vec();
        b.extend(generation.to_le_bytes());
        b.extend(pins.concat());
        b.extend(program);
        b.extend(seq.to_le_bytes());
        let check = Sha256::digest(&b);
        b.extend(&check[..4]);
        b
    }

    /// r and s over SHA-256 of `message`.
    pub fn sign(k: &SigningKey, message: &[u8]) -> Vec<u8> {
        let sig: Signature = k.sign_prehash(&Sha256::digest(message)).unwrap();
        sig.to_bytes().to_vec()
    }

    /// `body` with its trailer: the sequence number `seq` (big-endian),
    /// r, s, the mark ("LPRG" or "LFWR"), over SHA-256(body ‖ seq ‖ mark).
    pub fn signed(k: &SigningKey, body: &[u8], seq: u32, mark: &[u8; 4]) -> Vec<u8> {
        let body = [body, &seq.to_be_bytes()].concat();
        let sig = sign(k, &[&body[..], mark].concat());
        [&body[..], &sig[..], mark].concat()
    }
}
