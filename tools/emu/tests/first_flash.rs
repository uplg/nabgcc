//! The first flash of lapin over the air: r3 (the C firmware a rabbit
//! runs) writes the image it is sent with its own routine (`flash_uc`),
//! which runs under the watchdog unfed, then restarts by a watchdog
//! reset. The server sends `lapin-full.bin`, the image lapin updates
//! itself with; garenne has r3 write its rescue core alone (the first
//! 20 KB, half a second) and keeps the whole image in its heap, in the
//! external RAM, which the watchdog reset leaves as it was; at its
//! first start the rescue core finds the image there and writes the
//! application itself, the watchdog fed. With the power cut at points
//! all along both writes, the watchdog biting, the flash at its slowest
//! and the external RAM damaged: what comes back. Skipped when lapin is
//! not built.

mod common;

use common::{
    RESCUE, WATCHDOG_BUDGET_MS, find, from_each_point, garenne, garenne_log, in_parallel, lapin,
    on_network, open, r3, serve_first, wait,
};
use nabemu::config::Config;
use nabemu::lan::{Lan, Response};
use nabemu::soc::{CLOCK_HZ, FLASH_ERASE_MAX_MS, FLASH_ERASE_MS, FLASH_PROGRAM_US, ResetCause};
use nabemu::{Event, Machine, Snapshot, metal};
use sha2::{Digest, Sha256};

/// What the rabbit is once the write is over (or cut).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// lapin's application runs and fetched its next bytecode.
    Lapin,
    /// lapin's rescue core raised its network.
    Rescue,
    /// Neither, within a minute: a rabbit for the bench.
    Dead,
}

/// The watchdog's period, in ms (lapin/fw/src/watchdog.rs).
const WATCHDOG_MS: u64 = 2097;

/// What garenne runs with a lapin image: the rescue core alone handed
/// to `flashFirmware` (r3 writes it and restarts), then the whole image
/// (lapin, which refuses the core alone, takes that).
fn migrating(image: &[u8]) -> Vec<u8> {
    metal::flash_core_then_image(image, RESCUE)
}

/// Wait at most a minute for the rabbit to come back after `from` bytes
/// of console: lapin running, or its rescue network.
fn comes_back(m: &mut Machine, from: usize) -> After {
    let by = m.soc.millis() + 60_000;
    loop {
        let console = String::from_utf8_lossy(&m.soc.uart_tx[from..]).into_owned();
        if console.contains("4242") {
            return After::Lapin;
        }
        if console.contains("secours: network up") {
            return After::Rescue;
        }
        if m.soc.millis() > by {
            return After::Dead;
        }
        m.run_until_ms(m.soc.millis() + 50);
    }
}

/// r3 on its network, served `update` first (a bytecode), and a program
/// that prints 4242 after; the flash with its typical timings.
fn served(update: &[u8]) -> Machine {
    let mut m = on_network(&r3(), open());
    serve_first(&mut m, update);
    m.soc.flash_erase_ms = FLASH_ERASE_MS;
    m.soc.flash_program_us = FLASH_PROGRAM_US;
    m
}

/// The same, as `from` holds it.
fn served_from(from: &Snapshot, update: &[u8]) -> Machine {
    from.resume_serving(common::first_then_4242(update))
}

/// One turn of the watch over r3's write: 50 ms while nothing is
/// written, a millisecond once something is, the longest the watchdog
/// went unfed kept from then on. False once the write is over (r3
/// restarted, was bitten, or lost its power), or 90 s gone.
fn writes(m: &mut Machine, unfed_ms: &mut u64) -> bool {
    if !m.events.is_empty() || m.soc.millis() >= 90_000 {
        return false;
    }
    let step = if m.soc.flash_first_op.is_some() {
        1
    } else {
        50
    };
    m.run_until_ms(m.soc.millis() + step);
    if m.soc.flash_first_op.is_some() {
        *unfed_ms = (*unfed_ms).max(ms(m.soc.watchdog_unfed()));
    }
    true
}

fn ms(cycles: u64) -> u64 {
    cycles * 1000 / CLOCK_HZ
}

/// r3's write, up to its restart (or the bite, or the cut).
#[derive(Debug)]
struct R3 {
    /// The longest the watchdog went unfed once the write began, to the
    /// millisecond.
    unfed_ms: u64,
    write_ms: u64,
    ops: u64,
}

/// From where `m` is, r3's write watched to its end.
fn r3s_write(m: &mut Machine) -> R3 {
    let mut unfed_ms = 0;
    while writes(m, &mut unfed_ms) {}
    assert!(!m.events.is_empty(), "the update never ended");
    R3 {
        unfed_ms,
        write_ms: m.soc.flash_last_op - m.soc.flash_first_op.unwrap(),
        ops: done(m),
    }
}

/// r3's write, then what the rabbit is.
fn after_the_write(mut m: Machine) -> (Machine, After, R3) {
    let r3 = r3s_write(&mut m);
    let restarted = m.soc.uart_tx.len();
    let after = comes_back(&mut m, restarted);
    (m, after, r3)
}

/// The flash operations carried out so far.
fn done(m: &Machine) -> u64 {
    m.soc.flash_programs + m.soc.flash_erases
}

/// The flash's word programs and erases r3 makes for `image`: a word
/// of all ones is skipped.
fn ops(image: &[u8]) -> u64 {
    let sectors = image.len().div_ceil(4096) as u64;
    let words = image
        .chunks(4)
        .filter(|w| w.iter().any(|b| *b != 0xFF))
        .count() as u64;
    sectors + words
}

/// The rescue core's install, from r3's restart (where `m` is) to its
/// own: how long it took and the longest the watchdog went unfed, in
/// ms, the board watched a millisecond at a time.
fn install(m: &mut Machine) -> (u64, u64) {
    let (from, resets) = (m.soc.millis(), m.events.len());
    let mut unfed = 0;
    while m.events.len() == resets {
        assert!(
            m.soc.millis() < from + 30_000,
            "no install: {}",
            m.console()
        );
        m.run_until_ms(m.soc.millis() + 1);
        unfed = unfed.max(ms(m.soc.watchdog_unfed()));
    }
    (m.soc.millis() - from, unfed)
}

/// r3 served `update`, at the flash's typical erase time and at the
/// manual's slowest (22 and 50 ms an erase), each going on from r3
/// served it, before it writes anything: what `case` made of each.
fn at_both_erase_times<R: Send>(update: &[u8], case: impl Fn(Machine, u64) -> R + Sync) -> Vec<R> {
    let mut unfed_ms = 0;
    from_each_point(
        &mut served(update),
        &[FLASH_ERASE_MS, FLASH_ERASE_MAX_MS],
        |m| writes(m, &mut unfed_ms),
        |m, _| m.soc.flash_first_op.is_some(),
        |from, erase_ms| {
            let mut m = served_from(from, update);
            m.soc.flash_erase_ms = erase_ms;
            case(m, erase_ms)
        },
    )
}

/// The migration at the flash's typical erase time and at the manual's
/// slowest (22 and 50 ms an erase): r3 writes the rescue core alone,
/// five sectors, with the watchdog unfed well within its period, and
/// restarts; the rescue core finds the image in the external RAM and
/// writes the application, the watchdog fed; lapin runs, the flash
/// holding `lapin-full.bin`. Both go on from r3 served the update,
/// before it writes anything.
#[test]
fn r3_writes_the_rescue_core_alone_and_the_core_writes_the_application() {
    let Some(full) = lapin() else { return };
    let update = migrating(&full);
    let runs = at_both_erase_times(&update, |mut m, erase_ms| {
        let r3 = r3s_write(&mut m);
        let (install_ms, install_unfed) = install(&mut m);
        let said = m.soc.uart_tx.len();
        let after = comes_back(&mut m, said);
        eprintln!(
            "{erase_ms} ms an erase: r3 writes the rescue core in {} ms, {} operations, \
                 the watchdog unfed {} ms at most ({} ms to spare of {WATCHDOG_MS}); the \
                 core writes the application in {install_ms} ms, unfed {install_unfed} ms at \
                 most; then {after:?} after {:?}",
            r3.write_ms,
            r3.ops,
            r3.unfed_ms,
            WATCHDOG_MS - r3.unfed_ms,
            m.events
        );
        assert_eq!(r3.ops, ops(&full[..RESCUE]), "r3 wrote more than the core");
        assert_eq!(
            m.events,
            [
                Event::Reset(ResetCause::Watchdog),
                Event::Reset(ResetCause::Watchdog)
            ]
        );
        assert!(m.console().contains("secours: image found in RAM"));
        assert!(install_unfed < WATCHDOG_BUDGET_MS, "{install_unfed} ms");
        assert_eq!(after, After::Lapin);
        assert_eq!(m.soc.flash[..full.len()], full[..], "lapin-full.bin");
        r3
    });
    // At the slowest, r3 leaves the watchdog unfed less than half its
    // period (it was 1937 ms of 2097 with the packed first image).
    let slowest = &runs[1];
    assert!(slowest.unfed_ms < WATCHDOG_MS / 2, "{slowest:?}");
}

/// r3 handed the whole image (a bytecode that does not cut out the
/// rescue core first): with the typical timings it writes it all within
/// the watchdog's period, and lapin runs. At the manual's slowest it is
/// bitten in the middle of the application, the rescue core whole
/// (r3 writes from sector 0): the core finds the image in the external
/// RAM, which the bite left as it was, and writes the application. So
/// the core first is a margin, not a condition: r3 given the whole
/// image ends on lapin all the same.
/// The button busy at the first start (the rescue core's own gesture,
/// made then) does not lose the image r3 left: it is still installed.
/// The gesture skipped the installation, and the rescue network's
/// buffers then went over the image (found by review).
#[test]
fn the_cores_gesture_at_the_first_start_still_installs_the_image() {
    let Some(full) = lapin() else { return };
    let mut m = served(&migrating(&full));
    r3s_write(&mut m);
    // The core starts: held, let go, pressed again.
    for (down, ms) in [(true, 300), (false, 200), (true, 200)] {
        m.soc.board.button = down;
        m.run_until_ms(m.soc.millis() + ms);
    }
    m.soc.board.button = false;
    let said = m.soc.uart_tx.len();
    let after = comes_back(&mut m, said);
    assert!(m.console().contains("secours: image found in RAM"));
    assert_eq!(after, After::Lapin);
    assert_eq!(m.soc.flash[..full.len()], full[..], "lapin-full.bin");
}

#[test]
fn r3_handed_the_whole_image_ends_on_lapin_even_when_bitten() {
    let Some(full) = lapin() else { return };
    let update = metal::flash_firmware(&full);
    let runs = at_both_erase_times(&update, |m, erase_ms| {
        let (m, after, r3) = after_the_write(m);
        eprintln!(
            "{erase_ms} ms an erase: {r3:?}, {:?}, then {after:?}",
            m.events
        );
        assert_eq!(after, After::Lapin, "{erase_ms} ms an erase");
        assert_eq!(m.soc.flash[..full.len()], full[..], "lapin-full.bin");
        (r3, m.console().contains("secours: image found in RAM"))
    });
    let (typical, slowest) = (&runs[0], &runs[1]);
    // Since lapin 0.2 fills the flash (124 KB of 124), r3 does not write
    // it all even at typical timings: it is bitten in the application,
    // past the core, and the core writes the rest from the RAM.
    let all = ops(&full);
    assert!(
        typical.0.ops == all && !typical.1
            || (ops(&full[..RESCUE])..all).contains(&typical.0.ops) && typical.1,
        "typically: {:?}",
        typical.0
    );
    assert!(
        (ops(&full[..RESCUE])..ops(&full)).contains(&slowest.0.ops),
        "at the slowest, bitten past the core: {:?}",
        slowest.0
    );
    assert!(slowest.1, "the core wrote the application from the RAM");
}

/// The power cut after each of `parts` parts of r3's write for
/// `update` (`total` operations, typical timings), each going on from
/// one write, uncut, at the last turn of its watch before the cut: the
/// cuts and what the rabbit was then.
fn cuts_of_r3s_write(update: &[u8], total: u64, parts: u64) -> Vec<(u64, After)> {
    let cuts: Vec<u64> = (1..=parts).map(|i| total * i / parts).collect();
    let mut unfed_ms = 0;
    let afters = from_each_point(
        &mut served(update),
        &cuts,
        |m| writes(m, &mut unfed_ms),
        |m, cut| done(m) >= cut,
        |from, cut| {
            let mut m = served_from(from, update);
            m.soc.cut_power_after_flash_ops = Some(cut);
            after_the_write(m).1
        },
    );
    let results: Vec<(u64, After)> = cuts.into_iter().zip(afters).collect();
    for (cut, after) in &results {
        eprintln!("cut after {cut:6} of {total}: {after:?}");
    }
    results
}

/// The power cut at every 16th of r3's write of the rescue core alone.
/// Known defect (K3) of any way in from r3, unchanged: a cut while r3
/// writes the rescue core (all of what it writes now, the first 0.35
/// s) leaves a rabbit that never runs lapin, the earliest a dead one.
/// A cut after its last operation leaves the core whole but the
/// external RAM lost with the power: the rescue network.
#[test]
fn a_power_cut_during_r3s_write_of_the_rescue_core() {
    let Some(full) = lapin() else { return };
    let total = ops(&full[..RESCUE]);
    let results = cuts_of_r3s_write(&migrating(&full), total, 16);
    for &(cut, after) in &results {
        if cut == total {
            assert_eq!(after, After::Rescue, "cut after {cut}");
        } else {
            assert_ne!(after, After::Lapin, "cut after {cut}");
        }
    }
    assert_eq!(results[0].1, After::Dead, "Known defect: a cut in the core");
}

/// The power cut at every 16th of r3's write of the whole image. Once
/// the rescue core is whole, every cut leaves a rabbit on its rescue
/// network (the external RAM went with the power); after the last
/// operation, lapin. Known defect (K3): a cut in the core kills it.
#[test]
fn a_power_cut_during_r3s_write_of_the_whole_image() {
    let Some(full) = lapin() else { return };
    let (total, core) = (ops(&full), ops(&full[..RESCUE]));
    let results = cuts_of_r3s_write(&metal::flash_firmware(&full), total, 16);
    for &(cut, after) in &results {
        // A cut after the last operation: lapin if r3 got that far
        // before its watchdog bit; since lapin 0.2 fills the flash it
        // does not, and the cut takes the image in the RAM with it.
        let expected = match cut {
            _ if cut == total && after == After::Lapin => Some(After::Lapin),
            _ if cut == total => Some(After::Rescue),
            _ if cut > core => Some(After::Rescue),
            _ => None,
        };
        match expected {
            Some(expected) => assert_eq!(after, expected, "cut after {cut}"),
            None => assert_ne!(after, After::Lapin, "cut after {cut}"),
        }
    }
    assert_eq!(results[0].1, After::Dead, "Known defect: a cut in the core");
}

/// r3 served the migration, run to its restart (typical timings): the
/// rescue core about to start, the image in the external RAM.
fn after_r3(full: &[u8]) -> Snapshot {
    let mut m = served(&migrating(full));
    r3s_write(&mut m);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert_eq!(m.soc.flash[..RESCUE], full[..RESCUE], "the core written");
    m.snapshot()
}

/// That rabbit going on, its server printing 4242 from now on.
fn resumed(from: &Snapshot, full: &[u8]) -> Machine {
    served_from(from, &migrating(full))
}

/// Where the whole copies of `full` start in the external RAM, and
/// where its application's first bytes are in pieces of it: the test's
/// bytecode carries the image, so r3's heap holds the string loaded
/// from it, and the server's answer, which came in pieces (garenne
/// streams the image into one string).
fn images_in_ram(m: &Machine, full: &[u8]) -> (Vec<usize>, Vec<usize>) {
    let (mut whole, mut pieces) = (Vec::new(), Vec::new());
    let mut from = 0;
    while let Some(at) = find(&m.soc.xram[from..], &full[RESCUE..RESCUE + 256]) {
        let app = from + at;
        let start = app.wrapping_sub(RESCUE);
        if m.soc.xram.get(start..start.wrapping_add(full.len())) == Some(full) {
            whole.push(start);
        } else {
            pieces.push(app);
        }
        from = app + 4;
    }
    (whole, pieces)
}

/// The same machine with one whole copy left (the others, and the
/// pieces, cleared): where it starts.
fn one_image_in_ram(m: &mut Machine, full: &[u8]) -> usize {
    let (whole, pieces) = images_in_ram(m, full);
    assert!(!whole.is_empty(), "no whole image in the RAM");
    eprintln!("whole copies at {whole:x?}, pieces at {pieces:x?}");
    for &at in &whole[1..] {
        m.soc.xram[at..at + full.len()].fill(0);
    }
    for &at in &pieces {
        m.soc.xram[at..at + 256].fill(0);
    }
    whole[0]
}

/// The power cut at every 32nd of the rescue core's writing of the
/// application, by its flash operations, each going on from r3's
/// restart. The external RAM goes with the power: every cut before the
/// last operation leaves the rescue network, the one after it lapin.
/// Never dead.
#[test]
fn a_power_cut_during_the_cores_write_of_the_application() {
    let Some(full) = lapin() else { return };
    let from = after_r3(&full);
    // The uncut install, to count its operations.
    let mut m = resumed(&from, &full);
    let base = done(&m);
    install(&mut m);
    let total = done(&m) - base;
    let cuts: Vec<u64> = (1..=32).map(|i| total * i / 32).collect();
    let results = in_parallel(cuts.clone(), |cut| {
        let mut m = resumed(&from, &full);
        m.soc.cut_power_after_flash_ops = Some(base + cut);
        let resets = m.events.len();
        let by = m.soc.millis() + 30_000;
        while m.events.len() == resets {
            assert!(m.soc.millis() < by, "never cut: {}", m.console());
            wait(&mut m, 10);
        }
        assert_eq!(m.events.last(), Some(&Event::Reset(ResetCause::PowerLoss)));
        let said = m.soc.uart_tx.len();
        comes_back(&mut m, said)
    });
    for (cut, after) in cuts.iter().zip(&results) {
        eprintln!("cut after {cut:6} of {total}: {after:?}");
    }
    for (&cut, &after) in cuts.iter().zip(&results) {
        let expected = if cut == total {
            After::Lapin
        } else {
            After::Rescue
        };
        assert_eq!(after, expected, "cut after {cut} of {total}");
    }
}

/// A restart in the middle of the core's write of the application (it
/// feeds the watchdog, so none should come; a hang would bring one):
/// the external RAM is kept, but the copy there was spent before the
/// write began, so the core does not write it again at every start:
/// the rescue network, from where a phone sends `lapin-full.bin`.
#[test]
fn a_restart_during_the_cores_write_tries_the_image_once() {
    let Some(full) = lapin() else { return };
    let from = after_r3(&full);
    let mut m = resumed(&from, &full);
    one_image_in_ram(&mut m, &full);
    let base = done(&m);
    let by = m.soc.millis() + 30_000;
    while done(&m) < base + 2000 {
        assert!(m.soc.millis() < by, "no write: {}", m.console());
        wait(&mut m, 1);
    }
    m.soc.pending_reset = Some(ResetCause::Watchdog);
    wait(&mut m, 1);
    let said = m.soc.uart_tx.len();
    assert_eq!(comes_back(&mut m, said), After::Rescue);
    let console = String::from_utf8_lossy(&m.soc.uart_tx[said..]).into_owned();
    assert!(!console.contains("image found in RAM"), "{console}");
}

/// The image in the external RAM damaged, in its application or in the
/// copy of the core before it: its CRC, or the comparison with the core
/// in place, refuses it, nothing is written, and the rescue core raises
/// its network.
#[test]
fn a_damaged_image_in_the_ram_is_not_installed() {
    let Some(full) = lapin() else { return };
    let from = after_r3(&full);
    for (what, offset) in [
        ("the application", RESCUE + 30_000),
        ("the core's copy", 16_000),
    ] {
        let mut m = resumed(&from, &full);
        let at = one_image_in_ram(&mut m, &full);
        m.soc.xram[at + offset] ^= 0x10;
        let erases = m.soc.flash_erases;
        let said = m.soc.uart_tx.len();
        assert_eq!(comes_back(&mut m, said), After::Rescue, "{what}");
        assert_eq!(m.soc.flash_erases, erases, "{what}: something written");
        assert!(m.console().contains("secours: no application"), "{what}");
    }
}

/// The image is found wherever r3's heap put it: one moved a word up
/// in the external RAM (another string before it, say) is found there.
#[test]
fn the_image_is_found_anywhere_in_the_ram() {
    let Some(full) = lapin() else { return };
    let from = after_r3(&full);
    let mut m = resumed(&from, &full);
    let at = one_image_in_ram(&mut m, &full);
    let image = m.soc.xram[at..at + full.len()].to_vec();
    m.soc.xram[at..at + full.len()].fill(0);
    let moved = 0xE_0004;
    m.soc.xram[moved..moved + full.len()].copy_from_slice(&image);
    let said = m.soc.uart_tx.len();
    assert_eq!(comes_back(&mut m, said), After::Lapin);
    assert_eq!(m.soc.flash[..full.len()], full[..]);
}

/// The real garenne (a build of clapier's `lapin-first-flash` branch
/// or later: it says "rescue core first"), run by r3 and told to flash
/// `lapin-full.bin` as clapier tells it: r3 writes the core alone, the
/// core the application, and lapin runs garenne again. Skipped with a
/// garenne that does not cut out the core (clapier v0.4.0 and before;
/// the CI fetches v0.5.0, which does).
#[test]
fn the_real_garenne_takes_r3_to_lapin() {
    let (Some(full), Some(garenne)) = (lapin(), garenne()) else {
        return;
    };
    if find(&garenne, b"rescue core first").is_none() {
        eprintln!("this garenne hands the whole image to r3: skipped");
        return;
    }
    let mut m = on_network(&r3(), open());
    told_to_flash(&mut m, garenne, &full);
    common::until(&mut m, 120_000, "the two restarts", |m| m.events.len() >= 2);
    assert_eq!(
        m.events,
        [
            Event::Reset(ResetCause::Watchdog),
            Event::Reset(ResetCause::Watchdog)
        ]
    );
    assert!(m.console().contains("secours: image found in RAM"));
    assert_eq!(m.soc.flash[..full.len()], full[..]);
    let log = garenne_log(&m).len();
    common::until(&mut m, 120_000, "garenne awake on lapin", |m| {
        garenne_log(m)[log..].iter().any(|l| l.contains("awake"))
    });
}

/// Garenne served from the server the settings name, awake, then told
/// to flash `image` as clapier tells it (`grn1 fw`, its length and
/// Adler-32), the image served at the path it names.
fn told_to_flash(m: &mut Machine, garenne: Vec<u8>, image: &[u8]) {
    let mut config = Config::read(&m.soc.flash).unwrap();
    config.server = "192.168.1.1/vl".into();
    config.install(&mut m.soc.flash);
    let mut lan = Lan::new();
    let served = image.to_vec();
    lan.handler = Box::new(move |r| {
        if r.target.starts_with("/vl/fw/lapin-full.bin") {
            Response::ok(served.clone())
        } else {
            Response::ok(garenne.clone())
        }
    });
    m.lan = Some(lan);
    common::until(m, 60_000, "garenne awake", |m| {
        garenne_log(m).iter().any(|l| l.contains("awake"))
    });
    let sum = adler32(image);
    let command = format!("grn1 fw /vl/fw/lapin-full.bin {} {sum:08x}", image.len());
    m.lan
        .as_mut()
        .unwrap()
        .send_udp(9998, 9998, command.as_bytes());
}

/// lapin 0.1, the firmware on the rabbits out there: the image of the
/// release `lapin-0.1` (`artifacts/lapin-0.1.bin`, its SHA-256 below),
/// the one this lapin must take over from.
fn lapin_0_1() -> Option<Vec<u8>> {
    const SHA256: &str = "0fad6e75800fc1f1dc7ec324fc72212a28f456d8c81c838bb9377b3a3c423f88";
    let path = format!(
        "{}/../../artifacts/lapin-0.1.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    let Ok(image) = std::fs::read(&path) else {
        nabemu::testing::missing(&format!("no {path}"));
        return None;
    };
    let sum: String = Sha256::digest(&image)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(sum, SHA256, "{path}: not the release lapin-0.1");
    Some(image)
}

/// The way the rabbits out there come to this lapin tonight: lapin 0.1
/// runs garenne v0.5.0 (what `scripts/garenne.sh` fetches), told to
/// flash this image as clapier will serve it, signed (0.1 reads no
/// signature). 0.1 refuses the core alone, writes the application of
/// the whole image under the same rescue core, restarts once, and this
/// lapin runs garenne again, given no key: it takes any program.
#[test]
fn the_real_garenne_takes_lapin_0_1_to_this_lapin() {
    let (Some(full), Some(garenne), Some(old)) = (lapin(), garenne(), lapin_0_1()) else {
        return;
    };
    assert_eq!(
        old[..RESCUE],
        full[..RESCUE],
        "0.1 runs the same rescue core"
    );
    let signed = common::keys::signed(&common::keys::signer(0x42), &full, 1, b"LFWR");
    let mut m = on_network(&old, open());
    told_to_flash(&mut m, garenne, &signed);
    common::until(&mut m, 120_000, "the restart", |m| !m.events.is_empty());
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert_eq!(m.soc.flash[..full.len()], full[..], "the image in place");
    assert_eq!(m.soc.flash_sector_erases[..5], [0; 5], "the core rewritten");
    let log = garenne_log(&m).len();
    common::until(&mut m, 120_000, "garenne awake on this lapin", |m| {
        garenne_log(m)[log..].iter().any(|l| l.contains("awake"))
    });
    assert!(m.console().contains("lapin 0.2"), "{}", m.console());
}

/// Adler-32, as clapier announces an image to garenne.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}
