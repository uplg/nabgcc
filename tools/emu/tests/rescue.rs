//! lapin's rescue core (`lapin/fw/src/boot.rs`, `rescue.rs`): an update
//! that rewrites the application alone, a power cut in the middle of it
//! survived, an application that keeps restarting taken back, and the
//! rabbit put right from a phone on its own rescue network. lapin only;
//! skipped when it is not built.

mod common;

use common::{
    RESCUE, first_then_4242, from_each_point, lapin, lapin_target, look, on_network, open, page,
    phone_on_the_rescue_network, press, rescue_network_up, restarted, serve_first, until, until_by,
    wait, without_application,
};
use nabemu::soc::ResetCause;
use nabemu::{Event, Machine, metal};

/// A rabbit on an open network whose server answers its first request
/// with `first` (a bytecode), and every later one with a program that
/// prints 4242.
fn rabbit(image: &[u8], first: &[u8]) -> Machine {
    let mut m = on_network(image, open());
    serve_first(&mut m, first);
    m
}

/// Wait for the application served after an update: it prints 4242.
fn runs_the_next_bytecode(m: &mut Machine, what: &str) {
    until(m, 60_000, what, |m| m.console().contains("4242"));
}

/// The rescue core takes over, after `from` bytes of console: the
/// application kept restarting, `restarts` restarts in all.
fn taken_over(m: &mut Machine, from: usize, restarts: usize) {
    until(m, 200_000, "the rescue core taking over", |m| {
        m.console()[from..].contains("secours: the application keeps restarting")
    });
    assert_eq!(m.events.len(), restarts, "{:?}", m.events);
}

/// Join the rescue network from a phone and load a page.
fn visit(m: &mut Machine, target: &str, body: Option<&[u8]>) -> String {
    phone_on_the_rescue_network(m);
    page(m, 60_000, |v| match body {
        Some(b) => v.post(target, b),
        None => v.get(target),
    })
}

#[test]
fn an_update_that_brings_the_same_rescue_core_rewrites_the_application_alone() {
    let Some(image) = lapin() else { return };
    let mut m = rabbit(&image, &metal::flash_firmware(&image));
    let rescue = m.soc.flash[..RESCUE].to_vec();
    until(&mut m, 60_000, "the restart after the update", restarted);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert_eq!(
        m.soc.flash[..RESCUE],
        rescue[..],
        "the rescue core untouched"
    );
    // The same application as in place: not a sector erased (the flash
    // is good for a hundred rewrites, manual 1.2).
    assert_eq!(m.soc.flash_erases, 0, "sectors erased for nothing");
    runs_the_next_bytecode(&mut m, "the new application running");
}

/// The rescue core alone, as garenne hands it to `flashFirmware` first
/// (what r3 writes on the first flash): refused, nothing written, no
/// restart, and the bytecode goes on, as from r3's `sysFlash` refusing
/// an image. It used to restart the rabbit.
#[test]
fn the_rescue_core_alone_is_refused_and_the_bytecode_goes_on() {
    let Some(image) = lapin() else { return };
    let update = metal::flash_firmware_then_print(&image[..RESCUE], 4243);
    let mut m = rabbit(&image, &update);
    until(&mut m, 60_000, "the bytecode going on", |m| {
        m.console().contains("4243")
    });
    assert_eq!(m.events, [], "restarted");
    let ops = m.soc.flash_erases + m.soc.flash_programs;
    assert_eq!(ops, 0, "something written");
}

/// What garenne does with a lapin image, on a rabbit that runs lapin:
/// the core alone refused, then the whole image (here the self-test's,
/// behind the same core) written as any update, the application alone.
#[test]
fn garennes_two_calls_update_a_lapin_rabbit() {
    let Some(image) = lapin() else { return };
    let Some(other) = lapin_target("selftest-full.bin") else {
        return;
    };
    let mut m = rabbit(&image, &metal::flash_core_then_image(&other, RESCUE));
    until(&mut m, 60_000, "the restart", restarted);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert_eq!(m.soc.flash[..other.len()], other[..], "the update in place");
    assert_eq!(m.soc.flash_sector_erases[..5], [0; 5], "the core rewritten");
}

#[test]
fn a_power_cut_during_an_update_is_survived_and_put_right_from_a_phone() {
    let Some(image) = lapin() else { return };
    // An update to another application (the self-test's, behind the
    // same rescue core), cut halfway through.
    let Some(other) = lapin_target("selftest-full.bin") else {
        return;
    };
    let mut m = rabbit(&image, &metal::flash_firmware(&other));
    m.soc.cut_power_after_flash_ops = Some(1000);
    until(&mut m, 60_000, "the power cut", restarted);
    assert_eq!(m.events, [Event::Reset(ResetCause::PowerLoss)]);
    rescue_network_up(&mut m);
    assert!(
        m.console().contains("secours: no application"),
        "{}",
        m.console()
    );

    let page = visit(&mut m, "/", None);
    assert!(page.contains("Lapin en secours"), "{page}");
    let answer = visit(&mut m, "/flash", Some(&image));
    assert!(answer.contains("200 OK"), "{answer}");
    // Checked, and written at a press of the rabbit's button.
    press(&mut m, 200, 0);
    until(&mut m, 30_000, "the restart on the new image", |m| {
        m.events.len() > 1
    });
    assert_eq!(
        m.soc.flash[RESCUE..image.len()],
        image[RESCUE..],
        "the application written"
    );
    // The sectors the cut left erased were written without a second
    // erase (manual 20.5.5), and every command was timed as it says.
    let rules = &m.soc.flash_rules;
    assert_eq!(rules.breaches, 0, "the manual's rules: {:?}", rules.log);
    m.visitor = None;
    runs_the_next_bytecode(&mut m, "the application back on its network");
}

#[test]
fn an_application_that_keeps_restarting_is_taken_back() {
    let Some(image) = lapin() else { return };
    // A stick that takes no frame to send: the application gives up on
    // it and restarts, every time, within its first minute. (A restart
    // the bytecode asks for does not count: tests/observable.rs.)
    let mut m = restarting(&image);
    taken_over(&mut m, 0, 3);
    m.radio.borrow_mut().tx_stuck = false;
    // From the phone: back to the application, the count forgotten.
    let answer = visit(&mut m, "/restart", None);
    assert!(answer.contains("200 OK"), "{answer}");
    until(&mut m, 20_000, "the restart", |m| m.events.len() == 4);
    m.visitor = None;
    wait(&mut m, 3000);
    let tail = &m.console()[m.console().rfind("secours").unwrap()..];
    assert!(
        tail.contains("lapin 0.2"),
        "the application runs again:\n{tail}"
    );
}

/// The counting words as two failed starts would have left them, the
/// third under way, on a chip whose RSTSTATUS has not been seen yet:
/// the power-on counts one more (`lapin/fw/src/boot.rs`, `Slots`).
fn two_failed_starts(m: &mut Machine) {
    m.soc.iram[0..8].copy_from_slice(&[0x07, 0xB0, 0x17, 0x5A, 1, 0, 0, 0]);
}

/// An application that joins its network but never reaches its server
/// is not confirmed: it restarts after ten minutes, and after three
/// such starts (two counted before here) the rescue core takes over,
/// from where a phone can put another one in. A minute's uptime
/// confirmed it, and a new application whose network did not work
/// stayed for good, out of the server's reach. The ten minutes go by on
/// the rabbit's clock, moved on to twenty seconds before them.
#[test]
fn an_application_that_never_reaches_its_server_is_taken_back() {
    let Some(image) = lapin() else { return };
    let mut m = on_network(&image, open());
    two_failed_starts(&mut m);
    until(&mut m, 60_000, "on the network", |m| {
        m.console().contains("-------------dhcp")
    });
    let now = m.soc.millis() as u32;
    common::lapin_clock_forward(&mut m, 10 * 60_000 - 20_000 - now).expect("lapin's clock");
    // Not before its ten minutes.
    wait(&mut m, 15_000);
    assert_eq!(m.events, [], "{}", m.console());
    until(&mut m, 30_000, "the rescue core taking over", |m| {
        m.console()
            .contains("secours: the application keeps restarting")
    });
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert!(m.console().contains("lapin: no server"));
}

/// Its server reached, the application is confirmed at once: the
/// restarts before are forgotten.
#[test]
fn an_application_that_reaches_its_server_is_confirmed() {
    let Some(image) = lapin() else { return };
    let mut m = rabbit(&image, &metal::print_number(4242));
    two_failed_starts(&mut m);
    runs_the_next_bytecode(&mut m, "the server's bytecode");
    assert!(m.soc.millis() < 60_000);
    assert_eq!(counted(&m), 0, "not confirmed");
}

/// A rabbit in setup mode (its own network, for the setup page) waits
/// there as long as it takes: no restart past the ten minutes a
/// station gets to reach its server. Its clock is run a hundred times
/// faster than the board's (ten seconds every tenth of one), for fifty
/// minutes on it: by steps, as time goes, since the setup bytecode
/// makes the stick a station now and then (one jump falling in such a
/// moment would be ten minutes as a station).
#[test]
fn setup_mode_is_no_server_out_of_reach() {
    let Some(image) = lapin() else { return };
    let mut m = common::in_setup_mode(&image);
    // Its network up: the phone has an address from it.
    common::phone_gets_an_address(&mut m);
    m.visitor = None;
    for _ in 0..300 {
        common::lapin_clock_forward(&mut m, 10_000).expect("lapin's clock");
        wait(&mut m, 100);
    }
    assert_eq!(m.events, [], "{}", m.console());
}

/// The words the rescue core counts restarts in (lapin/fw/src/boot.rs,
/// Slots), at the bottom of the internal RAM.
const SLOT_WORDS: std::ops::Range<usize> = 0..8;

/// Run until the next reset, and stop right on it: the rescue core has
/// not run an instruction yet.
fn to_next_reset(m: &mut Machine, limit_ms: u64) {
    let n = m.events.len();
    let by = m.soc.millis() + limit_ms;
    while m.events.len() == n {
        assert!(m.soc.millis() < by, "no reset: {}", m.console());
        m.step();
    }
}

/// An application that restarts within its first minute, every time
/// (a stick that takes no frame to send).
fn restarting(image: &[u8]) -> Machine {
    let m = on_network(image, open());
    m.radio.borrow_mut().tx_stuck = true;
    m
}

/// A power-on is no failed start, even when the RAM kept the words that
/// count them (a short cut can leave the internal RAM as it was): the
/// rescue core tells it from a restart by the watchdog's RSTSTATUS
/// (manual table 11-2), set by its overflow only, and cleared by a
/// power-on. Two failed starts, then the power cut with the words kept:
/// the application gets its three tries again.
#[test]
fn a_power_on_is_no_failed_start_even_if_the_ram_kept_its_words() {
    let Some(image) = lapin() else { return };
    let mut m = restarting(&image);
    to_next_reset(&mut m, 120_000);
    to_next_reset(&mut m, 120_000);
    let kept = m.soc.iram[SLOT_WORDS].to_vec();
    m.power_cycle();
    m.soc.iram[SLOT_WORDS].copy_from_slice(&kept);
    let said = m.console().len();
    until(&mut m, 20_000, "a start", |m| {
        let after = &m.console()[said..];
        after.contains("lapin 0.2") || after.contains("secours")
    });
    let after = &m.console()[said..];
    assert!(after.contains("lapin 0.2"), "taken back at once:\n{after}");
    // And it is counted from there: three more, then the rescue core.
    taken_over(&mut m, said, 2 + 3);
}

/// A restart by the watchdog counts as a failed start even when the RAM
/// lost the words that count them: the first one, its words wiped,
/// counts one, and the rescue core takes over after three as ever (it
/// read a lost count as a power-on, and took four).
#[test]
fn a_watchdog_restart_counts_even_if_the_ram_lost_its_words() {
    let Some(image) = lapin() else { return };
    let mut m = restarting(&image);
    to_next_reset(&mut m, 120_000);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    m.soc.iram[SLOT_WORDS].fill(0);
    taken_over(&mut m, 0, 3);
}

/// A chip whose watchdog never sets RSTSTATUS (the manual says it
/// does; no rabbit has shown it yet): the failed starts are counted in
/// the RAM all the same, and the rescue core takes over after three.
/// Every start read as a power-on, and an application that kept
/// restarting kept the rabbit in that loop for good. The console says
/// how each start came.
#[test]
fn a_chip_that_never_sets_rststatus_still_reaches_the_rescue_core() {
    let Some(image) = lapin() else { return };
    let mut m = restarting(&image);
    m.soc.rststatus_never_set = true;
    taken_over(&mut m, 0, 3);
    let console = m.console();
    assert!(console.contains("start 00 00\n"), "{console}");
    assert!(console.contains("start 20 02\n"), "{console}");
}

/// On a chip that sets it, the console says so.
#[test]
fn the_console_says_how_the_application_started() {
    let Some(image) = lapin() else { return };
    let mut m = restarting(&image);
    to_next_reset(&mut m, 120_000);
    let said = m.console().len();
    until(&mut m, 20_000, "the next start's report", |m| {
        m.console()[said..].contains("start ")
    });
    wait(&mut m, 10);
    let after = &m.console()[said..];
    assert!(after.contains("start 70 01\n"), "{after}");
}

/// Run until the application's first instruction: the rescue core has
/// counted this start, and handed over.
fn to_the_application(m: &mut Machine, limit_ms: u64) {
    let app = 0x0800_0000 + RESCUE as u32;
    let by = m.soc.millis() + limit_ms;
    while m.cpu.pc() < app || m.cpu.pc() >= 0x0801_F000 {
        assert!(m.soc.millis() < by, "the application never started");
        m.step();
    }
}

/// The restarts the rescue core has counted (`Slots`, its second word).
fn counted(m: &Machine) -> u32 {
    u32::from_le_bytes(m.soc.iram[4..8].try_into().unwrap())
}

/// The restart that ends an update is no failed start: the new
/// application gets its three tries afresh. It used to count one, as a
/// crash would, so the new application had two.
#[test]
fn the_restart_after_an_update_counts_no_failed_start() {
    let Some(image) = lapin() else { return };
    let mut m = rabbit(&image, &metal::flash_firmware(&image));
    to_the_application(&mut m, 1000);
    to_next_reset(&mut m, 60_000);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    to_the_application(&mut m, 1000);
    assert_eq!(counted(&m), 0, "the update's restart counted");
}

/// At power-on the rescue core checks the application's CRC before it
/// hands over, interrupts held back (nothing is set up to take them):
/// four bits at a time from a table in the flash, 83 ms. A byte at a
/// time now, from a table it builds in RAM, in ARM code. Power-on to
/// the application's first instruction, and the interrupts held back
/// all that time.
#[test]
fn the_rescue_core_checks_the_application_quickly() {
    let Some(image) = lapin() else { return };
    let mut m = common::machine(&image);
    to_the_application(&mut m, 1000);
    let ms = m.soc.cycles as f64 * 1000.0 / nabemu::soc::CLOCK_HZ as f64;
    eprintln!("power-on → the application: {ms:.2} ms");
    // The CRC grows with the application (0.33 ms a KB): 36.6 ms for one
    // that fills its 104 KB, as lapin 0.2 nearly does.
    assert!(ms < 37.0, "power-on → the application: {ms:.2} ms");
    assert_eq!(m.events, []);
}

#[test]
fn the_rescue_core_refuses_what_is_not_a_rabbit_image() {
    let Some(image) = lapin() else { return };
    let mut m = without_application(&image);
    let erases = m.soc.flash_erases;
    let answer = visit(&mut m, "/flash", Some(&[0x42; 5000]));
    assert!(answer.contains("400"), "{answer}");
    let answer = visit(&mut m, "/restart", None);
    assert!(answer.contains("409"), "{answer}");
    assert_eq!(m.soc.flash_erases, erases, "nothing written");
    assert_eq!(m.events, []);
}

/// Power cut at every point of an update, a step at a time: whatever
/// was written, the rabbit comes back, on an application or on its
/// rescue network, and never stays dark. The update brings another
/// application (the self-test's): lapin leaves the sectors that already
/// hold the right bytes alone, so an update to the same image would
/// write nothing and no cut would ever come. Every cut must happen. Each
/// cut goes on from one update, uncut, from the last look for the
/// restart before the cut.
#[test]
fn a_power_cut_anywhere_in_an_update_leaves_a_rabbit_that_comes_back() {
    let Some(image) = lapin() else { return };
    let Some(other) = lapin_target("selftest-full.bin") else {
        return;
    };
    // One erase per sector, one program per word.
    let steps = (other.len() - RESCUE).div_ceil(4096) + (other.len() - RESCUE) / 4;
    let cuts: Vec<u64> = (1..16).map(|i| (steps * i / 16).max(1) as u64).collect();
    let update = metal::flash_firmware(&other);
    // The looks of `until(&mut m, 60_000, "the power cut", restarted)`.
    let looks = |m: &mut Machine| look(m, 60_000, 20, "the power cut", restarted);
    let done = |m: &Machine, at| m.soc.flash_programs + m.soc.flash_erases >= at;
    // Each cut on its own machine, all at once: one test, every core.
    let outcomes = from_each_point(
        &mut rabbit(&image, &update),
        &cuts,
        looks,
        done,
        |from, at| {
            let mut m = from.resume_serving(first_then_4242(&update));
            m.soc.cut_power_after_flash_ops = Some(at);
            until_by(&mut m, 60_000, 20, "the power cut", restarted);
            assert_eq!(
                m.events,
                [Event::Reset(ResetCause::PowerLoss)],
                "the cut after {at} of {steps} steps"
            );
            let said = m.console().len();
            until(&mut m, 20_000, "the rabbit coming back", |m| {
                let after = &m.console()[said..];
                after.contains("secours: network up") || after.contains("selftest")
            });
            let rescued = m.console()[said..].contains("secours");
            let how = if rescued {
                "rescue network"
            } else {
                "application"
            };
            (at, how)
        },
    );
    for (at, how) in outcomes {
        eprintln!("cut after {at} of {steps} steps: {how}");
    }
}
