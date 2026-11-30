//! The Rust firmware (`../../lapin`) on the emulated rabbit. It needs
//! a nightly toolchain to build, so the test runs when the image is
//! there (`lapin/build.sh`) and is skipped otherwise.

mod common;

use common::{AMBER, GREEN, PCM_8K, UID, lapin, lapin_target, machine, note, until_every, wait};
use nabemu::Machine;

/// Run `m` `step_ms` at a time, `each` looking at it after each step,
/// until its console ends with "end": within a minute.
fn to_the_end(m: &mut Machine, step_ms: u64, mut each: impl FnMut(&mut Machine)) {
    while !m.console().ends_with("end\n") {
        assert!(m.soc.millis() < 60_000, "never finished:\n{}", m.console());
        wait(m, step_ms);
        each(m);
    }
}

/// The board comes up, finds its stick, and hands over to the boot
/// bytecode, which keeps the watchdog fed and looks for a network.
#[test]
fn the_firmware_boots_its_bytecode_and_stays_up() {
    let Some(mut m) = lapin().as_deref().map(machine) else {
        return;
    };
    m.run_until_ms(10_500);
    assert_eq!(m.events, [], "no reset in ten seconds");
    assert!(m.soc.bus_faults.is_empty(), "{:x?}", m.soc.bus_faults);
    assert!(m.soc.unmodelled.is_empty(), "{:x?}", m.soc.unmodelled);
    assert_eq!(m.soc.cpu_clock_hz(), Some(32_000_000));
    let console = m.console();
    // The bytecode starts at once, as with the C firmware, and the stick
    // comes up in the first turn of the main loop.
    assert!(console.starts_with("lapin 0.2\n"), "{console}");
    assert!(
        console.contains("\nwifi 00:19:db:00:00:01 radio 02\n"),
        "{console}"
    );
    assert!(console.contains("wifi state="), "{console}");
    // The bytecode's amber, blinking: no network found yet.
    let leds = m.soc.board.leds;
    assert!(leds.iter().all(|l| *l == AMBER || *l == [0; 3]), "{leds:?}");
    assert!(leds.contains(&AMBER), "{leds:?}");
    assert_eq!(m.soc.ohci.errors, 0);
    assert!(m.radio.borrow().firmware_loaded);
    // The receiver goes off while the radio changes channel: back on
    // within moments.
    until_every(&mut m, 1, 200, "the receiver back on", |m| {
        m.radio.borrow().rx_enabled
    });
}

/// Without its Wi-Fi stick the firmware says so and carries on: the
/// bytecode runs, the network stays broken.
#[test]
fn a_missing_wifi_stick_is_reported() {
    let Some(mut m) = lapin().as_deref().map(machine) else {
        return;
    };
    m.soc.ohci.device = None;
    m.run_until_ms(10_000);
    let console = m.console();
    assert!(console.contains("\nwifi: no stick\n"), "{console}");
    assert!(console.contains("started"), "{console}");
    assert_eq!(m.events, []);
}

/// The radio chips the RT2573 is sold with, as its calibration data
/// numbers them: RT5226, RT2528, RT5225, RT2527.
const RADIOS: std::ops::RangeInclusive<u8> = 1..=4;

/// A board flashed with `image` whose stick carries the radio `chip`.
fn with_radio(image: &[u8], chip: u8) -> Machine {
    let m = machine(image);
    m.radio.borrow_mut().rf_chip = chip;
    m
}

/// `each` on a board flashed with `image`, for each radio chip.
fn on_each_radio(image: &[u8], mut each: impl FnMut(u8, Machine)) {
    for chip in RADIOS {
        each(chip, with_radio(image, chip));
    }
}

/// A stick that names a radio chip no RT2573 carries is refused, by
/// name, before anything is written to its radio.
#[test]
fn a_stick_with_a_radio_it_cannot_tune_is_refused() {
    let Some(mut m) = lapin().as_deref().map(machine) else {
        return;
    };
    m.radio.borrow_mut().rf_chip = 7;
    m.run_until_ms(6000);
    assert!(
        m.console().contains("\nwifi: radio 07\n"),
        "{}",
        m.console()
    );
    assert!(m.radio.borrow().rf_writes.is_empty());
    assert_eq!(m.events, []);
}

/// How a firmware sets the stick's radio up, on a stick with the radio
/// chip `chip`: the first channel's synthesiser words (its first three
/// rounds of four), the antenna and smart mode baseband registers
/// written until then, and PHY_CSR1's RPI bit.
fn first_tuning(image: &[u8], chip: u8) -> (Vec<u32>, Vec<(u8, u8)>, bool) {
    let mut m = with_radio(image, chip);
    until_every(&mut m, 1, 6000, "the first tuning", |m| {
        m.radio.borrow().rf_writes.len() >= 12
    });
    let radio = m.radio.borrow();
    assert_eq!(radio.channel, 1, "radio {chip}: tuned nowhere");
    let bbp = radio
        .bbp_writes
        .iter()
        .filter(|(r, _)| matches!(r, 3 | 4 | 77 | 94))
        .copied()
        .collect();
    (
        radio.rf_writes[..12].to_vec(),
        bbp,
        radio.phy_csr1 & 0x1_0000 != 0,
    )
}

/// Every radio chip is set up as r3 sets it up (`rt2501usb.c`): the
/// same synthesiser words, antenna and smart mode, RPI mode. lapin
/// tuned the RT2528 and the RT2527 only, and refused the two that also
/// do 5 GHz, which r3 tunes: a rabbit with one would have had no
/// network on lapin, not even the rescue one.
#[test]
fn every_radio_chip_is_tuned_as_r3_tunes_it() {
    let Some(image) = lapin() else { return };
    let r3 = nabemu::elf::decode_sim(&common::r3()).unwrap();
    for chip in RADIOS {
        let ours = first_tuning(&image, chip);
        let theirs = first_tuning(&r3, chip);
        assert_eq!(ours, theirs, "radio {chip}: lapin, then r3");
    }
}

/// On every radio chip the rabbit finds its network and joins it, on a
/// channel far from the first.
#[test]
fn a_stick_with_any_radio_joins() {
    use nabemu::air::{AccessPoint, ApEvent, Security};
    use nabemu::config::{Config, Wifi};

    let Some(image) = lapin() else { return };
    on_each_radio(&image, |chip, mut m| {
        Config::new("Garenne", Wifi::Open).install(&mut m.soc.flash);
        m.air.push(AccessPoint::new(
            "Garenne",
            [2, 0, 0, 0, 0, 0xA2],
            11,
            Security::Open,
        ));
        m.run_until_ms(15_000);
        let named = format!(" radio {chip:02}\n");
        assert!(m.console().contains(&named), "{}", m.console());
        assert!(
            m.air[0].events.contains(&ApEvent::Associated {
                sta: nabemu::DEFAULT_MAC
            }),
            "radio {chip}: {:?}",
            m.air[0].events
        );
    });
}

/// And the rescue core raises its network on every radio chip: its
/// beacons go out on channel 1.
#[test]
fn the_rescue_network_comes_up_on_any_radio() {
    let Some(image) = lapin() else { return };
    on_each_radio(&image, |chip, mut m| {
        m.soc.flash[common::APPLICATION_HEAD].fill(0xFF);
        common::rescue_network_up(&mut m);
        wait(&mut m, 500);
        let radio = m.radio.borrow();
        assert_eq!(radio.channel, 1, "radio {chip}");
        assert!(
            radio.tx.iter().any(|t| t.data.first() == Some(&0x80)),
            "radio {chip}: no beacon"
        );
    });
}

/// The bench replays the WPA3 test vector of the standard and prints a
/// marker before each step.
#[test]
fn the_wpa3_exchange_is_right_and_fast_enough_on_the_arm7() {
    let Some(image) = lapin_target("bench-full.bin") else {
        return;
    };
    let mut m = machine(&image);
    let mut marks: Vec<(String, f64)> = Vec::new();
    let mut seen = 0;
    to_the_end(&mut m, 1, |m| {
        let console = m.console();
        while let Some(end) = console[seen..].find('\n') {
            marks.push((console[seen..seen + end].to_string(), m.soc.millis() as f64));
            seen += end + 1;
        }
    });
    let console = m.console();
    for check in [
        "commit ok",
        "keys ok",
        "confirm ok",
        "hash-to-element ok",
        "ecdh ok",
        "verify ok",
        "records ok",
    ] {
        assert!(console.contains(check), "{console}");
    }
    assert_eq!(m.events, []);
    assert!(m.soc.bus_faults.is_empty());

    // Duration of each step: from its marker to the next.
    let took = |name: &str| {
        let i = marks
            .iter()
            .position(|(line, _)| line == &format!("> {name}"))
            .unwrap();
        marks[i + 1].1 - marks[i].1
    };
    eprintln!(
        "hunting {} ms, commit {} ms, shared {} ms, point {} ms, element {} ms",
        took("hunting"),
        took("commit"),
        took("shared"),
        took("point"),
        took("element")
    );
    // A connection by either method stays under two seconds and a half.
    assert!(took("hunting") + took("commit") + took("shared") < 2500.0);
    assert!(took("element") + took("commit") + took("shared") < 2000.0);
    // No single step outlasts the watchdog's 2.09 s.
    for step in ["hunting", "commit", "shared", "point", "element"] {
        assert!(took(step) < 2000.0, "{step} takes {} ms", took(step));
    }

    // TLS (lapin 0.2): the three public-key steps of a handshake, then
    // what its records cost. Run on a real rabbit, the bench prints the
    // same markers: these are the figures to compare it with.
    eprintln!(
        "TLS: key share {} ms, shared secret {} ms, signature check {} ms; AES-GCM 1 KB {} ms, \
         16 KB {} ms; AES-CCM 1 KB {} ms; SHA-256 16 KB {} ms",
        took("keygen"),
        took("ecdh"),
        took("verify"),
        took("gcm 1 KB"),
        took("gcm 16 KB"),
        took("ccm 1 KB"),
        took("sha256 16 KB")
    );
    // The budget of a handshake's arithmetic: under 1.7 s in all (the
    // signature check is its two multiplications and an inversion
    // modulo n of about 380 products).
    assert!(took("keygen") + took("ecdh") + took("verify") < 1700.0);
    // AES is byte by byte, as CCMP's (no tables but the S-box): about
    // 50 ms a kilobyte, 20 KB a second, five times what a 32 kb/s MP3
    // needs. A record of the line (1 KB) under 60 ms, a full one under
    // 900.
    assert!(took("gcm 1 KB") < 60.0);
    assert!(took("gcm 16 KB") < 900.0);
}

#[test]
fn the_image_leaves_room_in_the_flash() {
    let Some(m) = lapin().as_deref().map(machine) else {
        return;
    };
    let used = m.soc.flash[..0x1F000]
        .iter()
        .rposition(|b| *b != 0xFF)
        .map_or(0, |last| last + 1);
    eprintln!("lapin uses {used} bytes of flash");
    // 124 KB is all there is below the settings sector.
    assert!(used < 124 * 1024);
}

/// The self-test exercises each driver; here is what the board saw.
#[test]
fn every_driver_does_its_job() {
    use nabemu::rfid::Tag;
    use nabemu::vs1003::{Format, adpcm_decode};

    let Some(image) = lapin_target("selftest-full.bin") else {
        return;
    };
    // Its settings sector as erased: the self-test writes it and puts
    // it back.
    let mut m = common::newly_flashed(&image);
    let mut tag = Tag::new(UID);
    tag.blocks[8] = *b"miam";
    m.soc.board.rfid.tags.push(tag);
    // Something to listen to: a 500 Hz note, as long as it takes.
    let mut sung = 0;
    to_the_end(&mut m, 10, |m| {
        let microphone = &mut m.soc.board.codec.microphone;
        while microphone.len() < 800 {
            microphone.push_back(note(sung));
            sung += 1;
        }
    });
    let console = m.console();
    assert_eq!(m.events, [], "{console}");
    assert!(m.soc.bus_faults.is_empty(), "{:x?}", m.soc.bus_faults);
    assert!(m.soc.unmodelled.is_empty(), "{:x?}", m.soc.unmodelled);
    assert_eq!(m.soc.cpu_clock_hz(), Some(32_000_000));

    // Ears: seventeen teeth between two passes of the gap, both sides.
    assert!(console.contains("ears 17 17\n"), "{console}");
    assert_eq!(
        m.soc.board.ears.map(|e| e.direction),
        [0, 0],
        "and they are stopped"
    );

    // Tag: found, read, written.
    assert!(console.contains("tag d0021a0352c4667f\n"), "{console}");
    assert!(console.contains("block 6d69616d\n"), "{console}");
    assert!(console.contains("written\n"), "{console}");
    // ...and what it held put back.
    assert_eq!(m.soc.board.rfid.tags[0].blocks[9], [0; 4]);

    // Flash: the settings sector rewritten from RAM, then put back as it
    // was; nothing else touched.
    assert!(console.contains("flash ok\n"), "{console}");
    assert!(m.soc.flash[0x1F000..].iter().all(|b| *b == 0xFF));
    // The sector was blank: written without an erase, which the manual
    // forbids twice in a row (20.5.5); one erase to put it back.
    assert_eq!(m.soc.flash_erases, 1);
    assert_eq!(m.soc.flash_reads_while_busy, 0, "the routine ran from RAM");
    let rules = &m.soc.flash_rules;
    assert_eq!(rules.breaches, 0, "the manual's rules: {:?}", rules.log);
    let fresh = machine(&image);
    assert_eq!(m.soc.flash[..0x1F000], fresh.soc.flash[..0x1F000]);

    // Loudspeaker: a second of 8 kHz sound, fed at the pace it plays.
    let tracks = m.soc.board.codec.all_tracks();
    let tone = tracks
        .iter()
        .find(|t| t.format == PCM_8K)
        .expect("the tone");
    assert_eq!(tone.data.len(), 48 + 16000);
    let played = console.find("tone played").unwrap();
    assert!(console[..played].contains("flash ok"));

    // Microphone: what was sung comes back, a 500 Hz note.
    assert!(
        console.contains("heard 1920 words\n"),
        "fifteen blocks in a second: {console}"
    );
    let back = tracks
        .iter()
        .find(|t| matches!(t.format, Format::Wav { adpcm: true, .. }))
        .expect("the playback");
    let heard = adpcm_decode(&back.data[48..]);
    assert_eq!(heard.len(), 15 * 505);
    common::assert_the_note(&heard);

    assert_eq!(m.soc.board.leds, [GREEN; 5], "green at the end");
}

/// WPA3 on the rabbit's own processor: the password exchange, its
/// timing against the watchdog, and the restart that finds the access
/// point still holding the old association.
mod wpa3 {
    use super::common::{
        authorized, handshakes, ip_on_the_wire, lapin, on_wpa3_network, sae_exchanges, until_by,
        until_every,
    };
    use nabemu::air::ApEvent;
    use nabemu::{DEFAULT_MAC, Machine};

    fn rabbit() -> Option<Machine> {
        Some(on_wpa3_network(&lapin()?))
    }

    /// The rabbit a second after it first got on the network, and when
    /// it got on.
    fn joined() -> Option<(Machine, u64)> {
        let mut m = rabbit()?;
        let first = until_every(&mut m, 5, 30_000, "authorized", authorized);
        m.run_until_ms(first + 1000);
        Some((m, first))
    }

    #[test]
    fn joins_and_its_watchdog_never_bites() {
        let Some(mut m) = rabbit() else { return };
        let asked = until_every(&mut m, 5, 30_000, "the scan", |m| {
            !m.radio.borrow().tx.is_empty() && m.console().contains("## SCAN")
        });
        let done = until_every(&mut m, 5, 30_000, "authorized", authorized);
        eprintln!("authorized {} ms after the scan ended", done - asked);
        assert!(done - asked < 3000, "{} ms", done - asked);
        m.run_until_ms(done + 5000);
        assert_eq!(m.events, []);
        assert!(m.console().contains("-------------dhcp"));
        assert_eq!(m.radio.borrow().rx_cipher_errors, [0; 4]);
    }

    /// Thrown out, the rabbit comes back with the key of its first
    /// exchange (PMKSA caching): no password exchange the second time.
    #[test]
    fn comes_back_without_a_second_password_exchange() {
        let Some((mut m, _)) = joined() else { return };
        m.air[0].kick(&mut m.radio.borrow_mut(), DEFAULT_MAC, 3);
        let kicked = m.soc.millis();
        let back = until_every(&mut m, 5, 30_000, "back", |m| handshakes(m) == 2);
        let events = &m.air[0].events;
        assert!(
            events.contains(&ApEvent::PmksaCacheUsed { sta: DEFAULT_MAC }),
            "{events:?}"
        );
        assert_eq!(sae_exchanges(&m), 1);
        eprintln!("back {} ms after being thrown out", back - kicked);
        assert_eq!(m.events, []);
    }

    #[test]
    fn after_a_power_cut_it_waits_out_the_old_association() {
        let Some((mut m, first)) = joined() else {
            return;
        };
        m.power_cycle();
        let again = until_by(&mut m, first + 40_000, 5, "back", |m| handshakes(m) == 2);
        assert!(authorized(&m));
        let events = &m.air[0].events;
        assert!(
            events.contains(&ApEvent::SaQueryStarted { sta: DEFAULT_MAC }),
            "{events:?}"
        );
        assert!(
            events.contains(&ApEvent::AssocRejected {
                sta: DEFAULT_MAC,
                status: 30
            }),
            "{events:?}"
        );
        eprintln!("back {} ms after the power came back", again - first - 1000);
        m.run_until_ms(again + 3000);
        assert!(ip_on_the_wire(&m));
    }
}

/// The interpreter's speed against the C one's, on the same bytecode,
/// timed by the bytecode itself with `time_ms`, on each firmware: a
/// loop of five instructions turned 100 000 times, and `fib 20`, the
/// recursive way (21 891 calls).
#[test]
fn the_interpreter_outruns_the_c_one() {
    use common::{serving, time_printed};
    use nabemu::metal;

    let Some(lapin) = lapin() else { return };
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.push(53); // time_ms
    f.extend(metal::int(100_000));
    f.extend([6, 29, 19, 0]); // dup; else 19
    f.extend(metal::int(1));
    f.extend([10, 28, 6, 0]); // sub; goto 6
    f.extend([5, 53, 10, 95, 1]); // drop; time_ms; sub; Iecholn; ret
    let lp = metal::bytecode(&[], &f);

    // Function 0: time_ms; fib 20; drop; time_ms; sub; Iecholn; ret.
    let main = [53u8, 2, 20, 2, 1, 0, 5, 53, 10, 95, 1];
    // Function 1, fib n: if n < 2 then n else fib (n-1) + fib (n-2).
    let fib = [
        7u8, 0, 2, 2, 24, 29, 11, 0, 7, 0, 1, 7, 0, 2, 1, 10, 2, 1, 0, 7, 0, 2, 2, 10, 2, 1, 0, 9,
        1,
    ];
    let main = [&metal::FUNCTION_HEADER[..], &main].concat();
    let fib = [&[1u8, 0, 0][..], &fib].concat();
    let fb = metal::bytecode_functions(&[], &[&main, &fib]);

    let r3 = common::r3();
    let time = |image: &[u8], bytecode: &[u8]| {
        let mut m = serving(image, bytecode);
        until_every(&mut m, 50, 60_000, "a time printed", |m| {
            time_printed(m).is_some()
        });
        time_printed(&m).unwrap()
    };
    for (name, bytecode) in [("loop", &lp), ("fib 20", &fb)] {
        let (c, rust) = (time(&r3, bytecode), time(&lapin, bytecode));
        eprintln!("{name}: {c} ms on r3, {rust} ms on lapin");
        assert!(rust * 10 <= c * 7, "{name}: {rust} ms against {c} ms");
    }
}
