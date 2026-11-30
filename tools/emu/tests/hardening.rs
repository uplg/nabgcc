//! lapin against what a review found could stop it for good: a Wi-Fi
//! stick that stops answering, a hostile visitor on the rescue network,
//! an image cut short. lapin only; skipped when it is not built.

mod common;

use common::{RESCUE, in_parallel, lapin, ms, on_network, open, restarted, serving, until, wait};
use nabemu::crypto::crc32;
use nabemu::metal;
use nabemu::soc::ResetCause;
use nabemu::{Event, Machine};

/// A rabbit on the open network, no server behind it.
fn on_open_network(image: &[u8]) -> Machine {
    on_network(image, open())
}

fn stick_up(m: &mut Machine) {
    until(m, 30_000, "the stick up", |m| m.console().contains("wifi "));
}

/// A whole image with a rescue core other than the one in place: a
/// byte changed in its padding (the trailer's CRC no longer holds, and
/// it is not the core in place).
fn with_another_core(image: &[u8]) -> Vec<u8> {
    let mut other = image.to_vec();
    other[RESCUE - 100] ^= 0x55;
    other
}

/// `image` served a bytecode that flashes `new`, run to its restart.
fn flashed(image: &[u8], new: &[u8]) -> Machine {
    let mut m = serving(image, &metal::flash_firmware(new));
    until(&mut m, 60_000, "the restart", restarted);
    m
}

/// `image` served a bytecode that flashes `new`, which is refused:
/// nothing written, no restart, and the bytecode goes on (it prints
/// 4243 once `flashFirmware` gives the image back), as from r3's
/// `sysFlash` refusing one. lapin used to restart.
fn refused(image: &[u8], new: &[u8]) {
    let mut m = serving(image, &metal::flash_firmware_then_print(new, 4243));
    let before = m.soc.flash.clone();
    until(&mut m, 60_000, "the bytecode going on", |m| {
        m.console().contains("4243")
    });
    assert_eq!(m.events, [], "restarted");
    assert_eq!(
        m.soc.flash_erases + m.soc.flash_programs,
        0,
        "something written"
    );
    assert!(m.soc.flash == before, "the flash changed");
}

/// The stick gone from under a running rabbit: its control transfers
/// time out, and taking one back waits 2 ms with interrupts held back.
/// That wait must end (it used to count on the tick it held back, and
/// fed the watchdog for ever).
#[test]
fn a_stick_that_stops_answering_never_freezes_the_rabbit() {
    let Some(image) = lapin() else { return };
    let mut m = on_open_network(&image);
    stick_up(&mut m);
    wait(&mut m, 3000);
    m.soc.ohci.device = None;
    for second in 0..20 {
        let mut open = false;
        for _ in 0..100 {
            wait(&mut m, 10);
            open |= m.cpu.cpsr & 0x80 == 0;
        }
        assert!(
            open || !m.events.is_empty(),
            "second {second} after the stick went: interrupts held back all along"
        );
    }
}

/// A file cut inside the rescue core, sent as a firmware: refused with
/// nothing erased (it used to rewrite the whole flash from sector 0).
#[test]
fn an_image_cut_short_is_refused_with_nothing_erased() {
    let Some(image) = lapin() else { return };
    in_parallel([8192, RESCUE, RESCUE + 4096], |cut| {
        refused(&image, &image[..cut])
    });
}

/// A whole image with a rescue core other than the one in place,
/// marked to replace it ("LAPU", `lapin/build.sh --core-update`), its
/// trailer's CRC wrong: refused.
#[test]
fn a_new_rescue_core_that_is_damaged_is_refused() {
    let Some(image) = lapin() else { return };
    let mut other = with_another_core(&image);
    other[RESCUE - 8..RESCUE - 4].copy_from_slice(b"LAPU");
    refused(&image, &other);
}

/// `image` with another rescue core, whole, its trailer's magic `magic`.
fn with_another_whole_core(image: &[u8], magic: &[u8; 4]) -> Vec<u8> {
    let mut other = with_another_core(image);
    let crc = crc32(&other[..RESCUE - 8]);
    other[RESCUE - 8..RESCUE - 4].copy_from_slice(magic);
    other[RESCUE - 4..RESCUE].copy_from_slice(&crc.to_le_bytes());
    other
}

/// An ordinary build ("LAPR") whose rescue core differs from the one in
/// place, whole as it is: refused, nothing erased. The core is frozen
/// (`lapin/rescue/core.bin`); an everyday update must never write the
/// first sectors, where a power cut kills the rabbit (it used to write
/// the whole flash whenever the core's bytes differed).
#[test]
fn an_ordinary_image_with_another_rescue_core_is_refused() {
    let Some(image) = lapin() else { return };
    refused(&image, &with_another_whole_core(&image, b"LAPR"));
}

/// The same, marked to replace the core ("LAPU"): the whole flash
/// rewritten, the one way a new rescue core gets in.
#[test]
fn a_new_rescue_core_marked_for_update_is_written() {
    let Some(image) = lapin() else { return };
    let other = with_another_whole_core(&image, b"LAPU");
    let m = flashed(&image, &other);
    assert!(
        m.soc.flash[..other.len()] == other[..],
        "the new image in place"
    );
    assert!(m.soc.flash_erases > 0, "the core rewritten too");
}

/// A new rescue core written over a weak word, one that keeps a bit
/// its programming should have cleared: the sector is read back and
/// written again, and the core comes out whole (the rescue core has no
/// CRC checked before it runs; it was not read back). And no read of
/// the flash is made while programming is permitted (FLWE set): every
/// sector was compared and checked blank with it still set from the
/// sector before, where the C clears it.
#[test]
fn a_weak_word_in_a_new_rescue_core_is_written_again() {
    let Some(image) = lapin() else { return };
    let other = with_another_whole_core(&image, b"LAPU");
    let mut m = serving(&image, &metal::flash_firmware(&other));
    // The first word of the core's last sector, the one that changes,
    // whose first byte programming clears bit 0 of.
    let weak = (RESCUE - 4096..RESCUE)
        .step_by(4)
        .find(|&at| other[at] & 1 == 0)
        .unwrap();
    m.soc.flash_weak_word = Some(weak);
    until(&mut m, 60_000, "the restart", restarted);
    assert_eq!(m.soc.flash_weak_word, None, "the weak word never written");
    assert!(
        m.soc.flash[..other.len()] == other[..],
        "the new image in place"
    );
    let rules = &m.soc.flash_rules;
    assert_eq!(rules.breaches, 0, "the manual's rules: {:?}", rules.log);
    assert_eq!(rules.reads_with_flwe, 0, "the flash read with FLWE set");
}

/// The settings saved again as they are: the sector is not erased and
/// written for nothing (it was, at every save; the manual guarantees a
/// hundred rewrites).
#[test]
fn settings_saved_as_they_are_are_not_rewritten() {
    use common::bc::op::{DROP, GETGLOBALB, INTB, SAVE};
    let Some(image) = lapin() else { return };
    let data: Vec<u8> = (0..128).collect();
    let mut save = vec![GETGLOBALB, 0, INTB, 0, GETGLOBALB, 0];
    save.extend(metal::int(1024));
    save.extend(metal::int(128));
    save.extend([SAVE, DROP]);
    let mut main = metal::FUNCTION_HEADER.to_vec();
    main.extend_from_slice(&save);
    main.extend_from_slice(&save);
    main.extend(metal::int(4242));
    main.extend([metal::OP_IECHOLN, metal::OP_RET]);
    let mut m = serving(&image, &metal::bytecode(&[&data], &main));
    until(&mut m, 60_000, "the saves", |m| {
        m.console().contains("4242")
    });
    assert_eq!(&m.soc.flash[0x1F000 + 1024..0x1F000 + 1152], &data[..]);
    assert_eq!(m.soc.flash_sector_erases[31], 1, "the sector rewritten");
}

/// lapin's image from another build, cut short inside its rescue core:
/// its vectors' literals differ from the core in place (the first 64
/// bytes no longer match), and it used to be taken for another
/// firmware's and written whole over the rescue core. Only the C
/// firmware's own vectors (`boot::is_c_image`) open that way now.
#[test]
fn a_cut_image_from_another_build_is_refused() {
    let Some(image) = lapin() else { return };
    let mut cut = image[..8192].to_vec();
    // The reset vector's literal: the core's code laid out otherwise.
    cut[0x20] ^= 0x04;
    refused(&image, &cut);
}

mod rescue_network {
    use super::*;
    use common::{
        PHONE, frame, page, phone, phone_on_the_rescue_network, press, rescue_network_up,
        without_application,
    };
    use nabemu::rt2573::RxFrame;

    /// A rabbit whose application is gone, on its rescue network, a
    /// phone on it with an address.
    fn rescued(image: &[u8]) -> Machine {
        let mut m = without_application(image);
        phone_on_the_rescue_network(&mut m);
        m
    }

    /// The rescue network's beacons as phones expect them: the rates of
    /// 802.11b, the channel, and a TIM (the standard requires one in a
    /// beacon; it had none).
    #[test]
    fn the_rescue_beacon_carries_rates_and_a_tim() {
        let Some(image) = lapin() else { return };
        let mut m = without_application(&image);
        wait(&mut m, 500);
        let radio = m.radio.borrow();
        let beacon = radio
            .tx
            .iter()
            .map(|t| t.data.clone())
            .find(|f| f.first() == Some(&0x80))
            .expect("a beacon");
        let mut ies = std::collections::BTreeMap::new();
        let mut at = 36;
        while at + 2 <= beacon.len() {
            let (id, len) = (beacon[at], beacon[at + 1] as usize);
            ies.insert(id, beacon[at + 2..at + 2 + len].to_vec());
            at += 2 + len;
        }
        assert_eq!(ies[&1], [0x82, 0x04, 0x0B, 0x16], "rates");
        assert_eq!(ies[&3], [1], "channel");
        assert_eq!(ies[&5], [0, 1, 0, 0], "TIM");
    }

    /// A length that wraps past the end of the request: refused, where
    /// it used to panic the rescue core into a restart.
    #[test]
    fn a_wrapping_content_length_is_refused() {
        let Some(image) = lapin() else { return };
        let mut m = rescued(&image);
        let page = page(&mut m, 30_000, |v| {
            v.post("/flash HTTP/1.0\r\nContent-Length: 4294967295\r\nX:", b"")
        });
        assert!(page.contains("400"), "{page}");
        assert_eq!(m.events, [], "{}", m.console());
    }

    /// Larger than the rescue core can hold: refused at once.
    #[test]
    fn an_upload_too_big_is_refused_at_once() {
        let Some(image) = lapin() else { return };
        let mut m = rescued(&image);
        let page = page(&mut m, 30_000, |v| {
            v.post("/flash HTTP/1.0\r\nContent-Length: 200000\r\nX:", b"")
        });
        assert!(page.contains("400"), "{page}");
    }

    /// A SYN from another port of the same phone in the middle of an
    /// upload (a browser's spare connection) leaves the upload alone.
    #[test]
    fn a_second_connection_does_not_drop_an_upload() {
        let Some(image) = lapin() else { return };
        let mut m = rescued(&image);
        m.visitor.as_mut().unwrap().post("/flash", &image);
        wait(&mut m, 200);
        assert!(phone(&m).pages.is_empty(), "the upload is already over");
        let ip = phone(&m).address.unwrap();
        let bssid = phone(&m).network.as_ref().unwrap().1;
        m.radio
            .borrow_mut()
            .rx
            .push_back(RxFrame::new(syn(bssid, ip, 50_000)));
        until(&mut m, 60_000, "the upload's answer", |m| {
            !phone(m).pages.is_empty()
        });
        let page = phone(&m).pages[0].text();
        assert!(page.contains("200 OK"), "{page}");
    }

    /// Run until the rabbit has sent a frame holding `text`, and stop
    /// right there: the phone has not heard it yet.
    fn to_the_answer(m: &mut Machine, text: &[u8]) {
        let by = m.soc.millis() + 60_000;
        let mut seen = 0;
        loop {
            // Only the frames sent since the last look.
            let sent = m.radio.borrow().tx.len();
            if sent > seen {
                let radio = m.radio.borrow();
                let new = radio.tx.iter().skip(seen);
                if new
                    .clone()
                    .any(|t| t.data.windows(text.len()).any(|w| w == text))
                {
                    return;
                }
                seen = sent;
            }
            assert!(m.soc.millis() < by, "no answer holding {text:?}");
            m.step();
        }
    }

    /// A rabbit without an application, sent an image from a phone that
    /// is gone the moment the answer ("image received") goes out, and
    /// what `then` does to it: the image is written all the same, within
    /// seconds of the button's press. It never was, without the phone's
    /// acknowledgement (each retransmission put the two seconds' wait
    /// back), and a deauthentication or a new SYN of the connection
    /// threw the checked image away.
    fn written_though_the_phone_is_gone(then: impl FnOnce(&mut Machine)) {
        let Some(image) = lapin() else { return };
        let mut m = rescued(&image);
        m.visitor.as_mut().unwrap().post("/flash", &image);
        to_the_answer(&mut m, b"Image re");
        then(&mut m);
        press(&mut m, 200, 0);
        until(&mut m, 5000, "the image written", restarted);
        assert!(
            m.soc.flash[RESCUE..image.len()] == image[RESCUE..],
            "the application written"
        );
    }

    #[test]
    fn an_image_is_written_when_its_answer_is_never_acknowledged() {
        written_though_the_phone_is_gone(|m| m.visitor = None);
    }

    #[test]
    fn an_image_is_written_when_the_phone_leaves_before_its_answer() {
        written_though_the_phone_is_gone(|m| {
            let bssid = phone(m).network.as_ref().unwrap().1;
            m.visitor = None;
            let deauth = frame([0xC0, 0], bssid, PHONE, bssid, &[0x20, 0, 3, 0]);
            m.radio.borrow_mut().rx.push_back(RxFrame::new(deauth));
        });
    }

    #[test]
    fn an_image_is_written_when_its_connection_is_opened_again() {
        written_though_the_phone_is_gone(|m| {
            let ip = phone(m).address.unwrap();
            let bssid = phone(m).network.as_ref().unwrap().1;
            m.visitor = None;
            // The upload's own port: the first connection the phone made.
            let again = syn(bssid, ip, 49153);
            m.radio.borrow_mut().rx.push_back(RxFrame::new(again));
        });
    }

    /// A TCP SYN to port 80 from `port`, as an 802.11 data frame.
    fn syn(bssid: [u8; 6], ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut f = frame(
            [0x08, 0x01],
            bssid,
            PHONE,
            bssid,
            &[0x10, 0x00, 0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00],
        );
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&port.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02;
        tcp[14..16].copy_from_slice(&8192u16.to_be_bytes());
        let mut ipv4 = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0];
        ipv4.extend(ip);
        ipv4.extend([192, 168, 0, 1]);
        let sum = nabemu::lan::checksum(&ipv4);
        ipv4[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut pseudo = ipv4[12..20].to_vec();
        pseudo.extend([0, 6, 0, 20]);
        pseudo.extend(&tcp);
        let sum = nabemu::lan::checksum(&pseudo);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        f.extend(ipv4);
        f.extend(tcp);
        f
    }

    /// A rabbit without an application and the image a phone sent it,
    /// checked: the answer gone, nothing written yet.
    fn holding_an_image(image: &[u8]) -> Machine {
        let mut m = rescued(image);
        let answer = page(&mut m, 60_000, |v| v.post("/flash", image));
        assert!(answer.contains("appuie sur sa t"), "{answer}");
        m
    }

    /// The rescue network is open: anyone in its range could send an
    /// image, and it was written at once. Now the rabbit turns blue and
    /// writes it at a press of its button; without one within a minute
    /// the image is dropped, and the page answers again.
    #[test]
    fn an_image_is_written_only_at_a_press_of_the_button() {
        let Some(image) = lapin() else { return };
        let mut m = holding_an_image(&image);
        wait(&mut m, 30_000);
        assert!(!restarted(&m), "written without a press");
        assert!(
            m.soc.flash[RESCUE..RESCUE + 4096]
                .iter()
                .all(|b| *b == 0xFF)
        );
        until(&mut m, 40_000, "the image dropped", |m| {
            m.console().contains("secours: no press, image dropped")
        });
        // Too late.
        press(&mut m, 200, 0);
        wait(&mut m, 3000);
        assert!(!restarted(&m), "written after its minute");
        let again = page(&mut m, 60_000, |v| v.get("/"));
        assert!(again.contains("Lapin en secours"), "{again}");
    }

    /// A rabbit without an application, its button held since before
    /// the image a phone sent it was checked.
    fn sent_with_the_button_held(image: &[u8]) -> Machine {
        let mut m = rescued(image);
        m.soc.board.button = true;
        let answer = page(&mut m, 60_000, |v| v.post("/flash", image));
        assert!(answer.contains("200 OK"), "{answer}");
        m
    }

    /// The press comes after the image: a button held since before it
    /// arrived (a book on the rabbit's head) writes nothing until it is
    /// let go and pressed again.
    #[test]
    fn a_button_held_since_before_the_image_writes_nothing() {
        let Some(image) = lapin() else { return };
        let mut m = sent_with_the_button_held(&image);
        wait(&mut m, 5000);
        assert!(!restarted(&m), "written by a button held all along");
        m.soc.board.button = false;
        wait(&mut m, 500);
        press(&mut m, 200, 0);
        until(&mut m, 5000, "the image written", restarted);
    }

    /// A button let go is not a button pressed: its contacts bounce on
    /// the way up, and each bounce read as "up, then down" wrote the
    /// image at the release of a button held since before it came
    /// (found by review; the press was not timed as the gesture is).
    #[test]
    fn a_button_let_go_with_a_bounce_writes_nothing() {
        let Some(image) = lapin() else { return };
        let mut m = sent_with_the_button_held(&image);
        // Let go: up and down a few milliseconds each, then up.
        for (down, ms) in [
            (false, 3),
            (true, 4),
            (false, 2),
            (true, 5),
            (false, 1),
            (true, 9),
        ] {
            m.soc.board.button = down;
            wait(&mut m, ms);
        }
        m.soc.board.button = false;
        wait(&mut m, 5000);
        assert!(!restarted(&m), "written by a bounce");
        press(&mut m, 200, 0);
        until(&mut m, 5000, "the image written", restarted);
    }

    /// An image waiting for its press, or dropped for want of one, is
    /// still in the external RAM when the core restarts by its watchdog,
    /// which keeps that RAM: the core took it for the image the C
    /// firmware leaves at the first flash, and wrote it unasked (found
    /// by review). Its first word is cleared once it is checked.
    #[test]
    fn an_image_nobody_pressed_for_is_not_written_at_a_restart() {
        let Some(image) = lapin() else { return };
        for dropped in [false, true] {
            let mut m = holding_an_image(&image);
            if dropped {
                until(&mut m, 70_000, "the image dropped", |m| {
                    m.console().contains("secours: no press, image dropped")
                });
            }
            // A restart that keeps the RAM, as the watchdog's.
            m.soc.reset();
            m.cpu.reset();
            until(&mut m, 30_000, "the rescue network again", |m| {
                m.console().matches("secours: network up").count() == 2
            });
            let c = m.console();
            assert!(!c.contains("image found in RAM"), "dropped: {dropped}\n{c}");
            assert!(
                m.soc.flash[RESCUE..RESCUE + 4096]
                    .iter()
                    .all(|b| *b == 0xFF),
                "written, dropped: {dropped}"
            );
        }
    }

    /// The rescue core's own way in: the button held when the power
    /// comes, let go and pressed again. Nothing of it goes through the
    /// application, which never runs here: one that starts, feeds the
    /// watchdog and never reads the button (the 20 seconds' hold is its
    /// to see) left no way to the rescue core but its own crashes.
    #[test]
    fn the_button_let_go_and_pressed_again_at_power_on_asks_for_the_rescue_core() {
        let Some(image) = lapin() else { return };
        let mut m = on_open_network(&image);
        m.soc.board.button = true;
        wait(&mut m, 400);
        m.soc.board.button = false;
        wait(&mut m, 300);
        m.soc.board.button = true;
        wait(&mut m, 300);
        m.soc.board.button = false;
        rescue_network_up(&mut m);
        let c = m.console();
        assert!(c.contains("secours: asked for"), "{c}");
        assert!(!c.contains("lapin 0.2"), "the application ran:\n{c}");
        assert!(m.events.is_empty(), "{:?}", m.events);
    }

    /// Short of the whole gesture, the application starts as ever: a
    /// press let go, a contact that bounces, a second press too late.
    #[test]
    fn half_the_gesture_starts_the_application() {
        let Some(image) = lapin() else { return };
        // Each: when the button changes, from held at power-on, in ms.
        for changes in [&[400][..], &[400, 410, 420, 430], &[400, 2500, 2800]] {
            let mut m = on_open_network(&image);
            m.soc.board.button = true;
            let mut at = 0;
            for change in changes {
                wait(&mut m, change - at);
                at = *change;
                m.soc.board.button = !m.soc.board.button;
            }
            m.soc.board.button = false;
            until(&mut m, 10_000, "the application", |m| {
                m.console().contains("lapin 0.2")
            });
            assert!(!m.console().contains("secours"), "{}", m.console());
        }
    }

    /// A rabbit on its application, the button held 20 seconds from
    /// the start: the rescue core asked for, the restart done.
    fn asked_for_the_rescue_core(image: &[u8]) -> Machine {
        let mut m = on_open_network(image);
        m.soc.board.button = true;
        until(&mut m, 40_000, "the rescue core asked for", |m| {
            m.console().contains("secours: asked for")
        });
        m.soc.board.button = false;
        m
    }

    /// A phone gone in the middle of an answer (the page's, never
    /// acknowledged) does not keep the rabbit in its rescue core either:
    /// the connection is given up after ten seconds of silence, and ten
    /// minutes later the rabbit is back on its application. It stayed
    /// in the rescue core for good, retransmitting the page.
    #[test]
    fn a_phone_gone_in_the_middle_of_an_answer_does_not_keep_it() {
        let Some(image) = lapin() else { return };
        let mut m = asked_for_the_rescue_core(&image);
        rescue_network_up(&mut m);
        phone_on_the_rescue_network(&mut m);
        m.visitor.as_mut().unwrap().get("/");
        to_the_answer(&mut m, b"Lapin en secours");
        m.visitor = None;
        until(&mut m, 11 * 60_000, "back to the application", |m| {
            m.console().contains("secours: back to the application")
        });
    }

    /// The button held for 20 seconds from the start asks a working
    /// application for the rescue core; a phone that joins and goes
    /// without a word does not keep the rabbit there: ten minutes
    /// later it is back on its application.
    #[test]
    fn the_button_asks_for_the_rescue_core_and_a_vanished_phone_does_not_keep_it() {
        let Some(image) = lapin() else { return };
        let mut m = asked_for_the_rescue_core(&image);
        assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
        rescue_network_up(&mut m);
        phone_on_the_rescue_network(&mut m);
        page(&mut m, 30_000, |v| v.get("/"));
        // Gone, without a deauthentication.
        m.visitor = None;
        until(&mut m, 11 * 60_000, "back to the application", |m| {
            m.console().contains("secours: back to the application")
        });
        until(&mut m, 30_000, "the application", |m| {
            let c = m.console();
            c[c.rfind("secours: back").unwrap()..].contains("lapin 0.2")
        });
    }
}

/// A stick that stops taking frames to send: for a few seconds, the
/// frames caught in it are dropped and the rabbit sends again once it
/// takes them; for good, the rabbit starts again from scratch, which
/// brings the stick up anew. Before, one transfer that never went left
/// the rabbit mute for good.
#[test]
fn a_stick_that_stops_sending_is_got_going_again() {
    let Some(image) = lapin() else { return };
    let mut m = on_open_network(&image);
    stick_up(&mut m);
    wait(&mut m, 5000);

    // A while.
    m.radio.borrow_mut().tx_stuck = true;
    wait(&mut m, 3000);
    m.radio.borrow_mut().tx_stuck = false;
    let sent = m.radio.borrow().tx.len();
    until(&mut m, 20_000, "a frame sent again", |m| {
        m.radio.borrow().tx.len() > sent
    });
    assert_eq!(m.events, [], "a short stall needs no restart");

    // For good.
    m.radio.borrow_mut().tx_stuck = true;
    until(&mut m, 40_000, "the restart", restarted);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
}

/// The routines that write the flash sit in the internal RAM from the
/// start: overwritten there since (a stray write), an update still
/// goes through, as they are copied afresh from the flash first.
#[test]
fn flash_routines_overwritten_in_ram_still_write_the_update() {
    let Some(image) = lapin() else { return };
    // Another application than the one in place (the same one would
    // leave every sector as it is).
    let Some(image_after) = common::lapin_target("selftest-full.bin") else {
        return;
    };
    let mut m = serving(&image, &metal::flash_firmware(&image_after));
    let image = image_after;
    stick_up(&mut m);
    // Both routines, from the first word of the RAM after the slots.
    m.soc.iram[0x10..0x150].fill(0xA5);
    until(&mut m, 60_000, "the restart", restarted);
    assert_eq!(m.events[0], Event::Reset(ResetCause::Watchdog));
    assert!(m.soc.flash_erases > 0, "nothing written");
    assert!(
        m.soc.flash[..image.len()] == image[..],
        "the image in place"
    );
}

/// A tag reader that holds the I2C bus, under a bytecode asking for
/// tags all the time: each wait on it gives up within milliseconds and
/// is not tried again, so interrupts are never held back long and the
/// rabbit keeps running (the C hangs on it; lapin used to restart over
/// and over, the watchdog starved by a thousand tries of each).
#[test]
fn a_jammed_i2c_bus_never_holds_interrupts_back_long() {
    let Some(image) = lapin() else { return };
    // A bytecode that asks the reader for a tag, again and again.
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.extend([metal::OP_RFID_GET, metal::OP_DROP, 28, 0, 0]);
    let mut m = serving(&image, &metal::bytecode(&[], &f));
    until(&mut m, 60_000, "the polling bytecode", |m| {
        !m.lan.as_ref().unwrap().requests.is_empty()
    });
    wait(&mut m, 2000);
    m.masked_longest = 0;
    let exchanges = m.soc.board.rfid.exchanges;
    m.soc.i2c_jammed = true;
    wait(&mut m, 20_000);
    assert!(exchanges > 0, "the reader was never asked");
    assert_eq!(m.events, []);
    let ms = ms(m.masked_longest);
    eprintln!("interrupts held back {ms} ms at most");
    assert!(ms < 20, "interrupts held back {ms} ms");
}
