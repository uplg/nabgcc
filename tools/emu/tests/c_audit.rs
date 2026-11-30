//! What an audit of the C firmware (r3) against lapin found in the
//! drivers and the sound, and the harsher-than-real hardware the
//! rescue core must survive. Each test runs on the firmware under test
//! (`nabemu::testing`); those marked "Known defect" check r3's bug on
//! r3 and lapin's fix on lapin (docs/lapin-inside.md lists the differences).

mod common;

use common::bc::{self, Global, op::*};
use common::{
    APPLICATION_HEAD, BSSID, ap_count, arp_replies, authorized, lapin_under_test, machine,
    on_network, open, under_test, until, wait, wpa2,
};
use nabemu::air::ApEvent;
use nabemu::config::Wifi;
use nabemu::lan::{GATEWAY_MAC, Lan};
use nabemu::rt2573::{Radio, RxFrame};
use nabemu::testing::is_lapin;
use nabemu::{DEFAULT_MAC, Machine, metal};

// ---- the network ---------------------------------------------------

/// An ARP request for the rabbit's address, as an Ethernet frame for
/// the access point to send on.
fn eth_arp() -> Vec<u8> {
    common::arp_request(DEFAULT_MAC)
}

/// The same after its LLC header, as in an 802.11 frame.
fn arp_request() -> Vec<u8> {
    let mut b = vec![0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x06];
    b.extend_from_slice(&eth_arp()[14..]);
    b
}

/// A data frame's header from the access point, `fc1` its flags.
fn header(fc1: u8, seq: u16) -> Vec<u8> {
    let mut h = vec![0x08, fc1, 0, 0];
    h.extend_from_slice(&DEFAULT_MAC);
    h.extend_from_slice(&BSSID);
    h.extend_from_slice(&GATEWAY_MAC);
    h.extend_from_slice(&(seq << 4).to_le_bytes());
    h
}

/// A server on the wire (the one there, or a new one) until the rabbit
/// has an address from it, and three seconds more.
fn leases_an_address(m: &mut Machine, what: &str) {
    m.lan.get_or_insert_with(Lan::new);
    until(m, 60_000, what, |m| {
        m.lan.as_ref().unwrap().leased_to.is_some()
    });
    wait(m, 3000);
    m.lan = None;
}

/// The rabbit on the home network (WPA2, or open), with an address.
fn with_an_address(wifi: (Wifi, nabemu::air::Security)) -> Machine {
    let mut m = on_network(&nabemu::testing::image(), wifi);
    leases_an_address(&mut m, "an address");
    m.air[0].uplink.clear();
    m
}

/// The access point sends `frames` one after the other: how many
/// answers to an ARP request came within `ms`.
fn arp_replies_to(m: &mut Machine, frames: &[&[u8]], ms: u64) -> usize {
    m.air[0].uplink.clear();
    for eth in frames {
        m.air[0].send(&mut m.radio.borrow_mut(), eth);
    }
    wait(m, ms);
    arp_replies(m)
}

/// The access point asks the rabbit for its address, properly: how
/// many answers came within two seconds.
fn answers_arp(m: &mut Machine) -> usize {
    arp_replies_to(m, &[&eth_arp()], 2000)
}

/// A frame from a sender in radio range that the stick hands over as
/// it is (`oversized`): none of what it carries gets in.
fn forged_frame_kept_out(m: &mut Machine, len: usize, inner_at: usize) {
    m.air[0].uplink.clear();
    m.radio
        .borrow_mut()
        .rx
        .push_back(RxFrame::new(oversized(len, inner_at)));
    wait(m, 2000);
    assert_eq!(arp_replies(m), 0, "{len} bytes: the forged frame went in");
}

/// After an overrun lapin still hears; r3 is deaf.
fn hears_after_an_overrun(m: &mut Machine) {
    let replies = answers_arp(m);
    if is_lapin() {
        assert_eq!(replies, 1, "lapin still hears");
    } else {
        assert_eq!(replies, 0, "Known defect: r3 deaf after an overrun");
    }
}

/// A frame from a sender in radio range, in clear, `len` bytes long,
/// that carries at `inner_at` of the stick's transfer (its 24-byte
/// descriptor, then the frame) what would read as a descriptor saying
/// "decrypted with CCMP, no error", then an ARP request.
fn oversized(len: usize, inner_at: usize) -> Vec<u8> {
    let mut inner = header(0x02, 101);
    inner.extend_from_slice(&arp_request());
    carrying(&inner, len, inner_at, 0x0100_0000)
}

/// A frame in clear, `len` bytes long, that carries at `inner_at` of
/// the stick's transfer a descriptor saying "`inner` follows, decrypted
/// with CCMP, no error, under packet number `eiv` << 16 | 0xFFFF".
fn carrying(inner: &[u8], len: usize, inner_at: usize, eiv: u32) -> Vec<u8> {
    let w0: u32 = 1 << 2 | 1 << 5 | (inner.len() as u32) << 16 | 4 << 29;
    let w1: u32 = (0x79 + 50) << 8;
    let mut fake = Vec::new();
    for w in [w0, w1, 0x2000_FFFF, eiv, 0, 0] {
        fake.extend_from_slice(&w.to_le_bytes());
    }
    fake.extend_from_slice(inner);
    let mut outer = header(0x02, 102);
    outer.extend_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00]);
    while 24 + outer.len() < inner_at {
        outer.push(0x55);
    }
    outer.extend_from_slice(&fake);
    while outer.len() < len {
        outer.push(0x55);
    }
    outer
}

/// Known defect (B1/B2 of the audit): r3 goes deaf for good after a
/// receive transfer longer than its buffer. lapin took the rest of an
/// over-long transfer for a new one, whose "descriptor" the sender
/// wrote: a frame in clear passed as decrypted (A1). Now it receives
/// every frame the stick passes (4095 bytes) whole, drops what follows
/// an overrun up to the end of the transfer, and keeps hearing.
#[test]
fn a_frame_longer_than_2_kb_slips_nothing_in_and_deafens_nobody() {
    let mut m = with_an_address(wpa2());
    for (len, at) in [(2172, 2112), (4095, 2112), (4095, 4032)] {
        forged_frame_kept_out(&mut m, len, at);
    }
    hears_after_an_overrun(&mut m);
}

/// A stick that hands over a transfer longer than any frame it should
/// pass (4500 bytes, past MAC_CSR6's 4095): lapin's reassembly buffer,
/// which holds the longest transfer, overflows; what follows is dropped
/// up to the transfer's end, so a descriptor forged past the buffer
/// slips nothing in, and the next frame is heard (r3: deaf, as above).
#[test]
fn a_transfer_past_the_reassembly_buffer_is_dropped_to_its_end() {
    let mut m = with_an_address(wpa2());
    m.radio.borrow_mut().rx_any_length = true;
    // lapin's buffer ends at 4160, a whole packet: the forged
    // descriptor starts the packet after the one that overflows.
    forged_frame_kept_out(&mut m, 4500, 4224);
    hears_after_an_overrun(&mut m);
}

/// Fail USB packet `packet` of the next frame the stick hands over,
/// right after a beacon went: the frames sent next, not a beacon, lose
/// it (which one used to depend on where the beacons' round stood when
/// the test got there). `garbled`: the controller gives up on it after
/// three CRC errors, and the stick, never acknowledged, sends it again;
/// else the stick stalls, and its bytes are lost.
fn fail_a_packet_of_the_next_frame(m: &mut Machine, packet: usize, garbled: bool) {
    let beacon = |m: &Machine| m.radio.borrow().rx.iter().any(|f| f.data[0] == 0x80);
    until(m, 1000, "a beacon", beacon);
    until(m, 1000, "the beacon handed over", |m| {
        m.radio.borrow().rx.is_empty()
    });
    wait(m, 5);
    let mut radio = m.radio.borrow_mut();
    if garbled {
        radio.garble_rx_packet = Some(packet);
    } else {
        radio.lose_rx_packet = Some(packet);
    }
}

/// A receive packet the USB controller gives up on: lapin glued what
/// followed to the frame it lost a packet of (M11); now it drops the
/// rest of that transfer, and hears the next frames as r3 does. The
/// stick sends the packet again (it was never acknowledged).
#[test]
fn a_lost_usb_packet_merges_no_frames() {
    let mut m = with_an_address(wpa2());
    // The ARP request arrives in two packets: its second is lost.
    fail_a_packet_of_the_next_frame(&mut m, 1, true);
    let eth = eth_arp();
    // The same again right behind it: the very next frame the stick
    // hands over. Glued to the packet before the lost one, it would be
    // the tail of a broken frame, and lost too.
    let replies = arp_replies_to(&mut m, &[&eth, &eth], 1000);
    assert_eq!(replies, 1, "the next frame merged");
}

/// A packet lost in the middle of a frame: what is left of that frame
/// is dropped to its end, whatever it holds (it might read as a
/// descriptor), and the frame after it is heard. The ARP request is
/// padded to three packets; its middle one is lost.
#[test]
fn a_packet_lost_mid_frame_drops_that_frame_to_its_end_only() {
    for garbled in [false, true] {
        let mut m = with_an_address(wpa2());
        fail_a_packet_of_the_next_frame(&mut m, 1, garbled);
        let mut padded = eth_arp();
        padded.resize(padded.len() + 120, 0);
        let replies = arp_replies_to(&mut m, &[&padded, &eth_arp()], 1000);
        assert_eq!(
            replies, 1,
            "garbled {garbled}: the frame after it heard, the broken one not"
        );
    }
}

/// The last, short, packet of a transfer lost, and sent again by the
/// stick: lapin took a lost last packet for the end of its transfer, and
/// the same packet sent again for the start of the next. Its bytes are
/// the sender's: a frame from anyone in range whose last 56 bytes read
/// as a descriptor ("decrypted with CCMP, packet number 2^48 - 1") and
/// a frame to the rabbit put the pairwise key's counter at its end, and
/// every frame after was a replay. (r3 checks no packet number.)
#[test]
fn a_packet_sent_again_after_a_loss_is_no_descriptor() {
    let mut m = with_an_address(wpa2());
    let mut inner = header(0x02, 101);
    inner.extend_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00]);
    // Two whole packets, then 56 bytes: the descriptor and the frame.
    let forged = carrying(&inner, 2 * 64 + 56 - 24, 2 * 64, 0xFFFF_FFFF);
    fail_a_packet_of_the_next_frame(&mut m, 2, true);
    m.radio.borrow_mut().rx.push_back(RxFrame::new(forged));
    wait(&mut m, 500);
    assert_eq!(answers_arp(&mut m), 1, "the forged descriptor went in");
}

// ---- the stick on its port ---------------------------------------------

/// `image` on the open home network with a stick that `is` so: it
/// still joins.
fn brought_up(image: &[u8], is: impl FnOnce(&mut Radio)) {
    let mut m = on_network(image, open());
    is(&mut m.radio.borrow_mut());
    until(&mut m, 40_000, "on the network", authorized);
}

/// A stick that does not answer its first requests after its reset: the
/// C asks for its descriptor three times, 20 ms apart (A11); lapin gave
/// up at once and had no network.
#[test]
fn a_stick_slow_to_answer_is_still_brought_up() {
    brought_up(&nabemu::testing::image(), |r| r.refuse_requests = 2);
}

/// The request that starts the stick's own firmware answering late (K2):
/// Linux gives it a second, the C ignores how it ends; lapin gave it
/// half a second and gave the stick up.
#[test]
fn a_stick_slow_to_start_its_firmware_is_still_brought_up() {
    brought_up(&nabemu::testing::image(), |r| r.firmware_start_nak_ms = 800);
}

/// A stick that refuses requests for a while, longer than the
/// descriptor's three tries cover: lapin starts the controller over
/// and tries again (K2), and comes up.
#[test]
fn a_stick_that_fails_its_bring_up_once_gets_another_try() {
    let Some(image) = lapin_under_test() else {
        return;
    };
    brought_up(&image, |r| r.refuse_requests = 5);
}

/// The stick stops taking a frame after its first packet, for longer
/// than lapin waits (a second): lapin takes the transfer back, and the
/// next frame's first packet must carry the toggle the stick expects
/// next, the one after the packet it took. lapin put back the toggle
/// the transfer had started with: the stick took the packet for a
/// retry of the one it had and threw it away (USB's duplicate
/// detection). With that packet the only one of its frame, the stick
/// went on gluing what came to the frame it was given half of, and the
/// frame after was lost too. r3 never takes a transfer back.
#[test]
fn the_toggle_after_a_transfer_taken_back_is_the_sticks() {
    let send = |body: &mut Vec<u8>, frame: u8| {
        body.extend([GETGLOBALB, frame]);
        body.extend(metal::int(0));
        body.extend([NIL, GETGLOBALB, 3]);
        body.extend(metal::int(0));
        body.extend(metal::int(0));
        body.extend([NETSEND, DROP]);
    };
    // 7770, half a second, frame 0 (three packets), 1.1 s, frame 1
    // (one), 0.3 s, frame 2 (three), 7771.
    let mut body = metal::int(7770);
    body.extend([IECHOLN, DROP]);
    for (frame, ms) in [(0, 500), (1, 1100), (2, 300)] {
        body.extend(bc::pause(body.len(), ms));
        send(&mut body, frame);
    }
    body.extend(metal::int(7771));
    body.extend([IECHOLN, DROP]);
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.extend(body);
    f.push(RET);
    let frames: [&[u8]; 5] = [&[0xF1; 100], &[0xF2; 4], &[0xF3; 100], &[0xFF; 6], &[0; 4]];
    let mut m = common::serving(&nabemu::testing::image(), &metal::bytecode(&frames, &f));
    until(&mut m, 60_000, "the program", |m| {
        m.console().contains("\n7770")
    });
    assert_eq!(m.soc.ohci.toggle_drops, 0);
    m.radio.borrow_mut().tx_stall_after = Some((1, 1250));
    until(&mut m, 10_000, "the frames sent", |m| {
        m.console().contains("\n7771")
    });
    wait(&mut m, 200);
    let sent = |m: &Machine, payload: &[u8]| {
        m.radio
            .borrow()
            .tx
            .iter()
            .any(|t| t.data.ends_with(payload))
    };
    assert_eq!(m.soc.ohci.toggle_drops, 0, "a packet taken for a retry");
    if is_lapin() {
        assert!(!sent(&m, &[0xF1; 100]), "the first frame went whole");
        assert!(sent(&m, &[0xF3; 100]), "the frame after it lost");
    } else {
        // r3 takes nothing back: it waits for the stick, and every
        // frame goes once it takes them again.
        for payload in [&[0xF1; 100][..], &[0xF2; 4], &[0xF3; 100]] {
            assert!(sent(&m, payload), "{payload:02x?} lost");
        }
    }
}

/// The stick unplugged and plugged back (a loose contact, A11): the C
/// enumerates it again and the bytecode joins anew (Known defect: after
/// a watchdog restart the unplugging causes); lapin brought it up once
/// only, at boot.
#[test]
fn a_stick_plugged_back_in_is_brought_up_again() {
    let mut m = with_an_address(open());
    let associations = ap_count(&m, &ApEvent::Associated { sta: DEFAULT_MAC });
    let stick = m.soc.ohci.unplug().expect("a stick");
    wait(&mut m, 3000);
    m.soc.ohci.plug(stick);
    m.lan = Some(Lan::new());
    until(&mut m, 60_000, "a new association", |m| {
        ap_count(m, &ApEvent::Associated { sta: DEFAULT_MAC }) > associations
    });
    leases_an_address(&mut m, "an address again");
    assert!(answers_arp(&mut m) >= 1, "on the network again");
    if is_lapin() {
        assert_eq!(m.events, []);
    } else {
        // Known defect: r3 gets there through a watchdog restart.
        assert_eq!(
            m.events,
            [nabemu::Event::Reset(nabemu::soc::ResetCause::Watchdog)]
        );
    }
}

/// A root hub that keeps its status change interrupt up while a change
/// bit is set, as some OHCI controllers do (K1): the C clears the bits
/// in its interrupt; lapin cleared them later, in its main program, so
/// it interrupted for ever and the watchdog bit.
#[test]
fn a_level_root_hub_interrupt_is_served() {
    let mut m = on_network(&nabemu::testing::image(), wpa2());
    m.soc.ohci.rhsc_level = true;
    until(&mut m, 40_000, "on the network", authorized);
    wait(&mut m, 5000);
    assert_eq!(m.events, []);
}

/// The same for the rescue core, the safety net: with the level
/// interrupt it still raises its network.
#[test]
fn the_rescue_core_serves_a_level_root_hub_interrupt() {
    let Some(image) = lapin_under_test() else {
        return;
    };
    let mut m = machine(&image);
    m.soc.ohci.rhsc_level = true;
    m.soc.flash[APPLICATION_HEAD].fill(0xFF);
    common::rescue_network_up(&mut m);
    assert_eq!(m.events, []);
}

// ---- the radio --------------------------------------------------------

/// The fraction of `ms` milliseconds, looked at every 5, the receiver
/// was on.
fn receiver_on(m: &mut Machine, ms: u64) -> f64 {
    let (mut on, mut all) = (0, 0);
    for _ in 0..ms / 5 {
        wait(m, 5);
        all += 1;
        on += m.radio.borrow().rx_enabled as u32;
    }
    on as f64 / all as f64
}

/// A request that fails while the radio changes channel (A12): the C
/// ignores it and always ends with the receiver on; lapin returned at
/// the error, with the receiver off.
#[test]
fn a_failed_request_while_tuning_leaves_the_receiver_on() {
    let mut m = under_test();
    until(&mut m, 20_000, "the stick up", |m| {
        m.radio.borrow().rx_enabled
    });
    m.radio.borrow_mut().refuse_bbp = true;
    let on = receiver_on(&mut m, 4000);
    assert!(on > 0.6, "the receiver on {:.0} % of the time", on * 100.0);
}

/// The RT2528's baseband R3: the C leaves its "smart mode" bit clear
/// (0x80) on every channel; lapin set it (A13).
#[test]
fn the_rt2528s_smart_mode_bit_is_left_as_the_c_leaves_it() {
    let mut m = under_test();
    wait(&mut m, 8000);
    let r3: Vec<u8> = m
        .radio
        .borrow()
        .bbp_writes
        .iter()
        .filter(|w| w.0 == 3)
        .map(|w| w.1)
        .collect();
    assert!(!r3.is_empty());
    assert!(r3.iter().all(|v| v & 1 == 0), "R3 written {r3:02x?}");
}

// ---- the board ----------------------------------------------------------

const ADCON2: u32 = 0xB600_0008;

/// The volume wheel's conversion clock: the C sets CPUCLK/32, 1 MHz
/// (ADCON2 4); lapin wrote 3, 2 MHz, said 1 MHz (A4).
#[test]
fn the_volume_wheel_is_converted_at_1_mhz() {
    let mut m = under_test();
    m.soc.trace = Some((vec![ADCON2], Vec::new()));
    wait(&mut m, 1000);
    let log = &m.soc.trace.as_ref().unwrap().1;
    assert_eq!(log.last().map(|w| w.2 & 7), Some(4), "{log:x?}");
}

const PO4: u32 = 0xB7A0_4000;
const WDTCON: u32 = 0xB7E0_0000;

/// After a power-on, how soon the pins are at rest and the watchdog
/// running (M7, K4): the C's are at 11 ms; lapin's rescue core checked
/// the application's CRC first, 76 ms more with floating pins and no
/// watchdog.
#[test]
fn pins_and_watchdog_are_set_up_before_the_application_is_checked() {
    let mut m = under_test();
    m.soc.trace = Some((vec![PO4, WDTCON], Vec::new()));
    wait(&mut m, 300);
    let log = &m.soc.trace.as_ref().unwrap().1;
    let first = |addr| {
        log.iter()
            .find(|w| w.1 == addr)
            .map(|w| common::ms(w.0))
            .unwrap_or(u64::MAX)
    };
    assert!(first(PO4) <= 15, "pins at {} ms", first(PO4));
    assert!(first(WDTCON) <= 15, "watchdog at {} ms", first(WDTCON));
}

// ---- sound ----------------------------------------------------------------

/// The main function of the players below: prints 7770, then starts the
/// sound fed by function 1.
fn start_playing() -> Vec<u8> {
    let mut main = metal::int(7770);
    main.extend([IECHOLN, DROP]);
    main.extend(metal::int(1));
    main.extend(metal::int(1));
    main.extend([PLAYSTART, DROP, NIL, RET]);
    bc::function(0, 4, &main)
}

/// A player's bytecode: `start_playing`, then `callback`, with the
/// stream as global 0, then `counters` globals that start at 0, then
/// four spare ones.
fn playing(stream: &[u8], counters: usize, callback: &[u8]) -> Vec<u8> {
    let spare = [0u8; 4];
    let mut globals = vec![Global::Str(stream)];
    globals.extend((0..counters).map(|_| Global::Word(0)));
    globals.extend((0..4).map(|_| Global::Str(&spare)));
    bc::assemble(&globals, &[&start_playing(), &bc::function(1, 0, callback)])
}

/// Bytes the play callback hands over at a time.
const CHUNK: usize = 1000;

/// A bytecode that plays `stream` (a whole number of chunks) from its
/// play callback, which every other call feeds the next chunk and then
/// runs a collection, as garenne does every few seconds (the other
/// calls give nothing, so the ring runs dry); with `eof`, the end of
/// the stream is said once it is all in.
fn player(stream: &[u8], eof: bool) -> Vec<u8> {
    assert_eq!(stream.len() % CHUNK, 0);
    // callback(free): global 2 counts the calls; on the odd ones,
    // global 1 += playFeed stream (global 1) CHUNK, then gc.
    let mut cb = next_phase();
    cb.extend(metal::int(1));
    cb.extend([AND, ELSE, 0, 0]);
    let to_skip = cb.len() - 2;
    cb.extend(feed(CHUNK));
    cb.extend([GC, DROP]);
    if eof {
        // Once it is all in (position minus length is 0, on which ELSE
        // jumps): playFeed nil, the C's play_eof.
        cb.extend([GETGLOBALB, 1]);
        cb.extend(metal::int(stream.len() as i32));
        cb.extend([SUB, ELSE, 0, 0]);
        let to_eof = cb.len() - 2;
        cb.extend([GOTO, 0, 0]);
        let to_end = cb.len() - 2;
        bc::land_here(&mut cb, to_eof, 0);
        cb.extend([NIL, NIL, NIL, PLAYFEED, DROP]);
        bc::land_here(&mut cb, to_end, 0);
    }
    bc::land_here(&mut cb, to_skip, 0);
    cb.extend([NIL, RET]);
    playing(stream, 2, &cb)
}

/// Global 1 += playFeed stream (global 0) from global 1, `chunk` bytes.
fn feed(chunk: usize) -> Vec<u8> {
    let mut f = metal::int(1);
    f.extend([GETGLOBALB, 0, GETGLOBALB, 1]);
    f.extend(metal::int(chunk as i32));
    f.extend([PLAYFEED, GETGLOBALB, 1, ADD, SETGLOBAL, DROP]);
    f
}

/// Global 2 += 1.
fn next_phase() -> Vec<u8> {
    let mut f = metal::int(2);
    f.extend([GETGLOBALB, 2]);
    f.extend(metal::int(1));
    f.extend([ADD, SETGLOBAL]);
    f
}

/// A bytecode that plays `stream` as it would come from the network:
/// two `chunk`s every `period_ms`, the first when due, the second at the
/// next call but one (a call that gives nothing ends the machine's
/// refill, and sits between), and the call after it, the last of that
/// refill, sets the volume. Global 2 is the phase of the four calls,
/// global 3 when the next two are due.
fn streamer(stream: &[u8], chunk: usize, period_ms: i32) -> Vec<u8> {
    let label = |cb: &mut Vec<u8>, at: usize| bc::land_here(cb, at, 0);
    // Phase 0 (global 2 & 3 is 0) to P0, phase 2 to P2.
    let mut cb = vec![GETGLOBALB, 2];
    cb.extend(metal::int(3));
    cb.extend([AND, ELSE, 0, 0]);
    let to_p0 = cb.len() - 2;
    cb.extend([GETGLOBALB, 2]);
    cb.extend(metal::int(1));
    cb.extend([AND, ELSE, 0, 0]);
    let to_p2 = cb.len() - 2;
    // Phases 1 and 3 give nothing; after 3, the next two are due a
    // period on.
    cb.extend(next_phase());
    cb.extend(metal::int(3));
    cb.extend([AND, ELSE, 0, 0]);
    let to_due = cb.len() - 2;
    cb.extend([NIL, RET]);
    label(&mut cb, to_due);
    cb.extend(metal::int(3));
    cb.push(TIME_MS);
    cb.extend(metal::int(period_ms));
    cb.extend([ADD, SETGLOBAL, DROP]);
    // Then the volume set (again), last: the codec carries the write
    // out with DREQ down, as the machine's refill ends.
    cb.extend(metal::int(40));
    cb.extend([SNDVOL, DROP, NIL, RET]);
    // P0: the first chunk once due.
    label(&mut cb, to_p0);
    cb.extend([TIME_MS, GETGLOBALB, 3, LT, ELSE, 0, 0]);
    let to_give = cb.len() - 2;
    cb.extend([NIL, RET]);
    label(&mut cb, to_give);
    cb.extend(feed(chunk));
    cb.extend(next_phase());
    cb.extend([DROP, NIL, RET]);
    // P2: the second chunk.
    label(&mut cb, to_p2);
    cb.extend(feed(chunk));
    cb.extend(next_phase());
    cb.extend([DROP, NIL, RET]);
    playing(stream, 3, &cb)
}

/// What the codec received of the last stream played.
fn played(m: &Machine) -> Vec<u8> {
    let codec = &m.soc.board.codec;
    let tracks = codec.all_tracks();
    tracks.last().map(|t| t.data.clone()).unwrap_or_default()
}

/// A 16-bit tone at 8 kHz, about `samples` long: whole chunks, and no
/// zero byte in it.
fn a_pcm_stream(samples: usize) -> Vec<u8> {
    let len = (44 + 2 * samples).div_ceil(CHUNK) * CHUNK - 44;
    let mut s = common::pcm_8k_header(len as u32);
    for i in 0..len {
        let v = common::note(i / 2).to_le_bytes()[i % 2];
        s.push(v.max(1));
    }
    s
}

/// A mono WAV stream of format `tag` (1 PCM, 0x11 IMA ADPCM), `bits`
/// a sample at `rate` hertz, `byte_rate` bytes a second: whole `chunk`s
/// of about `len` bytes, the samples a sweep with no zero byte in it.
fn a_wav_stream(
    tag: u16,
    bits: u16,
    rate: u32,
    byte_rate: u32,
    len: usize,
    chunk: usize,
) -> Vec<u8> {
    let len = (44 + len).div_ceil(chunk) * chunk - 44;
    let mut s = common::wav_header(tag, bits, rate, byte_rate, 1, len as u32);
    s.extend((0..len).map(|i| (i % 251) as u8 + 1));
    s
}

/// The firmware under test playing `bytecode`: what the codec received
/// `ms` after the sound began.
fn played_for(bytecode: &[u8], ms: u64) -> (Machine, Vec<u8>) {
    let mut m = common::serving(&nabemu::testing::image(), bytecode);
    until(&mut m, 60_000, "the sound", |m| played(m).len() > 1000);
    wait(&mut m, ms);
    let got = played(&m);
    (m, got)
}

/// Every byte the codec received is the stream's.
fn assert_none_lost(got: &[u8], stream: &[u8]) {
    let n = got.len().min(stream.len());
    let first_wrong = (0..n).find(|&i| got[i] != stream[i]);
    assert_eq!(first_wrong, None, "{} bytes played", got.len());
}

/// The C writes the byte it took from the ring whatever happened in the
/// bytecode's refill; lapin re-checked the codec's DREQ and dropped the
/// byte when a collection in the callback had filled the codec meanwhile
/// (A14): in 16-bit PCM one byte lost swaps every sample after it.
#[test]
fn no_byte_of_a_stream_is_lost_to_a_slow_play_callback() {
    let stream = a_pcm_stream(24_000);
    let (_, got) = played_for(&player(&stream, false), 6000);
    assert!(got.len() > stream.len() / 2, "{} bytes played", got.len());
    assert_none_lost(&got, &stream);
}

/// The same end to end with a codec that is slow to take its last
/// register write (A14): a stream that comes as from the network, two
/// chunks at a time, the codec run dry in between, whose callback sets
/// the volume as it ends the machine's refill. DREQ is down while the
/// codec carries the write out (its data sheet's worst case, 43 µs
/// here), when the machine has the byte it took after the refill:
/// lapin dropped it, here at the second chunk's first byte, and every
/// 16-bit sample after it was swapped. It now waits in the ring.
#[test]
fn no_byte_of_a_stream_is_lost_to_a_codec_still_busy_after_the_refill() {
    // 16-bit mono at 8 kHz, 16 bytes a millisecond: the two chunks play
    // in 150 ms of the 200.
    let chunk = 1200;
    let stream = a_wav_stream(1, 16, 8000, 16_000, 4 * chunk, chunk);
    let (_, got) = played_for(&streamer(&stream, chunk, 200), 500);
    assert!(got.len() >= 3 * chunk, "{} bytes played", got.len());
    assert_none_lost(&got, &stream);
}

/// Known defect (B40): at the end of a stream r3 sends the codec nothing
/// more and leaves the amplifier on. The VS1003 wants 2048 zeros after a
/// file or it may cut its end (data sheet 9.3); lapin sends them, then
/// switches the amplifier off.
#[test]
fn the_end_of_a_stream_is_flushed_and_the_amplifier_switched_off() {
    let stream = a_pcm_stream(4000);
    let (m, got) = played_for(&player(&stream, true), 3000);
    assert!(got.len() >= stream.len());
    assert_eq!(got[..stream.len()], stream[..]);
    let tail = &got[stream.len()..];
    if is_lapin() {
        assert!(
            tail.len() >= 2048 && tail.iter().all(|b| *b == 0),
            "{} bytes after",
            tail.len()
        );
        assert!(!m.soc.board.amplifier, "amplifier off");
    } else {
        assert_eq!(tail.len(), 0, "Known defect: nothing after the stream");
        assert!(m.soc.board.amplifier, "Known defect: amplifier left on");
    }
}

// ---- the tag reader -------------------------------------------------------

/// Milliseconds `calls` of `call` take on `image` with a tag in front
/// of the nose, as the bytecode times them.
fn rfid_ms(image: &[u8], call: &[u8], calls: usize) -> u64 {
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.push(TIME_MS);
    for _ in 0..calls {
        f.extend_from_slice(call);
    }
    f.extend([TIME_MS, SUB, IECHOLN, RET]);
    let mut m = common::serving(image, &metal::bytecode(&[], &f));
    m.soc.board.rfid.tags = vec![nabemu::rfid::Tag::new(common::UID)];
    until(&mut m, 60_000, "the timing", |m| {
        common::time_printed(m).is_some()
    });
    common::time_printed(&m).unwrap()
}

/// The tag reader's calls take as long as r3's, within 10 % (A15): the
/// C's pauses, as long as its own, and no more of them. lapin took two
/// and a half times as long.
#[test]
fn the_tag_reader_is_as_quick_as_r3s() {
    // Both firmwares, once: in the run on lapin.
    let Some(lapin) = common::lapin_under_test() else {
        return;
    };
    let get = [metal::OP_RFID_GET, DROP];
    let mut read = vec![metal::OP_RFID_GET];
    read.extend(metal::int(1));
    read.extend([metal::OP_RFID_READ, DROP]);
    for (name, call) in [("rfidGet", &get[..]), ("rfidRead", &read[..])] {
        let r3 = rfid_ms(&common::r3(), call, 40) as f64 / 40.0;
        let ours = rfid_ms(&lapin, call, 40) as f64 / 40.0;
        eprintln!("{name}: r3 {r3:.2} ms, lapin {ours:.2} ms");
        assert!(
            ours <= r3 * 1.1,
            "{name}: r3 {r3:.2} ms, lapin {ours:.2} ms"
        );
    }
}

/// The reader holds the clock low a second in the middle of a transfer:
/// the wait for its end times out. lapin left I2CMSTA set then, and the
/// controller kept the bus (I2CMBB, from a start to its stop): every
/// transfer after found it busy, and no tag was read again until a
/// restart. It now sends the stop. Known defect: r3 still does as
/// lapin did.
#[test]
fn a_transfer_that_timed_out_leaves_the_bus_free() {
    // Ask for a tag, print what came, again and again.
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.extend([metal::OP_RFID_GET, metal::OP_SECHOLN, DROP, GOTO, 0, 0]);
    let mut m = common::serving(&nabemu::testing::image(), &metal::bytecode(&[], &f));
    until(&mut m, 60_000, "the polling", |m| {
        m.soc.board.rfid.exchanges > 0
    });
    m.soc.i2c_stretch_ms = Some(1000);
    wait(&mut m, 2000);
    let mark = m.soc.uart_tx.len();
    m.soc.board.rfid.tags = vec![nabemu::rfid::Tag::new(common::UID)];
    wait(&mut m, 1000);
    let seen = common::find(&m.soc.uart_tx[mark..], &common::UID).is_some();
    if is_lapin() {
        assert!(seen, "the reader dead after a timeout");
    } else {
        assert!(!seen, "Known defect: r3's reader dead until a restart");
    }
}

// ---- more of r3's defects --------------------------------------------------

/// Known defect (B36): wav2alaw with a negative length writes over the
/// heap and r3 restarts, and restarts again as the server gives it the
/// same bytecode. lapin converts nothing and carries on.
#[test]
fn a_negative_length_to_wav2alaw_is_nothing_to_convert() {
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.extend([GETGLOBALB, 0]);
    f.extend(metal::int(0));
    f.extend([GETGLOBALB, 1]);
    f.extend(metal::int(0));
    f.extend(metal::int(-200));
    f.extend(metal::int(0));
    f.extend([WAV2ALAW, DROP]);
    f.extend(metal::int(8880));
    f.extend([IECHOLN, RET]);
    let bytecode = metal::bytecode(&[&[0; 64], &[0x55; 64]], &f);
    let mut m = common::serving(&nabemu::testing::image(), &bytecode);
    wait(&mut m, 30_000);
    if is_lapin() {
        assert!(m.console().contains("8880"), "{}", m.console());
        assert_eq!(m.events, []);
    } else {
        assert!(!m.events.is_empty(), "Known defect: r3 restarts");
    }
}

/// A codec that never raises DREQ (M8). Known defect: r3 waits for it
/// for ever, at its start, feeding the watchdog: no bytecode, no
/// network. lapin gives up after half a second once, then no longer
/// waits: ten volume changes take no time.
#[test]
fn a_dead_codec_costs_half_a_second_once() {
    let mut f = metal::FUNCTION_HEADER.to_vec();
    f.push(TIME_MS);
    for _ in 0..10 {
        f.extend(metal::int(40));
        f.extend([SNDVOL, DROP]);
    }
    // end - start, after a marker line: it can be 0, which has no sign
    // to tell it from the boot's own output.
    f.extend([TIME_MS, SUB, NEG]);
    f.extend(metal::int(7770));
    f.extend([IECHOLN, DROP, IECHOLN, RET]);
    let mut m = common::serving(&nabemu::testing::image(), &metal::bytecode(&[], &f));
    m.soc.board.codec.dead = true;
    if !is_lapin() {
        wait(&mut m, 30_000);
        assert!(
            m.lan.as_ref().unwrap().requests.is_empty(),
            "Known defect: r3 never gets as far as its server"
        );
        return;
    }
    let after_marker = |m: &Machine| -> Option<u64> {
        let console = m.console();
        let mut lines = console.lines().skip_while(|l| *l != "7770");
        lines.next()?;
        lines.next()?.parse().ok()
    };
    until(&mut m, 60_000, "the timing", |m| after_marker(m).is_some());
    let ms = after_marker(&m).unwrap();
    assert!(ms < 20, "ten volume changes took {ms} ms");
}

/// The rescue core's network, then the application, with the stick
/// powered throughout (I3): the C never cleared the stick's beacon
/// registers, lapin did not either, and the application kept sending the
/// rescue network's beacons. They stop at the application's start.
#[test]
fn the_rescue_networks_beacons_stop_with_the_application() {
    let Some(image) = lapin_under_test() else {
        return;
    };
    let app = image[APPLICATION_HEAD].to_vec();
    let mut m = common::without_application(&image);
    wait(&mut m, 2000);
    let beacons = |m: &Machine| {
        m.radio
            .borrow()
            .tx
            .iter()
            .filter(|f| f.data[0] == 0x80 && common::find(&f.data, b"Nabaztag-secours").is_some())
            .count()
    };
    assert!(beacons(&m) > 0, "the rescue network beacons");
    // The application back in its place, and a restart (the watchdog's,
    // the stick keeps its power and its registers).
    m.soc.flash[APPLICATION_HEAD].copy_from_slice(&app);
    m.soc.pending_reset = Some(nabemu::soc::ResetCause::Watchdog);
    until(&mut m, 20_000, "the application", |m| {
        m.console().contains("lapin 0.1")
    });
    wait(&mut m, 3000);
    m.radio.borrow_mut().tx.clear();
    wait(&mut m, 3000);
    assert_eq!(beacons(&m), 0, "still beaconing for the rescue core");
}

/// The processor seeing the interrupt line late (I1): an interrupt whose
/// source went away is taken, and the controller names source 0, the
/// system timer. lapin counted a millisecond for each: its clock ran
/// ahead of the board's. Now its clock never runs ahead.
///
/// The illegal interrupts are injected (`Soc::glitch_usb_line`), one
/// every other millisecond of the 3 s timed, each taken exactly once:
/// those the late line (`irq_lag`) gives come only when the handler's
/// last instructions fall inside the line's fall, which moves with the
/// code's place in the flash (some layouts give none). 1500 of them
/// counted as milliseconds would make the 3 s last 1.5 s of the board's;
/// the bound allows two. r3 counts each as a tick too (Known defect;
/// with the late line alone, its handler returns late enough for the
/// line to be down, and the model gives it none).
#[test]
fn an_illegal_interrupt_is_no_millisecond() {
    // Wait in the bytecode until its clock says 10 s, say so, then
    // until it says 13 s, and say so.
    let mut f = metal::FUNCTION_HEADER.to_vec();
    for (until_ms, say) in [(10_000, 731_731), (13_000, 937_937)] {
        let top = (f.len() - 3) as u16;
        f.push(TIME_MS);
        f.extend(metal::int(until_ms));
        f.extend([LT, ELSE, 0, 0]);
        let to_end = f.len() - 2;
        f.push(GOTO);
        f.extend(top.to_le_bytes());
        let end = (f.len() - 3) as u16;
        f[to_end..to_end + 2].copy_from_slice(&end.to_le_bytes());
        f.extend(metal::int(say));
        f.extend([IECHOLN, DROP]);
    }
    f.extend([NIL, RET]);
    let mut m = common::serving(&nabemu::testing::image(), &metal::bytecode(&[], &f));
    m.soc.irq_lag = true;
    let first = common::until_every(&mut m, 1, 60_000, "10 s", |m| {
        m.console().contains("\n731731")
    });
    let before = m.soc.illegal_irqs;
    // Meanwhile, a frame for the rabbit every 5 ms (USB interrupts, and
    // the late line's own illegal ones when the layout gives them), and
    // a glitch on the USB line every other millisecond.
    let eth = common::frame_for_the_bytecode(100);
    let mut ms = 0;
    let mut glitches = 0;
    while !m.console().contains("\n937937") {
        assert!(ms < 6000, "13 s on the rabbit's clock not by {ms} ms on");
        if ms % 5 == 0 {
            m.air[0].send(&mut m.radio.borrow_mut(), &eth);
        }
        if ms % 2 == 1 {
            m.soc.glitch_usb_line();
            glitches += 1;
        }
        wait(&mut m, 1);
        ms += 1;
    }
    let second = m.soc.millis();
    // The bytecode ran before its clock said 10 s: it waited.
    assert!(first < 11_000, "the bytecode came at {first} ms");
    let board = second - first;
    let illegal = m.soc.illegal_irqs - before;
    eprintln!("{illegal} illegal interrupts ({glitches} glitches), 3 s in {board} ms");
    // Every glitch but the last was taken, as an illegal interrupt.
    assert!(glitches >= 1000, "{glitches} glitches");
    assert!(m.soc.glitches_pending() <= 1, "glitches not taken");
    assert!(
        illegal + 1 >= glitches,
        "{illegal} illegal interrupts of {glitches} glitches"
    );
    if is_lapin() {
        assert!(board + 2 >= 3000, "3 s on the rabbit's clock in {board} ms");
    } else {
        // Its handler of source 0 never looks at the timer's overflow.
        assert!(
            board + glitches / 2 < 3000,
            "Known defect: r3's 3 s in {board} ms, a tick for each glitch"
        );
    }
}
