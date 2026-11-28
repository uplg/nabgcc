//! A sound plays on while the rabbit joins a WPA3 network again: the
//! password exchange's arithmetic (more than a second of it on the
//! rabbit's processor) must not starve the codec. lapin only: r3 has no
//! WPA3.
//!
//! The margin. The codec takes data while its 2 KB buffer has 32 bytes
//! free: full, it holds 2016 bytes, 126 ms of this sound (16-bit samples
//! at 8 kHz, 16 bytes a millisecond). The exchange runs in steps of
//! about 63 ms (`sae::STEP_UNITS`, `STEP_ROUNDS`), one a turn of the
//! main loop, which feeds the codec before each: the sound starves only
//! if the main loop stays away longer than what the codec holds when it
//! leaves.
//!
//! How much it holds then depends on the bytecode, through r3's feeding
//! rule (`play_check`, kept as it is): the bytecode's callback refills
//! the 4 KB ring only when the ring holds fewer bytes than `playStart`
//! asked; otherwise the codec gets what the ring has, and no more. The
//! boot bytecode asks 1024: the ring then has more than a step drains
//! (1008 bytes), every turn fills the codec up, and it keeps what one
//! step leaves (measured: at worst 993 bytes, 62 ms of sound, whenever
//! the access point restarts). A bytecode that asks 1 byte lets the
//! ring run down to a few bytes: a turn then hands the codec only those,
//! and two steps go by on what it held before, 127 ms against 126
//! (measured: 2 to 387 bytes left as the moment of the restart moves, or
//! a gap of under a millisecond after an unrelated change moved the
//! code). That is a real, short starvation, for such a bytecode only;
//! see the second test.

mod common;

use common::bc::{self, Global, op::*};
use common::{BSSID, SSID, authorized, lapin, on_wpa3_network, sae_exchanges, until, wait};
use nabemu::DEFAULT_MAC;
use nabemu::metal;

/// What the codec buffer holds when full, in bytes, and how many this
/// sound drains a millisecond.
const FULL: usize = 2016;
const PER_MS: usize = 16;

/// A program that starts an endless sound, `ask` its `playStart`
/// argument (the ring's level below which the callback is asked for
/// more), fed from its loop of samples, and joins the home network
/// again whenever the link is idle, with what a scan of it says written
/// in (a scan would hold the sound up, on both firmwares).
fn program(ask: i32) -> Vec<u8> {
    // set g2 = ["Terrier" bssid bssid -40 6 255 WPA2+CCMP]
    let mut main = bc::main_with_home_network(2, 3, 4);
    // playStart ask #feed; playFeed g0 0 nil
    main.extend(metal::int(ask));
    main.extend(metal::int(1));
    main.extend([PLAYSTART, DROP, GETGLOBALB, 0]);
    main.extend(metal::int(0));
    main.extend([NIL, PLAYFEED, DROP]);
    // loopcb #rejoin
    main.extend(bc::loop_callback(2));

    // feed room = playFeed g1 0 room
    let mut feed = vec![GETGLOBALB, 1];
    feed.extend(metal::int(0));
    feed.extend([GETLOCALB, 0, PLAYFEED, RET]);
    let feed = bc::function(1, 0, &feed);

    // rejoin = if netState == IDLE then netAuth g2 0 WPA2 nil
    let rejoin = bc::rejoin(2, &[NIL]);

    // 16-bit samples at 8 kHz, one channel: 16 KB a second, no end.
    let header = common::pcm_8k_header(u32::MAX);
    let samples: Vec<u8> = (0..4096).map(|i| (i * 7) as u8).collect();
    let globals = [
        Global::Str(&header),
        Global::Str(&samples),
        Global::Word(u32::MAX),
        Global::Str(SSID.as_bytes()),
        Global::Str(&BSSID),
    ];
    bc::assemble(&globals, &[&main, &feed, &rejoin])
}

/// What the sound went through while the rabbit joined again.
struct Rejoin {
    /// The codec's gaps since the access point's restart (at ms, for ms).
    gaps: Vec<(u64, u64)>,
    /// The least the codec's buffer held meanwhile, looked at every
    /// millisecond, and when (ms after the restart).
    low: usize,
    low_at: u64,
}

/// The access point restarts in the middle of the sound: it forgets the
/// rabbit and the key of their last exchange, so the rabbit runs the
/// whole password exchange again.
fn rejoin(image: &[u8], ask: i32) -> Rejoin {
    let mut m = on_wpa3_network(image);
    common::serve(&mut m, metal::boot_response(&program(ask)));
    until(&mut m, 40_000, "the sound", |m| {
        m.soc.board.codec.current.is_some() && authorized(m)
    });
    wait(&mut m, 2000);
    let before = sae_exchanges(&m);
    let since = m.soc.millis();
    m.air[0].kick(&mut m.radio.borrow_mut(), DEFAULT_MAC, 3);
    m.air[0].power_cut();
    let (mut low, mut low_at) = (usize::MAX, 0);
    let mut back = None;
    loop {
        wait(&mut m, 1);
        let now = m.soc.millis();
        let level = m.soc.board.codec.buffered;
        if level < low {
            (low, low_at) = (level, now - since);
        }
        if back.is_none() && sae_exchanges(&m) > before && authorized(&m) {
            back = Some(now);
        }
        match back {
            Some(at) if now >= at + 2000 => break,
            None => assert!(now - since < 30_000, "the rabbit not back on its network"),
            _ => {}
        }
    }
    let codec = &m.soc.board.codec;
    assert!(codec.tracks.is_empty(), "one sound all along");
    let gaps = codec
        .gaps
        .iter()
        .copied()
        .filter(|(at, _)| *at >= since)
        .collect();
    eprintln!(
        "playStart {ask}: at least {low} bytes in the codec ({} ms of sound), {low_at} ms \
         after the restart; back in {} ms",
        low / PER_MS,
        back.unwrap() - since
    );
    Rejoin { gaps, low, low_at }
}

/// As the boot bytecode feeds a sound (`playStart 1024`): the codec
/// keeps an eighth of its buffer, 16 ms of sound, all through the
/// exchange (62 ms measured). Steps a little longer than `playStart`'s
/// 1024 bytes (64 ms) no longer leave every turn a full codec: with
/// `STEP_UNITS` at 13, 14 and 18 instead of 12, 30, 52 and 7 ms are left,
/// the last under the bound before any gap; at 24, gaps of 120 ms; the
/// 664 ms step of before cut the sound for 0.6 s.
#[test]
fn a_wpa3_rejoin_does_not_starve_the_sound() {
    let Some(image) = lapin() else { return };
    let r = rejoin(&image, 1024);
    assert_eq!(r.gaps, Vec::<(u64, u64)>::new(), "gaps (at ms, for ms)");
    assert!(
        r.low >= FULL / 8,
        "{} bytes left in the codec {} ms after the restart, under an eighth of {FULL}",
        r.low,
        r.low_at
    );
}

/// A bytecode that asks 1 byte (`playStart 1`): the ring runs down to a
/// few bytes before it is refilled, and a turn that hands the codec only
/// those lets two steps go by on what it held, about 127 ms against the
/// 126 it holds. Known: a gap of a few milliseconds at most, a click,
/// where the layout of the code makes those two steps a little longer
/// (one, under a millisecond, seen after an unrelated change); r3 has
/// no WPA3, and its turns are short. The bound leaves the layout a few
/// percent of the steps' time; with `STEP_UNITS` at 14 instead of 12
/// (73 ms steps), gaps of 14 and 20 ms.
#[test]
fn a_bytecode_asking_one_byte_may_click_but_no_more() {
    let Some(image) = lapin() else { return };
    let r = rejoin(&image, 1);
    let total: u64 = r.gaps.iter().map(|(_, ms)| ms).sum();
    eprintln!("gaps {:?}, {total} ms in all", r.gaps);
    assert!(
        r.gaps.iter().all(|(_, ms)| *ms <= 5),
        "gaps (at ms, for ms): {:?}",
        r.gaps
    );
    assert!(total <= 8, "gaps (at ms, for ms): {:?}", r.gaps);
}
