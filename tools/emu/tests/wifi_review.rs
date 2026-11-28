//! The Rust firmware against what a review of its Wi-Fi station and
//! its cryptography found: each test here failed on the firmware
//! before the fix it goes with. They need `lapin/build.sh`, and are
//! skipped when the image is not there.

mod common;

use nabemu::Machine;
use nabemu::cpu::Bus;
use nabemu::soc::IRAM_BASE;

/// lapin as built, symbols and all.
fn elf() -> Option<Vec<u8>> {
    common::lapin_target("thumbv4t-none-eabi/release/lapin")
}

/// Where the arguments and the result go, and the address the called
/// function returns to.
const ARGS: u32 = IRAM_BASE + 0x1000;
const RETURN: u32 = IRAM_BASE + 0x3000;

/// Call the firmware's function at `entry` (Thumb when its bit 0 is
/// set) on the emulated ARM7, with pointers to three numbers in the
/// argument registers, after the pointer to a 32-byte result when the
/// function `returns` one; the cycles it took.
fn cycles_of(m: &mut Machine, entry: u32, returns: bool, args: [[u32; 8]; 3]) -> u64 {
    for (i, n) in args.iter().enumerate() {
        for (j, limb) in n.iter().enumerate() {
            m.soc
                .write32(ARGS + 32 * (i as u32 + 1) + 4 * j as u32, *limb);
        }
    }
    let first = if returns { 0 } else { 1 };
    let regs: Vec<u32> = (0..4).map(|i| ARGS + 32 * (i + first)).collect();
    call(m, entry, &regs, &[]).0
}

/// Call the function at `entry` with these argument registers and
/// words on the stack; the cycles it took and what it left in r0.
fn call(m: &mut Machine, entry: u32, regs: &[u32], stack: &[u32]) -> (u64, u32) {
    // A Thumb `b .` where the function returns: the stop.
    m.soc.write16(RETURN, 0xE7FE);
    m.cpu.reset();
    m.cpu.r[..regs.len()].copy_from_slice(regs);
    let sp = IRAM_BASE + 0x2F00;
    for (i, w) in stack.iter().enumerate() {
        m.soc.write32(sp + 4 * i as u32, *w);
    }
    m.cpu.r[13] = sp;
    m.cpu.r[14] = RETURN | 1;
    m.cpu.r[15] = entry & !1;
    if entry & 1 != 0 {
        let cpsr = m.cpu.cpsr | 1 << 5;
        m.cpu.set_cpsr(cpsr);
    }
    let mut total = 0u64;
    while m.cpu.pc() & !1 != RETURN {
        total += m.cpu.step(&mut m.soc) as u64;
        assert!(total < 10_000_000, "never returned");
    }
    (total, m.cpu.r[0])
}

fn write(m: &mut Machine, at: u32, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        m.soc.write8(at + i as u32, *b);
    }
}

/// The one symbol whose mangled name ends with `suffix`.
fn symbol(symbols: &std::collections::BTreeMap<u32, String>, suffix: &str) -> u32 {
    let found: Vec<u32> = symbols
        .iter()
        .filter(|(_, s)| s.ends_with(suffix))
        .map(|(a, _)| *a)
        .collect();
    assert_eq!(found.len(), 1, "{suffix}: {found:x?}");
    found[0]
}

/// The key unwrap of the group keys undid the S-box by searching it,
/// as long as the byte's place in it: the time told the key bytes. And
/// its final check stopped at the first byte that differed. Now the
/// same wrapped length takes the same time whatever it holds, and the
/// comparison of codes too.
#[test]
fn the_key_unwrap_and_the_comparisons_take_the_same_time() {
    let Some(image) = elf() else { return };
    let (mut m, symbols) = Machine::from_file(&image);
    let symbols = symbols.unwrap().symbols;
    let unwrap = symbol(&symbols, "10lapin_core3aes6unwrap");
    let kek = [0x5Au8; 16];
    let mut times = Vec::new();
    for fill in [0x00u8, 0x63, 0xFF, 0xA6] {
        write(&mut m, ARGS, &kek);
        let mut wrapped = [fill; 40];
        wrapped[7] ^= 1;
        write(&mut m, ARGS + 32, &wrapped);
        let (t, ok) = call(&mut m, unwrap | 1, &[ARGS, ARGS + 32, 40, ARGS + 96], &[32]);
        assert_eq!(ok & 0xFF, 0);
        times.push(t);
    }
    assert!(times.iter().all(|t| *t == times[0]), "unwrap: {times:?}");
    let eq = symbol(&symbols, "10lapin_core4ccmp11constant_eq");
    let mut times = Vec::new();
    for at in [0, 15, 31] {
        write(&mut m, ARGS, &[7; 32]);
        let mut other = [7u8; 32];
        other[at] = 8;
        write(&mut m, ARGS + 32, &other);
        times.push(call(&mut m, eq | 1, &[ARGS, 32, ARGS + 32, 32], &[]).0);
    }
    assert!(
        times.iter().all(|t| *t == times[0]),
        "constant_eq: {times:?}"
    );
}

/// The modular additions and subtractions of the curve took a few
/// cycles more when they had to correct their result (a branch over a
/// subtraction), and the comparison stopped at the first limb that
/// differed: the time of SAE's arithmetic told something of the
/// numbers, which hide the password. Now every case takes the same.
#[test]
fn the_curve_arithmetic_takes_the_same_time_whatever_the_numbers() {
    let Some(image) = elf() else { return };
    let (mut m, symbols) = Machine::from_file(&image);
    let symbols = symbols.unwrap().symbols;
    let p: [u32; 8] = [
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0,
        0,
        0,
        1,
        0xFFFF_FFFF,
    ];
    let mut p1 = p;
    p1[0] -= 1;
    let one = [1, 0, 0, 0, 0, 0, 0, 0];
    let small = [5, 0, 0, 7, 0, 0, 0, 0x1234];
    let cases: [(&str, Vec<[[u32; 8]; 3]>); 4] = [
        (
            "add_mod",
            vec![[one, one, p], [p1, p1, p], [p1, one, p], [small, p1, p]],
        ),
        (
            "sub_mod",
            vec![[one, one, p], [one, p1, p], [p1, one, p], [small, p1, p]],
        ),
        (
            "reduce",
            vec![[one, p, p], [p, p, p], [p1, p, p], [p, one, p]],
        ),
        // `less(a, b)`: the first two only.
        (
            "less",
            vec![[one, p, p], [p, one, p], [p1, p, p], [p, p, p]],
        ),
    ];
    for (name, inputs) in cases {
        let suffix = format!("10lapin_p256{}{name}", name.len());
        let entries: Vec<u32> = symbols
            .iter()
            .filter(|(_, s)| s.ends_with(&suffix))
            .map(|(a, _)| *a)
            .collect();
        assert!(!entries.is_empty(), "no {name} in the image");
        for entry in entries {
            // The symbol table lost the Thumb bit: every one of these
            // is Thumb code (only the product is ARM).
            let times: Vec<u64> = inputs
                .iter()
                .map(|args| cycles_of(&mut m, entry | 1, name != "less", *args))
                .collect();
            assert!(
                times.iter().all(|t| *t == times[0]),
                "{name} at {entry:#x}: {times:?} cycles"
            );
        }
    }
}

/// SHA-1's block function, which a WPA2 passphrase runs 16 384 times
/// (PBKDF2, 4096 rounds of HMAC for each of two blocks): it chose each
/// round's function with `i / 20`, a call to the library's division on
/// the ARM7, 80 times a block, 6 s of the 13 the setup page waited on.
/// The cycles of one block, and its result (the digest of "abc").
#[test]
fn sha1_takes_no_division() {
    let Some(image) = elf() else { return };
    let (mut m, symbols) = Machine::from_file(&image);
    let symbols = symbols.unwrap().symbols;
    let compress = symbol(&symbols, "10lapin_core4sha18compress");
    let start = [
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    ];
    for (i, w) in start.iter().enumerate() {
        m.soc.write32(ARGS + 4 * i as u32, *w);
    }
    let mut block = [0u8; 64];
    block[..4].copy_from_slice(b"abc\x80");
    block[63] = 24;
    write(&mut m, ARGS + 32, &block);
    // The symbol table lost the Thumb bit: ARM code begins on an
    // instruction that always runs (condition 0xE), Thumb's does not.
    let arm = m.soc.read32(compress) >> 28 == 0xE;
    let entry = if arm { compress } else { compress | 1 };
    let (cycles, _) = call(&mut m, entry, &[ARGS, ARGS + 32], &[]);
    let digest: Vec<u32> = (0..5).map(|i| m.soc.read32(ARGS + 4 * i)).collect();
    assert_eq!(
        digest,
        [0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c, 0x9cd0d89d]
    );
    eprintln!("SHA-1, one block: {cycles} cycles");
    assert!(cycles < 6000, "SHA-1, one block: {cycles} cycles");
}

/// WPA3 on the emulated rabbit, against an access point that loses
/// track of it.
mod wpa3 {
    use super::common::{
        authorized, handshakes, ip_on_the_wire, lapin, on_wpa3_network, until_every,
    };
    use nabemu::Machine;
    use nabemu::air::{AccessPoint, ApEvent};

    fn rabbit(ap: impl FnOnce(&mut AccessPoint)) -> Option<Machine> {
        let mut m = on_wpa3_network(&lapin()?);
        ap(&mut m.air[0]);
        Some(m)
    }

    /// Scenario A of the review: the access point loses power and comes
    /// back without the rabbit, which goes on sending under its keys;
    /// the answer is a deauthentication in clear, reason 7. The rabbit
    /// ignored it and stayed "connected" for ever; it now asks, gets no
    /// answer, and joins again.
    #[test]
    fn after_the_access_point_restarts_the_rabbit_joins_again() {
        let Some(mut m) = rabbit(|_| {}) else { return };
        let first = until_every(&mut m, 5, 30_000, "authorized", authorized);
        m.run_until_ms(first + 2000);
        m.air[0].power_cut();
        let cut = m.soc.millis();
        let back = until_every(&mut m, 5, 40_000, "back", |m| {
            authorized(m) && handshakes(m) == 2
        });
        assert!(
            m.air[0]
                .events
                .iter()
                .any(|e| matches!(e, ApEvent::Deauthenticated { reason: 7, .. })),
            "{:?}",
            m.air[0].events
        );
        eprintln!("back {} ms after the power cut", back - cut);
        assert_eq!(m.events, []);
    }

    /// Scenario B: message 4 lost, message 3 again in clear. Dropped,
    /// the access point gave up (reason 15, in clear, ignored too); now
    /// answered.
    #[test]
    fn a_lost_message_4_does_not_leave_the_rabbit_stranded() {
        let Some(mut m) = rabbit(|ap| ap.lose_message_4 = 1) else {
            return;
        };
        let done = until_every(&mut m, 5, 30_000, "authorized", authorized);
        m.run_until_ms(done + 3000);
        assert!(authorized(&m));
        assert_eq!(handshakes(&m), 1);
        assert!(ip_on_the_wire(&m));
        assert_eq!(m.events, []);
    }
}

/// A deauthentication in clear on a WPA3 link (forged, or from an
/// access point that lost the keys) starts an SA Query: the access
/// point is asked under the keys whether it still holds the link, which
/// is given up if no answer comes within a second. The answer came, and
/// was not heard: a forged deauthentication ended the link.
mod sa_query {
    use super::common::bc::{self, op::*};
    use super::common::{BSSID, frame, lapin, on_wpa3_network, printed, serve, until, wait};
    use nabemu::rt2573::RxFrame;
    use nabemu::{DEFAULT_MAC, Machine, metal};

    /// How long the program's loop callback works before it asks the
    /// state: the deauthentication comes then.
    const BEFORE_MS: i32 = 1000;

    /// The rabbit on the WPA3 network, served a program whose loop
    /// callback, while the link is up, works `BEFORE_MS` (the bytecode
    /// at work: no frame is taken meanwhile), prints the state (which
    /// takes what has come), then runs `then` (code at byte `base` of
    /// the callback); once the link is up.
    fn connected(then: impl Fn(usize) -> Vec<u8>) -> Option<Machine> {
        let mut main = metal::FUNCTION_HEADER.to_vec();
        main.extend(metal::int(7770));
        main.extend([IECHOLN, DROP]);
        main.extend(bc::loop_callback(1));
        let mut callback = vec![NETSTATE];
        callback.extend(metal::int(4));
        callback.extend([EQ, ELSE, 0, 0]);
        let skip = callback.len() - 2;
        callback.extend(bc::pause(callback.len(), BEFORE_MS));
        callback.extend([NETSTATE, IECHOLN, DROP]);
        callback.extend(then(callback.len()));
        bc::land_here(&mut callback, skip, 0);
        callback.extend(metal::int(0));
        callback.push(RET);
        let callback = bc::function(0, 0, &callback);
        let program = metal::bytecode_functions(&[], &[&main, &callback]);
        let mut m = on_wpa3_network(&lapin()?);
        // An SA Query answered a few milliseconds after the request, as
        // hostapd does from user space.
        m.air[0].sa_query_answer_ms = 5;
        serve(&mut m, metal::boot_response(&program));
        until(&mut m, 60_000, "the link up", |m| {
            m.console().contains("7770") && printed(m).contains(&4)
        });
        Some(m)
    }

    /// A deauthentication in clear "from the access point", reason 7,
    /// while the callback works before it asks the state (`then_ms`
    /// after a state printed): the state it prints takes it, and the SA
    /// Query's request goes, right before `then`. The link stays up for
    /// the `turns` callbacks after.
    fn survives_a_forged_deauthentication(m: &mut Machine, then_ms: u64, turns: usize) {
        let seen = printed(m).len();
        until(m, 10_000, "a state printed", |m| printed(m).len() > seen);
        wait(m, then_ms + BEFORE_MS as u64 / 2);
        let before = printed(m).len();
        let forged = frame([0xC0, 0], DEFAULT_MAC, BSSID, BSSID, &[0, 0, 7, 0]);
        m.radio.borrow_mut().rx.push_back(RxFrame::new(forged));
        wait(m, turns as u64 * (then_ms + BEFORE_MS as u64 + 100));
        let states = printed(m);
        assert!(
            states.len() >= before + turns && states[before..].iter().all(|s| *s == 4),
            "the link given up: {:?}",
            &states[before..]
        );
    }

    /// The bytecode at work for 1.5 s just after the request: the
    /// answer waited in the queue, and the main loop's next turn looked
    /// at the procedure's time before at what had come.
    #[test]
    fn an_answer_waiting_while_the_bytecode_works_is_heard() {
        let Some(mut m) = connected(|base| bc::pause(base, 1500)) else {
            return;
        };
        survives_a_forged_deauthentication(&mut m, 1500, 3);
    }

    /// A scan just after it: the scan read announcements alone, and its
    /// time off the channel ran the procedure's second out.
    #[test]
    fn a_scan_does_not_run_the_procedure_out() {
        let Some(mut m) = connected(|_| vec![NIL, NETSCAN, DROP]) else {
            return;
        };
        survives_a_forged_deauthentication(&mut m, 1950, 2);
    }
}
