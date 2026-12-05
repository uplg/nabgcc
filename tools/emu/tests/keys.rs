//! The keys lapin 0.2 is given at setup (`docs/lapin-natives.md`): a
//! program not signed by the program key is refused, one signed is
//! run; a rabbit given no key runs anything, as before, the signed
//! file too; a damaged block trusts nothing. The setup page sets the
//! keys and forgets them, and nothing else can: not a downloaded
//! program's `keysSet`, not its `save` over them.
//!
//! The sequence number a signed body carries: one below the highest
//! taken is refused, the same taken with nothing written, a higher one
//! written down. Firmware images signed or refused over the air as
//! garenne hands them, and taken unsigned from the setup page's update
//! form. A signed rotation of the keys, replayed or badly signed. The
//! hash natives from bytecode, against the standards' vectors.

mod common;

use common::keys::{self, LEN as BLOCK, public, signer};
use common::{
    PROGRAM_FLOOR, RESCUE, SYSTEM, lapin, lapin_target, on_network, page, phone_gets_an_address,
    until, wpa2,
};
use nabemu::Machine;
use nabemu::elf::encode_sim;
use nabemu::metal::{self, FUNCTION_HEADER, OP_IECHOLN, OP_RET};
use p256::ecdsa::SigningKey;

const KEYS_AT: usize = keys::AT;
const OP_NIL: u8 = 4;
const OP_DROP: u8 = 5;
const OP_GETGLOBALB: u8 = 36;
const OP_SAVE: u8 = 92;
const OP_HMACSHA256: u8 = 152;
const OP_SHA256: u8 = 153;
const OP_CTEQ: u8 = 154;
const OP_KEYSSET: u8 = 162;
const OP_KEYSROTATE: u8 = 163;
/// The settings sector, among the flash's 32.
const SETTINGS_SECTOR: usize = 31;

/// lapin's image, the server's program key and its 64 bytes.
fn given() -> Option<(Vec<u8>, SigningKey, [u8; 64])> {
    let k = signer(0x42);
    let key = public(&k);
    Some((lapin()?, k, key))
}

/// `body` signed at sequence number 0.
fn signed(k: &SigningKey, body: &[u8], mark: &[u8; 4]) -> Vec<u8> {
    keys::signed(k, body, 0, mark)
}

/// lapin's keys block: no pins, `key` as the program key, `seq` the
/// highest sequence number taken.
fn block_at(key: &[u8; 64], seq: u32) -> Vec<u8> {
    keys::block(0, [[0; 32]; 2], key, seq)
}

fn block(key: &[u8; 64]) -> Vec<u8> {
    block_at(key, 0)
}

fn settings(m: &Machine) -> &[u8] {
    let at = nabemu::config::OFFSET;
    &m.soc.flash[at..at + 4096]
}

/// A rabbit on its network, served `bytecode`, its keys block `keys`.
fn rabbit(image: &[u8], keys: Option<&[u8]>, bytecode: &[u8]) -> Machine {
    let mut m = on_network(image, wpa2());
    if let Some(keys) = keys {
        hold(&mut m, keys);
    }
    common::serve(&mut m, metal::boot_response(bytecode));
    m
}

/// The settings given `keys` as lapin's block.
fn hold(m: &mut Machine, keys: &[u8]) {
    let at = nabemu::config::OFFSET + KEYS_AT;
    m.soc.flash[at..at + keys.len()].copy_from_slice(keys);
}

fn ran(m: &mut Machine, number: i32) -> bool {
    let line = format!("{number}\r\n");
    let limit = m.soc.millis() + 30_000;
    while m.soc.millis() < limit {
        common::wait(m, 100);
        if m.console().contains(&line) {
            return true;
        }
    }
    false
}

#[test]
fn a_program_runs_only_signed_by_the_key_held() {
    let Some((image, k, key)) = given() else {
        return;
    };
    let program = metal::print_number(4242);

    let mut m = rabbit(&image, Some(&block(&key)), &program);
    assert!(!ran(&mut m, 4242), "an unsigned program ran");
    assert!(m.console().contains("lapin: program not signed"));

    let mut m = rabbit(&image, Some(&block(&key)), &signed(&k, &program, b"LPRG"));
    assert!(ran(&mut m, 4242), "the signed program did not run");

    // Signed by another key, or as a firmware image: refused.
    let other = signer(0x17);
    let mut m = rabbit(
        &image,
        Some(&block(&key)),
        &signed(&other, &program, b"LPRG"),
    );
    assert!(!ran(&mut m, 4242));
    let mut m = rabbit(&image, Some(&block(&key)), &signed(&k, &program, b"LFWR"));
    assert!(!ran(&mut m, 4242));
}

#[test]
fn a_rabbit_given_no_key_runs_anything_and_a_damaged_block_nothing() {
    let Some((image, k, _)) = given() else { return };
    let program = metal::print_number(4242);
    // Given nothing: the plain program, and the signed one, run.
    let mut m = rabbit(&image, None, &program);
    assert!(ran(&mut m, 4242));
    let mut m = rabbit(&image, None, &signed(&k, &program, b"LPRG"));
    assert!(ran(&mut m, 4242));
    // Damaged: nothing, signed or not.
    let mut b = block(&public(&k));
    b[100] ^= 1;
    let mut m = rabbit(&image, Some(&b), &signed(&k, &program, b"LPRG"));
    assert!(!ran(&mut m, 4242));
    assert!(m.console().contains("lapin: keys damaged"));
}

#[test]
fn a_downloaded_program_cannot_set_or_erase_the_keys() {
    let Some((image, k, key)) = given() else {
        return;
    };
    // keysSet nil nil (forget), its answer printed; then `save` of 300
    // 'Z's over the settings from 0xC80 (into lapin's block).
    let mut f = FUNCTION_HEADER.to_vec();
    f.extend([OP_NIL, OP_NIL, OP_KEYSSET, OP_IECHOLN, OP_DROP]);
    // save g0 0 "conf.bin" 0xC80 300, g0 300 bytes of 'Z'
    f.extend([OP_GETGLOBALB, 0]);
    f.extend(metal::int(0));
    f.extend([OP_GETGLOBALB, 1]);
    f.extend(metal::int(0xC80));
    f.extend(metal::int(300));
    f.extend([OP_SAVE, OP_DROP]);
    f.extend(metal::int(0x7777));
    f.extend([OP_IECHOLN, OP_RET]);
    let program = signed(
        &k,
        &metal::bytecode(&[&[b'Z'; 300], b"conf.bin"], &f),
        b"LPRG",
    );
    let mut m = rabbit(&image, Some(&block(&key)), &program);
    assert!(ran(&mut m, 0x7777));
    assert!(m.console().contains("-2\r\n"), "keysSet from a program: -2");
    assert_eq!(settings(&m)[KEYS_AT..KEYS_AT + BLOCK], block(&key)[..]);
    // The rest of what `save` wrote is written.
    assert!(settings(&m)[0xC80..KEYS_AT].iter().all(|b| *b == b'Z'));
}

/// The rabbit in setup mode, its settings holding `held` (offset,
/// bytes), a phone on its network asking `query`: the rabbit and the
/// page it answers.
fn on_the_page(image: &[u8], held: &[(usize, &[u8])], query: &str) -> (Machine, String) {
    let mut m = common::in_setup_mode(image);
    for (offset, bytes) in held {
        let at = nabemu::config::OFFSET + offset;
        m.soc.flash[at..at + bytes.len()].copy_from_slice(bytes);
    }
    phone_gets_an_address(&mut m);
    let answer = page(&mut m, 60_000, |v| v.get(query));
    (m, answer)
}

/// The setup page: the keys typed there are held, and the box forgets
/// them, garenne's key with them.
#[test]
fn the_setup_page_sets_and_forgets_the_keys() {
    let Some((image, _, key)) = given() else {
        return;
    };
    let mut m = common::in_setup_mode(&image);
    phone_gets_an_address(&mut m);
    let pin = "ab".repeat(32);
    let key_hex: String = std::iter::once(4u8)
        .chain(key)
        .map(|b| format!("{b:02x}"))
        .collect();
    let answer = page(&mut m, 60_000, |v| {
        v.get(&format!(
            "/b.htm?w=-&k=Terrier&m=64&n=carotte-violette&x={pin}&y={key_hex}&z=1"
        ))
    });
    assert!(answer.contains("Saved"), "{answer}");
    let mut m = m;
    until(&mut m, 5_000, "the keys written", |m| {
        settings(m)[KEYS_AT..KEYS_AT + 4] == *b"LKY1"
    });
    let s = settings(&m);
    assert_eq!(s[KEYS_AT + 8..KEYS_AT + 40], [0xAB; 32]);
    assert_eq!(s[KEYS_AT + 72..KEYS_AT + 136], key);

    // A key that does not read: the error page, nothing written.
    let (m, answer) = on_the_page(&image, &[], "/b.htm?w=-&x=nothex&z=1");
    assert!(answer.contains("Oops"), "{answer}");
    assert_ne!(settings(&m)[KEYS_AT..KEYS_AT + 4], *b"LKY1");

    // Forget: lapin's block and garenne's key at 0xE00, erased.
    let held = [(KEYS_AT, &block(&key)[..]), (0xE00, &b"TER1"[..])];
    let (mut m, answer) = on_the_page(&image, &held, "/b.htm?w=-&q=1&z=1");
    assert!(answer.contains("Saved"), "{answer}");
    until(&mut m, 5_000, "the keys forgotten", |m| {
        settings(m)[KEYS_AT] == 0xFF
    });
    assert!(
        settings(&m)[KEYS_AT..KEYS_AT + BLOCK]
            .iter()
            .all(|b| *b == 0xFF)
    );
    assert!(settings(&m)[0xE00..0xE28].iter().all(|b| *b == 0xFF));
}

/// A program that prints `number`, signed at sequence number `seq`.
fn program_at(k: &SigningKey, seq: u32, number: i32) -> Vec<u8> {
    keys::signed(k, &metal::print_number(number), seq, b"LPRG")
}

/// The sequence number of a program: below the highest taken, refused;
/// the same, taken with nothing written (garenne, fetched at every
/// start); above, taken and written down.
#[test]
fn a_program_older_than_one_taken_is_refused() {
    let Some((image, k, key)) = given() else {
        return;
    };
    let mut m = rabbit(&image, Some(&block_at(&key, 7)), &program_at(&k, 6, 4242));
    assert!(!ran(&mut m, 4242), "an older program ran");
    assert!(m.console().contains("lapin: program older than one taken"));

    let mut m = rabbit(&image, Some(&block_at(&key, 7)), &program_at(&k, 7, 4242));
    assert!(ran(&mut m, 4242), "the same number refused");
    assert_eq!(
        m.soc.flash_sector_erases[SETTINGS_SECTOR], 0,
        "the settings rewritten"
    );
    assert_eq!(
        settings(&m)[KEYS_AT..KEYS_AT + BLOCK],
        block_at(&key, 7)[..]
    );

    let higher = 0x0102_0304;
    let mut m = rabbit(
        &image,
        Some(&block_at(&key, 7)),
        &program_at(&k, higher, 4242),
    );
    assert!(ran(&mut m, 4242), "a higher number refused");
    assert_eq!(
        settings(&m)[KEYS_AT..KEYS_AT + BLOCK],
        block_at(&key, higher)[..]
    );
}

/// A rabbit on its network holding the program key (seed 0x42) at
/// number `held`, or no key, whose server hands it first `update`, a
/// program signed at that number, and a program that prints 4242 after.
fn handed(image: &[u8], held: Option<u32>, update: &[u8]) -> Machine {
    let mut m = on_network(image, wpa2());
    let k = signer(0x42);
    if let Some(seq) = held {
        hold(&mut m, &block_at(&public(&k), seq));
    }
    let update = keys::signed(&k, update, held.unwrap_or(0), b"LPRG");
    common::serve_first(&mut m, &update);
    m
}

/// The image the updates of these tests bring: the bench's, behind the
/// same rescue core.
fn bench() -> Option<Vec<u8>> {
    lapin_target("bench-full.bin")
}

/// A signed image, handed over as garenne hands it (the rescue core
/// alone first, refused, then the whole): written without its trailer,
/// its number kept, or taken at the number already held. (Whether the
/// settings were rewritten cannot be told here: an update over the
/// network marks the new application as having reached its server,
/// `first.rs`; the programs' test shows the same number writes nothing.)
#[test]
fn a_signed_image_is_taken_over_the_air() {
    let Some((image, k, key)) = given() else {
        return;
    };
    let Some(other) = bench() else { return };
    for (held, seq) in [(5, 6), (6, 6)] {
        let signed = keys::signed(&k, &other, seq, b"LFWR");
        let update = metal::flash_core_then_image(&signed, RESCUE);
        let mut m = handed(&image, Some(held), &update);
        until(&mut m, 60_000, "the restart", common::restarted);
        assert_eq!(m.soc.flash[..other.len()], other[..], "held {held}");
        let after = &m.soc.flash[other.len()..other.len() + keys::TRAILER];
        assert_ne!(after[keys::TRAILER - 4..], *b"LFWR", "the trailer written");
        assert_eq!(
            settings(&m)[KEYS_AT..KEYS_AT + BLOCK],
            block_at(&key, seq)[..]
        );
        // The signature checked inside the native, the stack in budget.
        assert!(m.stack_low[SYSTEM] >= PROGRAM_FLOOR);
    }
}

/// Unsigned, tampered with, signed by another key, signed as a program,
/// or older than the number held: refused, nothing written, no restart,
/// and the bytecode goes on.
#[test]
fn an_image_not_signed_by_the_key_held_or_older_is_refused() {
    let Some((image, k, _)) = given() else {
        return;
    };
    let Some(other) = bench() else { return };
    let mut tampered = keys::signed(&k, &other, 5, b"LFWR");
    tampered[1000] ^= 1;
    let cases = [
        ("unsigned", other.clone(), "lapin: firmware not signed"),
        ("tampered", tampered, "lapin: firmware not signed"),
        (
            "another key",
            keys::signed(&signer(0x17), &other, 5, b"LFWR"),
            "lapin: firmware not signed",
        ),
        (
            "signed as a program",
            keys::signed(&k, &other, 5, b"LPRG"),
            "lapin: firmware not signed",
        ),
        (
            "older",
            keys::signed(&k, &other, 4, b"LFWR"),
            "lapin: firmware older than one taken",
        ),
    ];
    for (what, update, says) in cases {
        let update = metal::flash_firmware_then_print(&update, 4243);
        let mut m = handed(&image, Some(5), &update);
        common::refused_and_went_on(&mut m, what);
        assert!(m.console().contains(says), "{what}");
    }
}

/// Given no key, a rabbit takes an image as before, unsigned or signed
/// (its trailer cut off), and keeps no number.
#[test]
fn a_rabbit_given_no_key_takes_images_signed_or_not() {
    let Some((image, k, _)) = given() else { return };
    let Some(other) = bench() else { return };
    for update in [other.clone(), keys::signed(&k, &other, 3, b"LFWR")] {
        let update = metal::flash_core_then_image(&update, RESCUE);
        let mut m = handed(&image, None, &update);
        until(&mut m, 60_000, "the restart", common::restarted);
        assert_eq!(m.soc.flash[..other.len()], other[..]);
        let after = &m.soc.flash[other.len()..other.len() + keys::TRAILER];
        assert_ne!(after[keys::TRAILER - 4..], *b"LFWR", "the trailer written");
        assert_ne!(settings(&m)[KEYS_AT..KEYS_AT + 4], *b"LKY1");
    }
}

/// A rabbit holding `keys` since before its start, started with its
/// button held, in setup mode, a phone on its network.
fn in_setup_mode_holding(image: &[u8], keys: &[u8]) -> Machine {
    common::in_setup_mode_with(image, |m| hold(m, keys))
}

/// The setup page leaves the keys as they are unless asked: the page
/// loaded, the network saved without the keys' fields or with them
/// empty (as a browser sends them). Asked to forget, then to set a pin,
/// in one visit: the pin is set (the forget is not kept for the next
/// request).
#[test]
fn the_setup_page_leaves_the_keys_unless_asked() {
    let Some((image, _, key)) = given() else {
        return;
    };
    let held = block_at(&key, 5);
    let network = "/b.htm?w=-&k=Terrier&m=64&n=carotte-violette";
    for query in [
        "/".to_string(),
        format!("{network}&z=1"),
        format!("{network}&x=&y=&z=1"),
    ] {
        let mut m = in_setup_mode_holding(&image, &held);
        let answer = page(&mut m, 60_000, |v| v.get(&query));
        common::wait(&mut m, 2_000);
        let keys = &settings(&m)[KEYS_AT..KEYS_AT + BLOCK];
        assert_eq!(keys, &held[..], "{query}: {answer}");
        assert!(!m.console().contains("lapin: keys forgotten"), "{query}");
    }
    let mut m = in_setup_mode_holding(&image, &held);
    page(&mut m, 60_000, |v| v.get("/b.htm?w=-&q=1"));
    until(&mut m, 5_000, "the keys forgotten", |m| {
        settings(m)[KEYS_AT] == 0xFF
    });
    let pin = "ab".repeat(32);
    page(&mut m, 60_000, |v| v.get(&format!("/b.htm?w=-&x={pin}")));
    let set = keys::block(0, [[0xAB; 32], [0; 32]], &[0; 64], 0);
    until(&mut m, 5_000, "the pin set", |m| {
        settings(m)[KEYS_AT..KEYS_AT + BLOCK] == set[..]
    });
}

/// From the setup page's update form (the button pressed, as for the
/// keys themselves) an image is taken unsigned, whatever key the rabbit
/// holds, and the number held stays as it was.
#[test]
fn the_update_page_takes_an_unsigned_image_whatever_the_key() {
    let Some((image, _, key)) = given() else {
        return;
    };
    let Some(other) = bench() else { return };
    let mut m = in_setup_mode_holding(&image, &block_at(&key, 5));
    m.visitor.as_mut().unwrap().post("/c", &encode_sim(&other));
    until(&mut m, 300_000, "the restart", common::restarted);
    assert_eq!(m.soc.flash[..other.len()], other[..]);
    assert_eq!(
        settings(&m)[KEYS_AT..KEYS_AT + BLOCK],
        block_at(&key, 5)[..]
    );
}

/// A rotation's statement: "LKEY", the generation (big-endian), the two
/// pins, the program key.
fn statement(generation: u32, pins: [[u8; 32]; 2], program: &[u8; 64]) -> Vec<u8> {
    [
        &b"LKEY"[..],
        &generation.to_be_bytes(),
        &pins.concat(),
        program,
    ]
    .concat()
}

/// A program signed by `k` at number 9 that prints `keysRotate statement
/// signature`, then 0x7777.
fn rotation(k: &SigningKey, statement: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut f = FUNCTION_HEADER.to_vec();
    f.extend([OP_GETGLOBALB, 0, OP_GETGLOBALB, 1, OP_KEYSROTATE]);
    f.extend([OP_IECHOLN, OP_DROP]);
    f.extend(metal::int(0x7777));
    f.extend([OP_IECHOLN, OP_RET]);
    keys::signed(k, &metal::bytecode(&[statement, signature], &f), 9, b"LPRG")
}

/// `keysRotate` through the firmware: a statement signed by the key held
/// is taken (a new key counts its numbers from 0, the same key keeps its
/// count); replayed, or badly signed, it answers -1 and changes nothing.
#[test]
fn a_rotation_signed_by_the_key_held_is_taken_once() {
    let Some((image, k, key)) = given() else {
        return;
    };
    let new = public(&signer(0x23));
    let pins = [[0xAB; 32], [0xCD; 32]];
    let st = statement(1, pins, &new);
    let sig = keys::sign(&k, &st);
    let mut m = rabbit(&image, Some(&block_at(&key, 9)), &rotation(&k, &st, &sig));
    assert!(ran(&mut m, 0x7777));
    assert!(m.console().contains("\n1\r\n30583\r\n"), "{}", m.console());
    let rotated = keys::block(1, pins, &new, 0);
    assert_eq!(settings(&m)[KEYS_AT..KEYS_AT + BLOCK], rotated[..]);
    assert!(m.stack_low[SYSTEM] >= PROGRAM_FLOOR);

    let same = statement(1, pins, &key);
    let sig_same = keys::sign(&k, &same);
    let mut m = rabbit(
        &image,
        Some(&block_at(&key, 9)),
        &rotation(&k, &same, &sig_same),
    );
    assert!(ran(&mut m, 0x7777));
    let kept = keys::block(1, pins, &key, 9);
    assert_eq!(settings(&m)[KEYS_AT..KEYS_AT + BLOCK], kept[..]);

    let at_one = keys::block(1, [[0; 32]; 2], &key, 9);
    let mut bad = sig.clone();
    bad[5] ^= 1;
    for (what, held, sig) in [
        ("replayed", at_one, &sig),
        ("badly signed", block_at(&key, 9), &bad),
    ] {
        let mut m = rabbit(&image, Some(&held), &rotation(&k, &st, sig));
        assert!(ran(&mut m, 0x7777), "{what}");
        assert!(m.console().contains("-1\r\n30583\r\n"), "{what}");
        assert_eq!(settings(&m)[KEYS_AT..KEYS_AT + BLOCK], held[..], "{what}");
    }
}

/// `sha256`, `hmacSha256` and `cteq` called from bytecode: FIPS 180-2's
/// and RFC 4231's vectors (a key over a block included), a near miss, a
/// shorter string and nil.
#[test]
fn the_hash_natives_from_bytecode_give_the_standards_vectors() {
    let Some(image) = lapin() else { return };
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let abc = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let empty = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let jefe = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let long = hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    let mut near = abc.clone();
    near[31] ^= 1;
    let strings: [&[u8]; 12] = [
        b"abc",
        &abc,
        b"",
        &empty,
        b"Jefe",
        b"what do ya want for nothing?",
        &jefe,
        &[0xAA; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        &long,
        &near,
        &abc[..31],
    ];
    let g = |i: u8| [OP_GETGLOBALB, i];
    let lines: [Vec<u8>; 8] = [
        [&g(0)[..], &[OP_SHA256], &g(1), &[OP_CTEQ]].concat(),
        [&g(2)[..], &[OP_SHA256], &g(3), &[OP_CTEQ]].concat(),
        [&g(4)[..], &g(5), &[OP_HMACSHA256], &g(6), &[OP_CTEQ]].concat(),
        [&g(7)[..], &g(8), &[OP_HMACSHA256], &g(9), &[OP_CTEQ]].concat(),
        [&g(1)[..], &g(10), &[OP_CTEQ]].concat(),
        [&g(1)[..], &g(11), &[OP_CTEQ]].concat(),
        vec![OP_NIL, OP_NIL, OP_CTEQ],
        [&[OP_NIL, OP_SHA256][..], &g(1), &[OP_CTEQ]].concat(),
    ];
    let mut f = FUNCTION_HEADER.to_vec();
    for line in lines {
        f.extend(line);
        f.extend([OP_IECHOLN, OP_DROP]);
    }
    f.extend(metal::int(0x7777));
    f.extend([OP_IECHOLN, OP_RET]);
    let mut m = rabbit(&image, None, &metal::bytecode(&strings, &f));
    assert!(ran(&mut m, 0x7777));
    assert!(
        m.console()
            .contains("\n1\r\n1\r\n1\r\n1\r\n0\r\n0\r\n0\r\n0\r\n30583\r\n"),
        "{}",
        m.console()
    );
}
