//! The keys lapin 0.2 is given at setup (`docs/lapin-natives.md`): a
//! program not signed by the program key is refused, one signed is
//! run; a rabbit given no key runs anything, as before, the signed
//! file too; a damaged block trusts nothing. The setup page sets the
//! keys and forgets them, and nothing else can: not a downloaded
//! program's `keysSet`, not its `save` over them.

mod common;

use common::{lapin, on_network, page, phone_gets_an_address, until, wpa2};
use nabemu::Machine;
use nabemu::metal::{self, FUNCTION_HEADER, OP_IECHOLN, OP_RET};
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use sha2::{Digest, Sha256};

const KEYS_AT: usize = 0xD00;
const OP_NIL: u8 = 4;
const OP_DROP: u8 = 5;
const OP_GETGLOBALB: u8 = 36;
const OP_SAVE: u8 = 92;
const OP_KEYSSET: u8 = 162;

/// lapin's image, the server's program key and its 64 bytes.
fn given() -> Option<(Vec<u8>, SigningKey, [u8; 64])> {
    let k = signer();
    let key = program_key(&k);
    Some((lapin()?, k, key))
}

fn signer() -> SigningKey {
    SigningKey::from_slice(&[0x42; 32]).unwrap()
}

fn program_key(k: &SigningKey) -> [u8; 64] {
    k.verifying_key().to_sec1_point(false).as_bytes()[1..]
        .try_into()
        .unwrap()
}

/// `body` with its trailer: its sequence number `seq` (big-endian), r,
/// s, the mark, over SHA-256(body ‖ seq ‖ mark).
fn signed_at(k: &SigningKey, body: &[u8], seq: u32, mark: &[u8; 4]) -> Vec<u8> {
    let body = [body, &seq.to_be_bytes()].concat();
    let digest = Sha256::digest([&body[..], mark].concat());
    let sig: p256::ecdsa::Signature = k.sign_prehash(&digest).unwrap();
    [&body[..], &sig.to_bytes()[..], mark].concat()
}

/// The same at sequence number 0.
fn signed(k: &SigningKey, body: &[u8], mark: &[u8; 4]) -> Vec<u8> {
    signed_at(k, body, 0, mark)
}

/// lapin's keys block (`lapin/core/src/trust.rs`): no pins, `key` as
/// the program key, `seq` the highest sequence number taken.
fn block_at(key: &[u8; 64], seq: u32) -> Vec<u8> {
    let mut b = b"LKY1".to_vec();
    b.extend(0u32.to_le_bytes());
    b.extend([0; 64]);
    b.extend(key);
    b.extend(seq.to_le_bytes());
    let check = Sha256::digest(&b);
    b.extend(&check[..4]);
    b
}

fn block(key: &[u8; 64]) -> Vec<u8> {
    block_at(key, 0)
}

/// The length of that block.
const BLOCK: usize = 144;

fn settings(m: &Machine) -> &[u8] {
    let at = nabemu::config::OFFSET;
    &m.soc.flash[at..at + 4096]
}

/// A rabbit on its network, served `bytecode`, its keys block `keys`.
fn rabbit(image: &[u8], keys: Option<&[u8]>, bytecode: &[u8]) -> Machine {
    let mut m = on_network(image, wpa2());
    if let Some(keys) = keys {
        let at = nabemu::config::OFFSET + KEYS_AT;
        m.soc.flash[at..at + keys.len()].copy_from_slice(keys);
    }
    common::serve(&mut m, metal::boot_response(bytecode));
    m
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
    let other = SigningKey::from_slice(&[0x17; 32]).unwrap();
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
    let mut b = block(&program_key(&k));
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
