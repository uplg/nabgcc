//! Signed programs, firmware images and key rotations, signed as a
//! server signs them (ring's ECDSA P-256, r and s), checked by the
//! rabbit's code.

use lapin_core::trust::{self, Keys};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

struct Signer {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl Signer {
    fn new() -> Signer {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Signer { pair, rng }
    }

    fn key(&self) -> [u8; 64] {
        self.pair.public_key().as_ref()[1..].try_into().unwrap()
    }

    /// r and s over SHA-256 of `message`.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.pair
            .sign(&self.rng, message)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// `body`, signed as a server appends it: the sequence number, r,
    /// s, the mark.
    fn seal(&self, body: &[u8], seq: u32, mark: &[u8; 4]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend(seq.to_be_bytes());
        let mut signed = out.clone();
        signed.extend_from_slice(mark);
        out.extend(self.sign(&signed));
        out.extend_from_slice(mark);
        out
    }
}

#[test]
fn a_signed_program_is_taken_and_anything_else_refused() {
    let server = Signer::new();
    let key = server.key();
    let program = b"a bytecode, as clapier serves it".to_vec();
    let signed = server.seal(&program, 0x0102_0304, trust::PROGRAM);
    let mut steps = 0;
    assert_eq!(
        trust::check(&signed, &key, trust::PROGRAM, &mut || steps += 1),
        Some((program.len(), 0x0102_0304))
    );
    // Fed between steps of twelve units: the inversion's six, then two
    // multiplications of 78 units, seven steps each, the last of all
    // giving the answer.
    assert_eq!(steps, 19);
    // Not as a firmware image: the mark is signed.
    assert_eq!(
        trust::check(&signed, &key, trust::FIRMWARE, &mut || {}),
        None
    );
    let mut relabelled = signed.clone();
    let n = relabelled.len();
    relabelled[n - 4..].copy_from_slice(trust::FIRMWARE);
    assert_eq!(
        trust::check(&relabelled, &key, trust::FIRMWARE, &mut || {}),
        None
    );
    // A byte changed anywhere: the body, the sequence number, r, s.
    let n = program.len();
    for i in [0, n - 1, n, n + 3, n + 4, n + 40, n + 70] {
        let mut bad = signed.clone();
        bad[i] ^= 1;
        assert_eq!(
            trust::check(&bad, &key, trust::PROGRAM, &mut || {}),
            None,
            "byte {i}"
        );
    }
    // Another server's key; unsigned; too short.
    assert_eq!(
        trust::check(&signed, &Signer::new().key(), trust::PROGRAM, &mut || {}),
        None
    );
    assert_eq!(
        trust::check(&program, &key, trust::PROGRAM, &mut || {}),
        None
    );
    assert_eq!(
        trust::check(b"LPRG", &key, trust::PROGRAM, &mut || {}),
        None
    );
    // An empty program, signed, is a program of nothing.
    let empty = server.seal(b"", 7, trust::PROGRAM);
    assert_eq!(
        trust::check(&empty, &key, trust::PROGRAM, &mut || {}),
        Some((0, 7))
    );
}

fn statement(generation: u32, pins: [[u8; 32]; 2], program: &[u8; 64]) -> Vec<u8> {
    let mut s = b"LKEY".to_vec();
    s.extend_from_slice(&generation.to_be_bytes());
    s.extend_from_slice(&pins[0]);
    s.extend_from_slice(&pins[1]);
    s.extend_from_slice(program);
    s
}

#[test]
fn a_rotation_signed_by_the_key_held() {
    let (old, new) = (Signer::new(), Signer::new());
    let now = Keys {
        generation: 1,
        pins: [[1; 32], [0; 32]],
        program: old.key(),
        seq: 40,
    };
    let st = statement(2, [[2; 32], [3; 32]], &new.key());
    let next = trust::rotate(&now, &st, &old.sign(&st), &mut || {}).unwrap();
    assert_eq!(next.generation, 2);
    assert_eq!(next.pins, [[2; 32], [3; 32]]);
    assert_eq!(next.program, new.key());
    // A new key: its server counts its sequence afresh.
    assert_eq!(next.seq, 0);
    // The same key, new pins: the sequence number stays.
    let pins_only = statement(3, [[4; 32], [0; 32]], &old.key());
    let kept = trust::rotate(&now, &pins_only, &old.sign(&pins_only), &mut || {}).unwrap();
    assert_eq!((kept.generation, kept.pins[0], kept.seq), (3, [4; 32], 40));
    // Signed by the new key, not the one held.
    assert_eq!(trust::rotate(&now, &st, &new.sign(&st), &mut || {}), None);
    // Replayed: the generation does not rise.
    assert_eq!(trust::rotate(&next, &st, &old.sign(&st), &mut || {}), None);
    let same = statement(1, [[2; 32], [3; 32]], &new.key());
    assert_eq!(
        trust::rotate(&now, &same, &old.sign(&same), &mut || {}),
        None
    );
    // A key off the curve.
    let mut bad_key = new.key();
    bad_key[63] ^= 1;
    let st = statement(5, [[2; 32], [0; 32]], &bad_key);
    assert_eq!(trust::rotate(&now, &st, &old.sign(&st), &mut || {}), None);
    // No program key held: nothing to sign a rotation with.
    let bare = Keys {
        program: [0; 64],
        ..now
    };
    let st = statement(9, [[2; 32], [0; 32]], &new.key());
    assert_eq!(trust::rotate(&bare, &st, &old.sign(&st), &mut || {}), None);
}
