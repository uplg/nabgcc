//! Timing, dudect's way (Reparaz, Balasch, Verbauwhede, 2017): run a
//! function on two classes of secret input, interleaved at random,
//! many times, and Welch's t-test on the times. |t| over 4.5 says the
//! time depends on the class. On the host, not the rabbit: this shows
//! that nothing in the code's own control flow or memory accesses
//! follows the secret (the host's caches and branch predictors would
//! show it); what the ARM7's multiplier does with its operands is a
//! property of that chip (`p256/src/lib.rs`, `mont_mul`). Ignored by
//! default (timing on a shared machine is noisy):
//!
//! ```text
//! cargo test --profile host -p lapin-core --test dudect -- --ignored --nocapture
//! ```

use std::hint::black_box;
use std::time::Instant;

use lapin_core::gcm::Gcm;
use lapin_core::p256::{Mul, Point};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

/// Welch's t over `n` measurements: for a class drawn at random each
/// time, an input made by `make` (not timed), then `run` on it, timed.
fn t_test<I>(n: usize, mut make: impl FnMut(bool, &mut Rng) -> I, mut run: impl FnMut(I)) -> f64 {
    let mut r = Rng(0xD0D0_CAFE);
    let (mut s, mut s2, mut c) = ([0f64; 2], [0f64; 2], [0f64; 2]);
    for _ in 0..n {
        let class = r.next() & 1 == 1;
        let input = make(class, &mut r);
        let t0 = Instant::now();
        run(input);
        let dt = t0.elapsed().as_nanos() as f64;
        let k = class as usize;
        s[k] += dt;
        s2[k] += dt * dt;
        c[k] += 1.0;
    }
    let mean = |k: usize| s[k] / c[k];
    let var = |k: usize| s2[k] / c[k] - mean(k) * mean(k);
    (mean(0) - mean(1)) / (var(0) / c[0] + var(1) / c[1]).sqrt()
}

#[test]
#[ignore]
fn ghash_and_the_tag_compare_do_not_follow_the_data() {
    let gcm = Gcm::new(&[7; 16]);
    // A text of zeros against a random one, the same key.
    let t = t_test(
        200_000,
        |class, r| {
            let mut data = [0u8; 64];
            if class {
                for b in data.iter_mut() {
                    *b = r.next() as u8;
                }
            }
            data
        },
        |mut data| {
            black_box(gcm.seal(&[1; 12], b"head", black_box(&mut data)));
        },
    );
    eprintln!("GCM seal, zeros against random text: t = {t:.2}");
    assert!(t.abs() < 4.5, "t = {t}");
    // A tag wrong in its first byte against one wrong in its last.
    let good = [0x55u8; 16];
    let t = t_test(
        1_000_000,
        |class, _| {
            let mut bad = good;
            bad[if class { 0 } else { 15 }] ^= 1;
            bad
        },
        |bad| {
            black_box(lapin_core::same(black_box(&good), black_box(&bad)));
        },
    );
    eprintln!("tag comparison, first against last byte wrong: t = {t:.2}");
    assert!(t.abs() < 4.5, "t = {t}");
}

#[test]
#[ignore]
fn a_scalar_multiplication_does_not_follow_the_scalar() {
    let g = Point::generator();
    let mut m = Mul::IDLE;
    // A scalar of few bits set against a random one.
    let t = t_test(
        2_000,
        |class, r| {
            let mut k = [0u32; 8];
            if class {
                for w in k.iter_mut() {
                    *w = r.next() as u32;
                }
            } else {
                k[0] = 1;
            }
            k
        },
        |k| {
            m.reset(&g, black_box(&k));
            black_box(m.step(Mul::UNITS));
        },
    );
    eprintln!("P-256 scalar multiplication, 1 against random scalars: t = {t:.2}");
    assert!(t.abs() < 4.5, "t = {t}");
}
