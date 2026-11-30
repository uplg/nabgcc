//! The portable part of the rabbit's firmware: everything that needs
//! no hardware and no heap, so that it runs on the ARM7 and is tested
//! on the machine that builds it.

#![no_std]

#[cfg(test)]
extern crate std;

pub use lapin_p256 as p256;

pub mod aes;
pub mod ccmp;
pub mod crc;
pub mod gcm;
mod hash;
pub mod md5;
pub mod rng;
pub mod sae;
pub mod sha1;
pub mod sha256;
pub mod tls;
pub mod trust;
pub mod upkr;
pub mod wifi;

/// `buf.copy_within(from, to)`, a byte at a time: the library's memmove
/// takes 714 bytes of flash, and the few moves here are short or rare.
#[inline(never)]
pub fn shift(buf: &mut [u8], from: core::ops::Range<usize>, to: usize) {
    let n = from.end - from.start;
    if to <= from.start {
        for i in 0..n {
            buf[to + i] = buf[from.start + i];
        }
    } else {
        for i in (0..n).rev() {
            buf[to + i] = buf[from.start + i];
        }
    }
}

/// Whether two byte strings are the same: as long as each other and
/// equal in every byte, all of them looked at, the time depending on
/// the lengths only (the secret is never in the length here: a tag or
/// a digest compared with its expected value).
#[inline(never)]
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    core::hint::black_box(d) == 0
}

/// Bytes from hex digits, white space ignored: the test vectors as
/// their documents print them.
#[cfg(test)]
fn hex(s: &str) -> std::vec::Vec<u8> {
    let s: std::string::String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Hex digits from bytes.
#[cfg(test)]
fn tests_hex(b: &[u8]) -> std::string::String {
    b.iter().map(|x| std::format!("{x:02x}")).collect()
}

/// The same, as an array of their number.
#[cfg(test)]
fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}
