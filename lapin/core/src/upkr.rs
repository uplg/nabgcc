//! The boot bytecode's packing, since lapin 0.2: upkr's format
//! (github.com/exoticorn/upkr, by Dennis Ranke, Unlicense), its default
//! configuration: LZ77 with repeated offsets, every bit coded by a
//! binary rANS coder whose probabilities adapt (8-bit, one context per
//! position of the literal tree, the offset's and the length's Elias
//! gamma codes). About 30 % smaller than the LZSS of `lz.rs` on the
//! bytecode, for a decoder of the same size. The packer is upkr's own,
//! run by `fw/build.rs`, which unpacks with this decoder and compares.
//!
//! Hostile or damaged input is safe: nothing is read outside `packed`
//! (past its end the coder reads zeros, and stops), nothing written
//! outside `out`, a copy from before the start ends the stream, and
//! every turn of the loop either writes a byte or ends it, so the time
//! is bounded by `out.len()` (and the input's length for a stream of
//! repeated offsets with nothing to copy).

/// Contexts: 256 for a literal's tree (the first is "a match follows"),
/// one for "a new offset", 64 for the offset's gamma code, 64 for the
/// length's.
const CONTEXTS: usize = 256 + 1 + 64 + 64;
const NEW_OFFSET: usize = 256;
const OFFSET: usize = 257;
const LENGTH: usize = 257 + 64;

struct Coder<'a> {
    data: &'a [u8],
    at: usize,
    state: u32,
    /// Bytes read past the end of `data`: the stream has ended.
    over: u32,
    ctx: [u8; CONTEXTS],
}

// ARM code as `unpack` is, so that they inline into it (the compiler
// does not inline across instruction sets): a call through a Thumb
// thunk for every bit tripled the time.
impl Coder<'_> {
    #[cfg_attr(target_arch = "arm", instruction_set(arm::a32))]
    #[inline(always)]
    fn bit(&mut self, i: usize) -> bool {
        while self.state < 4096 {
            // Indexed, not `get`: in ARM code that would be a call into
            // the library's Thumb, for every byte.
            let b = if self.at < self.data.len() {
                self.data[self.at]
            } else {
                self.over += 1;
                0
            };
            self.at += 1;
            self.state = self.state << 8 | b as u32;
            if self.over > 4 {
                // Zeros for ever would never lift the state: stop here.
                self.state = 4096;
            }
        }
        let p = self.ctx[i] as u32;
        let low = self.state & 255;
        let bit = low < p;
        if bit {
            self.state = p * (self.state >> 8) + low;
            self.ctx[i] = (p + ((256 - p + 8) >> 4)) as u8;
        } else {
            self.state = (256 - p) * (self.state >> 8) + low - p;
            self.ctx[i] = (p - ((p + 8) >> 4)) as u8;
        }
        bit
    }

    /// `bit` called, not inlined, for every bit but a literal's: one
    /// copy where there were six (ARM to ARM, no thunk), 411 bytes, for
    /// some 80 ms more at each start (power-on to the boot bytecode
    /// running: 269 ms on the emulated rabbit, under versus.rs's 300).
    #[cfg_attr(target_arch = "arm", instruction_set(arm::a32))]
    #[inline(never)]
    fn bit_called(&mut self, i: usize) -> bool {
        self.bit(i)
    }

    /// An Elias gamma code from the contexts at `i`: `None` past 32 bits.
    #[cfg_attr(target_arch = "arm", instruction_set(arm::a32))]
    #[inline(never)]
    fn number(&mut self, mut i: usize) -> Option<usize> {
        let (mut n, mut b) = (0usize, 0);
        while self.bit_called(i) {
            if b == 31 {
                return None;
            }
            n |= (self.bit_called(i + 1) as usize) << b;
            b += 1;
            i += 2;
        }
        Some(n | 1 << b)
    }
}

/// Unpack `packed` into `out`; returns how many bytes came out (it stops
/// at the stream's end, at a damage seen, or when `out` is full).
#[cfg_attr(target_arch = "arm", instruction_set(arm::a32))]
#[inline(never)]
pub fn unpack(packed: &[u8], out: &mut [u8]) -> usize {
    let mut c = Coder {
        data: packed,
        at: 0,
        state: 0,
        over: 0,
        ctx: [128; CONTEXTS],
    };
    let mut n = 0;
    // No offset yet: a match must bring its own.
    let mut offset = 0;
    let mut after_match = false;
    while n < out.len() && c.over <= 4 {
        if c.bit_called(0) {
            if after_match || c.bit_called(NEW_OFFSET) {
                match c.number(OFFSET) {
                    Some(o) => offset = o - 1,
                    None => break,
                }
                if offset == 0 {
                    // The end of the stream.
                    break;
                }
            }
            let Some(len) = c.number(LENGTH) else {
                break;
            };
            if offset == 0 || offset > n {
                break;
            }
            let end = (n + len).min(out.len());
            while n < end {
                out[n] = out[n - offset];
                n += 1;
            }
            after_match = true;
        } else {
            let mut i = 1;
            while i < 256 {
                i = i << 1 | c.bit(i) as usize;
            }
            out[n] = i as u8;
            n += 1;
            after_match = false;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn garbage_and_truncations_stay_in_bounds() {
        let mut out = [0u8; 64];
        for seed in 0..2000u32 {
            let data: std::vec::Vec<u8> = (0..(seed % 40) as usize)
                .map(|i| (seed.wrapping_mul(2654435761).rotate_left(i as u32 % 32) >> 7) as u8)
                .collect();
            let n = unpack(&data, &mut out);
            assert!(n <= out.len());
        }
        assert_eq!(unpack(&[], &mut out), 0);
        assert_eq!(unpack(&[0; 3], &mut [0u8; 0]), 0);
        let _ = vec![0u8; 1];
    }
}
