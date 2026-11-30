//! What a rabbit is given to trust when it is set up, where it keeps
//! it, and the checks it makes with it (`docs/lapin-natives.md`):
//!
//! - two TLS pins, the SHA-256 of the server's SubjectPublicKeyInfo, the
//!   current one and the next one during a rotation;
//! - a program key, P-256, which signs the programs (`bc.jsp`) and the
//!   firmware images the rabbit takes;
//! - a generation, which a signed rotation must raise.
//!
//! They live in the settings sector at [`AT`], [`LEN`] bytes of the 256
//! reserved there: "LKY1", the generation, the two pins, the key (x then
//! y), a CRC-32 of all that. An erased block (no "LKY1") is a rabbit
//! given nothing: it takes unsigned programs, as before. A block that
//! says "LKY1" and whose CRC does not check is broken, and a broken
//! block trusts nothing: no program, signed or not, is taken until the
//! setup page (reached with the button) writes it again.

use crate::sha256::sha256;
use lapin_p256::{Fe, Point, Verify};

/// Where the block is in the settings sector, and its length; 256 bytes
/// are reserved, up to garenne's key at 0xE00.
pub const AT: usize = 0xD00;
pub const LEN: usize = 4 + 4 + 64 + 64 + 4;
pub const RESERVED: usize = 0x100;
const MAGIC: &[u8; 4] = b"LKY1";

/// The trailer's mark of a signed program, and of a signed firmware
/// image: each is in the bytes signed, so that a signature of one is
/// never taken for the other.
pub const PROGRAM: &[u8; 4] = b"LPRG";
pub const FIRMWARE: &[u8; 4] = b"LFWR";
/// r, s, the mark.
pub const TRAILER: usize = 64 + 4;

/// What the rabbit holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub generation: u32,
    /// Zeros: none.
    pub pins: [[u8; 32]; 2],
    /// Zeros: none (programs are not checked).
    pub program: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// Never given anything, or told to forget.
    Nothing,
    Keys(Keys),
    /// Written, and damaged since: trusts nothing.
    Broken,
}

pub fn read(block: &[u8]) -> Stored {
    if block.len() < LEN || block[..4] != *MAGIC {
        return Stored::Nothing;
    }
    let crc = u32::from_le_bytes(block[LEN - 4..LEN].try_into().unwrap());
    if crc != crate::crc::crc32(&block[..LEN - 4], || {}) {
        return Stored::Broken;
    }
    let mut keys = Keys {
        generation: u32::from_le_bytes(block[4..8].try_into().unwrap()),
        pins: [[0; 32]; 2],
        program: [0; 64],
    };
    keys.pins[0].copy_from_slice(&block[8..40]);
    keys.pins[1].copy_from_slice(&block[40..72]);
    keys.program.copy_from_slice(&block[72..136]);
    Stored::Keys(keys)
}

pub fn write(keys: &Keys) -> [u8; LEN] {
    let mut b = [0u8; LEN];
    b[..4].copy_from_slice(MAGIC);
    b[4..8].copy_from_slice(&keys.generation.to_le_bytes());
    b[8..40].copy_from_slice(&keys.pins[0]);
    b[40..72].copy_from_slice(&keys.pins[1]);
    b[72..136].copy_from_slice(&keys.program);
    let crc = crate::crc::crc32(&b[..LEN - 4], || {});
    b[LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    b
}

/// Bytes from hex digits, either case; `None` unless it is exactly
/// `N` bytes of them.
fn unhex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(text[2 * i])? << 4 | digit(text[2 * i + 1])?;
    }
    Some(out)
}

/// A pin as the setup page takes it: 64 hex digits.
pub fn parse_pin(text: &[u8]) -> Option<[u8; 32]> {
    unhex(text)
}

/// A public key as the setup page takes it, in hex: compressed (33
/// bytes, 02 or 03 then x) or not (65 bytes, 04, x, y); x then y, once
/// checked to be a point of the curve.
pub fn parse_key(text: &[u8]) -> Option<[u8; 64]> {
    let mut xy = [0u8; 64];
    if let Some(k) = unhex::<65>(text) {
        if k[0] != 4 {
            return None;
        }
        xy.copy_from_slice(&k[1..]);
    } else {
        let k = unhex::<33>(text)?;
        if k[0] != 2 && k[0] != 3 {
            return None;
        }
        let x = lapin_p256::from_bytes(k[1..].try_into().unwrap());
        if !lapin_p256::less(&x, &lapin_p256::P) {
            return None;
        }
        let x = Fe::new(&x);
        let mut y = lapin_p256::curve_rhs(&x).sqrt()?;
        if y.is_odd() != (k[0] == 3) {
            y = y.neg();
        }
        xy[..32].copy_from_slice(&x.to_bytes());
        xy[32..].copy_from_slice(&y.to_bytes());
    }
    Point::from_bytes(&xy).map(|_| xy)
}

/// Whether `signature` (r then s) over `digest` is `key`'s, the
/// multiplications in steps with `between` called after each (the
/// firmware feeds its watchdog there).
pub fn verify(key: &[u8; 64], digest: &[u8; 32], signature: &[u8], between: &mut dyn FnMut()) -> bool {
    let (Some(point), Ok(r), Ok(s)) = (
        Point::from_bytes(key),
        <[u8; 32]>::try_from(&signature[..32]),
        <[u8; 32]>::try_from(&signature[32..64]),
    ) else {
        return false;
    };
    let mut v = Verify::IDLE;
    if !v.reset(&point, digest, &r, &s) {
        return false;
    }
    loop {
        if let Some(ok) = v.step(12) {
            return ok;
        }
        between();
    }
}

/// A signed program or image: `body`, r, s, then `mark` ([`PROGRAM`] or
/// [`FIRMWARE`]), signed by `key` over SHA-256(body || mark). The body's
/// length if the signature holds.
pub fn check(data: &[u8], key: &[u8; 64], mark: &[u8; 4], between: &mut dyn FnMut()) -> Option<usize> {
    let body = data.len().checked_sub(TRAILER)?;
    if data[data.len() - 4..] != *mark {
        return None;
    }
    let digest = sha256(&[&data[..body], mark]);
    verify(key, &digest, &data[body..body + 64], between).then_some(body)
}

/// The statement of a rotation, signed by the program key the rabbit
/// holds: "LKEY", the new generation (big-endian), the two pins, the
/// new program key.
pub const STATEMENT: usize = 4 + 4 + 64 + 64;

/// What a rotation leaves the rabbit holding, if `statement` and its
/// `signature` (r then s, over SHA-256 of the statement) hold under the
/// program key of `now`, raise its generation, and name a program key
/// that is a point of the curve.
pub fn rotate(now: &Keys, statement: &[u8], signature: &[u8], between: &mut dyn FnMut()) -> Option<Keys> {
    if statement.len() != STATEMENT || signature.len() != 64 || statement[..4] != *b"LKEY" {
        return None;
    }
    let generation = u32::from_be_bytes(statement[4..8].try_into().unwrap());
    if generation <= now.generation || now.program == [0; 64] {
        return None;
    }
    let mut next = Keys {
        generation,
        pins: [[0; 32]; 2],
        program: [0; 64],
    };
    next.pins[0].copy_from_slice(&statement[8..40]);
    next.pins[1].copy_from_slice(&statement[40..72]);
    next.program.copy_from_slice(&statement[72..136]);
    Point::from_bytes(&next.program)?;
    verify(&now.program, &sha256(&[statement]), signature, between).then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn a_block_reads_back_and_damage_is_broken() {
        let keys = Keys {
            generation: 3,
            pins: [[1; 32], [0; 32]],
            program: [2; 64],
        };
        let mut b = write(&keys);
        assert_eq!(read(&b), Stored::Keys(keys));
        assert_eq!(read(&[0xFF; LEN]), Stored::Nothing);
        b[100] ^= 1;
        assert_eq!(read(&b), Stored::Broken);
    }

    #[test]
    fn keys_in_both_forms() {
        // The generator, both ways.
        let g = Point::generator().to_bytes().unwrap();
        let full = std::format!("04{}", crate::tests_hex(&g));
        assert_eq!(parse_key(full.as_bytes()), Some(g));
        let odd = g[63] & 1 == 1;
        let short = std::format!("{}{}", if odd { "03" } else { "02" }, crate::tests_hex(&g[..32]));
        assert_eq!(parse_key(short.as_bytes()), Some(g));
        assert_eq!(parse_key(short.to_uppercase().as_bytes()), Some(g));
        // The other y.
        let other = std::format!("{}{}", if odd { "02" } else { "03" }, crate::tests_hex(&g[..32]));
        assert_ne!(parse_key(other.as_bytes()), Some(g));
        // Off the curve, a bad prefix, a wrong length, not hex.
        let mut off = g;
        off[63] ^= 1;
        assert_eq!(parse_key(std::format!("04{}", crate::tests_hex(&off)).as_bytes()), None);
        assert_eq!(parse_key(std::format!("05{}", crate::tests_hex(&g)).as_bytes()), None);
        assert_eq!(parse_key(&full.as_bytes()[..128]), None);
        assert_eq!(parse_pin(&[b'g'; 64]), None);
        assert_eq!(parse_pin(&[b'a'; 64]), Some([0xAA; 32]));
        // An x with no point.
        let x = (0u32..)
            .find(|x| lapin_p256::curve_rhs(&Fe::from_u32(*x)).sqrt().is_none())
            .unwrap();
        let mut none = [0u8; 33];
        none[0] = 2;
        none[29..].copy_from_slice(&x.to_be_bytes());
        assert_eq!(parse_key(crate::tests_hex(&none).as_bytes()), None);
        let _ = hex("00");
    }
}
