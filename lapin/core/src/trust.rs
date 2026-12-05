//! What a rabbit is given to trust when it is set up, where it keeps
//! it, and the checks it makes with it (`docs/lapin-natives.md`):
//!
//! - two TLS pins, the SHA-256 of the server's SubjectPublicKeyInfo, the
//!   current one and the next one during a rotation;
//! - a program key, P-256, which signs the programs (`bc.jsp`) and the
//!   firmware images the rabbit takes;
//! - a generation, which a signed rotation must raise;
//! - the highest sequence number of the signed programs and images
//!   taken: one below it is an old body replayed, and refused.
//!
//! They live in the settings sector at [`AT`], [`LEN`] bytes of the 256
//! reserved there: "LKY1", the generation, the two pins, the key (x then
//! y), the sequence number, the first four bytes of the SHA-256 of all
//! that (a check of the flash, not of an attacker: whoever can write
//! here can compute it). An erased block (no "LKY1") is a rabbit given
//! nothing: it takes unsigned programs, as before. A block that
//! says "LKY1" and whose check does not hold is broken, and a broken
//! block trusts nothing: no program, signed or not, is taken until the
//! setup page (reached with the button) writes it again.

use crate::sha256::sha256;
use lapin_p256::{Point, Verify};

/// Where the block is in the settings sector, and its length; 256 bytes
/// are reserved, up to garenne's key at 0xE00.
pub const AT: usize = 0xD00;
pub const LEN: usize = 4 + 4 + 64 + 64 + 4 + 4;
pub const RESERVED: usize = 0x100;
const MAGIC: &[u8; 4] = b"LKY1";

/// The trailer's mark of a signed program, and of a signed firmware
/// image: each is in the bytes signed, so that a signature of one is
/// never taken for the other.
pub const PROGRAM: &[u8; 4] = b"LPRG";
pub const FIRMWARE: &[u8; 4] = b"LFWR";
/// The sequence number (big-endian), r, s, the mark.
pub const TRAILER: usize = 4 + 64 + 4;

/// What the rabbit holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub generation: u32,
    /// Zeros: none.
    pub pins: [[u8; 32]; 2],
    /// Zeros: none (programs are not checked).
    pub program: [u8; 64],
    /// The highest sequence number of a signed program or image taken
    /// under `program`.
    pub seq: u32,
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
    if block[LEN - 4..LEN] != sha256(&[&block[..LEN - 4]])[..4] {
        return Stored::Broken;
    }
    let mut keys = Keys {
        generation: u32::from_le_bytes(block[4..8].try_into().unwrap()),
        pins: [[0; 32]; 2],
        program: [0; 64],
        seq: u32::from_le_bytes(block[136..140].try_into().unwrap()),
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
    b[136..140].copy_from_slice(&keys.seq.to_le_bytes());
    let check = sha256(&[&b[..LEN - 4]]);
    b[LEN - 4..].copy_from_slice(&check[..4]);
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

/// A public key as the setup page takes it: 130 hex digits, SEC 1's
/// uncompressed form (04, x, y); x then y, once checked to be a point
/// of the curve.
pub fn parse_key(text: &[u8]) -> Option<[u8; 64]> {
    let k = unhex::<65>(text)?;
    let xy: [u8; 64] = k[1..].try_into().unwrap();
    (k[0] == 4 && Point::from_bytes(&xy).is_some()).then_some(xy)
}

/// Whether `signature` (r then s) over `digest` is `key`'s, the
/// multiplications in steps with `between` called after each (the
/// firmware feeds its watchdog there).
pub fn verify(
    key: &[u8; 64],
    digest: &[u8; 32],
    signature: &[u8],
    between: &mut dyn FnMut(),
) -> bool {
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

/// A signed program or image: `body`, its sequence number (4 bytes,
/// big-endian), r, s, then `mark` ([`PROGRAM`] or [`FIRMWARE`]), signed
/// by `key` over SHA-256(body || seq || mark). The body's length and
/// the sequence number if the signature holds; whether that number is
/// high enough is the caller's to say.
pub fn check(
    data: &[u8],
    key: &[u8; 64],
    mark: &[u8; 4],
    between: &mut dyn FnMut(),
) -> Option<(usize, u32)> {
    let body = data.len().checked_sub(TRAILER)?;
    if data[data.len() - 4..] != *mark {
        return None;
    }
    let seq = u32::from_be_bytes(data[body..body + 4].try_into().unwrap());
    let digest = sha256(&[&data[..body + 4], mark]);
    verify(key, &digest, &data[body + 4..body + 68], between).then_some((body, seq))
}

/// The statement of a rotation, signed by the program key the rabbit
/// holds: "LKEY", the new generation (big-endian), the two pins, the
/// new program key.
pub const STATEMENT: usize = 4 + 4 + 64 + 64;

/// What a rotation leaves the rabbit holding, if `statement` and its
/// `signature` (r then s, over SHA-256 of the statement) hold under the
/// program key of `now`, raise its generation, and name a program key
/// that is a point of the curve. The sequence number stays with the
/// key: kept if the statement names the same one, 0 for a new key,
/// whose server counts afresh (the old key's bodies no longer verify).
pub fn rotate(
    now: &Keys,
    statement: &[u8],
    signature: &[u8],
    between: &mut dyn FnMut(),
) -> Option<Keys> {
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
        seq: 0,
    };
    next.pins[0].copy_from_slice(&statement[8..40]);
    next.pins[1].copy_from_slice(&statement[40..72]);
    next.program.copy_from_slice(&statement[72..136]);
    if next.program == now.program {
        next.seq = now.seq;
    }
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
            seq: 0x0102_0304,
        };
        let mut b = write(&keys);
        assert_eq!(b[136..140], [4, 3, 2, 1]);
        assert_eq!(read(&b), Stored::Keys(keys));
        assert_eq!(read(&[0xFF; LEN]), Stored::Nothing);
        b[100] ^= 1;
        assert_eq!(read(&b), Stored::Broken);
    }

    #[test]
    fn keys_and_pins_as_typed() {
        let g = Point::generator().to_bytes().unwrap();
        let full = std::format!("04{}", crate::tests_hex(&g));
        assert_eq!(parse_key(full.as_bytes()), Some(g));
        assert_eq!(parse_key(full.to_uppercase().as_bytes()), Some(g));
        // Off the curve, a bad prefix, compressed, a wrong length, not hex.
        let mut off = g;
        off[63] ^= 1;
        assert_eq!(
            parse_key(std::format!("04{}", crate::tests_hex(&off)).as_bytes()),
            None
        );
        assert_eq!(
            parse_key(std::format!("05{}", crate::tests_hex(&g)).as_bytes()),
            None
        );
        assert_eq!(
            parse_key(std::format!("02{}", crate::tests_hex(&g[..32])).as_bytes()),
            None
        );
        assert_eq!(parse_key(&full.as_bytes()[..128]), None);
        assert_eq!(parse_pin(&[b'g'; 64]), None);
        assert_eq!(parse_pin(&[b'a'; 64]), Some([0xAA; 32]));
        assert_eq!(parse_pin(&[b'a'; 63]), None);
        let _ = hex("00");
    }
}
