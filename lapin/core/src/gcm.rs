//! AES-128-GCM (NIST SP 800-38D) as TLS 1.3 uses it: 12-byte nonces,
//! 16-byte tags. On the AES of `aes.rs`, shared with CCMP.
//!
//! The multiplication in GF(2^128) is the specification's own algorithm
//! (SP 800-38D, algorithm 1), a bit at a time, every bit selected by a
//! mask: no table indexed by the key or the data, no branch on either.
//! Slow (about 128 shifts and masks a block) and small, which is what
//! the flash asks for.

use crate::aes::{Aes, Block};

pub struct Gcm {
    aes: Aes,
    /// The hash key H = E(K, 0), as four big-endian words.
    h: [u32; 4],
}

/// The bytes of a block as four big-endian words.
fn words(b: &Block) -> [u32; 4] {
    core::array::from_fn(|i| {
        u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    })
}

/// `x = x * h` in GF(2^128), the bits as SP 800-38D orders them (the
/// first bit of the block is the coefficient of x^0). Thumb code: ARM
/// would be faster at the shifts, and 80 bytes bigger.
#[inline(never)]
fn mul(x: &mut [u32; 4], h: &[u32; 4]) {
    let mut z = [0u32; 4];
    let mut v = *h;
    let mut i = 0;
    while i < 128 {
        // All ones if bit i of x is set.
        let m = 0u32.wrapping_sub(x[i / 32] >> (31 - i % 32) & 1);
        z[0] ^= v[0] & m;
        z[1] ^= v[1] & m;
        z[2] ^= v[2] & m;
        z[3] ^= v[3] & m;
        // v = v * x: a shift towards the high coefficients, R folded in
        // when the last one falls off.
        let r = 0u32.wrapping_sub(v[3] & 1) & 0xE100_0000;
        v[3] = v[3] >> 1 | v[2] << 31;
        v[2] = v[2] >> 1 | v[1] << 31;
        v[1] = v[1] >> 1 | v[0] << 31;
        v[0] = v[0] >> 1 ^ r;
        i += 1;
    }
    *x = z;
}

impl Gcm {
    pub fn new(key: &[u8; 16]) -> Gcm {
        let aes = Aes::new(key);
        let mut h = [0u8; 16];
        aes.encrypt(&mut h);
        Gcm { aes, h: words(&h) }
    }

    /// GHASH: `part` absorbed into `y`, padded to whole blocks (only a
    /// last part may end inside one).
    pub fn ghash(&self, y: &mut [u32; 4], part: &[u8]) {
        for chunk in part.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            for (w, c) in y.iter_mut().zip(words(&b)) {
                *w ^= c;
            }
            mul(y, &self.h);
        }
    }

    /// The tag, from `y` once the associated data and the text are in:
    /// their lengths in bits absorbed, masked with E(K, J0).
    pub fn tag_of(&self, nonce: &[u8; 12], y: &[u32; 4], aad: usize, text: usize) -> [u8; 16] {
        let mut y = *y;
        let mut lengths = [0u8; 16];
        lengths[4..8].copy_from_slice(&((aad as u32) << 3).to_be_bytes());
        lengths[12..].copy_from_slice(&((text as u32) << 3).to_be_bytes());
        self.ghash(&mut y, &lengths);
        let mut tag = self.counter(nonce, 1);
        for (i, t) in tag.iter_mut().enumerate() {
            *t ^= (y[i / 4] >> (24 - 8 * (i % 4))) as u8;
        }
        tag
    }

    /// GHASH over the associated data and the cipher text, then the tag.
    fn tag(&self, nonce: &[u8; 12], aad: &[u8], text: &[u8]) -> [u8; 16] {
        let mut y = [0u32; 4];
        self.ghash(&mut y, aad);
        self.ghash(&mut y, text);
        self.tag_of(nonce, &y, aad.len(), text.len())
    }

    /// E(K, nonce || i).
    fn counter(&self, nonce: &[u8; 12], i: u32) -> Block {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(nonce);
        b[12..].copy_from_slice(&i.to_be_bytes());
        self.aes.encrypt(&mut b);
        b
    }

    /// The key stream over `data`, which starts at block `first` of the
    /// text (counter `first` + 2).
    pub fn ctr(&self, nonce: &[u8; 12], data: &mut [u8], first: u32) {
        for (i, chunk) in data.chunks_mut(16).enumerate() {
            let s = self.counter(nonce, first + i as u32 + 2);
            for (d, k) in chunk.iter_mut().zip(s) {
                *d ^= k;
            }
        }
    }

    /// Encrypt `data` in place; the tag.
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        self.ctr(nonce, data, 0);
        self.tag(nonce, aad, data)
    }

    /// Check the tag over the cipher text first, every byte of it
    /// looked at, and decrypt `data` in place only if it holds: nothing
    /// of a forged record is ever deciphered.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
        let good = self.tag(nonce, aad, data);
        if !crate::same(&good, tag) {
            return false;
        }
        self.ctr(nonce, data, 0);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// The GCM specification's test cases 2 to 4 (McGrew and Viega,
    /// "The Galois/Counter Mode of Operation", appendix B), AES-128.
    #[test]
    fn the_specifications_cases() {
        let zero = Gcm::new(&[0; 16]);
        let mut data = [0u8; 16];
        let tag = zero.seal(&[0; 12], &[], &mut data);
        assert_eq!(data.to_vec(), hex("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(tag.to_vec(), hex("ab6e47d42cec13bdf53a67b21257bddf"));

        let key: [u8; 16] = hex("feffe9928665731c6d6a8f9467308308").try_into().unwrap();
        let nonce: [u8; 12] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let plain = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let gcm = Gcm::new(&key);
        let mut data = plain.clone();
        let tag = gcm.seal(&nonce, &aad, &mut data);
        assert_eq!(
            data,
            hex(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
            )
        );
        assert_eq!(tag.to_vec(), hex("5bc94fbc3221a5db94fae95ae7121a47"));
        assert!(gcm.open(&nonce, &aad, &mut data, &tag));
        assert_eq!(data, plain);
    }

    #[test]
    fn a_forged_record_is_refused_and_left_enciphered() {
        let gcm = Gcm::new(&[7; 16]);
        let mut data = *b"attack at dawn!!!";
        let tag = gcm.seal(&[1; 12], b"hdr", &mut data);
        let sealed = data;
        for flip in 0..data.len() {
            let mut d = sealed;
            d[flip] ^= 1;
            assert!(!gcm.open(&[1; 12], b"hdr", &mut d, &tag));
            assert_eq!(d[..flip], sealed[..flip], "deciphered though refused");
        }
        let mut bad = tag;
        bad[15] ^= 0x80;
        let mut d = sealed;
        assert!(!gcm.open(&[1; 12], b"hdr", &mut d, &bad));
        assert!(!gcm.open(&[1; 12], b"hds", &mut d, &tag));
        assert!(!gcm.open(&[1; 12], b"hdr", &mut d, &tag[..15]));
        assert!(gcm.open(&[1; 12], b"hdr", &mut d, &tag));
        assert_eq!(&d, b"attack at dawn!!!");
    }
}
