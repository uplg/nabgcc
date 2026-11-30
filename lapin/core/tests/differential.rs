//! lapin's primitives against RustCrypto's, on the same inputs: random
//! ones from a fixed seed, and the edges. AES-GCM seal and open, AES-CCM
//! (8- and 16-byte tags), ECDH and ECDSA verification on P-256 (valid,
//! altered, malleated, out of range), SHA-256, HMAC and HKDF as TLS
//! uses them. `LAPIN_DIFF_ROUNDS` runs longer than the CI's default.

use lapin_core::p256::{Mul, Point};
use lapin_core::{gcm, sha256, tls, trust};

/// xorshift64*: reproducible inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).try_into().unwrap()
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// Up to `max - 1` bytes.
    fn some(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }
}

fn rounds() -> usize {
    std::env::var("LAPIN_DIFF_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
}

#[test]
fn aes_gcm_against_rustcrypto() {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    let mut r = Rng(0x0001_A91D);
    for _ in 0..rounds() {
        let key: [u8; 16] = r.array();
        let nonce: [u8; 12] = r.array();
        let aad = r.some(40);
        let msg = r.some(300);
        let theirs = aes_gcm::Aes128Gcm::new(&key.into());
        let mut want = msg.clone();
        let want_tag = theirs
            .encrypt_inout_detached(&nonce.into(), &aad, want.as_mut_slice().into())
            .unwrap();
        let ours = gcm::Gcm::new(&key);
        let mut got = msg.clone();
        let tag = ours.seal(&nonce, &aad, &mut got);
        assert_eq!(
            (got.clone(), tag.to_vec()),
            (want.clone(), want_tag.to_vec())
        );
        // Opened back, and an altered one refused by both.
        let mut back = got.clone();
        assert!(ours.open(&nonce, &aad, &mut back, &tag));
        assert_eq!(back, msg);
        if !got.is_empty() {
            let i = r.below(got.len());
            got[i] ^= 1 << r.below(8);
            let mut theirs_copy = got.clone();
            assert!(!ours.open(&nonce, &aad, &mut got, &tag));
            assert!(
                theirs
                    .decrypt_inout_detached(
                        &nonce.into(),
                        &aad,
                        theirs_copy.as_mut_slice().into(),
                        &want_tag
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn aes_ccm_against_rustcrypto() {
    use ccm::aead::{AeadInOut, KeyInit};
    type Ccm8 = ccm::Ccm<::aes::Aes128, ccm::consts::U8, ccm::consts::U12>;
    type Ccm16 = ccm::Ccm<::aes::Aes128, ccm::consts::U16, ccm::consts::U12>;
    let mut r = Rng(0xCC44);
    for _ in 0..rounds() {
        let key: [u8; 16] = r.array();
        let nonce: [u8; 12] = r.array();
        let aad = {
            let mut v = r.some(40);
            v.push(1);
            v
        };
        let msg = r.some(300);
        let a = lapin_core::aes::Aes::new(&key);
        for t in [8usize, 16] {
            let mut want = msg.clone();
            let want_tag = if t == 8 {
                Ccm8::new(&key.into())
                    .encrypt_inout_detached(&nonce.into(), &aad, want.as_mut_slice().into())
                    .unwrap()
                    .to_vec()
            } else {
                Ccm16::new(&key.into())
                    .encrypt_inout_detached(&nonce.into(), &aad, want.as_mut_slice().into())
                    .unwrap()
                    .to_vec()
            };
            let mut got = msg.clone();
            let mut tag = vec![0u8; t];
            lapin_core::aes::ccm_tag(&a, &nonce, &aad, &mut got, false, &mut tag);
            assert_eq!((got, tag), (want, want_tag), "tag of {t}");
        }
    }
}

#[test]
fn ecdh_against_rustcrypto() {
    let mut r = Rng(0xECD4);
    for _ in 0..rounds() / 10 {
        let (a, b) = (
            p256::SecretKey::from_slice(&r.array::<32>()),
            p256::SecretKey::from_slice(&r.array::<32>()),
        );
        let (Ok(a), Ok(b)) = (a, b) else { continue };
        let theirs = p256::ecdh::diffie_hellman(a.to_nonzero_scalar(), b.public_key().as_affine());
        let point = b.public_key().to_sec1_bytes();
        let q = Point::from_bytes(point[1..].try_into().unwrap()).unwrap();
        let d = lapin_core::p256::from_bytes(&a.to_bytes().into());
        let ours = lapin_core::p256::shared_x(&Mul::new(&q, &d).step(Mul::UNITS).unwrap()).unwrap();
        assert_eq!(ours[..], theirs.raw_secret_bytes()[..]);
    }
}

#[test]
fn ecdsa_against_rustcrypto() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let mut r = Rng(0x0ECD_5A00);
    let n = lapin_core::p256::to_bytes(&lapin_core::p256::N);
    for i in 0..rounds() / 10 {
        let Ok(sk) = p256::ecdsa::SigningKey::from_slice(&r.array::<32>()) else {
            continue;
        };
        let key: [u8; 64] = sk.verifying_key().to_sec1_point(false).as_bytes()[1..]
            .try_into()
            .unwrap();
        let digest: [u8; 32] = if i == 0 { n } else { r.array() };
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
        let rs: [u8; 64] = sig.to_bytes().into();
        assert!(
            trust::verify(&key, &digest, &rs, &mut || {}),
            "a valid signature, round {i}"
        );
        // Its DER, as TLS carries it, parses to the same r and s.
        let der = sig.to_der();
        let (rr, ss) = tls::signature(der.as_bytes()).unwrap();
        assert_eq!([rr, ss].concat(), rs);
        // Malleated (n - s): valid for ECDSA too.
        let s = lapin_core::p256::from_bytes(rs[32..].try_into().unwrap());
        let neg = lapin_core::p256::to_bytes(&lapin_core::p256::sub_mod(
            &[0; 8],
            &s,
            &lapin_core::p256::N,
        ));
        let mut m = rs;
        m[32..].copy_from_slice(&neg);
        assert!(trust::verify(&key, &digest, &m, &mut || {}));
        // Altered: refused.
        let mut bad = rs;
        bad[r.below(64)] ^= 1 << r.below(8);
        assert!(!trust::verify(&key, &digest, &bad, &mut || {}));
        let mut d2 = digest;
        d2[r.below(32)] ^= 1;
        assert!(!trust::verify(&key, &d2, &rs, &mut || {}));
        // Out of range: zero, n.
        let mut z = rs;
        z[..32].fill(0);
        assert!(!trust::verify(&key, &digest, &z, &mut || {}));
        let mut big = rs;
        big[32..].copy_from_slice(&n);
        assert!(!trust::verify(&key, &digest, &big, &mut || {}));
    }
}

#[test]
fn hashes_and_hkdf_against_rustcrypto() {
    use sha2::Digest;
    let mut r = Rng(0x5A5A);
    for _ in 0..rounds() {
        let msg = r.some(500);
        let key = r.some(100);
        assert_eq!(sha256::sha256(&[&msg])[..], sha2::Sha256::digest(&msg)[..]);
        let salt = r.bytes(32);
        let (prk, h) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&salt), &key);
        assert_eq!(sha256::hmac(&salt, &[&key])[..], prk[..]);
        let info = r.some(80);
        let len = 1 + r.below(100);
        let mut want = vec![0u8; len];
        h.expand(&info, &mut want).unwrap();
        let mut got = vec![0u8; len];
        sha256::hkdf_expand(&prk[..], &info, &mut got);
        assert_eq!(got, want);
        // HKDF-Expand-Label, as RFC 8446 7.1 spells it.
        let secret: [u8; 32] = r.array();
        let mut label_out = [0u8; 32];
        tls::expand_label(
            &secret,
            b"c hs traffic",
            &info[..info.len().min(32)],
            &mut label_out,
        );
        let ctx = &info[..info.len().min(32)];
        let mut hkdf_info = vec![0, 32, 6 + 12];
        hkdf_info.extend_from_slice(b"tls13 c hs traffic");
        hkdf_info.push(ctx.len() as u8);
        hkdf_info.extend_from_slice(ctx);
        let mut want = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::from_prk(&secret)
            .unwrap()
            .expand(&hkdf_info, &mut want)
            .unwrap();
        assert_eq!(label_out, want);
    }
}
