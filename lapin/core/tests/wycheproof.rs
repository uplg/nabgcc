//! Wycheproof's vectors (`tests/wycheproof/*.txt`, cut down from
//! C2SP/wycheproof by `import.py`) against the primitives TLS and the
//! signed programs use: AES-128-GCM and CCM, ECDH and ECDSA on P-256 (DER as
//! TLS carries it, r and s as the programs do), HKDF and HMAC with
//! SHA-256. A "valid" vector must pass, an "invalid" one must fail; an
//! "acceptable" one may do either (and the count of each is printed).

use lapin_core::gcm::Gcm;
use lapin_core::p256::{self, Mul, Point};
use lapin_core::sha256::{hkdf_expand, hmac, sha256};
use lapin_core::{tls, trust};

fn hex(s: &str) -> Vec<u8> {
    // "-" is an empty field.
    let digit = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[a, b]| digit(*a) << 4 | digit(*b))
        .collect()
}

/// Each vector of a file: its expected result and its fields.
fn vectors(name: &str) -> Vec<(String, Vec<String>)> {
    let path = format!("{}/tests/wycheproof/{name}.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let mut f = l.split(' ').map(str::to_string);
            (f.next().unwrap(), f.collect())
        })
        .collect()
}

/// Check `ok` against what the vector expects; count the acceptable.
fn judge(file: &str, result: &str, id: &str, ok: bool, acceptable: &mut usize) {
    match result {
        "valid" => assert!(ok, "{file} {id}: valid, refused"),
        "invalid" => assert!(!ok, "{file} {id}: invalid, taken"),
        _ => *acceptable += 1,
    }
}

/// An AEAD's vectors: `open` must take the valid ones (and give the
/// message back) and refuse the invalid ones (leaving nothing of the
/// text), `seal` must give the valid ones' cipher text and tag.
/// Open: key, nonce, associated data, text (deciphered in place), tag.
type Open<'a> = &'a dyn Fn(&[u8], &[u8], &[u8], &mut Vec<u8>, &[u8]) -> bool;
/// Seal: key, nonce, associated data, text (enciphered), the tag's
/// length; the tag.
type Seal<'a> = &'a dyn Fn(&[u8], &[u8], &[u8], &mut Vec<u8>, usize) -> Vec<u8>;

fn aead(file: &str, open: Open<'_>, seal: Seal<'_>) {
    let mut acceptable = 0;
    let all = vectors(file);
    for (result, f) in &all {
        let (key, iv, aad, msg, ct, tag) = (
            hex(&f[1]),
            hex(&f[2]),
            hex(&f[3]),
            hex(&f[4]),
            hex(&f[5]),
            hex(&f[6]),
        );
        let mut data = ct.clone();
        let ok = open(&key, &iv, &aad, &mut data, &tag) && data == msg;
        judge(file, result, &f[0], ok, &mut acceptable);
        if result == "valid" {
            let mut sealed = msg.clone();
            let t = seal(&key, &iv, &aad, &mut sealed, tag.len());
            assert_eq!((sealed, t), (ct.clone(), tag.clone()), "{file} {}", f[0]);
        } else if !ok && file == "aes_gcm" {
            // A refused record is never deciphered (GCM; CCM deciphers
            // first, and TLS wipes what it got, `tls.rs`).
            assert_eq!(data, ct, "{file} {}", f[0]);
        }
    }
    assert!(all.len() > 20);
    eprintln!("{file}: {} vectors, {acceptable} acceptable", all.len());
}

#[test]
fn aes_gcm() {
    aead(
        "aes_gcm",
        &|key, iv, aad, data, tag| {
            Gcm::new(key.try_into().unwrap()).open(iv.try_into().unwrap(), aad, data, tag)
        },
        &|key, iv, aad, data, _| {
            Gcm::new(key.try_into().unwrap())
                .seal(iv.try_into().unwrap(), aad, data)
                .to_vec()
        },
    );
}

#[test]
fn aes_ccm() {
    let ccm = |key: &[u8], iv: &[u8], aad: &[u8], data: &mut Vec<u8>, decrypt, n| {
        let mut t = vec![0u8; n];
        let aes = lapin_core::aes::Aes::new(key.try_into().unwrap());
        lapin_core::aes::ccm_tag(&aes, iv, aad, data, decrypt, &mut t);
        t
    };
    aead(
        "aes_ccm",
        &|key, iv, aad, data, tag| {
            let good = ccm(key, iv, aad, data, true, tag.len());
            lapin_core::same(&good, tag)
        },
        &|key, iv, aad, data, n| ccm(key, iv, aad, data, false, n),
    );
}

#[test]
fn ecdh_p256() {
    let mut acceptable = 0;
    let all = vectors("ecdh_p256");
    for (result, f) in &all {
        let (public, private, shared) = (hex(&f[1]), hex(&f[2]), hex(&f[3]));
        // The peer's point as TLS's key share carries it: uncompressed.
        let point = (public.len() == 65 && public[0] == 4)
            .then(|| Point::from_bytes(public[1..].try_into().unwrap()))
            .flatten();
        let mut d = [0u8; 32];
        let p = &private[private.len().saturating_sub(32)..];
        d[32 - p.len()..].copy_from_slice(p);
        let got = point.and_then(|q| {
            let product = Mul::new(&q, &p256::from_bytes(&d)).step(Mul::UNITS)?;
            p256::shared_x(&product)
        });
        judge(
            "ecdh",
            result,
            &f[0],
            got.map(|x| x.to_vec()) == Some(shared.clone()),
            &mut acceptable,
        );
    }
    eprintln!(
        "ecdh_p256: {} vectors, {acceptable} acceptable (compressed points refused)",
        all.len()
    );
}

fn ecdsa(file: &str, parse: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    let mut acceptable = 0;
    let all = vectors(file);
    for (result, f) in &all {
        let (key, msg, sig) = (hex(&f[1]), hex(&f[2]), hex(&f[3]));
        let key: [u8; 64] = key[1..].try_into().unwrap();
        let ok =
            parse(&sig).is_some_and(|rs| trust::verify(&key, &sha256(&[&msg]), &rs, &mut || {}));
        judge(file, result, &f[0], ok, &mut acceptable);
    }
    eprintln!("{file}: {} vectors, {acceptable} acceptable", all.len());
}

#[test]
fn ecdsa_p256_der_as_tls_carries_it() {
    ecdsa("ecdsa_p256_der", &|sig| {
        let (r, s) = tls::signature(sig).ok()?;
        Some([r, s].concat())
    });
}

#[test]
fn ecdsa_p256_r_and_s_as_programs_carry_it() {
    ecdsa("ecdsa_p256_p1363", &|sig| {
        (sig.len() == 64).then(|| sig.to_vec())
    });
}

#[test]
fn hkdf_sha256() {
    let all = vectors("hkdf_sha256");
    let mut skipped = 0;
    for (result, f) in &all {
        let (ikm, salt, info, size, okm) = (
            hex(&f[1]),
            hex(&f[2]),
            hex(&f[3]),
            f[4].parse::<usize>().unwrap(),
            hex(&f[5]),
        );
        // TLS asks for at most 32 bytes at a time; more than 255 blocks
        // is outside HKDF, and the vectors that ask it are invalid.
        if size > 255 * 32 {
            assert_eq!(result, "invalid");
            skipped += 1;
            continue;
        }
        let prk = hmac(if salt.is_empty() { &[0; 32] } else { &salt }, &[&ikm]);
        let mut out = vec![0u8; size];
        hkdf_expand(&prk, &info, &mut out);
        assert_eq!(out, okm, "hkdf {}", f[0]);
    }
    eprintln!(
        "hkdf_sha256: {} vectors, {skipped} over 255 blocks left out",
        all.len()
    );
}

#[test]
fn hmac_sha256() {
    let all = vectors("hmac_sha256");
    for (result, f) in &all {
        let (key, msg, tag) = (hex(&f[1]), hex(&f[2]), hex(&f[3]));
        let mac = hmac(&key, &[&msg]);
        let ok = lapin_core::same(&mac[..tag.len()], &tag);
        assert_eq!(ok, result == "valid", "hmac {}", f[0]);
    }
}
