#!/usr/bin/env python3
"""Wycheproof's vectors (github.com/C2SP/wycheproof, testvectors_v1),
cut down to what lapin's primitives take, one test a line, hex fields,
"-" for an empty one, the expected result first (valid, invalid,
acceptable). Run with the directory of the downloaded JSON files:

    python3 import.py /path/to/testvectors_v1 <commit>
"""
import json, os, sys

src, commit = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))

def h(s):
    return s if s else "-"

def write(name, header, rows):
    with open(os.path.join(here, name + ".txt"), "w") as f:
        f.write(f"# {header}\n# from C2SP/wycheproof {commit}, testvectors_v1\n")
        for r in rows:
            f.write(" ".join(str(x) for x in r) + "\n")
    print(name, len(rows))

def load(name):
    return json.load(open(os.path.join(src, name + ".json")))

# AES-GCM with a 128-bit key, a 96-bit nonce and a 128-bit tag: TLS's.
rows = []
for g in load("aes_gcm_test")["testGroups"]:
    if (g["keySize"], g["ivSize"], g["tagSize"]) != (128, 96, 128):
        continue
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], t["key"], t["iv"], h(t["aad"]), h(t["msg"]), h(t["ct"]), t["tag"]))
write("aes_gcm", "result tcId key iv aad msg ct tag", rows)

# AES-CCM with a 128-bit key, a 96-bit nonce and a 64- or 128-bit tag:
# TLS 1.3's CCM_8 and CCM. (CCMP's 104-bit nonce is not in Wycheproof.)
rows = []
for g in load("aes_ccm_test")["testGroups"]:
    if g["keySize"] != 128 or g["ivSize"] != 96 or g["tagSize"] not in (64, 128):
        continue
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], t["key"], t["iv"], h(t["aad"]), h(t["msg"]), h(t["ct"]), t["tag"]))
write("aes_ccm", "result tcId key iv aad msg ct tag", rows)

# ECDH on P-256, the peer's point as encoded in TLS's key share.
rows = []
for g in load("ecdh_secp256r1_ecpoint_test")["testGroups"]:
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], h(t["public"]), t["private"], h(t["shared"])))
write("ecdh_p256", "result tcId public private shared", rows)

# ECDSA P-256 SHA-256, DER signatures (TLS's CertificateVerify).
rows = []
for g in load("ecdsa_secp256r1_sha256_test")["testGroups"]:
    key = g["publicKey"]["uncompressed"]
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], key, h(t["msg"]), h(t["sig"])))
write("ecdsa_p256_der", "result tcId key msg sig", rows)

# The same, r and s side by side (the rabbit's signed programs).
rows = []
for g in load("ecdsa_secp256r1_sha256_p1363_test")["testGroups"]:
    key = g["publicKey"]["uncompressed"]
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], key, h(t["msg"]), h(t["sig"])))
write("ecdsa_p256_p1363", "result tcId key msg sig", rows)

rows = []
for g in load("hkdf_sha256_test")["testGroups"]:
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], h(t["ikm"]), h(t["salt"]), h(t["info"]), t["size"], h(t["okm"])))
write("hkdf_sha256", "result tcId ikm salt info size okm", rows)

rows = []
for g in load("hmac_sha256_test")["testGroups"]:
    for t in g["tests"]:
        rows.append((t["result"], t["tcId"], h(t["key"]), h(t["msg"]), t["tag"]))
write("hmac_sha256", "result tcId key msg tag", rows)
