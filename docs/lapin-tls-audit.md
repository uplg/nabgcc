# lapin's TLS, signed programs and keys: for the auditor

This covers what lapin 0.2 adds for security:

- a TLS 1.3 client, which the bytecode drives (`lapin/core/src/tls.rs`);
- the keys a rabbit is given at setup, and the checks of signed
  programs and firmware images made with them
  (`lapin/core/src/trust.rs`, `lapin/fw/src/natives.rs`);
- the primitives under them: AES-GCM and AES-CCM, ECDSA verification
  and ECDH on P-256, SHA-256, HMAC, HKDF.

`docs/lapin-natives.md` is the interface; this document says what is
built, what is checked and how, and where to look.

**Status, plainly.** Nothing written for lapin 0.2 has been audited by
a third party.

- The earlier code has had three reviews, recorded in
  `docs/lapin-inside.md` ("The review"). They were done by AI agents of
  this project, on the station, the crypto it used then, the machine and
  the firmware. They are not an independent audit, and they did not see
  this week's code.
- What stands in for an audit today is listed under "What stands in
  for an audit".
- What an external audit should read first is the last section.
- On real rabbits, since 2026-12-05: two Nabaztag:tag run lapin 0.2 on
  a home network (a Freebox, WPA3), calling the community clapier
  (`clapier.synthe.se`, rustls across). The one given its server's pin
  at setup holds its line inside TLS 1.3 for hours on end, orders,
  events, sounds and voices passing over it; the other, set up by hand
  without a pin, called in plain, as "A rabbit given no keys" says,
  until its setup page was given the pin a few hours later: it holds
  its line inside TLS since. That shows
  the handshake, the pin and the records work against a real server on
  real hardware. It measures nothing: every number here is still the
  emulator's (`tools/emu`, cycle-counted ARM7TDMI at 32 MHz; see its
  README on what its numbers are worth), and the random generator's
  inputs remain unmeasured on a rabbit.

## Threat model

### What the rabbit has to protect

- **The program it runs**, garenne (`bc.jsp`), fetched at every start.
  Whoever controls it controls the rabbit: its microphone, its
  speaker, its network access, its keys.
- **The firmware**, which garenne can rewrite.
- **The line to its server**: orders, statuses, events, sounds, the
  rabbit's own key (`clapier/docs/line.md`).

### Who

| Attacker | Before lapin 0.2 | After, on a rabbit given its keys |
|---|---|---|
| Off the path (the internet) | as `clapier/docs/terrier.md` says | the same |
| Passive on the path (the Wi-Fi, the ISP) | reads everything: orders, sounds, the key when handed over | reads TLS records: their sizes and timing, the server's name (SNI) and its certificate (TLS 1.3 encrypts the certificate: only the name and the server's address are seen) |
| Active on the path | replaces `bc.jsp` at the next start: runs its own code, keeps the rabbit | cannot get a program or firmware image run without the program key's signature; cannot impersonate the server on a TLS line without the pinned key; can drop, delay or cut connections (the rabbit's TCP is plain); cannot have an older signed program or image taken once a newer one was (its sequence number, see "Signed programs"); can serve again the body last taken |
| Someone holding the server's TLS key (stolen) | (no TLS) | can impersonate the server on the line until the owner sets the keys again, and can name a "next" pin it holds, through a `keysRotate` statement only if it also holds the program key; cannot run code |
| Someone holding the program key | (no signatures) | can run any program on the rabbits that trust it: it is the root key after the button |
| Someone in Wi-Fi range while the rabbit is in setup mode (button held at power-on) | sets the server, the Wi-Fi | sets or forgets the keys too: **the button is the root of trust**, as for everything the setup page sets |
| Someone with the rabbit in hand | everything (button, JTAG, the rescue core's open network) | the same: the rescue core takes any image at a press of the button, by design, as the way back |

### A rabbit given no keys

A rabbit given no keys behaves as before (signatures appended to
programs are ignored by older firmwares and by a keyless lapin). An
active attacker on its path can still replace its program at the next
start. Making that impossible requires giving it a key; the setup page
is where.

### Skipping the check

An attacker cannot make the check skippable on a rabbit that has keys:

- the keys live in a settings range no bytecode can write (a `save`
  over it leaves it as it is, `tools/emu/tests/keys.rs`);
- `keysSet` answers only to the boot bytecode in setup mode;
- a damaged keys block trusts nothing, rather than falling back to
  trusting everything.

The only ways to a keyless rabbit are:

- the button (setup page: forget);
- a signed `keysRotate`, whose new key must be a valid point;
- rewriting the flash, which over the air takes a signed image, and
  otherwise the button (setup page update, rescue core) or JTAG.

## TLS: what is built

A TLS 1.3 client (RFC 8446), sans-IO (`tls.rs`, about 1 100 lines, of
which about 400 are tests). Every point below is enforced in code and
pinned by a test.

### Versions

TLS 1.3 only. A ServerHello without `supported_versions` = 0x0304 is a
downgrade (TLS 1.2 or below), and is refused with `protocol_version`.
The client never negotiates 1.2, so the RFC 8446 §4.1.3 sentinel never
needs to be read. A rustls TLS 1.2 server and a hand-made TLS 1.2
ServerHello carrying the sentinel are both refused (`core/tests/tls.rs`,
`tools/emu/tests/tls.rs`).

### Cipher suites offered

`TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`,
`TLS_AES_128_CCM_8_SHA256`, in that order. A ServerHello choosing
another is refused (`illegal_parameter`). Record nonces follow RFC 8446
§5.3: the IV XOR the 64-bit sequence number, one sequence per direction,
reset at each key change.

### Group

secp256r1 only, its share in the first ClientHello.

- The server's share must be an uncompressed point on the curve:
  coordinates below p, the curve equation checked (`Point::from_bytes`).
  P-256 has cofactor 1, so no small-subgroup check is needed.
- The shared secret is the x coordinate (SEC 1 3.3.1). It cannot be
  infinity for a point of the curve and a scalar in [1, n-1].
- The ephemeral scalar is 32 random bytes reduced once modulo n. The
  bias is below 2^-32, since n > 2^256 - 2^224. It is zeroed once the
  shared secret is computed, on failure, and on close.

### HelloRetryRequest

Followed once, for a cookie only (RFC 8446 §4.1.4, 4.2.2):

- the transcript is restarted with `message_hash`;
- the second ClientHello carries the cookie (at most 255 bytes) and the
  same share.

Refused:

- an HRR asking for a group (our only group's share was sent: "no
  change", `illegal_parameter`);
- an HRR asking for nothing;
- a second HRR;
- an HRR whose ServerHello then names another suite.

OpenSSL's `s_server -stateless` makes one, and the client completes the
handshake through it (`core/tests/tls_servers.rs`).

### Signature

`ecdsa_secp256r1_sha256` only, as offered in `signature_algorithms`.
The CertificateVerify's algorithm must be 0x0403. Its signature is
strict DER:

- one SEQUENCE of two positive INTEGERs;
- minimal length encoding (short form only);
- no unneeded leading zero;
- a 33-byte integer only for a leading zero.

Verification (FIPS 186-5 6.4.2):

- r and s in [1, n-1];
- e is the digest reduced modulo n;
- u1 G + u2 Q not infinity, and its x modulo n equal to r.

The content signed is RFC 8446 §4.4.3's: 64 spaces, the context
string, a zero, the transcript hash up to the Certificate.

### Server authentication

The server is authenticated by a pinned key (two pins: current, next).
The pin is SHA-256 of the DER SubjectPublicKeyInfo (P-256,
uncompressed).

In the first entry of the Certificate message:

- the client looks at every place where the 26-byte P-256 SPKI prefix
  and `04` start;
- it hashes those 91 bytes;
- it takes the first that equals a non-zero pin, and that pin's key
  must be a point of the curve.

The entry is the SPKI itself for a raw public key (RFC 7250), or
somewhere inside an X.509 certificate.

**Nothing else of the certificate is parsed or checked**: no chain,
names, validity dates, key usage, revocation or signatures on
certificates. This is sound because what authenticates the server is
its CertificateVerify signature over the transcript by the pinned key.
That signature requires the private key; the certificate is public data
anyone can copy. A server that shows the pinned key's certificate but
signs with another key is refused (`decrypt_error`;
`core/tests/tls.rs`, `a_server_that_shows_the_certificate_but_lacks_the_key_is_refused`).
A key elsewhere in the certificate that hashes to the pin is still the
pinned key: there is no confusion to exploit.

The Certificate message's other entries and extensions are only checked
to be well-formed. The whole message must fit in 12 KB (deviation D3).

### Finished

HMAC-SHA256 with the `finished` key over the transcript (§4.4.4),
compared in constant time (`lapin_core::same`). The client's own
Finished is sent after the server's verifies.

### Key schedule

RFC 8446 §7.1 with SHA-256, no PSK (the early secret from zeros). It is
checked against RFC 8448 §3's trace: every secret, the keys and IVs, the
server's encrypted flight opened, the client's Finished record sealed
byte for byte, the application records and alerts
(`tls.rs`, `mod trace`). Handshake secrets are zeroed once the
application keys exist.

### Records

- A protected record must be of outer type 23 and at least one byte
  plus the tag long.
- The inner type is the last non-zero byte. All-zero padding means no
  type, and is refused with `unexpected_message`.
- Plain text over 2^14 is refused with `record_overflow`, at the header
  (over 2^14 + 256 protected) and after opening.
- A record is opened in steps of 512 bytes between the main loop's
  turns, so that a 16 KB record does not stop the sound.
  - For GCM: the tag is checked over the whole cipher text before any
    byte is deciphered.
  - For CCM: the text is deciphered and wiped if the tag fails.
  - The connection then fails, and nothing of a forged record reaches
    the application either way.
- `change_cipher_spec` of one byte 1 is dropped during the handshake
  (§5), refused otherwise.
- Handshake messages may span records. One that ends at a key change
  (ServerHello, server Finished, KeyUpdate) must end its record, or
  `unexpected_message` (§5.1).

### After the handshake

- KeyUpdate is followed; if the server asks, ours is sent, then our
  keys update.
- NewSessionTicket is skipped (we offer no PSK, so it is never used).
- A post-handshake CertificateRequest is refused (we never offered
  `post_handshake_auth`).
- `close_notify` closes the read side. `user_canceled` is ignored; any
  other alert fails the connection.
- Alerts we send are fatal, encrypted once keys exist.

### Extensions

| Where | Extensions |
|---|---|
| Sent | `server_name`, `supported_versions`, `supported_groups`, `signature_algorithms`, `server_certificate_type` (RFC 7250), `record_size_limit` (RFC 8449), `key_share`, `cookie` after an HRR |
| Taken in ServerHello | `supported_versions`, `key_share` |
| Taken in EncryptedExtensions | `server_name` (empty), `supported_groups`, `server_certificate_type`, `record_size_limit` (at least 64; we then seal at most that less one) |

Anything else in those messages ends the handshake
(`unsupported_extension`). Duplicates in ServerHello are refused.

### What is not implemented

Each omission is permitted to a client by RFC 8446 unless said
otherwise.

- **PSK, resumption and 0-RTT.** No `psk_key_exchange_modes` is sent,
  so the server sends no usable ticket (§4.6.1). 0-RTT needs a PSK. A
  reconnect therefore pays the full handshake (about 1.9 s on the
  rabbit), the owner's choice of code size over speed. Resumption would
  save the signature check and one multiplication (about 1.2 s); it is
  left for later.
- **Client certificates.** A CertificateRequest during the handshake is
  answered with an empty Certificate (§4.4.2.4); the server decides. The
  rabbit proves itself inside the connection (garenne's key).
- **Groups other than secp256r1.** §9.1: secp256r1 MUST, X25519
  SHOULD. X25519 is not here (deviation D1).
- **Signature schemes other than ecdsa_secp256r1_sha256.** §9.1 asks
  rsa_pkcs1_sha256, rsa_pss_rsae_sha256 and ecdsa_secp256r1_sha256 of a
  client "in the absence of an application profile". The pinned key
  being P-256 is the profile here (deviation D2).
- **`signature_algorithms_cert`.** Nothing of the certificate's own
  signatures is checked.
- **ALPN, `max_fragment_length`, `post_handshake_auth`, ECH, padding of
  our records.** Padding is allowed, never required.
- **Middlebox compatibility mode** (a non-empty `legacy_session_id`,
  our own CCS). Optional (§D.4). A server's CCS is still tolerated.

### Deviations, every one

| # | What | Why |
|---|---|---|
| D1 | No X25519 (RFC 8446 §9.1 SHOULD) | Flash. Every server named here speaks P-256. |
| D2 | One signature scheme | The pin is a P-256 key. An RSA server key cannot be pinned. |
| D3 | A Certificate message over 12 KB fails (`internal_error`) | RAM. Let's Encrypt's ECDSA chain is about 2.5 KB; clapier's raw key is 91 bytes. |
| D4 | An HRR cookie over 255 bytes fails | Real cookies are tens of bytes. |
| D5 | No ALPN (the IoT profile's MUST support, §11) | `tlsStart` takes no protocol list. The line is a single protocol, the case where the profile lets ALPN be omitted; supporting it would add an argument to `tlsStart` and about 100 bytes. Proposed for later. |
| D6 | `record_size_limit` sent as 2^14 + 1, the protocol's own (the IoT profile's MUST, §12, "unless the default record sizes are acceptable") | The rabbit holds a full record: the default sizes are acceptable, so the extension is offered and honoured, never used to shrink. |

### The IoT profile

`draft-ietf-uta-tls13-iot-profile-25`, September 2026, point by point
for a client:

| Point | Requirement | lapin |
|---|---|---|
| §3 | certificates or raw public keys: MUST support ecdsa_secp256r1_sha256 | yes |
| §3 | MUST support secp256r1 | yes |
| §3 | SHOULD support X25519 | no (D1) |
| §3 | MUST follow RFC 9846 §9.2's mandatory extensions | `supported_versions`, `signature_algorithms`, `supported_groups`, `key_share`, `server_name` are sent; `cookie` is answered. `signature_algorithms_cert` is not sent: nothing of the certificate's own signatures is checked |
| §4 | alerts as RFC 9846 §6 | yes: the codes are §6's, `missing_extension` included |
| §5 | session resumption | not implemented (allowed; see above) |
| §10 | SNI | sent when a name is given |
| §11 | MUST support ALPN | no (D5) |
| §12 | MUST implement `record_size_limit` and use it unless defaults are acceptable | implemented, defaults acceptable (D6) |
| §15 | no 0-RTT | none |
| §19 | `TLS_AES_128_CCM_8_SHA256` MUST implement | implemented, offered last |
| §19 | `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_GCM_SHA256` SHOULD implement and offer first | both, offered first |

Who chooses CCM: rustls, Go (Caddy) and Caddy implement neither CCM
suite and choose GCM. OpenSSL chooses CCM or CCM_8 only when configured
to: CCM_8 needs `-cipher ALL:@SECLEVEL=0` on OpenSSL 4.1, which counts
an 8-byte tag below its default security level. CCM_8's 64-bit tag is a
weak integrity bound. A forgery fails the connection, so its cost is an
attacker's denial of service, which an active attacker has anyway on
plain TCP. The profile itself says it is not for new deployments, so it
is offered last.

The profile's certificate requirements (its §7 and after, for issuers)
do not apply: nothing of the certificate is checked, and the pin
replaces the chain.

## Signed programs, images and keys

`trust.rs` and `natives.rs`; the formats are in `docs/lapin-natives.md`.

- **The signed message carries its kind.** A program is
  `body ‖ seq ‖ r ‖ s ‖ "LPRG"`, signed over SHA-256(body ‖ seq ‖
  "LPRG"); a firmware image the same with "LFWR". A signature of one is
  never taken for the other.
- **No rollback.** `seq` (4 bytes, big-endian) is the server's signing
  sequence, one per program key, shared by programs and images. The
  rabbit keeps the highest it has taken in the keys block and refuses a
  body below it; it takes one equal to it (the same garenne at every
  start) without a write, and writes a higher one down before the
  program runs or the image is written. `keysSet` and forget set it to
  0; a rotation keeps it for the same key and sets it to 0 for a new
  one. A deliberate rollback is a new signature of the older body with
  a higher number. The rescue core, frozen, checks nothing and stays
  the way back.
- **What a rotation must satisfy.** `keysRotate` must raise the
  generation (no replay), name a valid point as the new program key,
  and be signed by the current program key over SHA-256 of the 136-byte
  statement.
- **Where the keys live.** Settings 0xD00..0xDFF, checked by the first
  4 bytes of their SHA-256 (against a damaged flash, not an attacker).
  No bytecode `save` writes there.
- **What writes them.**
  - `keysSet`: the boot bytecode in setup mode only.
  - `keysRotate`: signed by the current program key.
  - The firmware: it promotes the next pin when it opens a connection,
    and raises the sequence number.
- **The rescue core** takes unsigned images at a press of the button.
  The button is the root of trust, and the rescue core is frozen and
  stays the way back.

## Primitives: hand-written, and why

### What is hand-written, and what it costs

lapin carries its own SHA-256, HMAC, AES-128 (with CCM, CMAC, key wrap)
and P-256 for WPA2 and WPA3. TLS reuses them, and adds:

| Code | Size | What it is |
|---|---|---|
| AES-GCM (`gcm.rs`) | 0.75 KB | SP 800-38D algorithm 1: GHASH bitwise, every bit selected by a mask, no tables |
| AES-CCM (`aes.rs`) | | generalised from CCMP's to 12-byte nonces and 8- or 16-byte tags, in steps |
| ECDSA verification (`p256/src/lib.rs`, `Verify`) | | a Montgomery product modulo n, the inversion by Fermat in steps, the two multiplications |
| HKDF-Expand-Label, the key schedule, the records, the handshake (`tls.rs`) | about 7 KB | |

### Reviewed implementations, measured on this target

The size research of 2026-11-30 measured these for
`thumbv4t-none-eabi` with lapin's profile. Its probes are in the
session's scratch space and are not kept in the repository; the figures
are restated here.

| Implementation | Size | What else |
|---|---|---|
| embedded-tls 0.19.0 with RustCrypto | 49.6 KB | does not compile for ARMv4T without patching its atomics; no raw public keys; its primitives are hard-wired |
| wolfSSL tinytls13 | 78.7 KB | GPLv3 |
| Mbed TLS 4, minimal | above 60 KB | quoted, not measured |
| rustls | | needs a heap |
| picotls with minicrypto | | cannot verify the server's signature |
| BearSSL | | no TLS 1.3 |
| RustCrypto, all that lapin needs for Wi-Fi and TLS | 44 KB | against about 9.7 KB for lapin's own primitives. Only `aes-gcm` has a public audit (NCC Group, 2020, of an older version), and it alone is 7 KB against 0.75 KB here. RustCrypto's `p256` is not audited |
| fiat-crypto's verified P-256 field arithmetic | 17 KB | |

None of them steps a scalar multiplication. The rabbit needs that to
keep the sound and the watchdog fed: one multiplication is 0.33 s.

The application had 5.7 KB free before this work, and 1 100 bytes after
it (the margin varied with each change). So the TLS state machine and
the primitives are lapin's own, and assurance is bought off the flash,
in the tests below.

### Constant time: what is, what is not, how it was checked

**Constant-time:**

- **AES** byte by byte, its S-box looked up. The ARM7TDMI has no cache:
  a load from the flash takes the same time at every address. That is
  constant-time on the rabbit, **not on a host with caches** (where it
  is only tested). The inverse S-box (key unwrap only) is a table built
  in RAM for each unwrap.
- **GHASH**: 128 rounds, the multiplicand selected by a mask from each
  bit; no table, no branch on the data or the key.
- **The P-256 scalar multiplication**:
  - 4-bit fixed windows over all 64 digits;
  - the whole table read and one entry kept by masks;
  - complete addition formulas (Renes, Costello, Batina) with no branch
    on the points;
  - field additions and subtractions corrected by masks, the Montgomery
    product with one masked final subtraction.

  **Residual**: the ARM7TDMI's multiplier stops early on the top bytes
  of one operand, a few cycles per product depending on the limbs. It
  is documented in `mont_mul` and accepted, as for WPA3.
- **The comparisons of secrets**: Finished, the CCM tag, the GCM tag,
  HMAC tags through `cteq`. `lapin_core::same` looks at every byte, its
  time depending only on the lengths.
- **HMAC and HKDF**: SHA-256 has no data-dependent branch or table.

**Not constant-time, on public data:**

- ECDSA verification: the Montgomery product modulo n with its branch,
  and the exponent's bits. Its inputs are the public key, the
  signature and the transcript hash.
- The DER and record parsing.
- The pin's comparison (a hash of a public key).
- The search for the SPKI in the certificate.
- The length checks.

**How it was checked:**

- **By inspection**: the hot loops' machine code; `mont_mul`, `gcm::mul`
  and `Mul::step` contain no branch on the data. `aes::xtime` is masked,
  because Thumb has no conditional instructions.
- **By a dudect-style Welch t-test on the host**
  (`core/tests/dudect.rs`, run with `-- --ignored`):

  | Function | Classes | t |
  |---|---|---|
  | GCM sealing | zero text against random text | -1.2 |
  | the tag comparison | first byte wrong against last byte wrong | 0.6 |
  | a scalar multiplication | scalar 1 against random scalars | -0.6 |

  All are under the 4.5 threshold. A host test shows the control flow
  and memory accesses follow no secret. It does not show what the
  ARM7's multiplier does.
- **Not yet done**: a cycle-exact measurement of the same functions in
  the emulator, whose ARM7 model counts multiply cycles by operand.
  This would put a number on the multiplier's residual.

### Randomness

The chip has no generator. `lapin_core::rng::Pool` is SHA-256 over:

- the volume wheel's ADC noise: 64 readings at start, 256 more when the
  stick comes up;
- the stick's MAC;
- the arrival times, strengths and first bytes of received frames;
- the main loop's timing jitter.

Nothing is drawn for a key before 512 events have been mixed. Each draw
stirs in the clock and hashes the pool forward, so earlier outputs
cannot be recovered from a later state.

TLS draws 64 bytes per connection: the ClientHello random, and the
ephemeral scalar. This is the same pool SAE's scalars come from.

Why this is enough for ephemeral keys, and its limits:

- An attacker would have to predict every input: the ADC's low bits,
  the arrival times of frames to the microsecond (the radio's own
  jitter), and the loop's rhythm.
- A passive observer of the Wi-Fi sees the frames, but not when the
  stick handed them over, nor the ADC.
- **Unmeasured on a real rabbit.** The entropy of the volume wheel's
  noise is unknown; it could be lower than hoped on a quiet unit.
- A rabbit that never hears a frame before its first key still has the
  ADC and the loop timing.

An external review should look at this first.

## What stands in for an audit

All of it can be rerun. In `lapin/`:

```
cargo test --profile host -p lapin-p256 -p lapin-core
```

This runs:

- `p256`: ECDSA against RFC 6979 A.2.5, the Montgomery product modulo n,
  the curve's own tests;
- `core/src/tls.rs`, `mod trace`: RFC 8448 §3 (key schedule, records,
  Finished);
- `core/src/gcm.rs` (McGrew and Viega cases 2 to 4) and the AES tests;
- `core/tests/wycheproof.rs`: Wycheproof (C2SP, testvectors_v1, commit
  c0cfeee) for AES-128-GCM (67 vectors), AES-128-CCM with 12-byte
  nonces (86), ECDH P-256 (355), ECDSA P-256 SHA-256 in DER (484) and
  r‖s (262), HKDF-SHA256 (86), HMAC-SHA256 (174). Every valid vector
  must pass and every invalid one fail. **It found one real bug**: a
  33-byte DER INTEGER whose first byte was not zero had that byte
  ignored (malleable encoding accepted). It is fixed.
- `core/tests/differential.rs`: lapin's GCM, CCM, ECDH, ECDSA
  (valid, altered, malleated, out of range), SHA-256, HMAC, HKDF and
  HKDF-Expand-Label against RustCrypto's (`p256` 0.14.0, `aes-gcm`
  0.11.1, `ccm` 0.6.1, `sha2` 0.11.3, `hkdf` 0.13.0), on seeded random
  inputs. The CI runs 200 rounds; `LAPIN_DIFF_ROUNDS=50000` was run
  once, 29 s, all equal.
- `core/tests/tls.rs`: rustls 0.23.46 in memory.
  - Handshakes, X.509 or a bare key, two pins.
  - Data both ways, a full 16 KB record, KeyUpdate both ways,
    close_notify.
  - Refused: the wrong pin, a server showing the right certificate
    without the key, a tampered record, a replayed record, a TLS 1.2
    server, a downgrade with the sentinel, HRRs, out-of-bound
    ServerHellos, records out of place, an oversized record, a bad CCS,
    an empty handshake record.
- `core/tests/tls_servers.rs`: over TCP to OpenSSL 4.1's `s_server`
  (GCM, CCM, CCM_8, a stateless HRR with a cookie, a raw public key),
  Go 1.27's crypto/tls, and Caddy 2. Each is skipped if not installed.
- `core/tests/trust.rs`: signed programs and images, rotations,
  replays, wrong keys, all signed by ring.
- `core/tests/dudect.rs`: the timing tests above.

In `lapin/fuzz`:

```
cargo fuzz run tls seeds/tls -- -max_total_time=1800
```

The fuzzer plays a TLS server that holds the keys, so fuzzed contents
reach the parsers and the state machine behind the record protection:

- ServerHello, EncryptedExtensions, Certificate, CertificateVerify and
  Finished, right or fuzzed;
- records cut anywhere, padded, of other types;
- after the handshake: KeyUpdate, tickets, alerts, data;
- all three suites;
- chunks of any size.

What must hold: no panic, buffers within bounds, and the client open
only when the flight was right. 30 minutes, 196 298 runs: nothing
found. The corpus (367 inputs) is kept in `seeds/tls`. The `upkr`
target fuzzes the boot bytecode's decoder.

In `tools/emu`, with the firmware built (`lapin/build.sh`):

```
cargo nextest run --release --test tls --test keys --test lapin
```

- **`tls.rs`.** The real firmware on the emulated rabbit, its TLS
  driven by a bytecode (`tests/tls/probe.mtl`), against rustls in
  process and OpenSSL over TCP.
  - The handshake opens in about 1.9 s.
  - A sound plays through it with no gap (the codec never below 41 ms).
  - A 128 KB stream in full records comes at 16 KB/s with no gap.
  - Refused: a wrong pin, a tampered record, a TLS 1.2 server.
  - A handshake cut short never opens.
  - The stacks and watchdog stay within budget.
  - A connection opened with the next pin makes it the current one.
- **`keys.rs`.**
  - Signed programs are taken and others refused; one below the
    highest number taken is refused, the same taken with nothing
    written, a higher one written down.
  - Signed images over the air, handed over as garenne hands them:
    taken without their trailer, their number kept; unsigned, tampered
    with, signed by another key, signed as a program, or older:
    refused, nothing written, the bytecode goes on.
  - A keyless rabbit runs anything and takes any image, signed or not;
    a damaged block runs nothing.
  - The setup page sets and forgets the keys, and leaves them as they
    are when not asked; its update form takes an unsigned image whatever
    the key.
  - A downloaded program cannot (`keysSet` answers -2; its `save` over
    them is ignored).
  - `keysRotate` through the firmware: taken once, refused replayed or
    badly signed.
  - `sha256`, `hmacSha256` and `cteq` from bytecode, against FIPS 180-2
    and RFC 4231.
- **`first_flash.rs`.** lapin 0.1 (the release on the rabbits out
  there, `artifacts/lapin-0.1.bin`) taken to this lapin by garenne
  v0.5.0 over the air, the image signed.
- **`lapin.rs`.** The bench's TLS costs, as below.

### Costs on the emulated rabbit

32 MHz; `bench-full.bin` prints the same markers on a real rabbit.

| What | Cost |
|---|---|
| key share | 327 ms |
| shared secret | 346 ms |
| signature check | 914 ms |
| AES-GCM | 51 ms a KB, 777 ms for 16 KB |
| AES-CCM | 56 ms a KB |
| SHA-256 | 108 ms for 16 KB |

## What an external audit should read first

1. **`lapin/core/src/tls.rs`**: `message`, `server_hello`,
   `certificate`, `certificate_verify`, `signature`, `integer`,
   `record_inner`, `plain`, `Keys::begin` and `step`, and `work`, which
   has the states.
2. **`lapin/p256/src/lib.rs`**: `Verify` (`reset`, `step`) and
   `mont_mul_n`; the field and point code under them was reviewed for
   WPA3 only.
3. **`lapin/core/src/gcm.rs`** and **`aes.rs`** (`ccm_*`, `InvSbox`).
4. **`lapin/core/src/trust.rs`**, and in **`lapin/fw/src/natives.rs`**:
   `signed`, `keys_set`, `outside_keys`, and `Host::settings_write` in
   `host.rs`.
5. **`lapin/metal/src/natives.rs`**: `lapin_native`, how arguments come
   from the bytecode's heap. In `interp.rs`: `BYTECODE` and
   `FLASHFIRMWARE` with their checks.
6. **`lapin/core/src/rng.rs`**, and on a real rabbit, the entropy of its
   inputs.

## Risks and what is left

- **Rollback, what is left.** After the keys are set again with the
  same program key, the sequence number is 0, and an old body signed
  by that key is taken until a newer one raises it. The rescue core
  takes any image at a press of the button, by design.
- **The multiplier's timing**: a residual leak of the scalar; see
  above.
- **The RNG**: unmeasured on a real rabbit.
- **Plain TCP.** An active attacker can always cut, delay or reset
  connections. The bytecode must treat a TCP close before
  `close_notify` as an error.
- **Cost.** A handshake costs about 1.9 s of computation. A record costs
  about 50 ms a KB, spread over the main loop's turns. `keysRotate`
  blocks the VM for about 1 s.
- **Real hardware.** Two rabbits run it since 2026-12-05, both with
  their line in TLS (see "Status"). No timing, no entropy and no
  fault has been measured on them yet.

## Signature

This page is signed by its author, Léonard Cherouvrier (OpenPGP key
`C0DE 1036 FEB1 BD1F CF6B  0192 134F 9304 E633 4F65`, published at
[synthe.se](https://synthe.se/.well-known/security.txt)), in
`lapin-tls-audit.md.asc` beside it:

    gpg --verify docs/lapin-tls-audit.md.asc docs/lapin-tls-audit.md

The signature says who wrote this page and that it has not changed
since. It is not an audit, and the page is signed again when it changes.
