# lapin's natives (lapin 0.2)

What lapin 0.2 gives a bytecode beyond the C firmware's natives:

- HMAC-SHA256 and SHA-256;
- a constant-time comparison;
- TLS 1.3 connections whose TCP the bytecode carries;
- the keys the rabbit was given at setup.

It also checks the programs (`bytecode`) and firmware images
(`flashFirmware`) it takes against those keys. This is the reference a
server (clapier, garenne) implements against. `docs/lapin-tls-audit.md`
says why it is built so, what it does and does not check, and how it
is tested.

## Opcodes and the compiler

The natives are opcodes 152 to 163, after the C firmware's 151. The
Metal compiler learns their names, numbers and types from
`lapin/natives.patch`, a patch to `mtl/mtl_linux/src/vcomp/stdlib_core.cpp`
that `lapin/boot.sh` applies before building the compiler. With that
patch, r3's boot bytecode still compiles byte for byte the same
(`./boot.sh --check`). A server that builds garenne must apply the same
patch to its own copy of the compiler (clapier's `vendor/metal`). Its
simulator (`mtl_simu`) needs the same opcodes too, as stubs or real
code.

On r3 (the C firmware) and on lapin 0.1 these opcodes do nothing, and
they pop nothing. A bytecode tells lapin 0.2 by the identity card: the
96 bytes at 0xF00 of the settings read `LAPN lapin0.2 ...` (`load` of
that range).

| Op | Name | Type | Answer |
|---|---|---|---|
| 152 | `hmacSha256 key msg` | `fun[S S]S` | 32 bytes; nil if either is nil |
| 153 | `sha256 msg` | `fun[S]S` | 32 bytes; nil for nil |
| 154 | `cteq a b` | `fun[S S]I` | 1 if same length and same bytes, else 0 (nil: 0) |
| 155 | `tlsStart server` | `fun[S]I` | a slot, 0 or 1; or -1, -2, -3 (below) |
| 156 | `tlsPut slot buf index len` | `fun[I S I I]I` | bytes taken, or the state if failed |
| 157 | `tlsGet slot` | `fun[I]S` | bytes to send on the TCP connection, or nil |
| 158 | `tlsSend slot buf index len` | `fun[I S I I]I` | plain bytes taken, or the state if failed |
| 159 | `tlsRecv slot` | `fun[I]S` | plain bytes received, or nil |
| 160 | `tlsState slot` | `fun[I]I` | the state (below) |
| 161 | `tlsClose slot` | `fun[I]I` | 0 |
| 162 | `keysSet pin key` | `fun[S S]I` | 0, -1, -2 (setup page only, below) |
| 163 | `keysRotate statement signature` | `fun[S S]I` | the new generation, or -1 |

General rules:

- `buf index len`: the part of `buf` from `index`, `len` bytes, clipped
  to the string. Nil `buf` is an empty part.
- A slot outside 0..1 answers -1.
- Every string the natives return is a new string of the bytecode's
  heap: the bytecode owns it.
- What the natives are given is read during the call and not kept.
- The TLS connections live in the firmware: 2 slots of about 37 KB each,
  in the external RAM. A bytecode that starts another bytecode
  (`bytecode`) loses its connections, which are cleared.

## HMAC, SHA-256, comparison

- `hmacSha256 key msg` and `sha256 msg` are RFC 2104 and FIPS 180-4.
  Any lengths are taken (a key over 64 bytes is hashed first).
- Cost on the rabbit: about 0.2 ms a 64-byte block, against about
  133 ms for SHA-256 written in bytecode. The VM waits for it.
- `cteq a b` compares every byte whatever they hold, in a time that
  depends only on the lengths. A bytecode compares a received tag with
  this, never with `strcmp`, which stops at the first difference.

garenne's line (`clapier/docs/line.md`) is built from these:

- the session key: `Ks = hmacSha256 K ("clapier1" ‖ MAC ‖ Nr ‖ Ns)`;
- each frame's tag: the first 16 bytes of `hmacSha256 Ks (direction ‖
  header ‖ body)`;
- the check: `cteq` of that against the received tag.

Every frame can then be tagged and checked: each costs well under a
millisecond.

## TLS

### The model

The bytecode owns the TCP connection and moves bytes; the firmware does
TLS 1.3 on them (sans-IO). Typical use, the line to the server:

```
let tlsStart "clapier.example.org" -> slot in   // begins the key share at once
...open TCP to the server's TLS port...
on every turn of the loop:
    let tlsGet slot -> out in if out!=nil then (send out on TCP)
    when TCP data arrives: keep it in a pending string;
        let tlsPut slot pending 0 strlen pending -> n in
        if n<0 then (failed: tlsState says why) else drop n bytes from pending
    if tlsState slot == 2 then (tlsSend slot data 0 len; tlsRecv slot -> plain)
    to end: tlsClose slot, send what tlsGet still gives, then close TCP
```

`tests/tls/probe.mtl` in `tools/emu` is a complete example over raw
frames.

### The calls

**`tlsStart server` → slot.** It takes a free slot and the pins the
settings hold. It draws 64 random bytes from the firmware's pool and
starts the ClientHello's key share (a scalar multiplication, done in
steps; see "What blocks"). `server` is sent as SNI (RFC 6066) when not
empty or nil. Errors:

| Answer | Meaning |
|---|---|
| -1 | both slots are busy (one is free again once closed or failed and its output sent) |
| -2 | the rabbit holds no pin |
| -3 | the name is over 64 bytes |

**`tlsPut slot buf index len` → bytes taken, or the failed state.** It
takes the bytes received on TCP, as many as it can now.

- It takes nothing (0) while public-key work is pending or while
  application bytes of a record wait to be read with `tlsRecv`. The
  bytecode keeps what was not taken and offers it again on a later
  turn.
- A complete record is taken, then deciphered in steps between the
  main loop's turns (see "What blocks"). Its data then waits for
  `tlsRecv`; its handshake messages are handled.
- Once the connection has failed, it answers the state (negative)
  without taking anything.

**`tlsGet slot` → bytes or nil.** It gives everything waiting to be
sent, all at once: handshake messages, alerts, sealed records. At most
4 KB. The bytecode sends it as it is, in order.

**`tlsSend slot buf index len` → plain bytes taken, or the failed
state.**

- It seals what fits into records waiting for `tlsGet`: at most about
  4 KB at a time, less after a server's `record_size_limit`.
- It answers 0 until the connection is open (state 2), and also after a
  `tlsClose`.
- It may still send after the server closed its side (state 3).

**`tlsRecv slot` → plain bytes or nil.** It gives the application's
bytes of the last record, at most 16 384. `tlsPut` takes more only once
these are read.

**`tlsState slot` → the state.**

| State | Meaning |
|---|---|
| 0 | free |
| 1 | handshaking |
| 2 | open |
| 3 | the server closed (`close_notify` received); we may still send, then `tlsClose` |
| -n, n < 256 | we failed and sent the alert n (RFC 8446, 6) |
| -(256 + n) | the server sent the alert n |

The failures, by the alert we send:

| State | Alert | Cause |
|---|---|---|
| -10 | unexpected_message | a message or record out of place, a handshake message across a key change |
| -20 | bad_record_mac | a record that does not open (tampered, replayed, cut) |
| -22 | record_overflow | a record longer than the protocol allows |
| -40 | handshake_failure | |
| -42 | bad_certificate | no key in the server's certificate hashes to a pin: **the wrong server** |
| -47 | illegal_parameter | a suite, group, version or share we did not offer, or a HelloRetryRequest that changes nothing |
| -50 | decode_error | a malformed message or signature encoding |
| -51 | decrypt_error | the server's signature or Finished does not verify: **an impostor** |
| -70 | protocol_version | a TLS 1.2 (or older) answer: **a downgrade** |
| -80 | internal_error | a certificate chain over 12 KB, or a cookie over 255 bytes |
| -109 | missing_extension | |
| -110 | unsupported_extension | an extension we did not ask for |

A server's `user_canceled` alert is ignored, as RFC 8446 allows.

A TCP connection that closes before state 3 is a truncation. The
bytecode must treat it as an error, not as the end of the data: TLS 1.3
tells the two apart by `close_notify` alone.

**`tlsClose slot` → 0.**

- If the connection is open, it queues a `close_notify` for `tlsGet`.
- Otherwise it drops what was waiting.
- Either way the slot is free once `tlsGet` has given its last bytes.

### What blocks, and for how long

No native does public-key work or deciphers a record. `tlsStart` and
`tlsPut` leave that work pending, and the firmware does it in steps
between the main loop's turns, which feed the sound and the watchdog.

| Work | A step | One |
|---|---|---|
| P-256 scalar multiplication | 8 units, about 40 ms | about 0.33 s |
| the signature's inversion | the same 8 units, 32 bits of its exponent | |
| deciphering a record | 512 bytes, about 25 ms | AES is about 50 ms a kilobyte here (byte by byte, as CCMP's) |

Times are on the emulated rabbit at 32 MHz.

A handshake holds four multiplications: our key share, the shared
secret, and the signature check's two. Measured by `bench`:

| Step | Time |
|---|---|
| key share | 0.33 s |
| shared secret | 0.35 s |
| signature check | 0.91 s |

From `tlsStart` to the open state it takes about 1.9 s on the emulated
rabbit, rustls or OpenSSL across, the network's own delay apart. Then:

- a sound plays on throughout, the codec never under 41 ms of it;
- a 128 KB stream in full 16 KB records comes at about 16 KB/s with no
  gap in the sound (`tools/emu/tests/tls.rs`). That is four times what
  a 32 kb/s MP3 needs.

### The protocol the server must speak

- **Version:** TLS 1.3 only (RFC 8446). `docs/lapin-tls-audit.md` says
  exactly what is checked, and every deviation.
- **Cipher suites offered, in this order:**
  `TLS_AES_128_GCM_SHA256` (0x1301), `TLS_AES_128_CCM_SHA256` (0x1304),
  `TLS_AES_128_CCM_8_SHA256` (0x1305). The two CCM suites follow the IoT
  profile, `draft-ietf-uta-tls13-iot-profile-25`. rustls, Go and Caddy
  choose GCM; OpenSSL chooses CCM or CCM_8 only if told to.
- **Group:** secp256r1 only, its share sent in the first ClientHello.
  A HelloRetryRequest is followed once, for a cookie only (RFC 8446,
  4.2.2). One that asks for a group (ours is the only one) is refused
  (-47).
- **Signature:** `ecdsa_secp256r1_sha256` only. The server's key is a
  P-256 key.
- **Certificate:**
  - The client offers `server_certificate_type` (RFC 7250): a raw
    public key first, X.509 second.
  - Either way, the first entry of the server's Certificate must contain
    the DER SubjectPublicKeyInfo of its key (91 bytes for P-256,
    uncompressed point) whose SHA-256 is a pin the rabbit holds.
  - Nothing else of a certificate is read: no chain, names, dates or
    extensions. The rest of the chain is skipped.
  - The whole Certificate message must fit in 12 KB.
- **Other extensions the client sends:**
  - `server_name` (when a name is given);
  - `supported_versions`, `supported_groups`, `signature_algorithms`,
    `key_share`;
  - `record_size_limit`, 16 385 (RFC 8449).
- **Not sent:** no `psk_key_exchange_modes`, so no tickets are expected
  (any sent are ignored); no `early_data`; no ALPN.
- **EncryptedExtensions may carry:**
  - `server_name` (empty);
  - `supported_groups`;
  - `server_certificate_type` (raw public key or X.509);
  - `record_size_limit` (at least 64). The client then seals at most
    that size, less 1.
  - Anything else ends the handshake (-110).
- **Client certificates:** a CertificateRequest is answered with an
  empty Certificate. The rabbit has no client certificate; it proves
  itself inside the connection (garenne's key).
- **After the handshake:** KeyUpdate is followed both ways, a
  NewSessionTicket is skipped, `close_notify` is honoured.

### The pin

The pin is the SHA-256 of the server key's DER SubjectPublicKeyInfo,
HPKP's `pin-sha256` without base64. Given as 64 hex digits:

```
openssl pkey -pubout -in key.pem -outform DER | openssl dgst -sha256
```

It is the key, not the certificate, that is pinned. A server behind
Caddy with Let's Encrypt must keep its key across renewals
(`reuse_private_keys` in Caddy's TLS settings). Caddy's default is a new
key each time, which would break the pin at the next renewal. A server
of its own (clapier's `--line-tls`) presents its long-lived key, bare
(RFC 7250) or in a self-signed certificate.

The rabbit holds two pins: the current one and the next one. A
connection opens with either. When it opens with the next one, the
rabbit makes it the current one and forgets the old.

## The keys the rabbit holds

### Where

In the settings sector, 0xD00 to 0xDFF, reserved for lapin (144 bytes
used):

| Offset | Bytes | What |
|---|---|---|
| 0xD00 | 4 | `LKY1` |
| 0xD04 | 4 | generation, little-endian |
| 0xD08 | 32 | pin: current |
| 0xD28 | 32 | pin: next (zeros: none) |
| 0xD48 | 64 | program key, x then y (zeros: none) |
| 0xD88 | 4 | the highest sequence number of a signed program or image taken, little-endian |
| 0xD8C | 4 | the first 4 bytes of the SHA-256 of 0xD00..0xD8C |

(A block of an earlier build of lapin 0.2, 140 bytes, its check at
0xD88, reads as damaged: it trusts nothing until the setup page writes
it again. None was ever on a real rabbit.)

The other users of the settings sector:

| Range | Owner |
|---|---|
| 0x000 to 0x0CF | the bytecode's settings (208 bytes) |
| 0xE00 | garenne's key, about 40 bytes |
| 0xF00 | the identity card, 96 bytes, an overlay that is never stored |
| 0xFFC | the first-start marker |

No bytecode can write 0xD00..0xDFF: a `save` over it writes everything
else and leaves lapin's block as it is. Only `keysSet`, `keysRotate` and
the firmware (promoting the next pin, raising the sequence number)
write there.

A block that does not start with `LKY1` (erased) means the rabbit was
given nothing. A block that says `LKY1` but whose check fails is
damaged, and trusts nothing: no program is taken, signed or not, until
the setup page writes the block again.

### `keysSet pin key` → 0, -1 or -2

Only the boot bytecode can call it, while the rabbit is its own access
point: the setup page, reached with the button held at power-on. Called
from anywhere else, it answers -2 and changes nothing.

- `pin`: 64 hex digits, or nil or empty for none.
- `key`: the program key, 130 hex digits (`04`, x, y: SEC 1's
  uncompressed form, e.g. `openssl ec -pubout -conv_form uncompressed
  -outform DER | tail -c 65 | xxd -p`), or nil or empty for none.
- It writes both, the generation 0, no next pin, and the sequence
  number 0.
- A pin or key that does not read (not hex, wrong length, not a point
  of the curve) answers -1 and writes nothing.
- Both nil or empty means **forget**: lapin's block is erased (the
  sequence number with it), and garenne's key at 0xE00 too.

The setup page has a card for this: "Server key pin" (field `x`),
"Program key" (field `y`), and the box "Forget the server's keys and
the rabbit's own key" (field `q`, value 1). A field left empty, or not
sent, leaves the keys as they are.

### `keysRotate statement signature` → generation or -1

This rotates the keys without the button. The statement is 136 bytes:
`LKEY`, the new generation (4 bytes, big-endian), the current pin, the
next pin, the program key (64 bytes, x then y). The signature is r then
s, 32 bytes each, by the program key the rabbit holds now, over
SHA-256(statement).

It is taken if all of these hold:

- the signature verifies;
- the generation is above the one held, so a statement cannot be
  replayed;
- the new program key is a point of the curve.

It answers the new generation, or -1 and changes nothing. The sequence
number stays with the key: kept when the statement names the program
key held, 0 when it names a new one (the new key's sequence starts
afresh, and nothing the old key signed verifies any more). Promoting
the next pin keeps it too.

It blocks the VM about 0.9 s (a signature check; the watchdog is fed
meanwhile, the sound is not). It is for rare use.

## Signed programs and images

### `bytecode`

When the rabbit holds a program key, `bytecode` takes only a program
that ends with its signature:

```
program bytes ‖ seq (4, big-endian) ‖ r (32) ‖ s (32) ‖ "LPRG"
```

The signature is ECDSA P-256 over SHA-256(program bytes ‖ seq ‖
"LPRG"), by the program key; r and s are 32 bytes each, big-endian, no
DER. The trailer is 72 bytes. The four bytes "LPRG" are signed too, so
a program's signature is never taken for a firmware image's.

`seq` is the server's signing sequence: one counter per program key,
shared by the programs and the images it signs, never going down.

A program not so signed is refused: `bytecode` answers nil, the running
bytecode goes on, and the console says `lapin: program not signed`.

### The sequence number: no rollback

The rabbit keeps the highest `seq` it has taken (0xD88). A signed
program or image is taken if its `seq` is **at least** that number:

- below it, it is refused as a signed body replayed (`lapin: program
  older than one taken`, or `firmware`);
- equal, it is taken, and nothing is written: the same signed garenne
  is fetched at every start;
- above, it is taken, and the number is written down first.

`keysSet` and forget set it back to 0. The rescue core knows nothing of
it: it is frozen, and stays the way back with the button.

**Replaying an old signed body is refused.** An attacker on the path
who kept a signed program or image with a known flaw cannot have it
taken once a newer one was.

**A deliberate rollback by the owner** is a new signature: the server
signs the older body again with a new, higher `seq`. The rabbit takes
it as any newer body.

What is left: after the keys are set again (or forgotten and set) with
the same program key, the number is 0, and any old body signed by that
key is taken until a newer one raises it. The server can close this by
sending its latest signed program at once (garenne at the next start
does).

`seq` must not reach 2^32 - 1: past it, nothing newer can be signed
under that key; rotate the key long before.

**How the signature travels with `bc.jsp`.** The boot fetches `bc.jsp`
and keeps only what is inside its `amber` container: `amber`, 8 hex
digits of length, the bytecode, `Mind`. It never sees the HTTP headers,
so the signature must be inside that container.

- The server appends the trailer to the bytecode, and the container's
  length covers all of it.
- An older firmware (r3, lapin 0.1) or a rabbit given no key runs the
  same file unchanged: the loader takes the bytecode's own length from
  its header and ignores what follows.
- Signing therefore never breaks a rabbit.
- The `x-garenne-signature` header clapier sends today is not read by
  the rabbit.

A rabbit given no key takes any program, as before. A rabbit whose
block is damaged takes none.

### `flashFirmware`

When the rabbit holds a program key, an image is taken only if it ends
with its signature:

```
image ‖ seq (4, big-endian) ‖ r (32) ‖ s (32) ‖ "LFWR"
```

The signature is over SHA-256(image ‖ seq ‖ "LFWR"), by the same key;
`seq` is the same counter as the programs' and follows the same rule
(above). The trailer is cut off before the image is written. A signed
image, trailer included, must fit below the settings sector (0x1F000
bytes, which `flashFirmware` and garenne both check): the image itself
at most 126 904 bytes. `lapin/build.sh` fails above that.

A rabbit given no program key takes an image as before, signed or not
(a trailer is cut off), and keeps no number. lapin 0.1 and r3 read no
trailer: the signed image goes to them unchanged.

There is one exception: an image sent from the setup page's update form
(the button again) is taken unsigned, and leaves the number as it
was.

The rescue core, which takes images from its own open network at a
press of the button, does not check signatures: it is the way back when
everything else is lost.

### What the server must do

Sign every `bc.jsp` body and every firmware image it serves with the
program key, as above, each with the next number of its sequence (or
the number it was signed with before, for the same body served again).
Programs and images share the sequence, so the `bc.jsp` it serves must
always carry a number at least the highest it has signed under that
key: once a rabbit took an image signed at N, a garenne still signed
at N - 1 is refused at its next start (the boot keeps asking, and runs
nothing until it is given one at N or above). Signing garenne again
whenever an image is signed, or signing each `bc.jsp` with the current
number, does it.

Show the rabbit's owner, at setup time:

- the line's pin (64 hex digits);
- the program key (130 hex digits).

The owner types or pastes them into the setup page.

To rotate a key:

- **The server's TLS key:** publish the next key's pin in a
  `keysRotate` statement, signed by the program key. Later, switch the
  TLS key: the rabbits promote the next pin at their next connection.
- **The program key:** a `keysRotate` statement signed by the old key,
  naming the new one.
- **A lost or compromised key:** the owner reaches the setup page with
  the button, and sets the keys again or forgets them. The button is
  the root of trust.
