# lapin

A firmware for the Nabaztag:tag written in Rust, to replace the C one
in this repository. It is developed against the emulator in
`../tools/emu`: nothing goes to a real rabbit before it passes there.
lapin 0.1 has run on a real rabbit since 2026-11-30, and on a second
since 2026-12-05; lapin 0.2 runs on both since 2026-12-05.

    ./build.sh                                      # needs a nightly toolchain
    (cd ../tools/emu && cargo run --release -- ../../lapin/target/thumbv4t-none-eabi/release/lapin)

| Crate | What it is |
|---|---|
| `p256` | the NIST P-256 curve: field, points, constant-time scalar multiplication |
| `core` | everything portable: the hashes and ciphers 802.11 uses (SHA-1, SHA-256, MD5, RC4, AES with CCM, CMAC and key wrap), CCMP and BIP, the WPA3 password exchange (SAE), and the 802.11 station and setup access point |
| `metal` | the Metal virtual machine that runs the bytecode, as the C firmware runs it |
| `cref` | tests only: the C firmware's machine built for the host, to check `metal` against word for word |
| `fw` | the firmware itself, for the ARM7TDMI (`thumbv4t-none-eabi`) |

`p256`, `core` and `metal` have no dependency and no allocation, and
are tested on the machine that builds them (`cargo test` in each).
`core/tests/station.rs` runs the station against the emulator's access
point, on the host.

## Where it stands

`lapin`, the firmware, does what the C firmware does: it brings the
board up, starts the USB host and the Wi-Fi stick, then runs the boot
bytecode (`fw/src/boot.bc`: the C firmware's, compiled by `./boot.sh`
with lapin's name for its `BUILD`, and a setup page that says "WPA2 /
WPA3" and which networks offer WPA3; `./boot.sh --check` shows that
nothing else differs from r3's) on the
Metal machine, whose calls to the board (`fw/src/host.rs`) go to this
firmware's drivers and its 802.11 station. 125 556 bytes of the
126 904 a signed image may take (124 KB less its 72-byte trailer),
rescue core included, the boot bytecode's 22 277 bytes included.

lapin 0.2 adds:
- TLS 1.3 for the bytecode's connections, the server known by a pinned
  key;
- HMAC-SHA256 and SHA-256 natives;
- programs and firmware images that must be signed by a key given at
  setup, each with a sequence number: an older signed body is not
  taken again;
- a card on the setup page to set the keys and to forget them.

`../docs/lapin-natives.md` is its interface; `../docs/lapin-tls-audit.md`
says what is checked, how it is tested, and what is not done.

A bytecode that reads the end of the settings sector (96 bytes at
0xF00) gets the firmware's identity card, a line of text: the build and
what the Wi-Fi link runs on (`Board::card`, `fw/src/host.rs`). Garenne
returns it to `garenne-ctl lapin`. Nobody reads a rabbit's console: it
is how one knows, from where the rabbit sits, that lapin runs and
whether its link is WPA3.

It passes the emulator's acceptance tests, the ones written for the C
firmware (see `tools/emu/README.md`): boot,
setup mode and its page, joining every kind of network, the boot over
the network, the link through rekeys and restarts, the tag reader, the
factory test, a firmware update over the air, and garenne itself, for
minutes. Where the C firmware has a known defect, lapin does it right:
the handshake of a mixed-mode network, 104-bit WEP keys, the first
encrypted frame's number, probe requests without a network name.

It adds WPA3, without a change to the bytecode: a network that offers
SAE is still "WPA2" to the bytecode, which hands over the derived key;
the firmware reads the passphrase where the setup page saved it and
runs SAE (hash to element when offered), with protected management
frames, CCMP done in software (the stick may hold no key on such a
link), BIP on broadcast deauthentications, SA Query answered, and the
wait an access point asks for after a restart. Coming back to the same
network it reuses the key of the last exchange (PMKSA caching), and
falls back to the full exchange if the access point forgot it. Until
a WPA3 link has held since the start (a data frame from the access
point opened under its key), three links in a row that come up, stay
ten seconds and bring nothing, and a network that offers WPA2 too is
joined with WPA2 until the next start (no real stick has carried a
WPA3 link yet: `docs/first-flash.md`).

On every kind of network it also takes a new pairwise key on a running
link (the access point's periodic rekey), which the C firmware ignored
until the access point gave up on it. Its scan listens 120 ms on each
channel instead of 350 (one beacon interval is 102.4 ms) and sends no
probe on channel 14, which only Japan allows: garenne is awake 5 s
after power-on on the emulated rabbit, against 12 s for the C firmware.

What differs from the C on purpose: a new image is written by a RAM
routine that feeds the watchdog after every word (the C counted on the
whole rewrite fitting in 2.09 s), and the interpreter is faster: its
hot loop, in ARM code, keeps the machine's stack and memory in
registers, runs the frequent opcodes itself and sends the others to a
cold side that follows the C step by step; the watchdog is fed every
256 opcodes. On the emulated rabbit a loop of 500 000 opcodes takes
1.0 s against the C's 1.7 s, `fib 20` 0.68 s against 1.26 s
(`tools/emu/tests/lapin.rs` fails past 70 % of the C's time).

`selftest` exercises the other drivers one by one: both ears (it
counts the teeth of a full turn), the tag reader, the settings sector
of the flash (rewritten by a routine that runs from RAM), the
loudspeaker and the microphone.

`bench` replays the SAE test vector of IEEE 802.11-2020 on the rabbit's
processor. On the emulated rabbit, 32 MHz and real ARM7TDMI cycle
counts:

| Step | Time |
|---|---|
| Password element, hunting and pecking (forty uniform rounds) | 930 ms |
| Password point, hash-to-element (once per network) | 125 ms |
| Password element from the point | 340 ms |
| Commit (one scalar multiplication) | 335 ms |
| Shared key (two scalar multiplications) | 666 ms |

So a WPA3 connection costs about 1.9 s of computation by hunting and
pecking, 1.35 s by hash-to-element, in 15 KB with everything it needs.
`tools/emu/tests/lapin.rs` checks all of the above on every run and
fails if the timings drift.

None of these runs at once: the station does them in steps of at most
twelve units of a scalar multiplication (a unit is four doublings and
an addition, about 5 ms here) or three rounds of hunting and pecking,
one step each time the main loop polls it, so that the loop keeps the
sound and the watchdog (which bites after 2.09 s) fed in between: a
sound plays on through a WPA3 join (`tools/emu/tests/wpa3_sound.rs`),
and the watchdog goes at most 160 ms unfed during one, by hashing to
the curve or by hunting and pecking (`tools/emu/tests/limits.rs`).
Joining a WPA3 network takes 2.0 s after the scan on the emulated
rabbit.

A rescue core holds the first 20 KB of the flash, which updates never
rewrite: a power cut during an update, or an image that keeps
crashing, leaves a rabbit that raises "Nabaztag-secours" and takes a
new image from a phone, written at a press of the rabbit's button
(`src/boot.rs`, `src/rescue.rs`); the button held 20 seconds from
power-on asks for it too, and so does, read by the core itself, the
button held at power-on, let go and pressed again. `build.sh`
makes `target/lapin-full.bin`, the image a lapin rabbit is sent to
update, and the one a rabbit that still runs the C firmware is sent
once: garenne has the C firmware write the rescue core alone, and the
rescue core finds the whole image in the external RAM at its first
start and writes the application (`docs/first-flash.md`).

## What is left

On two real rabbits (lapin 0.2 since 2026-12-05), WPA3 runs (a Freebox,
which keeps it in an RSN override element: `over=` and `sel=` in the
identity card), and each holds its line to its server inside TLS 1.3,
the server known by the pin its setup page was given: orders, events,
sounds and voices pass over it for hours on end. Nothing is measured on
them yet (`../docs/lapin-tls-audit.md`, "Status").

The update page has been used once on a real rabbit, from Violet's own
factory firmware (boot bytecode 0.0.0.10), on 2026-12-05: `/u.htm`
opened in Firefox on an Android phone, lapin 0.1's `.sim` sent, the
rabbit restarted by itself in about 40 seconds, and no
`Nabaztag-secours` network appeared; it now answers
`LAPN lapin0.1 up=1 link=wpa3 ... held=1` on its home network. Whether
the rescue core finished the write from the external RAM is not known.
The emulator covers Violet's firmware with boot bytecode 0.0.0.12, when
its image is in `artifacts/` (`tools/emu/tests/update_page.rs`).

The rescue network has been used on a real rabbit: unplugged in the
middle of an update, the rabbit came back through it.

Not yet exercised on a real rabbit: the rescue core's two button
gestures, and the console's lines, which nobody has read
(`../docs/first-flash.md`).
