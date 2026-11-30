# Handoff

State of the `modern` branch on 2026-11-30. lapin, the Rust firmware,
runs on Garen, joined with WPA3 to the Freebox; `lapin-0.1` is the
release. What is done is in the README, in `docs/` and in the history;
this file keeps what is not.

## Next, as Léonard sees it

- **Flashing from a browser, over the network.** The dream: the user
  types the rabbit's address on their network into a web page and
  flashes from there, no setup mode, no command line. To look into
  first: whether Violet's firmware or the C firmware can already take a
  firmware over the air by themselves, without garenne. A later piece
  of work.
- **Probably a repository of its own** for lapin and the emulator: this
  one is a fork of RedoXyde's port, and a complete rewrite is unlikely
  to be taken upstream. Proposing it to RedoXyde all the same is an
  option to keep in mind.

## Not yet done on a real rabbit

- **The update page on a real rabbit** (the README's walkthrough): run
  in the emulator from RedoXyde's nabgcc of 2018, the C firmware and
  lapin (`tools/emu/tests/update_page.rs`). Garen took the other road,
  over the air through garenne. The second rabbit will be the first.
- **Violet's own firmware, at all.** `artifacts/Nab0013.01ca89.sim` is
  not it, whatever its name says: its banner reads "Feb 11 2018", it is
  RedoXyde's nabgcc 0.0.0.13. No image of Violet's firmware is in the
  repository; one has to be found (Violet's published sources, an
  archive, or a dump of a rabbit that never left it) before anything
  can be said of flashing lapin from it.
- **The rescue network**, its page, the button held 20 s (21.5 from
  power-on) and the core's own gesture.
- A rekey, WPA and WEP networks, the tag reader, sound beyond
  garenne's, the console's lines (nobody has attached a console).

## Open

1. **cargo-mutants** only on Léonard's go; nose gates the code it adds.
2. **The sound conversions** are still far slower than r3's, a call for
   each byte and Thumb code: alaw2wav of 25 KB 118 ms (r3 15), adp2wav
   of 64 blocks 247 ms (r3 11), so a bytecode converting 140 KB of
   ADPCM at once would be bitten where r3 is not (the boot bytecode
   converts a block at a time). Inline ARM accessors brought them to 42
   and 99 ms for 374 bytes: not taken while the packed first image had
   no room for them; the first flash no longer limits the
   application's size (only the 6.2 KB of flash left do).
3. **The watchdog is fed every 256 instructions**, r3 before each one:
   several heavy natives in a row add up unfed on lapin (the "long
   strings" scenario: 691 ms, r3 332).
4. **A sound fed with `playStart 1` can click during a WPA3 join.**
   r3's feeding rule (kept) refills the 4 KB ring only below the level
   `playStart` asks; at 1 the ring runs down to a few bytes, a turn hands
   the codec only those, and two 63 ms password steps go by on what it
   held: 127 ms against the 126 its buffer holds at 16 KB/s, a gap of a
   millisecond or less (seen once). The boot bytecode asks 1024 and
   keeps 62 ms to spare (`tests/wpa3_sound.rs`).
5. **RSN overriding, what is left.** The station joins by the RSN
   override element (SAE with CCMP); the second override element (the
   suites of Wi-Fi 7) is read for the check of message 3 only. A
   network whose beacon was crowded out of the sixteen offers a scan
   remembers is joined by its RSN element, as before, and message 3
   then says nothing of the overrides: WPA2 there until a scan keeps
   it. Three joins by the override that never get their keys give it
   up until the next start; unlike WPA3's own fallback this counts
   attempts ended before their keys, which a forged frame can do. It
   was the cautious choice before any real access point had been
   joined that way; now that one has, it can be reconsidered.
6. **Left for discussion from the reviews**: the install's restart
   allowance, the open rescue network, TCP and DHCP details of the
   rescue core; a commit of another status still ends the password
   exchange; the first handshake's group key installed after message 4.
7. **The way back to the C firmware** from lapin (a C image is still
   written whole, with the old risk): Léonard to decide whether to keep
   it.
8. **The setup page's list** says "WPA3" for a network that offers it;
   the page does not show what the link in use runs on (the identity
   card does: `garenne-ctl lapin`).

## Assumptions and gaps

**Unverified assumptions.** In the emulator: flash erase and program
times (from a comment in the C code, within the manual's maxima), ear
speed, the stick's power-on beacon interval, what the stick reports
for a frame it has no key for, the ring oscillator's frequency (the
first milliseconds of boot), one clock for internal memory and
peripheral registers (the manual gives no wait for them). The external
bus is timed from the manual: the C firmware spends about 8 % of its
time waiting on the SRAM and the USB controller. The rabbit's Wi-Fi module is an MSI MS-6877
(RT2571WF; USB id 0db0:6877), which exists as "VER:1.0, made in
Taiwan" (the one in Léonard's rabbit) and "Ver:A, made in China". The
FCC photos of an MS-6877 without its shield show an RT2528L radio. No
type has been read from a rabbit's own stick yet: the Rust driver
tunes all four types as r3 does (it used to tune the two 2.4 GHz chips, RT2528, RT2527, words as in Linux's
rt73usb), prints the type at boot (`wifi <address> radio NN`) and
refuse the two 5 GHz ones). The watchdog can be paused (WDHLT in
TBGCON, after the 5AH unlock); the C code sets the bit without the
unlock, which the chip ignores, so its flash routines run under the
watchdog. A full image takes 1.76 s by the modelled timings, against
2.09 s. lapin's routine feeds the watchdog after every word instead.

**Not done in the emulator.** MP3 decoding to samples (the browser
does it); MIDI is rendered with a plain synthesiser, not the chip's
instruments.

The browser page was only looked at through two screenshots.
