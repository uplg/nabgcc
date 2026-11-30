# nabemu

An emulator for the Nabaztag:tag main board and the world around it,
to run the real firmware image without a rabbit: in tests, in CI, and
before any flash.

    cargo run --release -- --ms 30000 --ap Terrier ../../artifacts/Nab-wpa23-gtk-r3.sim

It takes an ELF (function names come for free), a raw `.bin` or a
Violet `.sim`. The firmware's serial output goes to stdout. `--calls`
lists every function entered, `--profile` says where the time went.

Two examples show both sides of a link:

    cargo run --release --example join -- <firmware> open|wep|wepshared|wpa|wpa2|mixed
    cargo run --release --example garenne -- <firmware> <bc.jsp content>

## What is modelled

| Part | State |
|---|---|
| ARM7TDMI, ARM and Thumb | complete; passes jsmolka's `arm.gba` and `thumb.gba` |
| Clocks | ring oscillator at reset, 8 MHz crystal, PLLs and dividers as CLKCNT, PLL1 and PLL2 set them; the processor, system timer, watchdog and UART follow |
| Registers | every register of the chip's register list, with its value after reset (`src/regmap.rs`); an address the chip does not have is reported |
| Interrupt controller, system timer | as the firmware uses them |
| Watchdog | counter, clock select, halt (WDHLT), reset or interrupt on overflow, INTST, what survives its own reset |
| Internal flash: erase and program command sequences, FLACON flags, timing, power cuts | yes |
| Internal RAM; external SRAM and the USB controller on the external bus | yes, with the bus timing BWC, RAMAC and IO0AC set, and an abort when a bank is switched off |
| UART0 | transmitter: baud rate, 16-byte FIFO, status and interrupt; the receiver is not wired on the rabbit |
| ML60842 USB host controller (OHCI) | control and bulk lists, one port |
| RT2573 Wi-Fi stick | enumeration, firmware upload, registers, EEPROM, shared and pairwise key tables (the pairwise one looked up by transmitter address, as Linux's rt73usb programs it), WEP/TKIP/CCMP encryption and decryption of data frames, management frames handed over as they came, beacon generation |
| Leds, head button, volume wheel (`board`) | yes |
| Ears: motors and encoders | yes, with an estimated speed |
| Audio codec (`vs1003`) | control registers; the stream walked as the decoder does: WAV at its byte rate, MP3 layer III frame by frame (variable bit rates, lost sync), format 0 MIDI event by event at its tempo, anything else skipped; SCI_HDAT0/1, SCI_DECODE_TIME, SCI_AUDATA and SM_OUTOFWAV as the data sheet gives them; MIDI rendered to samples with a plain synthesiser (timing exact, timbre not the chip's); the microphone recorded as IMA ADPCM |
| RFID reader and tags (`rfid`), I2C master | identifiers, anticollision slots, memory blocks read and written |
| Access points (`air`) | beacons, probes, open and shared-key authentication, association, WPA and WPA2 pre-shared-key handshakes, group key renewal, replay checks, hidden networks, WPA3 (SAE by hunting and pecking or hash-to-element, anti-clogging tokens, key management 8, protected management frames, SA Query, BIP for broadcasts, integrity group key renewal), WPA2/WPA3 transition; timers and thresholds as hostapd's defaults |
| A phone joining the rabbit in setup mode (`visitor`) | open association, DHCP client, HTTP client |
| A WPA3 station written from the standard (`supplicant`) | what the next firmware has to do; the access point's opposite number in tests |
| Wired network (`lan`) | DHCP, DNS, HTTP server, UDP capture and injection; a port relayed to a TCP server on this machine (`Lan::relay`); frames of the local EtherType 0x88b5 handed to a test as they come (`Lan::local`, `Lan::send_local`) |

MP3 is not decoded to samples: the browser page hands the frames to
the browser. What the stick does with the key index of a frame
decrypted with a pairwise key (the receive descriptor reports the
entry number here) is not checked.

## In a browser

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/nabemu-dark.png">
  <img src="../../docs/nabemu.png" alt="The emulator's page: the rabbit, its ears and its button, a tag for its nose, the access points around it and its serial console">
</picture>

    web/build.sh                       # the module, the firmwares, the page (in web/dist)
    cd web && bun run dev              # then open the address it prints
    cd web && bun run test             # the module under bun, headless

The page (Svelte, in `web/`) runs the emulator in a Web Worker and lets
you test the rabbit by hand: run, pause, step, power-cycle or reset
it, at a quarter, one or four times real time or as fast as the
machine goes; watch its leds and ears, press its head, turn its ears
and its volume wheel, hold a tag of your choice at its nose, hear its
loudspeaker and talk to its microphone; follow and filter its serial
console. Around it: access points (open, WEP, WPA, WPA2, WPA2/WPA3,
WPA3; hidden or not; signal strength) to add, restart or switch off;
the settings in its flash, as the setup page writes them; the server
behind the network (garenne, a bytecode file, a sample program), with
its log and the UDP the rabbit sends; an update over the air, with a
power cut in the middle if wanted; a phone that joins the setup or
the rescue network, browses the rabbit's pages and uploads an image;
and the scenarios that take a button held at power-on (setup mode,
factory test, lapin's rescue). It offers r3, lapin when it is built
and garenne when its build is around (`NABEMU_GARENNE`, or
`../clapier`), or any file you load.

The module has a plain C interface (`src/web.rs`), typed and wrapped
by `web/src/lib/emu/nabemu.ts`, which the page and the test share.

## What the numbers are worth

Time is counted in cycles of 32 MHz. Each instruction costs what the
ARM7TDMI data sheet says, at the processor clock the clock registers
give, plus the clocks it waits on the external bus, from the tables
of chapter 7 of the ML67Q4050/4060 user's manual (FEUL67Q4050-10):
pulse widths, address setup and hold, the split of a 32-bit access on
the 16-bit bus (a read keeps OE_N low across both halves, a write
pulses WR_N twice, 7.5.4), the gap between chip selects (7.5.8,
checked row by row). Instructions fetched from the external RAM pay
the bus as data does (`tests/xram_code.rs`). A run is exactly
reproducible. The manual gives no wait for the internal flash and RAM
(they sit on the processor bus, no wait setting exists; the data sheet
says "zero wait state") nor for the peripheral registers: they are
taken to answer in one clock. The ring
oscillator the chip boots on is taken at 16 MHz, the top of its 4 to
16 MHz range; the firmware leaves it within the first milliseconds.

Flash timings (22 ms per sector erase, 40 µs per word) are derived
from the "63 ms per sector" in the firmware's comments, within the
manual's maxima (50 ms, 40 µs), not measured. An ear
is given about three seconds for a full turn (the factory test bounds
it from below). The stick's power-on beacon
interval (100 time units) is inferred from the firmware never
setting one.

The frames on the emulated air are real 802.11 frames. The cipher
code is checked against the IEEE and RFC test vectors (`crypto`).

When the stick has no valid key for a protected frame, the model hands
the frame over undecrypted with the "key not valid" error; what the
real chip reports in that case has not been checked.

## Tests

    cargo test --release

| File | What it covers |
|---|---|
| `src/crypto.rs` | hashes, PSK, PRF, KDF, HKDF, AES key wrap, AES-CMAC, RC4, Michael, TKIP mixing, CCMP, BIP and CCMP on management frames against published vectors |
| `src/p256.rs`, `src/sae.rs` | the curve against published points; SAE against the IEEE 802.11-2020 J.10 vectors, both methods |
| `src/rfid.rs`, `src/vs1003.rs`, `src/board.rs`, `src/rt2573.rs` | the tag reader, the codec (WAV, MP3 frames, MIDI timing, header registers), leds and ears, the stick's key tables, on their own |
| `tests/cpu_roms.rs` | the instruction test ROMs |
| `tests/boot.rs` | boot, Wi-Fi stick bring-up, scan, settings in flash, reproducibility |
| `tests/join.rs` | joining every kind of network, wrong passphrase |
| `tests/network.rs` | the whole boot: DHCP, DNS, bytecode over HTTP, on each cipher |
| `tests/link.rs` | group key renewals, being thrown out, access point restart |
| `tests/flash.rs` | firmware update over the air, power cut during the flash |
| `tests/board.rs` | leds, button, setup mode, factory test mode |
| `tests/factory.rs` | the firmware's own factory test: ears, tag reader, playing a tone, recording and playing back |
| `tests/rfid.rs` | the firmware reading and writing a tag |
| `tests/wpa3.rs` | WPA3 between the access point and the reference station: both password element methods, anti-clogging tokens, a station that restarts (SA Query, status 30, comeback), an impostor, forged and genuine deauthentications, BIP, replays |
| `tests/setup.rs` | a phone on the rabbit's own network: setup page, saving settings, firmware upload |
| `web/test/nabemu.test.ts` | the WebAssembly build under bun: joining, setup from a phone, the factory test, the world around the rabbit; on lapin, WPA3 and a power cut during an update put right from the rescue network |
| `tests/garenne.rs` | the real application bytecode, when a build is around |
| `tests/soak.rs` | garenne for minutes (`NABEMU_SOAK_MINUTES`, 3 by default) through group key renewals |
| `tests/snapshot.rs` | a machine gone on from a snapshot does what the original does: console, frames, flash, requests; a copy shares nothing |
| `tests/xram_code.rs` | native code run from the external RAM against the flash, ARM and Thumb, at each SRAM timing |
| `tests/vm_profile.rs` | by hand (`-- --ignored --nocapture`): where lapin's time goes, by Metal opcode and by function, waits on the external RAM apart |
| `tests/lapin.rs` | what only the Rust firmware in `../../lapin` has, when it is built: its banner, the radios it refuses, WPA3 on the ARM7 timed against the watchdog, the wait after a power cut, the interpreter's speed against the C one's |
| `tests/tls.rs` | lapin 0.2's TLS on the emulated rabbit against rustls and OpenSSL's `s_server` (`tests/tls/probe.mtl`, carried over raw frames): the handshake's time, a stream in full records, the sound through both, a wrong pin, a tampered record, a TLS 1.2 server, a handshake cut short |
| `tests/keys.rs` | lapin 0.2's keys: signed programs taken and others refused, the setup page setting and forgetting the keys, a downloaded program unable to |

The tests that run a firmware run lapin, the Rust one (build it first
with `lapin/build.sh`), and CI runs them all on it. They were written
against the C firmware first, and still pass on its last release, the
image in `artifacts/` (r3):

    NABEMU_FIRMWARE=r3 cargo test --release

The C firmware also stays in the tests that set the two against each
other, whatever the firmware under test: `versus.rs`, `first_flash.rs`,
`update_page.rs`.

A machine's state can be kept (`Machine::snapshot`) and gone on from
as many times as wanted, each copy on its own (`src/snapshot.rs` says
what is copied and how). The tests that cut the power at many points
of one update, or try many things from one moment, run what leads
there once (`from_each_point` in `tests/common`).

Three of them pin down defects of r3 (search the tests for "Known
defect"); on lapin, the same tests check the fixed behaviour.

The instruction test ROMs are fetched in CI, not kept here:

    curl -L -o tests/roms/arm.gba   https://github.com/jsmolka/gba-tests/raw/master/arm/arm.gba
    curl -L -o tests/roms/thumb.gba https://github.com/jsmolka/gba-tests/raw/master/thumb/thumb.gba
