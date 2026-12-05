# lapin, a new firmware for the Nabaztag:tag

The Nabaztag:tag is the Wi-Fi rabbit Violet sold from 2006. Its makers
are gone, and so is almost every Wi-Fi network it could join: it only
knew WEP and the first WPA.

**lapin** ("rabbit" in French) is a firmware written from scratch for
it, in Rust. With lapin, a rabbit from 2006:

- joins today's Wi-Fi: **WPA2 and WPA3**, including the "WPA3
  compatibility" mode of recent boxes;
- **survives a failed update**: a small rescue program stays in the
  rabbit and asks for the file again if an update goes wrong;
- updates itself **over the network**, from where it sits;
- still does everything it did: ears, lights, sounds, the tag reader.
  The programs written for the rabbit run on it unchanged.

It runs on a real rabbit, joined with WPA3 to a Freebox Pop, since
November 2026.

> A rabbit also needs a server to talk to, since Violet's are gone.
> lapin pairs with [clapier](https://github.com/synthe-se/clapier): one
> program on any always-on machine at home, and a web page to drive your
> rabbits.
> No machine at home? The community clapier,
> [clapier.synthe.se](https://clapier.synthe.se), is open to everyone
> and free: the same program, and its page flashes lapin into your
> rabbit from your phone.

## Update your rabbit

This is the way in from the firmwares of this repository and its
ancestors (RedoXyde's nabgcc of 2018, ours since) and from lapin
itself. You need the rabbit, its power supply, and a computer or a
phone with Wi-Fi. Count ten minutes.

**If your rabbit never left Violet's own firmware**: it has the same
update page. lapin 0.1 has been sent through it once, to a real rabbit
whose boot bytecode was 0.0.0.10 (2026-12-05), and the emulator tests
it from 0.0.0.12. Please
[tell us](https://github.com/uplg/nabgcc/issues) how it went.

**Before you start.** In the first second of the update, the old
firmware replaces its own first pages. A power cut in that second can
leave a rabbit that no longer starts (see
[If something goes wrong](#if-something-goes-wrong)). Plug the rabbit
into a socket nobody will touch, and do not unplug it until it has
restarted by itself.

### 1. Download lapin

From the [latest release](https://github.com/uplg/nabgcc/releases/latest),
take **`lapin-0.2.sim`**. Keep it on the computer or phone you will use.

### 2. Put the rabbit in setup mode

1. Unplug the rabbit.
2. Hold the button on top of its head.
3. Plug it back in, still holding the button, until its lights turn
   blue. Let go.

The rabbit now makes a Wi-Fi network of its own, called `Nabaztag`
followed by two characters (`Nabaztag15`, for example).

### 3. Join the rabbit's network

On your computer or phone, join that `NabaztagXX` network. It has no
password.

On a phone, turn mobile data off first: many phones quietly leave a
Wi-Fi network that has no internet, and the next step then fails.

### 4. Send lapin to the rabbit

1. Open a browser at **http://192.168.0.1**. This is the rabbit's own
   setup page.
2. Follow the link to the firmware update: *update the firmware* at the
   bottom of the page, or *Click here for firmware upgrade* on an older
   page. You can also go straight to http://192.168.0.1/u.htm.
3. Choose the `lapin-0.2.sim` file and send it.

The rabbit takes the file, writes it, and restarts by itself. Give it a
minute. Do not unplug it.

### 5. Tell it about your Wi-Fi

Put the rabbit in setup mode again (step 2), join its network (step 3)
and open http://192.168.0.1 once more. The page is now lapin's:

1. Pick your Wi-Fi network in the list. Networks that offer WPA3 are
   marked `WPA3`.
2. Choose **WPA2 / WPA3** as the encryption and type your Wi-Fi
   password. lapin uses WPA3 when your box offers it, WPA2 otherwise.
3. Enter the address of your server, for example `192.168.1.10/vl` for a
   clapier at 192.168.1.10
   ([clapier's README](https://github.com/synthe-se/clapier) explains
   how to start one).
4. Save. The rabbit restarts and joins your network.

A rabbit that was already set up keeps its settings through the update,
and moves to WPA3 by itself if your box offers it. If it stays on WPA2,
type your Wi-Fi password in again here and save.

### 6. Check

In clapier's web page, your rabbit shows `lapin0.2` as its firmware.
From then on, updates arrive over the network: no button, no setup
mode.

### If you prefer a command line

clapier ships a small tool that does step 4 for you, once you have
joined the rabbit's network:

    flash-nabaztag lapin-0.2.sim

It sends the file to the same update page.

### If something goes wrong

- **The rabbit shows a network called `Nabaztag-secours-…`.** That is
  lapin's rescue program: the update did not finish, and the rabbit is
  asking for the file again. Join that network (no password, mobile data
  off), open http://192.168.0.1, send **`lapin-0.2.bin`** (the `.bin`
  file of the release this time), and press the button on the rabbit's
  head when the page asks.
- **Nothing for five minutes.** Unplug the rabbit and plug it back in,
  once.
- **Still nothing.** The power was probably cut in the second that
  matters. The rabbit can be brought back with a JTAG probe:
  [docs/jtag-debrick.md](docs/jtag-debrick.md). Once lapin is in, an
  update can no longer do this.

## What lapin changes

| | The old firmware | lapin |
|---|---|---|
| Wi-Fi security | WEP, WPA (WPA2 in this repository's C firmware) | WEP, WPA, WPA2, WPA3 |
| A failed update | a rabbit that no longer starts | the rescue program asks for the file again |
| Updates | setup mode, by hand | over the network |
| An access point that goes away | noticed after two minutes | noticed in three seconds |
| Scanning for networks | 5 seconds | 2 seconds |
| Running the rabbit's programs | | about 1.7 times faster |

lapin runs the rabbit's existing programs (its "bytecode") without a
change, so everything written for the rabbit keeps working. Where the
old firmware had defects (a rabbit deaf after one long frame, keys cut
short, frames accepted without the key), lapin fixes them, and each fix
has a test.

**Which firmware is my rabbit running?** Ask it:

    garenne-ctl --ip <your rabbit's address> lapin

    LAPN lapin0.2 up=1 link=wpa3 pw=1 key=10 akm=0004 over=0100 sel=1 ofail=0 strikes=0 held=1

That line is the firmware's identity card: its name, and what its Wi-Fi
link really runs on (`link=wpa3`). An older firmware answers that it
has none.

## How it was made: an emulator first

Nobody wants to test a firmware on the only rabbit in the house. So the
first thing built here was **nabemu**, a program that pretends to be
the rabbit: its processor, its memory, its flash chip with its real
timings, its Wi-Fi stick, its ears, its button, its sound chip and its
tag reader. It also pretends to be the world around the rabbit: Wi-Fi
access points of every kind, a home network, a server, and power cuts.

The firmware cannot tell the difference. The exact file that goes into
a rabbit runs in the emulator, on a laptop, in seconds.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/nabemu-dark.png">
  <img src="docs/nabemu.png" alt="nabemu in a browser: lapin running in an emulated rabbit that has joined its Wi-Fi network, with its ears, its button, a tag for its nose, the access points around it and its serial console">
</picture>

That made three things possible:

- **Proving lapin does what the old firmware does.** The same test
  suite, about 270 tests, runs on both firmwares.
- **Rehearsing the dangerous parts.** The first update was run with the
  power cut at dozens of points, to see what a rabbit would be left
  with each time.
- **Finding what no one would see on a desk.** Hours of running,
  crowded Wi-Fi, access points that restart, hostile frames: ten hours
  of feeding the Wi-Fi code random frames found seven bugs.

You can try it yourself, and even drive a rabbit by hand in a browser:

    cd lapin && ./build.sh                                        # build lapin (nightly Rust)
    cd tools/emu && cargo test --release                          # every test, on lapin
    cd tools/emu && NABEMU_FIRMWARE=r3 cargo test --release       # the same tests, on the old firmware
    cd tools/emu && web/build.sh && cd web && bun run dev         # a rabbit in your browser

[tools/emu/README.md](tools/emu/README.md) says what is modelled and how
far each number can be trusted. The emulator is not the rabbit, and the
last word always came from the real one: that is how we learned that a
Freebox announces WPA3 in a way lapin did not read yet. The emulator
then learned to announce it the same way, lapin learned to read it, and
the rabbit joined with WPA3 the same night.

## In this repository

| | |
|---|---|
| `lapin/` | the firmware, in Rust ([its README](lapin/README.md)) |
| `tools/emu/` | nabemu, the emulator, and the tests |
| `docs/first-flash.md` | the update in every detail, and what a power cut costs at each moment |
| `docs/jtag-debrick.md` | bringing back a rabbit that no longer starts |
| `src/`, `sys/`, `mtl/` | the old firmware, in C: Violet's sources ported to GCC, kept for reference and to compare lapin against |

### Build lapin yourself

    cd lapin && ./build.sh

It needs a nightly Rust toolchain and makes `target/lapin-full.bin`,
the file a rabbit takes (the release's `lapin-0.2.bin`). The `.sim` is
the same file wrapped the way the update page expects, made by
`tools/mkfirmware`.

## Thanks

To Violet, who made the rabbit and published its sources; to
[RedoXyde](https://github.com/RedoXyde/nabgcc), whose port to GCC this
repository started from; and to everyone who kept a rabbit on a shelf
for twenty years.
