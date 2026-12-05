# The first flash of lapin on a rabbit

The README's walkthrough is the short of it: the rabbit's own update
page, from any firmware. This is the long of it: what happens in the
flash at each moment, what a power cut costs there, and the other way
in, which the first rabbit took.

**By the update page** (setup mode, http://192.168.0.1/u.htm), the
firmware that runs writes the whole image itself, from the first
sector, its watchdog unfed: item 6 below. It ends on lapin with the
flash's typical timings (the old firmware writes it all) and with the
manual's slowest (it is bitten past the rescue core, which finishes
from the external RAM), from RedoXyde's nabgcc of 2018 as from the C
firmware of this repository (`tools/emu/tests/update_page.rs`).
From Violet's own firmware it was done once on a real rabbit (below,
2026-12-05); the emulator runs it with Violet's boot bytecode 0.0.0.12
when that image is in `artifacts/`.

**Over the air**, from the C firmware (r3) the rabbit runs, as any update
clapier sends: no JTAG anywhere. Garenne has the C firmware write the
rescue core alone, half a second unfed instead of two: the rest of this
page. Nothing here happens without Léonard's
go. Measurements on Garen, if any are wanted, are made from the running
C firmware with a bytecode, and only with his yes.

## Done once: Garen, 2026-11-30

The procedure below, with no console attached. `fwcheck` verified the
image, `fw` sent it, and the rabbit was back on clapier 39 s later with
no rescue network in between: step 4's expected course, so the external
RAM does keep the image across r3's watchdog reset. Then, the same
night, two updates of lapin by lapin (back in 9 s each), and the rescue
core alone offered and refused with nothing written.

What it taught, now in the procedure:

- **Know which firmware runs before and after.** lapin carried r3's
  boot bytecode and sent the server the same `b=`; the setup network
  has the same name under both. Since `lapin0.1` the build names itself
  (`b=lapin0.1`) and `garenne-ctl --ip <rabbit> lapin` returns the
  firmware's identity card, or `no identity card` from the C firmware.
- **Know which garenne the rabbit runs.** Garen ran a build of another
  branch than the release; `garenne-ctl ping` gives the version, the
  server's log the size of the `bc.jsp` it served.
- **The setup network proves nothing.** "NabaztagXX" comes after 2 s of
  the button under both firmwares; the rescue network takes the button
  down for 21.5 s from power-on, or the core's own gesture.
- **WPA3 took a second look.** The access point, a Freebox, offers it
  in an RSN override element only (the card's `over=0100` beside
  `akm=0004`), and lapin first joined with WPA2. It reads the override
  elements since (`lapin/core/src/wifi.rs`, RSN overriding), and the
  card then said `link=wpa3 sel=1 held=1`: the first WPA3 link on a
  real stick, the frames protected by the firmware itself. Still to be
  told by a rabbit: the rescue core's two gestures and the console's
  lines. Told since: the update page (once from Violet's firmware,
  below) and the rescue network (a rabbit unplugged in the middle of an
  update came back through it).

## Done once: the second rabbit, 2026-12-05

It came with Violet's factory firmware, boot bytecode 0.0.0.10 (older
than the 0.0.0.12 the emulator's tests use). Its update page
(`/u.htm`), opened in Firefox on an Android phone, was sent lapin 0.1's
`.sim`; the rabbit restarted by itself in about 40 seconds, and no
`Nabaztag-secours` network appeared. It now answers
`LAPN lapin0.1 up=1 link=wpa3 ... held=1` on its home network. Whether
the old firmware wrote the whole image or the rescue core finished it
from the external RAM is not known.

## What is settled in the emulator

Each line names the test that shows it.

1. **The first image is `lapin-full.bin`**, the one every later update
   is too (`lapin/build.sh`): the frozen rescue core in its 20 KB, then
   the application with its header (length, CRC-32, entry). Nothing is
   packed any more. **The rescue core is frozen**: every image carries
   the one committed in `lapin/rescue/core.bin`, not one built from the
   sources, so the core Garen gets is the one every later
   `lapin-full.bin` carries, and no ordinary update ever rewrites the
   first sectors. A lapin rabbit refuses an ordinary image with another
   core (`hardening::an_ordinary_image_with_another_rescue_core_is_refused`);
   a new core goes in only from an image built `./build.sh
   --core-update` (trailer "LAPU"), deliberately, with the risk of item
   5 (`hardening::a_new_rescue_core_marked_for_update_is_written`).
   **Before the first flash, freeze the core of the build that goes:**
   `cd lapin && ./build.sh --refreeze`, commit `lapin/rescue/`, then
   build again; `build.sh` says when the sources would build another
   core than the frozen one.
2. **Garenne hands r3 the rescue core alone.** garenne (clapier's
   `garenne/fw.mtl`, since clapier 0.5.0)
   streams the image into one string, checks it as before, and, when it
   is a lapin image ("LAPA" at 20 KB), calls `flashFirmware` twice:
   first with `strsub` of its first 20 KB, the rescue core, then with
   the whole image. r3 writes the first and never comes back; lapin
   refuses the core alone and returns, as r3's `sysFlash` returns on an
   image it refuses (`rescue::the_rescue_core_alone_is_refused_and_the_bytecode_goes_on`),
   then takes the whole image as any update
   (`rescue::garennes_two_calls_update_a_lapin_rabbit`). No test of
   which firmware runs is needed. r3's sysFlash checks (a length from 4
   KB to 124 KB, five `ldr pc` vectors) take the core: it opens on the
   same vectors.
3. **The watchdog during r3's write.** r3's routine does not feed it
   (it sets the pause bit without the unlock). It now writes five
   sectors: 332 ms with the flash's typical timings, the watchdog
   unfed 335 ms of its 2097 (1762 ms to spare); 472 ms at the manual's
   slowest, 50 ms an erase and 40 µs a word, unfed 475 ms (1622 ms to
   spare) (`first_flash::r3_writes_the_rescue_core_alone_and_the_core_writes_the_application`,
   which fails past half the period). The packed first image this
   replaces took 1380 and 1940 ms, 157 ms to spare at the slowest, and
   was 18 bytes short of a sector more. Then r3 restarts by its own
   watchdog reset (256 µs, `flash_uc`), interrupts off since the write
   began: nothing runs between the write and the reset, and its write
   buffer (`buffer_temp`, `.extbss`, below 0xD000_8000) lies below its
   bytecode heap (0xD001_0000 to 0xD00D_8000), where the image is.
4. **The first start.** The rescue core finds no application in the
   flash (from 20 KB on, the flash still holds r3's code). Before it
   uses any of the external RAM itself (its buffers there, from
   0xD000_0000, are only used once the rescue network comes up; the
   startup clears none of them), it looks at every word of the external
   RAM for an image whose first 20 472 bytes are its own and whose
   application checks (length, entry, CRC-32), the lowest one found
   (`boot::image_in_ram`). r3's heap holds one whole copy at least;
   the copy r3 wrote the core from is 20 KB long and not taken. It
   clears the copy's first word (so that an application the flash will
   not take is tried once, not at every start), and writes the
   application with lapin's own routine, which feeds the watchdog
   (70 ms unfed at most), then restarts into lapin: 1.7 s typically,
   2.3 s at the slowest. The console says `secours: image found in
   RAM`. An image damaged in the RAM (a byte of its application, or of
   its copy of the core) is not installed, nothing is written: the
   rescue network (`first_flash::a_damaged_image_in_the_ram_is_not_installed`).
   Found wherever it lies (`first_flash::the_image_is_found_anywhere_in_the_ram`).
   A restart in the middle of the core's write (none should come: it
   feeds the watchdog) leaves the rescue network
   (`first_flash::a_restart_during_the_cores_write_tries_the_image_once`).
5. **Power cuts.** During the core's write of the application, at
   every 32nd of its flash operations
   (`first_flash::a_power_cut_during_the_cores_write_of_the_application`):
   the external RAM goes with the power, so the rescue network, from
   where a phone sends `lapin-full.bin` (written at a press of the
   rabbit's button, procedure, step 5); after its last operation,
   lapin. Never dead. During r3's write, at every 16th of it
   (`first_flash::a_power_cut_during_r3s_write_of_the_rescue_core`):
   **still fatal, and pinned as a Known defect: a cut during those
   0.35 s, while r3 writes the rescue core itself, leaves a dead
   rabbit.** Nothing on lapin's side can change that: r3 writes from
   the first byte, and there is one rescue core. A cut just after r3's
   last operation: the core whole, the RAM lost, the rescue network.
6. **r3 handed the whole image** (a garenne that does not cut out the
   core, v0.4.0 and before): r3 writes from sector 0, so the core is
   whole after the same 0.35 s. With the typical timings r3 writes all
   29 sectors, unfed 1990 ms of 2097, and lapin runs; at the slowest it
   is bitten after 21 577 of 29 354 operations, in the application,
   and the rescue core writes the application from the RAM, which the
   bite left as it was: lapin either way
   (`first_flash::r3_handed_the_whole_image_ends_on_lapin_even_when_bitten`).
   Power cuts past the core: the rescue network; at the end, lapin
   (`first_flash::a_power_cut_during_r3s_write_of_the_whole_image`).
   So garenne's core first is a margin, not a condition: it takes the
   unfed write from 2 s to 0.5 s, and keeps r3 from being bitten in
   the middle of an erase or a program, whose effect on a real sector
   only the rabbit can tell (lapin's routine reads every sector back
   and writes it again if it must).
7. **A power-on is told from a watchdog restart** by INTST.RSTSTATUS
   (manual table 11-2: set by the watchdog's overflow, cleared by a
   power-on), read before the watchdog's start clears it, once it has
   been seen set: from then on a power-on never counts as a failed
   start even if the RAM kept the counting words, and a watchdog
   restart counts even if they were lost
   (`rescue::a_power_on_is_no_failed_start_even_if_the_ram_kept_its_words`,
   `rescue::a_watchdog_restart_counts_even_if_the_ram_lost_its_words`).
   Until it has been seen set, a start that finds the words kept counts
   as a watchdog restart, so a chip that never sets it still reaches
   the rescue core after three failed starts
   (`rescue::a_chip_that_never_sets_rststatus_still_reaches_the_rescue_core`).
   The application prints how each start came:
   `start 70 01`, in hexadecimal: the flags (10 RSTSTATUS set, 20 the
   RAM kept the words, 40 RSTSTATUS seen set), then the failed starts.

   **"Well" means the server reached.** The application confirms
   itself to the rescue core once the boot bytecode has started the
   bytecode its server sent, or when the server sends a firmware or
   the bytecode asks for a restart; a start that has not reached its
   server after ten minutes as a station restarts unconfirmed, and
   after three such starts the rescue core takes over
   (`rescue::an_application_that_never_reaches_its_server_is_taken_back`).
   Time in setup mode (the rabbit's own network) does not count
   (`rescue::setup_mode_is_no_server_out_of_reach`). The price: a
   server or a box down for more than half an hour sends a healthy
   rabbit to its rescue network, which gives the application its three
   tries again after ten minutes without a visit, and so on until the
   server answers: never a dead rabbit, but a red one meanwhile.
8. **The rescue core against harsher hardware than the emulator's
   default**: a root hub interrupt that stays up while a change bit is
   set (`NABEMU_RHSC_LEVEL`), a USB interrupt line slow to fall, which
   makes illegal interrupts (`NABEMU_IRQ_LAG`), a stick that refuses
   its first requests, answers its firmware's start late, fails a
   bring-up once, loses a packet, is unplugged (`c_audit`). Every suite
   passes with the first two on, r3's and lapin's.
9. **The watchdog from the rescue core's first instruction**, through
   the clock's switch and the application's check; the pins at rest
   before that check, at 11 ms as in the C (`c_audit::pins_and_watchdog_are_set_up_before_the_application_is_checked`).
10. **The rescue core never restarts in a loop on one failed transfer**:
   a failed bring-up gets two more tries; without a stick it hands back
   to the application, or tries again in five seconds.
11. **A restart with the stick powered** (a watchdog restart, RSTOUT_N):
   the stick's beacon registers are cleared at start, so the rescue
   network does not go on beaconing under the application (`c_audit::the_rescue_networks_beacons_stop_with_the_application`).
12. **The settings sector** (the server's address, the network) is left
   alone by r3's write: the core ends below it, and so does
   `lapin-full.bin`, which the core writes. lapin reads the
   C's settings as they are (`setup`, `join`).
13. **Flash wear**: an update rewrites only the sectors that change.
14. **Sound, tag reader, volume wheel**: as the C, or better where the
   C is wrong (`docs/lapin-inside.md`, deliberate differences).
15. **The stick's radio chip.** The radio types were researched and
    named: Garen's module is an MSI MS-6877 (RT2571WF), whose FCC photos
    show an RT2528L, and r3's own driver marks the RT2528 "notre carte"
    (`src/usb/rt2501usb.c:466`). lapin tunes all four as r3 does
    (`rt2501usb.c:134-190`, `:414-531`, `:591-655`): the RT2528 and the
    RT5226 on one set of synthesiser words, the RT5225 and the RT2527 on
    another, with the RPI mode bit and the smart mode bit cleared for
    those two, and the antenna's R4 bit 5 clear for the two that also
    do 5 GHz; the same words as Linux's rt73usb on 2.4 GHz. The
    emulator's stick reports each type and tunes only on its own words:
    lapin writes, for each, the words and baseband registers r3 writes
    (`lapin::every_radio_chip_is_tuned_as_r3_tunes_it`), joins
    (`lapin::a_stick_with_any_radio_joins`) and raises its rescue
    network (`lapin::the_rescue_network_comes_up_on_any_radio`); a type
    no RT2573 carries is refused by name before anything is written to
    the radio (`lapin::a_stick_with_a_radio_it_cannot_tune_is_refused`).
    lapin prints the type at boot (`wifi <address> radio NN`).

## What only the rabbit can tell

What the emulator assumes and Garen alone can confirm, with what to
read on the console (115200 baud) or to watch:

- **The stick as an access point.** The rescue network (and the setup
  page's) rests on the RT2573 beaconing and answering as an access
  point; r3's setup mode does the same.
- **Its radio type**: `wifi <address> radio NN` at boot (item 15).
- **RSTSTATUS**: set by a watchdog reset and kept across it, cleared by
  a power-on and by the key write to INTST: the `start` line's flags after a
  power-on lack 10, after a restart have it (item 7).
- **The internal RAM across a watchdog reset**: flag 20 in the `start` line after a
  restart; without it the rescue core never counts beyond one failed
  start (the button still brings it).
- **The external RAM across a watchdog reset**: the first flash rests
  on it (items 3, 4). The static RAM is on the board's own supply and
  the reset drives only the processor's pins, so nothing should clear
  it; the emulator keeps it across a watchdog reset and loses it at a
  power cut (`Soc::reset`, `Soc::power_cycle`). If the real board
  loses it, the first flash ends on the rescue network, never on a
  dead rabbit: the core finds nothing, says `secours: no application`,
  raises "Nabaztag-secours-XXXX", and a phone sends `lapin-full.bin`
  (procedure, step 5). The console tells which at the first start:
  `secours: image found in RAM` (kept) or `secours: no application`
  (lost). To know before, from r3, with Léonard's go: a bytecode that
  allocates a string of 600 KB (`strnew`, which r3 does not clear),
  fills it with a pattern, and `reboot`s (r3's `reset_uc`, the same
  watchdog reset in 256 µs as after `flash_uc`); then, served on the
  next start, a bytecode that allocates the same string again, looks
  for the pattern in it with `strfind`, a slice at a time, and prints
  on the console how much of it came back.
- **The flash**: its real erase and program times, aged sectors (each
  sector is read back after it is written, three writes at most), what
  it reads while FLWE is set (lapin never reads it then), and the
  write without an erase of a sector all ones that an interrupted
  erase left.
- **The clock**: APB at 32 MHz once switched, so the watchdog's period
  is 2.1 s.
- **The stick's power across a watchdog reset** (item 21).
- **WPA3 on the real stick.** On a WPA3 link the stick holds no key
  and the firmware protects the frames itself: the stick must send a
  frame handed over already protected as it is, and hand up, as they
  came, the protected frames it has no key for. No real RT2573 has
  done it under this firmware. A WPA3 link holds once a data frame
  from the access point to the rabbit has been opened under its key
  (the address it is handed, an answer to anything it sent). Until one
  has, since the start: a WPA3 link that came up, stayed up ten
  seconds or more and brought none counts when the bytecode joins
  again (it does every twenty seconds without an address), and after
  three of them a network that offers WPA2 as well (Léonard's does) is
  joined with it, the stick encrypting as under r3
  (`station::wpa3_that_never_holds_gives_way_to_wpa2_where_offered`).
  The console says so, about a minute after the start: `wifi: WPA3
  never held, WPA2 where offered`; nothing if WPA3 holds. Only links
  that came up count: an attempt ended before its keys, which anyone's
  frame in clear can do, does not
  (`station::attempts_that_never_came_up_do_not_bring_wpa3_down`), so
  the line does say something about the stick (or about someone
  jamming the link three times over). Once a WPA3 link has held,
  nothing falls back until the next start.
- **A phone on an open 802.11b network with no internet**: some phones
  leave such a network, or send the page's request over their mobile
  data. Turn the phone's mobile data off before joining
  "Nabaztag-secours-XXXX".

16. **The receive descriptor's IV words** (2 and 3, read as rt73usb
    reads them; r3 never did). If the chip leaves them zero, the replay
    check must fail safe (the station's side). lapin prints the first
    four on the serial port (`wifi rx iv ...`).
17. **The root hub's interrupt**, edge or level: both are handled.
18. **The flash's real erase time**: between the typical and the
    manual's maximum, both covered by items 3 and 6.
19. **The watchdog's pause bit**: if the real chip does pause the
    watchdog under r3's write (the manual says it should not without
    the unlock), the write simply takes its time.
20. **The ring oscillator's frequency** before the clock's switch: the
    watchdog only runs slower on it.
21. **Whether the stick keeps its power across a watchdog restart**:
    handled either way (item 11).
22. **The VS1003's end of stream**: lapin sends the 2048 zeros the data
    sheet asks for; heard on a real speaker only.
23. **The tag reader's timings** follow the C's; the CRX14 waits are
    ridden out by retrying, as the C does.

## The procedure

1. Léonard's go, then Garen on mains power, on a stable supply, its
   network up, clapier reachable. Check that the head button works
   (under r3, any press garenne reacts to): the rescue network writes
   an image only at a press of it, and the core's own way in is a
   gesture on it.
   Ask the rabbit what it runs: `garenne-ctl --ip <rabbit> ping` (the
   garenne) and `lapin` (the firmware: `no identity card` is the C
   firmware, or a garenne before 0.15, which answers `err unknown
   command`).
2. `cd lapin && ./build.sh`: it makes `target/lapin-full.bin` and
   prints how much of the flash it leaves free. Run
   `tools/emu/tests/first_flash.rs` on that build, with the garenne
   that goes (`NABEMU_GARENNE`): `the_real_garenne_takes_r3_to_lapin`
   must run, not skip. Garen must run that garenne first (a release of
   clapier's `lapin-first-flash` branch); with an older one r3 writes
   the whole image, which item 6 shows ends on lapin too, with the
   watchdog's margin gone.
3. clapier sends `lapin-full.bin`, once, as it sends any firmware
   (`fw /vl/... LEN ADLER32`). garenne logs `lapin image, rescue core
   first, FLASHING`; r3 writes the core (0.35 s, 0.5 s at the slowest
   flash) and restarts. **Do not touch the power in that first
   second** (item 5).
4. Expected: the console says `secours: image found in RAM`, the rescue
   core writes the application (about 2 s, one restart), then lapin
   starts (its bytecode, then the network); within a minute the rabbit
   is on its network and asks clapier for garenne (`b=lapin0.1` in the
   request). From then on clapier sends lapin `lapin-full.bin` as any
   update. `garenne-ctl --ip <rabbit> lapin` must answer a line that
   opens on `LAPN`: the firmware's identity card, with what its link
   runs on.

   Once lapin runs, prove the way back, once: power off, then on with
   the button held 20 seconds (longer than the setup's 2 and the
   factory test's 8). The network "Nabaztag-secours-XXXX" must appear;
   from a phone (mobile data off), join it, open http://192.168.0.1,
   check the page, then follow "Redémarrer sans rien changer": lapin
   starts again. Note what the console said at each start (the
   `start:` and `wifi` lines).

   Then the rescue core's own way in, which asks nothing of the
   application: power off, then on with the button held, let it go and
   press it again, each within a second and a half. The same network
   must appear (`secours: asked for`), with no `lapin 0.1` before it.
   (A button held on at power-on reaches the application a second and
   a half later than before: the 20 seconds above are 21.5.)
5. If instead the network "Nabaztag-secours-XXXX" appears (a write cut
   short, the image lost from the RAM or damaged there): from a phone,
   join it (open,
   DHCP), open http://192.168.0.1 and send `lapin-full.bin`. The page
   says the image is received and the rabbit turns blue: press its
   button within the minute (the network is open, the press is what
   says the image is wanted). The core writes the application and
   starts it. Without a press the image is dropped and the rabbit is
   red again: send it once more.
6. If neither within five minutes: power off, on again once. If still
   nothing, the rabbit waits for the bench; do not retry blindly.

## Going back to the C

From lapin's application, as any update: clapier sends the C
firmware's image (r3's, as the rabbit ran it) by `flashFirmware`.
lapin writes the C firmware's image whole, from the first byte: the
same window as item 5, the other way (a cut in its first moments
leaves no firmware at all), a documented exception to "never dead".
It knows the C's image by the eight vector words every C build opens
on (`sys/asm/init.s`) and their literals in the flash; anything else
that is not a whole lapin image is refused
(`hardening::a_cut_image_from_another_build_is_refused`). The rescue core's page takes lapin
images only: from the rescue network, the way back is lapin first,
then the C from lapin.
