//! Firmware for the Nabaztag:tag: the board, the Wi-Fi stick, and the
//! Metal machine running the boot bytecode, as the C firmware did.

#![no_std]
#![no_main]

use core::mem::MaybeUninit;

use lapin_core::rng::Pool;
use lapin_core::tls::Tls;
use lapin_core::wifi::{Mode, State, Station};
use lapin_fw::host::natives::SLOTS;
use lapin_fw::host::{Board, SCAN_RESULTS};
use lapin_fw::wifi::rt2573::Stick;
use lapin_fw::{board, clock, codec, ears, first, i2c, timer, uart, watchdog};
use lapin_metal::{Host, Memory, ScanResult, Vm};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    lapin_fw::panicked()
}

/// The bytecode every rabbit starts with, packed (`build.rs`, upkr's
/// format, `lapin_core::upkr`): unpacked at power-on straight into the
/// machine's memory, where it runs, and checked there against the CRC-32
/// of what was packed.
static BOOT_PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/boot.upkr"));
const BOOT_CRC: u32 = include!(concat!(env!("OUT_DIR"), "/boot_crc.rs"));
const BOOT_LEN: usize = 22658;

// NOLOAD sections, all of them (common.x): the initialisers below are
// what Rust is told; on the board each holds what the RAM held at
// power-on, every bit pattern a valid value of its type. The machine's
// memory is where r3 has its own, uninitialised as well (a new string
// shows what lay there, on both); the others are buffers filled before
// they are read (the scan results up to their count).
#[unsafe(link_section = ".vmem")]
static mut MEMORY: Memory = Memory::ZEROED;
#[unsafe(link_section = ".xram.station")]
static mut STATION: MaybeUninit<Station> = MaybeUninit::uninit();
#[unsafe(link_section = ".xram.stick")]
static mut STICK: MaybeUninit<Stick> = MaybeUninit::uninit();
#[unsafe(link_section = ".xram.frame")]
static mut FRAME: [u8; 2400] = [0; 2400];
#[unsafe(link_section = ".xram_high.scan")]
static mut SCAN: [ScanResult; SCAN_RESULTS] = [lapin_fw::host::SCAN_NONE; SCAN_RESULTS];
#[unsafe(link_section = ".xram_high.inbox")]
static mut INBOX: [u8; lapin_fw::inbox::SIZE] = [0; lapin_fw::inbox::SIZE];
#[unsafe(link_section = ".xram_high.tls")]
static mut TLS: [Tls; SLOTS] = [const { Tls::new() }; SLOTS];

#[unsafe(no_mangle)]
extern "C" fn main() -> ! {
    lapin_fw::start::link();
    clock::init();
    lapin_fw::init();
    i2c::init();
    codec::init();
    ears::init();
    uart::init();
    uart::write(b"lapin 0.2\n");
    start_report();

    let mut vm = machine();
    // A newly written application that has not reached its server yet
    // opens the setup network by itself: at once when the settings
    // name no network, else after a minute as a station without a
    // link, or a minute with one and no bytecode from its server
    // (`first.rs`).
    let mut first = first::pending();
    if first && first::no_network() {
        uart::write(b"lapin: first start, no network set: setup\n");
        vm.host.press_once();
    }
    start_bytecode(&mut vm);
    // For a first start: since when the stick has been a station (or
    // since the start), or has held its link, once it has one.
    let mut waiting_since = timer::millis();
    let mut linked = false;
    let mut confirmed = false;
    // Since when the stick has been a station (or since the start).
    let mut station_since = timer::millis();
    // The button held from the start for 20 seconds asks for the rescue
    // core (longer than the setup's 2 and the factory test's 8): the way
    // in for an application that starts but cannot take an update.
    let mut held = board::button();
    loop {
        vm.main_loop_once();
        held &= board::button();
        if held && timer::millis() > 20_000 {
            lapin_fw::boot::Slots::ask_rescue();
            watchdog::reset_now();
        }
        if first {
            let station = &vm.host.station;
            let up = station.state == State::Run;
            if vm.loaded != 0 {
                // Its server sent a bytecode and it runs: the settings
                // work, all of them.
                first::reached();
                first = false;
            } else if station.mode == Mode::Master {
                waiting_since = timer::millis();
                linked = false;
            } else if up && !linked {
                // The link is up: a minute more, for the server.
                waiting_since = timer::millis();
                linked = true;
            } else if timer::since(waiting_since) > first::WAIT_MS {
                // The bytecode again, from its start, the button read
                // pressed: its setup mode.
                uart::write(if up {
                    b"lapin: first start, no server: setup\n".as_slice()
                } else {
                    b"lapin: first start, no link: setup\n".as_slice()
                });
                // A link it holds is let go first: the bytecode waits
                // for an idle stick before it makes it an access point.
                vm.host.net_set_mode(0, None, 0);
                vm.host.press_once();
                start_bytecode(&mut vm);
                waiting_since = timer::millis();
                linked = false;
            }
        }
        // The server reached (the boot bytecode started the bytecode it
        // sent): the application is well, the rescue core can forget
        // the restarts before (lapin_fw::boot). Not reached after
        // UNREACHED_MS as a station: restart without saying so, and
        // after three such starts the rescue core takes over.
        if !confirmed {
            if vm.loaded != 0 {
                lapin_fw::boot::Slots::confirm();
                confirmed = true;
            } else if vm.host.station.mode == Mode::Master {
                station_since = timer::millis();
            } else if timer::since(station_since) > UNREACHED_MS {
                uart::write(b"lapin: no server\n");
                watchdog::reset_now();
            }
        }
    }
}

/// Start the boot bytecode, from its first instruction.
#[inline(never)]
fn start_bytecode(vm: &mut Vm<'static, Board>) {
    // All of it comes out: build.rs unpacks it once to be sure, and the
    // rabbit checks what it got. A boot bytecode that does not check (a
    // flash gone bad under a CRC that held, a decoder the compiler got
    // wrong) is not run: a restart that counts as failed, and after
    // three the rescue core.
    vm.boot_with(BOOT_LEN, |memory| {
        let n = lapin_core::upkr::unpack(BOOT_PACKED, memory);
        if n != BOOT_LEN || lapin_fw::boot::crc32(memory) != BOOT_CRC {
            uart::write(b"lapin: boot bytecode damaged\n");
            watchdog::reset_now();
        }
        n
    });
}

/// How long a start may go without reaching its server, its stick a
/// station, before it restarts unconfirmed. Long enough for a box and
/// its line to come back after the power cut that also restarted the
/// rabbit (a few minutes); three such starts, half an hour without a
/// server, hand over to the rescue core, which gives the application
/// its three tries again after ten minutes without a visit. The time
/// as an access point (the setup page's network, no Wi-Fi set up yet)
/// does not count: a rabbit waiting to be set up stays as it is.
const UNREACHED_MS: u32 = 10 * 60 * 1000;

/// How this start came, as the rescue core found it (`boot::Slots`),
/// for the serial console, "start FF NN" in hexadecimal: the flags
/// (`boot::BITTEN` 10, RSTSTATUS said the watchdog; `KEPT` 20, the
/// internal RAM kept the counting words; `TRUSTED` 40, RSTSTATUS has
/// been seen set), then the failed starts counted. What a real rabbit
/// says here checks the manual's table 11-2.
fn start_report() {
    let (flags, failed) = lapin_fw::boot::Slots::report();
    uart::write(b"start ");
    uart::hex8(flags as u8);
    uart::write(b" ");
    uart::hex8(failed as u8);
    uart::write(b"\n");
}

/// The machine on its board. Out of line: what building it takes on
/// the stack is given back before the bytecode runs, the machine alone
/// stays (in the internal RAM, where the collector wants it).
// `&mut *&raw mut` is how a static is borrowed once, by hand.
#[allow(clippy::deref_addrof)]
#[inline(never)]
fn machine() -> Vm<'static, Board> {
    // SAFETY: each of these is taken once, here, before anything else
    // can reach it.
    let (station, frame, scan, stick_slot, memory, inbox, tls) = unsafe {
        (
            (*(&raw mut STATION)).write(Station::new()),
            &mut *(&raw mut FRAME),
            // Read only where a scan wrote it (`Board`): not cleared.
            &mut *(&raw mut SCAN),
            &mut *(&raw mut STICK),
            &mut *(&raw mut MEMORY),
            &mut *(&raw mut INBOX),
            // Cleared in place by `Board::new`.
            &mut *(&raw mut TLS),
        )
    };

    let mut pool = Pool::new();
    // The volume wheel's last bits wander: a first handful of noise.
    for _ in 0..64 {
        pool.mix(board::volume() as u32 ^ timer::millis() << 8);
    }
    // The Wi-Fi stick comes up in the first turn of the main loop, as
    // in the C firmware: the bytecode starts at once, and sees the
    // network broken until then.
    let host = Board::new(stick_slot, station, pool, frame, scan, inbox, tls);
    Vm::new(host, memory)
}
