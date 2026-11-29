//! The rescue core: the first 20 KB of the flash, which the
//! application's updates never write (see `lapin_fw::boot`). It owns
//! the processor's vectors, checks the application at every start and
//! hands over to it; when the application is missing, damaged, or has
//! restarted three times in a row without saying it was well, it raises
//! its own Wi-Fi network and waits for a new image (`lapin_fw::rescue`).

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};

use lapin_fw::boot::{self, MAX_FAILED_BOOTS, Slots};
use lapin_fw::rescue::Rescue;
use lapin_fw::wifi::rt2573::Stick;
use lapin_fw::{board, clock, irq, led, timer, uart, watchdog};

global_asm!(
    r#"
    .section .vectors, "ax"
    .arm
    .global _start
_start:
    ldr pc, =reset
    ldr pc, =undefined_relay
    ldr pc, =trap
    ldr pc, =trap
    ldr pc, =trap
    nop
    ldr pc, =irq_relay
    ldr pc, =trap
    .ltorg

    .section .text.relay, "ax"
    .arm
    /* To whoever runs (the application, or this core): the handlers
       their reset code wrote in the shared words (boot.rs, Slots).
       Every register as it came, the return address included. */
irq_relay:
    sub sp, sp, #8
    str r0, [sp]
    ldr r0, =0x10000008
    ldr r0, [r0]
    str r0, [sp, #4]
    ldmfd sp!, {{r0, pc}}
undefined_relay:
    ldr r0, =0x1000000C
    ldr pc, [r0]
    .ltorg
"#
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    lapin_fw::panicked()
}

const RED: u32 = 0xFF0000;

/// How long the button must stay as it is to count, in milliseconds
/// (its contacts bounce), and how long each half of the gesture below
/// may take.
const STEADY_MS: u32 = 30;
const GESTURE_MS: u32 = 1500;

/// The rescue core's own way in, which asks nothing of the
/// application: the button held when the power comes, let go, and
/// pressed again, each within a second and a half. The application's
/// gestures all hold the button from the start (2 s for the setup, 8 s
/// for the factory test, 20 s to ask for this core): held on, the
/// button is theirs, a second and a half later. An application that
/// starts, feeds the watchdog and never gets to read the button is
/// still left by this one.
fn asked_by_hand() -> bool {
    if !board::button() {
        return false;
    }
    // The millisecond tick, for the time this takes: interrupts go on
    // (their handler is this core's, as in its rescue mode), and are
    // put back as out of reset before anything else runs.
    irq::init();
    timer::init();
    irq::irq_enable();
    let (mut left, mut steady, mut released) = (GESTURE_MS, 0, false);
    while left > 0 && steady < STEADY_MS {
        timer::delay_ms(0);
        left -= 1;
        // Held, then let go (the second half begins), then held again.
        if board::button() == released {
            steady += 1;
        } else {
            steady = 0;
        }
        if steady == STEADY_MS && !released {
            (left, steady, released) = (GESTURE_MS, 0, true);
        }
    }
    irq::irq_disable();
    timer::stop();
    irq::init();
    steady == STEADY_MS
}

#[unsafe(no_mangle)]
extern "C" fn main() -> ! {
    lapin_fw::start::link();
    // Whether the watchdog made this reset, before its start clears it:
    // a power-on is never a failed start.
    let bitten = watchdog::bit_last();
    // The watchdog first of all (on the ring oscillator its period is
    // only longer): whatever hangs from here, the clock's switch or the
    // check of the application, ends in a restart, which counts; and an
    // application that hangs before its own start of it comes back here.
    watchdog::start();
    let failed = Slots::count_boot(bitten);
    // The application finds the clock running and leaves it so.
    clock::init();
    // The pins at rest (amplifier off, codec in reset, ears still) as
    // the C sets them early, before the time the check below takes.
    board::init();
    // As counted, whatever the button says below: the first start
    // after the C firmware wrote this core takes the image it left.
    let counted = failed;
    let failed = if asked_by_hand() { boot::ASKED } else { failed };
    let app = boot::installed_app();
    if let Some(entry) = app.filter(|_| failed < MAX_FAILED_BOOTS) {
        // SAFETY: the application's reset code, at the address its whole
        // and checked header gives; it takes over the processor from
        // scratch, as from a reset.
        unsafe { asm!("bx {0}", in(reg) entry, options(noreturn)) }
    }
    if app.is_none() && counted < MAX_FAILED_BOOTS {
        // The first start after the C firmware wrote this core: the
        // whole image it was sent, if it is still in the external RAM
        // (restarts once written). Before anything here uses that RAM.
        lapin_fw::rescue::install_from_ram();
    }

    lapin_fw::init();
    led::set_all(RED);
    uart::init();
    uart::write(if failed == boot::ASKED {
        b"secours: asked for\n"
    } else if app.is_some() {
        b"secours: the application keeps restarting\n"
    } else {
        b"secours: no application\n"
    });
    let Ok(mut stick) = Stick::bring_up() else {
        uart::write(b"secours: no stick\n");
        if app.is_some() {
            // No network to offer: the application, without one, is
            // still more than a red rabbit. Its three tries again.
            Slots::fresh();
            watchdog::reset_now();
        }
        // Nothing at all to run: try the stick again in a while.
        timer::delay_ms(5000);
        watchdog::reset_now()
    };
    let mut rescue = Rescue::new(stick.mac);
    rescue.start(&mut stick);
    uart::write(b"secours: network up\n");
    rescue.run(&mut stick, app.is_some())
}
