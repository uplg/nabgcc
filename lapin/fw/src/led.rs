//! The five RGB leds, behind a 16-channel constant-current driver.
//!
//! Each led takes three 7-bit current settings; all fifteen are
//! shifted to the driver in one go, most significant bit first.

use core::cell::Cell;

use crate::{board, irq, spi};

/// The leds as the bytecode numbers them.
pub const NOSE: usize = 0;
pub const LEFT: usize = 1;
pub const MIDDLE: usize = 2;
pub const RIGHT: usize = 3;
pub const BOTTOM: usize = 4;

/// The led at each place of the driver's chain (the nose is last).
const LED_AT: [usize; 5] = [MIDDLE, BOTTOM, LEFT, RIGHT, NOSE];

/// From an 8-bit colour component to a current setting: eyes do not
/// see brightness linearly. Kept as the step from each component to the
/// next, 0, 1 or 2, four to a byte from the low bits up: 64 bytes where
/// the table was 256.
const STEPS: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x01, 0x10, 0x00, 0x01, 0x10, 0x40, 0x40, 0x40, 0x40, 0x10, 0x10, 0x01, 0x11,
    0x01, 0x11, 0x41, 0x10, 0x45, 0x04, 0x11, 0x45, 0x11, 0x45, 0x51, 0x14, 0x45, 0x51, 0x51, 0x51,
    0x52, 0x51, 0x55, 0x85, 0x15, 0x56, 0x55, 0x59, 0x55, 0x59, 0x86, 0x65, 0x96, 0x65, 0x66, 0x66,
];

/// The current setting for the component `c`: the steps up to it.
fn current(c: u8) -> u8 {
    let c = c as usize;
    let mut sum = 0;
    for &b in &STEPS[..c / 4] {
        sum += (b & 3) + (b >> 2 & 3) + (b >> 4 & 3) + (b >> 6);
    }
    let b = STEPS[c / 4];
    for k in 0..=c % 4 {
        sum += b >> (2 * k) & 3;
    }
    sum
}

struct Settings(Cell<[[u8; 3]; 5]>);
// SAFETY: only touched with interrupts held back.
unsafe impl Sync for Settings {}
static SETTINGS: Settings = Settings(Cell::new([[0; 3]; 5]));

/// Get the driver to take bits: its sixteen output switches, or (with
/// `currents`) the current settings.
fn begin(currents: bool) {
    board::PO2.put(board::LED_MODE, currents);
    board::PO4.clear(board::LED_LATCH);
}

/// Have the driver use the bits it took.
fn latch() {
    board::PO4.set(board::LED_LATCH);
    board::PO4.clear(board::LED_LATCH);
}

/// Switch every output on and every current to zero.
pub fn init() {
    begin(false);
    spi::LEDS.transfer(0xFF);
    spi::LEDS.transfer(0xFF);
    latch();
    begin(true);
    for _ in 0..14 {
        spi::LEDS.transfer(0);
    }
    latch();
}

/// Set one led to a colour given as 0xRRGGBB.
pub fn set(led: usize, colour: u32) {
    let rgb =
        [(colour >> 16) as u8, (colour >> 8) as u8, colour as u8].map(current);
    irq::free(|| {
        let mut all = SETTINGS.0.get();
        all[led % 5] = rgb;
        SETTINGS.0.set(all);
        begin(true);
        // Fifteen 7-bit fields in fourteen bytes, in the chain's order,
        // the last seven bits zero.
        let mut bits = 0u32;
        let mut held = 0;
        for led in LED_AT {
            for value in all[led] {
                bits = bits << 7 | value as u32;
                held += 7;
                if held >= 8 {
                    held -= 8;
                    spi::LEDS.transfer((bits >> held) as u8);
                }
            }
        }
        spi::LEDS.transfer((bits << (8 - held)) as u8);
        latch();
    });
}

/// Set all five leds to the same colour.
pub fn set_all(colour: u32) {
    for led in 0..5 {
        set(led, colour);
    }
}
