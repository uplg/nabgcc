//! The emulator skips the turns of a loop that changes nothing
//! (`Machine::skip_idle`). Whatever a firmware does, it must do the
//! same with it as without, to the board cycle: every register write at
//! the same cycle, but the watchdog feeds (which are what a skip leaves
//! out), and the same memories, console, restarts, frames on the air and
//! requests at every tenth of a second. The CPU itself may be at another
//! turn of the same loop at those times: it is not compared.
//!
//! Two runs side by side, one skipping, compared as they go, over the
//! parts of a scenario where something is skipped: r3 joining a WPA2
//! network (the boot, the scan), lapin joining it and fetching garenne
//! (also the handshake, the address, the fetch, garenne's start), and r3
//! writing lapin's first image with the flash's typical and slowest
//! erase (the end of the write under the watchdog, its restart, lapin's
//! start). Then a loop the firmwares do not have: one that jumps back
//! with interrupts masked and opens them inside its turn.

mod common;

use common::{first_then_4242, lapin, on_network, r3, serve, serve_first, wpa2};
use nabemu::soc::{FLASH_ERASE_MAX_MS, FLASH_ERASE_MS, USB_BASE};
use nabemu::{Machine, metal};

/// The watchdog's control register, written by every feed.
const WDTCON: u32 = 0xB7E0_0000;
/// The serial port's registers.
const UART0: std::ops::Range<u32> = 0xB7B0_0000..0xB7B0_0020;
/// The USB controller's registers.
const OHCI: std::ops::Range<u32> = USB_BASE..USB_BASE + 0x1000;
/// How often the two runs are compared.
const LOOK_MS: u64 = 100;

/// Every register a firmware writes: the manual's, the serial port's,
/// the USB controller's.
fn every_register() -> Vec<u32> {
    let mut all: Vec<u32> = nabemu::regmap::REGISTERS.iter().map(|r| r.0).collect();
    all.extend(UART0.step_by(4));
    all.extend(OHCI.step_by(4));
    all.sort_unstable();
    all.dedup();
    all
}

/// The register writes since the last look, but the watchdog feeds.
fn writes(m: &mut Machine) -> Vec<(u64, u32, u32)> {
    let (_, log) = m.soc.trace.as_mut().unwrap();
    log.drain(..).filter(|w| w.1 != WDTCON).collect()
}

/// The frames the rabbit sent on the air.
fn frames(m: &Machine) -> Vec<Vec<u8>> {
    m.radio.borrow().tx.iter().map(|t| t.data.clone()).collect()
}

/// What `a` and `b` disagree on, if anything: the first different
/// register write, or the first different part of the board.
fn difference(a: &mut Machine, b: &mut Machine) -> Option<String> {
    let (wa, wb) = (writes(a), writes(b));
    if let Some(i) = (0..wa.len().max(wb.len())).find(|&i| wa.get(i) != wb.get(i)) {
        let show = |w: Option<&(u64, u32, u32)>| {
            w.map_or("nothing".into(), |&(c, addr, v)| {
                format!("{v:#010x} to {addr:#010x} at cycle {c}")
            })
        };
        return Some(format!(
            "without the skip {}, with it {}",
            show(wa.get(i)),
            show(wb.get(i))
        ));
    }
    let parts: [(&str, bool); 9] = [
        ("internal RAM", a.soc.iram == b.soc.iram),
        ("external RAM", a.soc.xram == b.soc.xram),
        ("USB RAM", a.soc.usb_ram == b.soc.usb_ram),
        ("flash", a.soc.flash == b.soc.flash),
        ("console", a.soc.uart_tx == b.soc.uart_tx),
        ("leds", a.soc.board.leds == b.soc.board.leds),
        ("interrupt lines", a.soc.irq_lines == b.soc.irq_lines),
        ("restarts", a.events == b.events),
        ("frames on the air", frames(a) == frames(b)),
    ];
    let requests = |m: &Machine| m.lan.as_ref().map(|l| l.requests.len());
    parts
        .iter()
        .find(|p| !p.1)
        .map(|p| p.0.to_string())
        .or_else(|| (requests(a) != requests(b)).then(|| "requests".into()))
}

/// Run `a` as it is and `b` skipping, to `to_ms` on the board's clock,
/// comparing them as they go; how many register writes they made.
fn same_with_and_without(name: &str, mut a: Machine, mut b: Machine, to_ms: u64) -> usize {
    // With the interrupt line seen late the emulator does not skip.
    if std::env::var_os("NABEMU_IRQ_LAG").is_some() {
        return 0;
    }
    a.skip_idle = false;
    b.skip_idle = true;
    let skipped = b.skipped;
    for m in [&mut a, &mut b] {
        m.soc.trace = Some((every_register(), Vec::new()));
    }
    let mut t = a.soc.millis();
    let mut seen = 0;
    while t < to_ms {
        t = (t + LOOK_MS).min(to_ms);
        a.run_until_ms(t);
        b.run_until_ms(t);
        seen += a.soc.trace.as_ref().unwrap().1.len();
        if let Some(what) = difference(&mut a, &mut b) {
            panic!("{name}: not the same by {t} ms: {what}\n{}", b.console());
        }
    }
    let skipped = b.skipped - skipped;
    eprintln!("{name}: {skipped} cycles skipped");
    assert!(skipped > 0, "nothing skipped: the test lost its point");
    seen
}

#[test]
fn r3_joining() {
    // r3 skips from its start to its handshake, at 7.8 s, then never.
    let run = || on_network(&r3(), wpa2());
    same_with_and_without("r3", run(), run(), 8_000);
}

#[test]
fn lapin_fetching_garenne() {
    let (Some(lapin), Some(garenne)) = (common::lapin(), common::garenne()) else {
        return;
    };
    // Garenne fetched at 3.9 s.
    let run = || {
        let mut m = on_network(&lapin, wpa2());
        serve(&mut m, garenne.clone());
        m
    };
    same_with_and_without("lapin", run(), run(), 6_000);
}

/// r3 writes lapin's rescue core from 14.5 s, under the watchdog, which
/// restarts it at the end; lapin's rescue core writes the application
/// it finds in the external RAM and restarts at 16.5 s with the typical
/// erase, 17.3 s with the slowest. Nothing is skipped from the write to
/// there (it keeps the processor busy): the runs start just before the
/// core's restart, from a copy, and go on through lapin's start.
fn writing_the_first_image(erase_ms: u64) {
    let Some(full) = lapin() else { return };
    let update = metal::flash_core_then_image(&full, common::RESCUE);
    let mut m = on_network(&r3(), wpa2());
    serve_first(&mut m, &update);
    m.soc.flash_erase_ms = erase_ms;
    m.run_until_ms(16_000);
    let at = m.snapshot();
    let copy = || at.resume_serving(first_then_4242(&update));
    let name = format!("first image, {erase_ms} ms erases");
    same_with_and_without(&name, copy(), copy(), 20_000);
}

#[test]
fn r3_writing_the_first_image() {
    writing_the_first_image(FLASH_ERASE_MS);
}

#[test]
fn r3_writing_the_first_image_at_the_slowest_erase() {
    writing_the_first_image(FLASH_ERASE_MAX_MS);
}

/// An ARM program, hand-assembled: what it needs of an assembler.
struct Asm {
    code: Vec<u32>,
    literals: Vec<u32>,
}

/// Where the literal pool starts.
const LITERALS: u32 = 0x400;

impl Asm {
    fn at(&self) -> u32 {
        self.code.len() as u32 * 4
    }
    fn op(&mut self, op: u32) {
        self.code.push(op);
    }
    /// `ldr rd, =value`, from the pool.
    fn ldr(&mut self, rd: u32, value: u32) {
        let i = match self.literals.iter().position(|&l| l == value) {
            Some(i) => i,
            None => {
                self.literals.push(value);
                self.literals.len() - 1
            }
        };
        let offset = LITERALS + i as u32 * 4 - (self.at() + 8);
        self.op(0xE59F_0000 | rd << 12 | offset);
    }
    /// `str r1, [r0]` of `value` to `addr`.
    fn set(&mut self, addr: u32, value: u32) {
        self.ldr(0, addr);
        self.ldr(1, value);
        self.op(0xE580_1000);
    }
    fn b(&mut self, target: u32) {
        let offset = (target.wrapping_sub(self.at() + 8) >> 2) & 0xFF_FFFF;
        self.op(0xEA00_0000 | offset);
    }
    fn nops(&mut self, n: usize) {
        for _ in 0..n {
            self.op(0xE1A0_0000);
        }
    }
    fn pad_to(&mut self, at: u32) {
        self.nops((at.saturating_sub(self.at()) / 4) as usize);
    }
    fn bytes(mut self) -> Vec<u8> {
        self.pad_to(LITERALS);
        let literals = std::mem::take(&mut self.literals);
        self.code.extend(literals);
        self.code.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

/// The timer's overflow flag, which the interrupt handler clears.
const TMOVF: u32 = 0xB800_1010;

/// A loop that opens the interrupt window for one instruction, masks
/// them again, waits `masked` instructions and jumps back masked: an
/// interrupt that rises in the masked part is pending at the loop's
/// head. The system timer overflows every 65536 board cycles.
fn masked_loop(masked: usize) -> Vec<u8> {
    let mut a = Asm {
        code: Vec::new(),
        literals: Vec::new(),
    };
    a.b(0x40); // reset
    for _ in 0..5 {
        let here = a.at();
        a.b(here);
    }
    a.b(0x200); // the interrupt
    let here = a.at();
    a.b(here);
    a.pad_to(0x40);
    // PLL A at 32 MHz from the 8 MHz crystal, the peripherals' clock the
    // same.
    a.set(0xB700_0008, 0x104);
    a.set(0xB700_000C, 0x01_0101);
    a.set(0xB700_0010, 1);
    // The system timer at level 1, overflowing every 65536 cycles.
    a.set(0x7800_0020, 1);
    a.set(0xB800_1008, 0xF000);
    a.set(0xB800_1004, 1);
    a.op(0xE3A0_0000); // mov r0, #0
    a.op(0xE3A0_1000); // mov r1, #0
    let top = a.at();
    a.op(0xE321_F013); // msr cpsr_c, #0x13: interrupts on
    a.nops(1);
    a.op(0xE321_F093); // msr cpsr_c, #0x93: off again
    a.nops(masked);
    a.b(top);
    a.pad_to(0x200);
    // The handler: the interrupt's number read, the overflow cleared,
    // the level ended, back.
    a.ldr(2, 0x7800_0014);
    a.op(0xE592_3000); // ldr r3, [r2]
    a.ldr(2, TMOVF);
    a.op(0xE3A0_3001); // mov r3, #1
    a.op(0xE582_3000); // str r3, [r2]
    a.ldr(2, 0x7800_0028);
    a.op(0xE582_3000); // str r3, [r2]
    a.op(0xE25E_F004); // subs pc, lr, #4
    a.bytes()
}

/// An interrupt pending at the head of a loop is no idle turn, even
/// with interrupts masked there: the turn opens them, and the handler
/// runs at the same cycle skipping or not.
#[test]
fn an_interrupt_pending_at_a_masked_loop_head_is_taken_in_time() {
    for masked in [10, 40] {
        let run = || {
            let mut m = Machine::new(&masked_loop(masked));
            m.soc.ohci.device = None;
            m
        };
        let writes = same_with_and_without(&format!("{masked} masked"), run(), run(), 30);
        // The setup's, then two an interrupt, every 2 ms.
        assert!(writes >= 2 * 14, "the interrupts were not taken");
    }
}
