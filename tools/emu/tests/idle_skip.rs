//! The emulator skips the turns of a loop that changes nothing
//! (`Machine::skip_idle`). Whatever a firmware does, it must see and do
//! the same with it as without: the same bytes on its serial port, the
//! same frames on the air, the same restarts, the same requests; and
//! take an interrupt at the same cycle.

mod common;

use nabemu::{Machine, metal};

struct Seen {
    console: Vec<u8>,
    air: Vec<Vec<u8>>,
    events: String,
    requests: usize,
}

fn run(image: &[u8], skip: bool) -> (Seen, u64) {
    let mut m = common::serving(image, &metal::print_number(4242));
    m.skip_idle = skip;
    m.run_until_ms(25_000);
    let seen = Seen {
        console: m.soc.uart_tx.clone(),
        air: m.radio.borrow().tx.iter().map(|t| t.data.clone()).collect(),
        events: format!("{:?}", m.events),
        requests: m.lan.as_ref().unwrap().requests.len(),
    };
    (seen, m.skipped)
}

fn same_with_and_without(name: &str, image: &[u8]) {
    // With the interrupt line seen late the emulator does not skip.
    if std::env::var_os("NABEMU_IRQ_LAG").is_some() {
        return;
    }
    let ((a, _), (b, skipped)) = (run(image, false), run(image, true));
    eprintln!("{name}: {skipped} cycles skipped");
    assert!(skipped > 0, "nothing skipped: the test lost its point");
    assert_eq!(
        String::from_utf8_lossy(&a.console),
        String::from_utf8_lossy(&b.console)
    );
    assert_eq!(a.events, b.events);
    assert_eq!(a.requests, b.requests);
    assert_eq!(a.air.len(), b.air.len(), "frames sent");
    assert!(a.air == b.air, "the frames differ");
}

#[test]
fn r3_sees_the_same() {
    same_with_and_without("r3", &common::r3());
}

#[test]
fn lapin_sees_the_same() {
    let Some(lapin) = common::lapin() else { return };
    same_with_and_without("lapin", &lapin);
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
        let acknowledged = |skip: bool| {
            let mut m = Machine::new(&masked_loop(masked));
            m.soc.ohci.device = None;
            m.skip_idle = skip;
            m.soc.trace = Some((vec![TMOVF], Vec::new()));
            m.run_until_ms(30);
            let at: Vec<u64> = m.soc.trace.unwrap().1.iter().map(|w| w.0).collect();
            (at, m.skipped)
        };
        let ((a, _), (b, skipped)) = (acknowledged(false), acknowledged(true));
        assert!(a.len() >= 14, "the interrupts were not taken");
        assert!(skipped > 0, "nothing skipped: the test lost its point");
        assert_eq!(
            a, b,
            "{masked} masked: the interrupts taken at other cycles"
        );
    }
}
