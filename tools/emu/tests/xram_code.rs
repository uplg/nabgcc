//! Native code run from the external RAM: what it costs against the
//! internal flash, in ARM and in Thumb, at each SRAM timing the manual
//! allows (RAMAC's RAMTYPE, FEUL67Q4050-10 7.4.3). The chip has no rule
//! against fetching instructions there (the external RAM sits on the
//! same bus bridge as data, 7.5.4; only bank 0 can be remapped, to the
//! flash, the boot ROM or the internal RAM, 3.5), and the emulator
//! fetches from it as it reads data: each instruction pays the bus.
//!
//! The same code, copied byte for byte, runs from the flash and from the
//! external RAM: straight-line additions, then a counted loop. What is
//! measured is the processor's clocks, waits included.

use nabemu::Machine;
use nabemu::cpu::Bus;
use nabemu::soc::XRAM_BASE;

const BWC: u32 = 0x7810_0000;
const RAMAC: u32 = 0x7810_0008;
/// Where the code goes in the flash, past the jump that leads to it.
const IN_FLASH: u32 = 0x100;

/// 64 additions, then a loop of 64 turns of three instructions, then a
/// branch to itself: (code, instructions run before that branch).
fn program(thumb: bool) -> (Vec<u8>, u64) {
    let mut code = Vec::new();
    if thumb {
        let mut op = |h: u16| code.extend_from_slice(&h.to_le_bytes());
        (0..64).for_each(|_| op(0x3001)); // adds r0, #1
        op(0x2140); // movs r1, #64
        op(0x3001); // adds r0, #1
        op(0x3901); // subs r1, #1
        op(0xD1FC); // bne the adds
        op(0xE7FE); // b .
    } else {
        let mut op = |w: u32| code.extend_from_slice(&w.to_le_bytes());
        (0..64).for_each(|_| op(0xE280_0001)); // add r0, r0, #1
        op(0xE3A0_1040); // mov r1, #64
        op(0xE280_0001); // add r0, r0, #1
        op(0xE251_1001); // subs r1, r1, #1
        op(0x1AFF_FFFC); // bne the add
        op(0xEAFF_FFFE); // b .
    }
    (code, 64 + 1 + 64 * 3)
}

/// Processor clocks per instruction for the program run from `at`, with
/// RAMAC's RAMTYPE `ramtype`.
fn clocks_per_instruction(thumb: bool, at: u32, ramtype: u32) -> f64 {
    let (code, run) = program(thumb);
    let mut flash = vec![0xFF; 0x1000];
    // ldr r0, [pc, #0]; bx r0; .word the code (its low bit: Thumb).
    flash[..8].copy_from_slice(&[0x00, 0x00, 0x9F, 0xE5, 0x10, 0xFF, 0x2F, 0xE1]);
    flash[8..12].copy_from_slice(&(at | thumb as u32).to_le_bytes());
    flash[IN_FLASH as usize..IN_FLASH as usize + code.len()].copy_from_slice(&code);
    let mut m = Machine::new(&flash);
    // The external bus as lapin sets it: SRAM 16 bits wide.
    m.soc.write32(BWC, 0xA0);
    m.soc.write32(RAMAC, ramtype);
    if at >= XRAM_BASE {
        let o = (at - XRAM_BASE) as usize;
        m.soc.xram[o..o + code.len()].copy_from_slice(&code);
    }
    let end = at + code.len() as u32 - if thumb { 2 } else { 4 };
    // Into the code.
    while m.cpu.pc() & !1 != at {
        let c = m.cpu.step(&mut m.soc);
        m.soc.tick(c);
    }
    let (mut clocks, wait0) = (0u64, m.soc.ext_wait_total);
    while m.cpu.pc() & !1 != end {
        clocks += m.cpu.step(&mut m.soc) as u64;
        m.soc.tick(0);
    }
    (clocks + m.soc.ext_wait_total - wait0) as f64 / run as f64
}

#[test]
fn code_runs_from_the_external_ram_at_the_cost_of_its_bus() {
    let mut rows = Vec::new();
    for thumb in [false, true] {
        let flash = clocks_per_instruction(thumb, IN_FLASH, 2);
        let mut line = format!(
            "{}: flash {flash:.2} clocks an instruction",
            if thumb { "Thumb" } else { "ARM" }
        );
        for ramtype in [0, 1, 2, 3, 7] {
            let xram = clocks_per_instruction(thumb, XRAM_BASE + 0x1000, ramtype);
            line += &format!("; RAMTYPE {ramtype}: {xram:.2} ({:.1}x)", xram / flash);
            rows.push((thumb, ramtype, flash, xram));
        }
        eprintln!("{line}");
    }
    for &(thumb, ramtype, flash, xram) in &rows {
        // Every fetch pays the bus: a halfword is one stage, an ARM word
        // two, of the OE_N pulse RAMTYPE sets (1, 2, 3, 4 or 8 clocks).
        let pulse = [1.0, 2.0, 3.0, 4.0, 0.0, 0.0, 0.0, 8.0][ramtype as usize];
        let stages = if thumb { 1.0 } else { 2.0 };
        assert!(
            xram >= flash + stages * pulse - 1.0,
            "thumb {thumb}, RAMTYPE {ramtype}: {xram} against {flash}"
        );
    }
    // lapin's setting (RAMTYPE 2, the slowest the board's 55 ns SRAM
    // allows at 32 MHz): ARM code costs more than four times the flash's, Thumb about twice.
    let arm = rows.iter().find(|r| !r.0 && r.1 == 2).unwrap();
    assert!(arm.3 / arm.2 > 4.0, "{} / {}", arm.3, arm.2);
}
