//! The two opcodes that end a firmware: `flashFirmware` and `reboot`.
//! Each wants two magic words, and the flash an image that looks like
//! one: of a firmware's length, opening on five `ldr pc, [pc, #n]`.
//! (The firmware checks the image again behind this, by its own
//! trailer and CRC: `tools/emu/tests/hardening.rs`.)

mod kit;

use kit::asm::{Fun, bytecode};
use kit::{Board, Reset, memory};
use lapin_metal::Vm;
use lapin_metal::op::*;

const KEY1: i32 = 0x13fb6754;
const KEY2: i32 = 0x0407FE58;

/// An image of `len` bytes that opens on the vectors every firmware
/// opens on.
fn image(len: usize) -> Vec<u8> {
    let mut image = vec![0x5A; len];
    for vector in image.as_chunks_mut::<4>().0.iter_mut().take(5) {
        *vector = [0x18, 0xF0, 0x9F, 0xE5];
    }
    image
}

/// Run `flashFirmware image a b`, then print 7: what the flash was
/// handed, the 7 printed or not.
fn flash(image: Option<&[u8]>, a: i32, b: i32) -> (Vec<Vec<u8>>, bool) {
    let mut f = Fun::new(0, 0);
    match image {
        Some(_) => f.b(GETGLOBALB, 0),
        None => f.op(NIL_),
    };
    f.int(a).int(b).op(FLASHFIRMWARE).op(DROP);
    f.int(7).show().op(NIL_).op(RET);
    let mut mem = memory();
    let mut vm = Vm::new(Board::default(), &mut mem);
    vm.boot(&bytecode(&[image.unwrap_or(b"")], &[&f]));
    let board = vm.into_host();
    (board.flashed, board.console == b"7\r\n")
}

#[test]
fn the_flash_takes_an_image_with_both_magic_words_only() {
    let good = image(0x1000);
    let (flashed, went_on) = flash(Some(&good), KEY1, KEY2);
    assert!(flashed.len() == 1 && flashed[0] == good);
    assert!(went_on, "a firmware that refuses the image gives it back");
    for (a, b) in [
        (KEY2, KEY1),
        (KEY1, KEY1),
        (KEY2, KEY2),
        (KEY1, 0),
        (0, KEY2),
        (KEY1 ^ 1, KEY2),
        (KEY1, KEY2 ^ 1),
        (0, 0),
    ] {
        let (flashed, went_on) = flash(Some(&good), a, b);
        assert!(flashed.is_empty(), "flashed with {a:#x} {b:#x}");
        assert!(went_on);
    }
    // Nil where the image goes: nothing, whatever the words.
    let (flashed, went_on) = flash(None, KEY1, KEY2);
    assert!(flashed.is_empty() && went_on);
}

#[test]
fn the_flash_takes_an_image_of_a_firmwares_length_only() {
    for (len, taken) in [
        (0, false),
        (20, false),
        (0xFFF, false),
        (0x1000, true),
        (0x1001, true),
        (0x1F000, true),
        (0x1F001, false),
        (0x2_0000, false),
    ] {
        let image = image(len);
        let (flashed, _) = flash(Some(&image), KEY1, KEY2);
        assert_eq!(flashed.len(), taken as usize, "{len:#x} bytes");
        if taken {
            assert!(flashed[0] == image, "{len:#x} bytes: not the image whole");
        }
    }
}

#[test]
fn the_flash_takes_an_image_that_opens_on_five_vectors_only() {
    let good = image(0x1000);
    // Any `ldr pc, [pc, #n]` will do: the offset is free.
    let mut other = good.clone();
    other[0] = 0x04;
    other[5] = 0xF1;
    assert_eq!(flash(Some(&other), KEY1, KEY2).0.len(), 1);
    // The sixth word is not looked at.
    let mut sixth = good.clone();
    sixth[20..24].fill(0);
    assert_eq!(flash(Some(&sixth), KEY1, KEY2).0.len(), 1);
    for vector in 0..5 {
        // The register, the base and load bits, the condition and class.
        for (byte, bit) in [
            (1, 0x10),
            (1, 0x80),
            (2, 0x01),
            (2, 0x80),
            (3, 0x01),
            (3, 0x80),
        ] {
            let mut bad = good.clone();
            bad[4 * vector + byte] ^= bit;
            let (flashed, went_on) = flash(Some(&bad), KEY1, KEY2);
            assert!(
                flashed.is_empty(),
                "vector {vector}, byte {byte}, bit {bit:#x}"
            );
            assert!(went_on);
        }
    }
}

/// Run `reboot a b`, then print 7: whether the board restarted.
fn reboot(a: i32, b: i32) -> bool {
    let mut f = Fun::new(0, 0);
    f.int(a).int(b).op(REBOOT).op(DROP);
    f.int(7).show().op(NIL_).op(RET);
    let run = std::panic::catch_unwind(|| {
        let mut mem = memory();
        let mut vm = Vm::new(Board::default(), &mut mem);
        vm.boot(&bytecode(&[], &[&f]));
        vm.into_host().console
    });
    match run {
        Ok(console) => {
            assert_eq!(console, b"7\r\n");
            false
        }
        Err(why) => {
            assert!(why.is::<Reset>(), "stopped, but not by a restart");
            true
        }
    }
}

#[test]
fn the_board_restarts_on_both_magic_words_only() {
    assert!(reboot(KEY2, KEY1));
    for (a, b) in [
        (KEY1, KEY2),
        (KEY2, KEY2),
        (KEY1, KEY1),
        (KEY2, 0),
        (0, KEY1),
        (KEY2 ^ 1, KEY1),
        (KEY2, KEY1 ^ 1),
        (0, 0),
    ] {
        assert!(!reboot(a, b), "restarted on {a:#x} {b:#x}");
    }
}
