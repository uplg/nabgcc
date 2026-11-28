//! What the `vm` target found, run again: endless walks the board's
//! budget must end (the C machine walks them until its watchdog).

#[path = "../../metal/tests/kit/asm.rs"]
mod asm;

use std::sync::mpsc;
use std::time::Duration;

use asm::{Fun, bytecode};
use lapin_metal::op::*;

/// `data` through the `vm` target, which must be done within a second
/// (each takes milliseconds).
fn finishes(data: Vec<u8>) {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        lapin_fuzz::vm::run(&data);
        done.send(()).unwrap();
    });
    assert!(
        finished.recv_timeout(Duration::from_secs(1)).is_ok(),
        "still running"
    );
}

/// `funs` as the target's raw bytecode, with no turn of the main loop
/// after the boot, no frame, the seed 0.
fn raw(strings: &[&[u8]], funs: &[&Fun]) -> Vec<u8> {
    let mut data = vec![1, 0, 0, 0, 0, 0, 0];
    data.extend(bytecode(strings, funs));
    data
}

/// A list whose tail is itself, on the stack, then `then`.
fn cyclic(then: impl Fn(&mut Fun)) -> Vec<u8> {
    let mut main = Fun::new(0, 1);
    main.b(MKTABB, 2).op(DUP).b(SETSTRUCTB, 1);
    then(&mut main);
    main.op(NIL_).op(RET);
    raw(&[b"key"], &[&main])
}

/// The fuzzer's artifact: listswitchstr down a cyclic list. The board's
/// budget counted only instructions, and the fuzzer hung on it.
#[test]
fn the_artifact_ends_with_the_budget() {
    finishes(vec![
        0x4c, 0x0a, 0xbc, 0xbc, 0xbc, 0xbc, 0xbc, 0xbc, 0xbc, 0xbc, 0xbc, 0xbe, 0xaa,
    ]);
}

/// Another, found by a two-hour run.
#[test]
fn the_second_artifact_ends_with_the_budget() {
    finishes(vec![
        0x80, 0xf7, 0x00, 0x00, 0x00, 0x22, 0xf7, 0x0b, 0x00, 0x00, 0x96, 0x24,
    ]);
}

/// A collection marking block after made-up block, each claiming most
/// of the memory: 23 s for the fuzzer's build, the collector's walk not
/// counted.
#[test]
fn a_collection_over_made_up_blocks_ends_with_the_budget() {
    finishes(vec![
        0x00, 0x00, 0x00, 0x2c, 0x2a, 0x00, 0x32, 0x8a, 0x32, 0xa1, 0x75, 0xd3, 0x53, 0x5d,
    ]);
}

/// Calls of a function with 65 535 locals, each an instruction that
/// pushes them all: 43 s for the fuzzer's build.
#[test]
fn calls_pushing_a_mountain_of_locals_end_with_the_budget() {
    finishes(vec![
        0x2c, 0x2c, 0x2c, 0x2c, 0x1c, 0x2c, 0x01, 0x32, 0x00, 0x16, 0x8a, 0x0f, 0x0f,
    ]);
}

/// A collection whose chain of marked blocks, made up, closes on
/// itself: the marking never ends.
#[test]
fn a_collection_down_a_ring_of_blocks_ends_with_the_budget() {
    finishes(vec![
        0x2c, 0x2c, 0x2c, 0x2c, 0x0a, 0x8a, 0x00, 0xc5, 0x5a, 0x0f, 0x8a, 0x32, 0x8a,
    ]);
}

/// A bytecode loading another whose globals claim up to 4 GB: the
/// loader reads a billion zero globals past the memory, 181 s for the
/// fuzzer's build.
#[test]
fn a_load_of_made_up_globals_ends_with_the_budget() {
    finishes(vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0xa2, 0x05, 0x10, 0x00, 0x7f, 0x0c, 0x00, 0x40, 0x96, 0x96,
        0x96, 0x96, 0x96, 0x96, 0x96, 0x96, 0x03, 0x83, 0xa2,
    ]);
}

/// tabnew of a size the bytecode made up, filled a word at a time: 10 s
/// for the fuzzer's build.
#[test]
fn a_table_of_made_up_size_ends_with_the_budget() {
    finishes(vec![
        0x00, 0x00, 0xfc, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x20, 0x03, 0x00, 0x23, 0x36,
        0x36, 0xff,
    ]);
}

/// callr with a count the bytecode made up: the arguments shifted up
/// the stack one word at a time, 1.6 s for the fuzzer's build.
#[test]
fn a_call_of_made_up_arguments_ends_with_the_budget() {
    finishes(vec![
        0x00, 0x01, 0x00, 0x00, 0x08, 0xf7, 0x00, 0x94, 0x00, 0x22, 0x94, 0x19,
    ]);
}

/// A collection with the stack pointer sent far off: the marking walks
/// up to a billion words of stack, 4 s for the fuzzer's build.
#[test]
fn a_collection_of_a_made_up_stack_ends_with_the_budget() {
    finishes(vec![
        0x2a, 0x0e, 0x00, 0xfc, 0x01, 0x0a, 0xce, 0x3a, 0x43, 0xbc, 0x28, 0x43, 0xf3, 0x2b, 0x41,
        0x40, 0x43, 0xf9, 0x2b, 0x23, 0xa7, 0x35, 0x43,
    ]);
}

#[test]
fn listswitch_down_a_cyclic_list_ends_with_the_budget() {
    finishes(cyclic(|f| {
        f.int(5).op(LISTSWITCH);
    }));
}

#[test]
fn listswitchstr_down_a_cyclic_list_ends_with_the_budget() {
    finishes(cyclic(|f| {
        f.b(GETGLOBALB, 0).op(LISTSWITCHSTR);
    }));
}

#[test]
fn strcatlist_down_a_cyclic_list_ends_with_the_budget() {
    finishes(cyclic(|f| {
        f.op(STRCATLIST);
    }));
}

/// A call followed by a jump to itself: the test for a tail call walks
/// the jumps for a return.
#[test]
fn a_call_before_a_ring_of_jumps_ends_with_the_budget() {
    let mut main = Fun::new(0, 1);
    let ring = main.label();
    main.int(1).op(EXEC).here(ring).jump(GOTO, ring);
    let mut callee = Fun::new(0, 0);
    callee.op(NIL_).op(RET);
    finishes(raw(&[], &[&main, &callee]));
}
