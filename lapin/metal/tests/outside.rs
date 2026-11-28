//! What the machine does where the C one reaches outside its memory:
//! it reads zero there and writes nothing, and does all the rest. The
//! C machine in `../cref` reads and writes whatever lies around its
//! memory there, so no differential test can check this.

mod kit;

use kit::asm::{Fun, bytecode};
use kit::{Board, memory};
use lapin_metal::Vm;
use lapin_metal::op::*;

const MARK: &[u8; 8] = b"LAPIN-GC";

/// Where `MARK` lies in the memory after a program that drops a string,
/// makes another of `MARK`, gives it a size past the end of the memory,
/// then collects if `collect`.
fn mark_after(collect: bool) -> usize {
    let mut f = Fun::new(0, 1);
    f.int(64).op(STRNEW).op(DROP);
    f.int(MARK.len() as i32).op(STRNEW).b(SETLOCALB, 0);
    for (k, &c) in MARK.iter().enumerate() {
        f.b(GETLOCALB, 0)
            .int(k as i32)
            .int(c as i32)
            .op(STRSET)
            .op(DROP);
    }
    // Its header: a million bytes, 250 001 words of the memory's 204 800.
    f.b(GETLOCALB, 0).int(-3).op(ADD).int(0).int(1_000_000 << 7);
    f.op(STORE).op(DROP);
    if collect {
        f.op(GC).op(DROP);
    }
    f.op(NIL_).op(RET);
    let mut mem = memory();
    let mut vm = Vm::new(Board::default(), &mut mem);
    let bc = bytecode(&[], &[&f]);
    // The block covers the stack, at the end of the memory, which the
    // collection moves down with it: what runs after is lost, and here
    // it ends in a reset.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| vm.boot(&bc)));
    drop(vm);
    let bytes: Vec<u8> = mem.heap.iter().flat_map(|w| w.to_le_bytes()).collect();
    let at: Vec<usize> = (0..bytes.len() - MARK.len())
        .filter(|&i| bytes[i..i + MARK.len()] == MARK[..])
        .collect();
    assert_eq!(at.len(), 1, "{at:?}");
    at[0]
}

/// The collector moves a live block down over the garbage before it
/// even when its size runs past the end of the memory: the C copies all
/// of it (`vmemGCfourth`), so the words inside move as it moves them.
/// lapin left such a block where it was.
#[test]
fn a_block_running_past_the_end_is_moved_down_with_its_words_inside() {
    let before = mark_after(false);
    let after = mark_after(true);
    assert!(after < before, "at {after}, was at {before}");
}
