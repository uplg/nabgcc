//! The machine boots any bytecode, then runs a few turns of the main
//! loop (`lapin_fuzz::vm::run`). Nothing may panic or break the board's
//! contract.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| lapin_fuzz::vm::run(data));
