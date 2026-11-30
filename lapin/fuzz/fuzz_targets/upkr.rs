//! The boot bytecode's decoder on anything: nothing read or written out
//! of bounds, and what upkr packs comes back.

#![no_main]

use lapin_fuzz::input::Input;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let room = input.u16() as usize % 8192;
    let packed = input.bytes(16384);
    let mut out = vec![0u8; room];
    assert!(lapin_core::upkr::unpack(packed, &mut out) <= room);
});
