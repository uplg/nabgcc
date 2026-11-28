//! The first image's unpacker (the rescue core's) on any stream, after
//! any history, into any room: it ends, inside its buffer.

#![no_main]

use lapin_core::pack::{CONTEXTS, unpack};
use lapin_fuzz::input::Input;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let history = input.u8() as usize;
    let mut buf = vec![0x5A; history + input.u16() as usize];
    let stream = input.bytes(usize::MAX);
    let _ = unpack(stream, &mut buf, history, &mut [0; CONTEXTS], || {});
});
