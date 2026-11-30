//! The rabbit's TLS client against the fuzzer's server, which holds the
//! keys: records, handshake messages and what follows them, right or
//! not (`src/tls.rs`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    lapin_fuzz::tls::run(data);
});
