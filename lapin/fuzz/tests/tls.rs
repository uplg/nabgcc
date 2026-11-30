//! The fuzzer's TLS server opens the client when it plays right, and
//! the seed corpus runs clean.

#[test]
fn the_right_flight_opens_the_client() {
    // Zeros: every choice the right one, a fresh pin, one record.
    let mut data = vec![0u8; 400];
    data[2] = 1; // the pin as the current one
    data[4] = 5; // a scalar that is not zero
    let o = lapin_fuzz::tls::run(&data);
    assert!(o.flight_right);
}

#[test]
fn the_seeds_run_clean() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/tls");
    let mut n = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        lapin_fuzz::tls::run(&std::fs::read(entry.unwrap().path()).unwrap());
        n += 1;
    }
    assert!(n > 0);
}
