//! The decoder of `core/src/upkr.rs` against upkr's own packer: what it
//! packs comes back, byte for byte, from texts, noise, runs, and the
//! boot bytecode itself.

use lapin_core::upkr::unpack;

fn round_trip(data: &[u8]) {
    let packed = upkr::pack(data, 9, &upkr::Config::default(), None);
    let mut out = vec![0u8; data.len()];
    assert_eq!(unpack(&packed, &mut out), data.len());
    assert_eq!(out, data);
    // Room to spare: it stops at the stream's end.
    let mut more = vec![0u8; data.len() + 100];
    assert_eq!(unpack(&packed, &mut more), data.len());
    // Cut short: never more than was asked, never out of bounds.
    let mut half = vec![0u8; data.len() / 2];
    assert_eq!(unpack(&packed, &mut half), data.len() / 2);
    assert_eq!(half, data[..data.len() / 2]);
}

#[test]
fn what_upkr_packs_comes_back() {
    round_trip(b"");
    round_trip(b"a");
    round_trip(&[0; 5000]);
    round_trip(
        b"lapin lapin lapin, le lapin qui parle aux lapins"
            .repeat(40)
            .as_slice(),
    );
    let mut x = 0x1234_5678u32;
    let noise: Vec<u8> = (0..3000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    round_trip(&noise);
    round_trip(include_bytes!("../../fw/src/boot.bc"));
}

#[test]
fn damage_is_contained() {
    let data = include_bytes!("../../fw/src/boot.bc");
    let packed = upkr::pack(data, 9, &upkr::Config::default(), None);
    let mut out = vec![0u8; data.len()];
    for i in (0..packed.len()).step_by(97) {
        let mut bad = packed.clone();
        bad[i] ^= 0x5A;
        assert!(unpack(&bad, &mut out) <= out.len());
        let cut = &packed[..i];
        assert!(unpack(cut, &mut out) <= out.len());
    }
}
