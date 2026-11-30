fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // The linker script lives beside the crate.
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rerun-if-changed=link.x");
    println!("cargo:rerun-if-changed=rescue.x");
    println!("cargo:rerun-if-changed=common.x");
    // The rescue core holds the first sectors; every other program is
    // an application after it (src/boot.rs).
    println!("cargo:rustc-link-arg-bin=rescue=-Trescue.x");
    for app in ["lapin", "bench", "selftest"] {
        println!("cargo:rustc-link-arg-bin={app}=-Tlink.x");
    }

    // The boot bytecode goes in packed by upkr's own packer (core's
    // `upkr.rs` says the format), and must come out the same through
    // the firmware's decoder, here on the build machine; the firmware
    // checks it again on the rabbit, by the CRC-32 written beside it.
    println!("cargo:rerun-if-changed=src/boot.bc");
    let boot = std::fs::read(format!("{dir}/src/boot.bc")).unwrap();
    pack("boot", &boot);
    // The firmware's buffer for it (`BOOT_LEN` in `bin/lapin.rs`).
    let main = std::fs::read_to_string(format!("{dir}/src/bin/lapin.rs")).unwrap();
    assert!(
        main.contains(&format!("const BOOT_LEN: usize = {};", boot.len())),
        "BOOT_LEN in bin/lapin.rs must be {}",
        boot.len()
    );
    println!("cargo:rerun-if-changed=src/bin/lapin.rs");

    // The Wi-Fi stick's own program, the same way.
    println!("cargo:rerun-if-changed=src/wifi/rt2573.bin");
    pack(
        "rt2573",
        &std::fs::read(format!("{dir}/src/wifi/rt2573.bin")).unwrap(),
    );
}

/// `data` packed for the firmware (upkr), its round trip through the
/// firmware's own decoder checked, with the CRC-32 the firmware checks
/// it against once unpacked: `name.upkr` and `name_crc.rs`.
fn pack(name: &str, data: &[u8]) {
    let packed = upkr::pack(data, 9, &upkr::Config::default(), None);
    let mut back = vec![0u8; data.len()];
    assert_eq!(lapin_core::upkr::unpack(&packed, &mut back), data.len());
    assert!(back == data, "{name} does not survive its packing");
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/{name}.upkr"), &packed).unwrap();
    std::fs::write(
        format!("{out}/{name}_crc.rs"),
        format!("{:#010x}", crc32(data)),
    )
    .unwrap();
}

/// CRC-32 (IEEE), as `lapin_fw::boot::crc32` computes it on the rabbit.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                c >> 1 ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}
