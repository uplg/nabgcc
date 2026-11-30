//! For the acceptance tests in `tests/`: which firmware they run.
//! lapin, the Rust one, built in `../../lapin` (`lapin/build.sh`),
//! unless `NABEMU_FIRMWARE=r3` names the C firmware it replaced: the
//! tests were written against that one first, and still pass on it.
//! Also what the unit tests of the modules share.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firmware {
    R3,
    Lapin,
}

pub fn firmware() -> Firmware {
    match std::env::var("NABEMU_FIRMWARE").as_deref() {
        Ok("lapin") | Err(_) => Firmware::Lapin,
        Ok("r3") => Firmware::R3,
        Ok(other) => panic!("NABEMU_FIRMWARE: no firmware called {other}"),
    }
}

/// Whether the tests run the Rust firmware.
pub fn is_lapin() -> bool {
    firmware() == Firmware::Lapin
}

/// The image of the firmware under test, as a file: r3's `.sim`, or
/// lapin's whole image (rescue core and application, `lapin/build.sh`).
pub fn image() -> Vec<u8> {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = match firmware() {
        Firmware::R3 => format!("{root}/../../artifacts/Nab-wpa23-gtk-r3.sim"),
        Firmware::Lapin => format!("{root}/../../lapin/target/lapin-full.bin"),
    };
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A test's image or ROM that is not there: the test is skipped, and
/// says so on its output, unless `NABEMU_REQUIRE_IMAGES` is set (the
/// CI and `scripts/ci-local.sh` set it), when the test fails instead: a
/// run there that skipped a test for want of its image proved nothing.
pub fn missing(what: &str) {
    assert!(
        std::env::var_os("NABEMU_REQUIRE_IMAGES").is_none(),
        "{what}, and NABEMU_REQUIRE_IMAGES wants every image there"
    );
    eprintln!("skipped: {what}");
}

/// Bytes from hexadecimal, white space ignored: the standards' test
/// vectors as the unit tests quote them.
#[cfg(test)]
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
