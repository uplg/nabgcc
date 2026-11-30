//! The way onto lapin from any firmware: the rabbit's own update page.
//! Button held at power-on, the rabbit raises its "NabaztagXX" network;
//! a phone or a computer joins it and posts the `.sim` to
//! http://192.168.0.1/u.htm. Whatever runs then writes the whole image
//! itself, from the first sector, its watchdog unfed: RedoXyde's nabgcc
//! of 2018 as the C firmware of this repository, and Violet's own
//! firmware before them (tried when its image is in `artifacts/`:
//! `common::violet`; `Nab0013.01ca89.sim` is the nabgcc of February
//! 2018, as its banner says).
//!
//! It ends on lapin either way. With the flash's typical timings the old
//! firmware writes it all in time. With the manual's slowest it is bitten
//! on the way, past the rescue core, which is whole after half a second:
//! the core starts, finds the rest of the image where the old firmware
//! left it, in the external RAM, and writes the application itself.

mod common;

use common::{artifact, lapin, phone_gets_an_address, until};
use nabemu::Machine;
use nabemu::elf::{decode_sim, encode_sim};
use nabemu::soc::{FLASH_ERASE_MAX_MS, FLASH_ERASE_MS};

/// A rabbit that runs `from`, started with its button held, a phone on
/// its network, and its flash as slow as `erase_ms` an erase.
fn in_setup_mode(from: &[u8], erase_ms: u64) -> Machine {
    let mut m = common::machine(from);
    m.soc.flash_erase_ms = erase_ms;
    common::press(&mut m, 2000, 0);
    common::phone_looks_for(&mut m, "Nabaztag");
    phone_gets_an_address(&mut m);
    m
}

/// lapin's image posted to the update page of a rabbit that runs
/// `from`: lapin is in the flash, whole, and starts.
fn lapin_posted_to(from: &str) {
    let Some(full) = lapin() else { return };
    let sim = encode_sim(&full);
    assert_eq!(decode_sim(&sim).as_deref(), Some(&full[..]));
    for erase_ms in [FLASH_ERASE_MS, FLASH_ERASE_MAX_MS] {
        let mut m = in_setup_mode(&artifact(from), erase_ms);
        let before = m.soc.uart_tx.len();
        m.visitor.as_mut().unwrap().post("/c", &sim);
        until(&mut m, 300_000, "lapin started", |m| {
            String::from_utf8_lossy(&m.soc.uart_tx[before..]).contains("lapin 0.2")
        });
        assert_eq!(
            m.soc.flash[..full.len()],
            full[..],
            "{from}, {erase_ms} ms an erase: lapin-full.bin in the flash"
        );
        let by_the_core = m.console().contains("secours: image found in RAM");
        eprintln!(
            "{from}, {erase_ms} ms an erase: {:?}, the core wrote the rest: {by_the_core}",
            m.events
        );
    }
}

#[test]
fn from_the_nabgcc_of_2018() {
    lapin_posted_to("Nab0013.01ca89.sim");
}

/// From the firmware the rabbits left the factory with.
#[test]
fn from_violets_own_firmware() {
    if common::violet().is_some() {
        lapin_posted_to(common::VIOLET);
    }
}

#[test]
fn from_the_c_firmware() {
    lapin_posted_to("Nab-wpa23-gtk-r3.sim");
}

/// And lapin by its own page: the application alone is rewritten, the
/// rescue core behind it.
#[test]
fn from_lapin() {
    let Some(full) = lapin() else { return };
    let mut m = in_setup_mode(&full, FLASH_ERASE_MS);
    let (before, core) = (m.soc.uart_tx.len(), m.soc.flash_sector_erases[..5].to_vec());
    m.visitor.as_mut().unwrap().post("/c", &encode_sim(&full));
    until(&mut m, 300_000, "lapin started again", |m| {
        String::from_utf8_lossy(&m.soc.uart_tx[before..]).contains("lapin 0.2")
    });
    assert_eq!(
        m.soc.flash_sector_erases[..5],
        core[..],
        "the core rewritten"
    );
}
