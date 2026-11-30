//! Violet's own firmware, as the rabbits left the factory with it: the
//! IAR build with its boot bytecode 0.0.0.12
//! (`Hardware/Outils/DemoFichiers/Boot/boot_v12.sim` of the sources
//! Violet published). Its image is not in the repository: these tests
//! run when `artifacts/Violet-boot-v12.sim` is there, and skip otherwise
//! (`common::violet`). lapin flashed from its update page is in
//! `update_page.rs`.

mod common;

use common::{in_setup_mode, page, phone_gets_an_address, until, violet};

/// It reads its registers with the chip's single read (request 0x03),
/// where nabgcc's driver and lapin use the multiple read (0x07): the
/// stick answers both, and Violet's firmware gets its MAC address from
/// it and scans.
#[test]
fn finds_its_wifi_stick_and_scans() {
    let Some(image) = violet() else { return };
    let mut m = common::machine(&image);
    m.run_until_ms(12_000);
    assert_eq!(m.events, [], "no reset, no undefined instruction");
    assert_eq!(m.soc.ohci.errors, 0);
    let console = m.console();
    assert!(
        console.contains("00.19.db.00.00.01."),
        "it read the stick's MAC:\n{console}"
    );
    assert!(m.radio.borrow().rx_enabled, "the receiver is on");
}

/// Button held at power-on: its network, an address for the phone, and
/// its pages.
#[test]
fn setup_mode_and_its_pages() {
    let Some(image) = violet() else { return };
    let mut m = in_setup_mode(&image);
    phone_gets_an_address(&mut m);
    let home = page(&mut m, 30_000, |v| v.get("/"));
    assert!(home.contains("Nabaztag"), "the setup page:\n{home}");
    let update = page(&mut m, 30_000, |v| v.get("/u.htm"));
    assert!(
        update.to_lowercase().contains("multipart/form-data"),
        "the update page:\n{update}"
    );
}

/// Set up for an open network, it joins it, asks the server for its
/// bytecode and runs it.
#[test]
fn boots_a_bytecode_from_the_network() {
    let Some(image) = violet() else { return };
    let mut m = common::serving(&image, &nabemu::metal::print_number(4242));
    until(&mut m, 120_000, "the program printed", |m| {
        m.console().contains("OPbytecode\r\n4242") || m.console().contains("OPbytecode\n4242")
    });
}

/// Garenne, the application bytecode clapier serves, on Violet's
/// firmware: an exploration, which only reports.
#[test]
#[ignore = "exploration: garenne was written for nabgcc's firmware"]
fn garenne_on_violets_firmware() {
    let (Some(image), Some(garenne)) = (violet(), common::garenne()) else {
        return;
    };
    let mut m = common::serving(&image, &garenne);
    m.run_until_ms(90_000);
    let console = m.console();
    let tail: String = console
        .lines()
        .rev()
        .take(60)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    eprintln!(
        "events: {:?}\nconsole tail:\n{tail}\ngarenne log: {:#?}",
        m.events,
        common::garenne_log(&m)
    );
}
