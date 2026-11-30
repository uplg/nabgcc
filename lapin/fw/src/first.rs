//! The first starts of a newly written application.
//!
//! A rabbit that takes lapin through an older firmware's update page
//! comes back with settings that may lead nowhere: Violet's own
//! firmware knew WEP and the first WPA, its server is gone, and a
//! rabbit out of its box has no network at all. Its owner pressed the
//! button once, to reach that update page; the application opens its
//! setup network by itself rather than ask for the gesture again
//! (`bin/lapin.rs`), until it has reached its server once: joined its
//! network and run a bytecode that server sent. A Wi-Fi that works
//! with a server's address mistyped is not the end of it.
//!
//! "Until" is a word of the settings sector, its last: the CRC of the
//! application that last reached its server (the CRC of its header,
//! `boot.rs`). An application that finds another value there has not
//! reached one yet. Nothing else reads that word: the bytecode's
//! settings are the sector's first 208 bytes, the identity card
//! (`host.rs`) is read over it at 0xF00 and never written, and a
//! firmware update stops below the sector, so the word comes through
//! the old firmware's write and the rescue core's as it was.
//!
//! How the application knows: the machine counts the bytecodes the
//! boot bytecode has started (`Vm::loaded`, the `bytecode` native),
//! and it starts one only once its server has sent it. The same sign
//! tells the rescue core the application is well (`boot::Slots`).
//!
//! Once the word is written this application never opens the setup
//! network on its own again, whatever happens to its network or its
//! server: a box that restarts must not make the rabbit offer its
//! settings to whoever is in range.

use crate::{boot, flash};

/// Where the word is in the settings sector.
pub const REACHED_AT: usize = flash::SECTOR - 4;

/// How long a first start waits, as a station, for a link, and then
/// with its link for a bytecode from its server, before it opens the
/// setup network: a scan, a key derived from a passphrase and a join
/// take a few seconds, an address, a name resolved and the bytecode
/// fetched a few more.
pub const WAIT_MS: u32 = 60_000;

/// The settings' magic byte and what it must hold, and where the
/// network's name starts (the boot bytecode's CONF_MAGIC and
/// CONF_WIFISSID): settings without the magic are replaced by the
/// bytecode's defaults, which name no network.
const MAGIC_AT: usize = 207;
const MAGIC: u8 = 0x47;
const SSID_AT: usize = 58;

/// The CRC in an application's header.
fn crc(app: &[u8]) -> &[u8] {
    &app[8..12]
}

/// Whether the application in the flash has yet to reach its server.
pub fn pending() -> bool {
    flash::settings()[REACHED_AT..] != *crc(boot::installed_area())
}

/// It has: said once, for good (one write of the settings sector for
/// each application a rabbit is given).
pub fn reached() {
    flash::write_settings_at(REACHED_AT, crc(boot::installed_area()));
}

/// The same said beforehand for the application `image` brings, by an
/// application that takes it while it holds a link (an update over the
/// network, sent by its server): the settings work, and the new
/// application must never open the setup network because its first
/// minutes went badly. Nothing
/// for an image an update refuses, or the C firmware's.
pub fn reached_by_the_next(image: &[u8]) {
    let app = match boot::update_plan(image) {
        Some((boot::APP_BASE, app)) => app,
        Some((_, whole)) if !boot::is_c_image(whole) => &whole[boot::RESCUE_SIZE..],
        _ => return,
    };
    flash::write_settings_at(REACHED_AT, crc(app));
}

/// Whether the settings name no network to join.
pub fn no_network() -> bool {
    let settings = flash::settings();
    settings[MAGIC_AT] != MAGIC || settings[SSID_AT] == 0
}
