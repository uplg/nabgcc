//! The first starts of a newly written lapin (`lapin/fw/src/first.rs`):
//! until it has reached its server once (joined its network and run a
//! bytecode that server sent), the application opens its setup
//! network by itself, at once when its settings name no network, after
//! a minute as a station without a link, or a minute with one and no
//! bytecode from its server, otherwise. Someone who comes
//! from Violet's factory firmware presses the button once, to reach the
//! old firmware's update page, and gives the Wi-Fi and the server
//! through lapin's setup page without the gesture again. Once its
//! server is reached, never again: a box that restarts does not make the rabbit
//! offer its settings to whoever is in range.
//!
//! Skipped when lapin is not built; the tests from Violet's firmware
//! also when its image is absent (`common::violet`).

mod common;

use common::{
    PASSPHRASE, RESCUE, SSID, artifact, handshakes, lapin, lapin_clock_forward, on_network, open,
    page, phone, phone_looks_for, press, serve, serve_first, terrier, until, violet, wait, wpa2,
};
use nabemu::air::Security;
use nabemu::config::{self, Config};
use nabemu::crypto::crc32;
use nabemu::elf::encode_sim;
use nabemu::{Machine, metal};

/// What the bytecode says once its setup network is up.
const SETUP: &str = "-------------master";
/// What lapin says when it opens it by itself.
const BY_ITSELF: &str = "lapin: first start";
/// The word of the settings sector that says an application has
/// reached its server (`first::REACHED_AT`): the last.
const REACHED: std::ops::Range<usize> = config::OFFSET + 4092..config::OFFSET + 4096;

/// The console since `from`.
fn said(m: &Machine, from: usize) -> String {
    String::from_utf8_lossy(&m.soc.uart_tx[from..]).into_owned()
}

/// The CRC in the header of the application in the flash.
fn application(m: &Machine) -> &[u8] {
    &m.soc.flash[RESCUE + 8..RESCUE + 12]
}

/// A phone, new to the place, on the rabbit's setup network.
fn phone_joins(m: &mut Machine) {
    phone_looks_for(m, "Nabaztag");
    until(m, 30_000, "an address for the phone", |m| {
        phone(m).address.is_some()
    });
}

/// The rabbit `m`, on whatever firmware, takes lapin through its update
/// page: button held at power-on, a phone on its network, the `.sim`
/// posted. Where lapin's console starts; the button is long released,
/// and the phone gone.
fn takes_lapin(m: &mut Machine, full: &[u8]) -> usize {
    press(m, 2000, 0);
    phone_joins(m);
    let from = m.soc.uart_tx.len();
    m.visitor.as_mut().unwrap().post("/c", &encode_sim(full));
    until(m, 300_000, "lapin started", |m| {
        said(m, from).contains("lapin 0.1")
    });
    m.visitor = None;
    assert!(!m.soc.board.button);
    from
}

/// A minute and a half goes by on lapin's clock, ten seconds of it
/// lived.
fn ninety_seconds(m: &mut Machine) {
    wait(m, 5000);
    lapin_clock_forward(m, 80_000).unwrap();
    wait(m, 5000);
}

/// The setup network comes up with nobody at the button, and says so.
fn setup_by_itself(m: &mut Machine, from: usize, limit_ms: u64) {
    until(m, limit_ms, "the setup network, by itself", |m| {
        said(m, from).contains(SETUP)
    });
    assert!(said(m, from).contains(BY_ITSELF), "{}", said(m, from));
    assert!(!m.soc.board.button);
}

/// From the firmware the rabbits left the factory with, the whole way:
/// lapin posted to Violet's update page, its setup network up by
/// itself, the Wi-Fi and the server given in its setup page, and the
/// rabbit on its network asking that server for its bytecode. One
/// press of the button, at the very start.
#[test]
fn from_violets_firmware_to_its_network_with_one_press() {
    let (Some(violet), Some(full)) = (violet(), lapin()) else {
        return;
    };
    let mut m = common::machine(&violet);
    let from = takes_lapin(&mut m, &full);
    setup_by_itself(&mut m, from, 30_000);
    assert!(
        said(&m, from).contains("first start, no network set"),
        "Violet's settings name no network lapin's bytecode keeps: at once\n{}",
        said(&m, from)
    );
    assert_ne!(
        m.soc.flash[REACHED],
        *application(&m),
        "no server reached yet"
    );

    phone_joins(&mut m);
    let home = page(&mut m, 30_000, |v| v.get("/"));
    assert!(
        home.contains("Save and start"),
        "lapin's setup page: {home}"
    );
    assert!(home.contains("lapin0.1"), "{home}");

    m.air.push(terrier(Security::wpa2(PASSPHRASE)));
    serve(&mut m, metal::boot_response(&metal::print_number(4242)));
    page(&mut m, 30_000, |v| {
        v.get("/b?k=Terrier&m=64&n=carotte-violette&a=clapier.example/vl&z=1")
    });
    until(&mut m, 120_000, "the rabbit on its network", |m| {
        handshakes(m) > 0
    });
    until(&mut m, 60_000, "its bytecode asked of its server", |m| {
        let lan = m.lan.as_ref().unwrap();
        lan.requests.iter().any(|r| r.target.contains("bc.jsp"))
    });
    let lan = m.lan.as_ref().unwrap();
    assert!(
        lan.dns_queries.iter().any(|n| n == "clapier.example"),
        "the server typed in the page: {:?}",
        lan.dns_queries
    );
    assert_ne!(m.soc.flash[REACHED], *application(&m), "not before it runs");
    until(&mut m, 30_000, "the server's bytecode running", |m| {
        said(m, from).contains("4242")
    });
    wait(&mut m, 500);
    assert_eq!(m.soc.flash[REACHED], *application(&m), "reached: said");

    // And never again: plugged back in with its network gone, it looks
    // for it, its setup network closed.
    m.air.clear();
    let again = m.soc.uart_tx.len();
    m.power_cycle();
    ninety_seconds(&mut m);
    let console = said(&m, again);
    assert!(console.contains("lapin 0.1"), "{console}");
    assert!(!console.contains(BY_ITSELF), "{console}");
    assert!(!console.contains(SETUP), "{console}");
}

/// Unplugged before anyone gave it a network, and plugged back in: the
/// setup network again, by itself. The first start lasts until the
/// server is reached, not until the setup network was opened once: whoever was
/// interrupted, or typed a wrong password, is not sent back to the
/// button.
#[test]
fn unplugged_before_it_was_set_up_it_opens_its_setup_network_again() {
    let (Some(violet), Some(full)) = (violet(), lapin()) else {
        return;
    };
    let mut m = common::machine(&violet);
    let from = takes_lapin(&mut m, &full);
    setup_by_itself(&mut m, from, 30_000);

    let again = m.soc.uart_tx.len();
    m.power_cycle();
    setup_by_itself(&mut m, again, 30_000);
    phone_joins(&mut m);
    let home = page(&mut m, 30_000, |v| v.get("/"));
    assert!(home.contains("Save and start"), "{home}");
}

/// A wrong password typed in the setup page: the rabbit leaves its
/// setup network, fails to join for a minute, and opens it again.
#[test]
fn a_wrong_password_brings_the_setup_network_back() {
    let Some(full) = lapin() else { return };
    let mut m = common::newly_flashed(&full);
    setup_by_itself(&mut m, 0, 30_000);
    m.air.push(terrier(Security::wpa2(PASSPHRASE)));
    phone_joins(&mut m);
    page(&mut m, 30_000, |v| {
        v.get("/b?k=Terrier&m=64&n=carotte-orange&z=1")
    });
    let from = m.soc.uart_tx.len();
    until(&mut m, 30_000, "the rabbit a station again", |m| {
        said(m, from).contains("gostation")
    });
    m.visitor = None;
    ninety_seconds(&mut m);
    setup_by_itself(&mut m, from, 30_000);
    assert!(
        said(&m, from).contains("first start, no link"),
        "{}",
        said(&m, from)
    );
    assert_eq!(handshakes(&m), 0);

    // The right one this time.
    phone_joins(&mut m);
    page(&mut m, 30_000, |v| {
        v.get("/b?k=Terrier&m=64&n=carotte-violette&z=1")
    });
    until(&mut m, 120_000, "the rabbit on its network", |m| {
        handshakes(m) > 0
    });
}

/// From a firmware whose settings work (RedoXyde's nabgcc of 2018, the
/// C firmware of this repository): lapin posted to its update page
/// joins the network it was on, and its setup network stays closed.
#[test]
fn settings_that_work_are_joined_and_the_setup_network_stays_closed() {
    let Some(full) = lapin() else { return };
    for old in ["Nab0013.01ca89.sim", "Nab-wpa23-gtk-r3.sim"] {
        let mut m = on_network(&artifact(old), wpa2());
        serve(&mut m, metal::boot_response(&metal::print_number(4242)));
        let from = takes_lapin(&mut m, &full);
        assert_eq!(handshakes(&m), 0, "{old}: in setup mode until now");
        until(&mut m, 60_000, "lapin on its network", |m| {
            handshakes(m) > 0 && said(m, from).contains("4242")
        });
        ninety_seconds(&mut m);
        let console = said(&m, from);
        assert!(!console.contains(BY_ITSELF), "{old}: {console}");
        assert!(!console.contains(SETUP), "{old}: {console}");
        assert_eq!(m.soc.flash[REACHED], *application(&m), "{old}");
    }
}

/// Settings that name a network which is not there at the first start:
/// a minute as a station without a link, then the setup network.
#[test]
fn a_network_out_of_reach_at_the_first_start_opens_the_setup_network() {
    let Some(full) = lapin() else { return };
    let mut m = common::newly_flashed(&full);
    Config::new(SSID, wpa2().0).install(&mut m.soc.flash);
    wait(&mut m, 30_000);
    assert!(!m.console().contains(SETUP), "not within half a minute");
    wait(&mut m, 20_000);
    lapin_clock_forward(&mut m, 20_000).unwrap();
    setup_by_itself(&mut m, 0, 30_000);
    assert!(m.console().contains("first start, no link"));
}

/// `full` with four bytes more at its application's end, its header's
/// length and CRC to match: another application, as an update brings.
fn the_next(full: &[u8]) -> Vec<u8> {
    let mut next = full.to_vec();
    let app = RESCUE;
    let len = u32::from_le_bytes(next[app + 4..app + 8].try_into().unwrap()) as usize + 4;
    next.resize(app + len, 0xA5);
    next[app + 4..app + 8].copy_from_slice(&(len as u32).to_le_bytes());
    let crc = crc32(&next[app + 12..app + len]);
    next[app + 8..app + 12].copy_from_slice(&crc.to_le_bytes());
    next
}

/// An update taken over the network the rabbit is on, as garenne has
/// it take one: the application says beforehand that the next one's
/// settings work, and that one, whose network is gone when it starts,
/// looks for it with its setup network closed.
#[test]
fn an_update_over_the_network_never_opens_the_setup_network() {
    let Some(full) = lapin() else { return };
    let next = the_next(&full);
    let mut m = on_network(&full, open());
    serve_first(&mut m, &metal::flash_core_then_image(&next, RESCUE));
    until(&mut m, 120_000, "the next application started", |m| {
        m.console().matches("lapin 0.1").count() == 2
    });
    assert_eq!(m.soc.flash[RESCUE..next.len()], next[RESCUE..]);
    assert_eq!(m.soc.flash[REACHED], next[RESCUE + 8..RESCUE + 12]);
    let from = m.console().rfind("lapin 0.1").unwrap();
    m.air.clear();
    ninety_seconds(&mut m);
    let console = said(&m, from);
    assert!(!console.contains(BY_ITSELF), "{console}");
    assert!(!console.contains(SETUP), "{console}");
}

/// A server on the home network that answers `name` and nobody else:
/// any other name leads to an address where nothing listens.
fn serve_only(m: &mut Machine, name: &str) {
    serve(m, metal::boot_response(&metal::print_number(4242)));
    let lan = m.lan.as_mut().unwrap();
    let there = nabemu::lan::GATEWAY_IP;
    lan.hosts.insert(name.into(), there);
    for other in ["r.nabaztag.com", "nulle-part.example"] {
        lan.hosts
            .insert(other.into(), [there[0], there[1], there[2], 222]);
    }
}

/// The Wi-Fi right and the server's address wrong: the rabbit joins,
/// waits a minute for a bytecode that never comes, and opens its setup
/// network again. The right server typed, it fetches its bytecode, and
/// only then is the first start over.
#[test]
fn a_wrong_server_brings_the_setup_network_back() {
    let Some(full) = lapin() else { return };
    let mut m = common::newly_flashed(&full);
    setup_by_itself(&mut m, 0, 30_000);
    m.air.push(terrier(Security::wpa2(PASSPHRASE)));
    serve_only(&mut m, "clapier.example");
    phone_joins(&mut m);
    page(&mut m, 30_000, |v| {
        v.get("/b?k=Terrier&m=64&n=carotte-violette&a=nulle-part.example/vl&z=1")
    });
    let from = m.soc.uart_tx.len();
    m.visitor = None;
    until(&mut m, 120_000, "the rabbit on its network", |m| {
        handshakes(m) > 0
    });
    ninety_seconds(&mut m);
    setup_by_itself(&mut m, from, 30_000);
    assert!(
        said(&m, from).contains("first start, no server: setup"),
        "{}",
        said(&m, from)
    );
    assert!(m.lan.as_ref().unwrap().requests.is_empty());
    assert_ne!(m.soc.flash[REACHED], *application(&m));

    phone_joins(&mut m);
    page(&mut m, 30_000, |v| v.get("/b?a=clapier.example/vl&z=1"));
    let from = m.soc.uart_tx.len();
    until(&mut m, 120_000, "the server's bytecode running", |m| {
        said(m, from).contains("4242")
    });
    wait(&mut m, 500);
    assert_eq!(m.soc.flash[REACHED], *application(&m));
}

/// The Wi-Fi and the server right: the first start ends when the
/// server's bytecode runs, not when the link comes up. Unplugged
/// between the two, the rabbit is still at its first start.
#[test]
fn the_first_start_ends_at_the_servers_bytecode_not_at_the_link() {
    let Some(full) = lapin() else { return };
    let mut m = common::newly_flashed(&full);
    Config::new(SSID, wpa2().0).install(&mut m.soc.flash);
    m.air.push(terrier(Security::wpa2(PASSPHRASE)));
    serve(&mut m, metal::boot_response(&metal::print_number(4242)));
    until(&mut m, 60_000, "the link", |m| handshakes(m) > 0);
    assert!(!m.console().contains("4242"));
    assert_ne!(m.soc.flash[REACHED], *application(&m), "at the link");

    // Unplugged there, and its network gone when it comes back: still
    // a first start.
    let again = m.soc.uart_tx.len();
    let home = std::mem::take(&mut m.air);
    m.power_cycle();
    ninety_seconds(&mut m);
    setup_by_itself(&mut m, again, 30_000);

    // Plugged in again with its network there: the bytecode, and the
    // first start is over.
    m.air = home;
    let again = m.soc.uart_tx.len();
    m.power_cycle();
    until(&mut m, 60_000, "the server's bytecode running", |m| {
        said(m, again).contains("4242")
    });
    wait(&mut m, 500);
    assert_eq!(m.soc.flash[REACHED], *application(&m), "at the bytecode");
    assert!(!said(&m, again).contains(BY_ITSELF));
}
