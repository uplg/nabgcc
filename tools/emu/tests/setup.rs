//! Setup mode from the outside: someone joins the rabbit's own network
//! with a phone and uses its configuration pages.

mod common;

use common::{PASSPHRASE, artifact, page, phone, phone_gets_an_address, restarted, until_by};
use nabemu::air::{AccessPoint, Security, Wpa3};
use nabemu::config;
use nabemu::crypto::wpa_psk;
use nabemu::elf::decode_sim;
use nabemu::soc::ResetCause;
use nabemu::visitor::Link;
use nabemu::{DEFAULT_MAC, Event, Machine};

/// A rabbit started with its button held, and a phone looking for it.
fn in_setup_mode() -> Machine {
    common::in_setup_mode(&nabemu::testing::image())
}

fn fetch(m: &mut Machine, target: &str) -> String {
    page(m, 30_000, |v| v.get(target))
}

#[test]
fn a_phone_joins_the_rabbit_and_reads_its_setup_page() {
    let mut m = in_setup_mode();
    phone_gets_an_address(&mut m);
    let v = phone(&m);
    assert_eq!(v.link, Link::Associated);
    assert_eq!(v.network, Some(("Nabaztag01".to_string(), DEFAULT_MAC)));
    assert_eq!(v.server, Some([192, 168, 0, 1]));
    assert_eq!(v.address.unwrap()[..3], [192, 168, 0]);

    let page = fetch(&mut m, "/");
    assert!(page.starts_with("HTTP/1."), "{page}");
    assert!(page.contains("Save and start"), "{page}");
    assert!(
        page.contains("00:19:db:00:00:01") || page.contains("0019db000001"),
        "its address is on the page"
    );
    assert_eq!(m.events, []);
}

/// The page's list of networks says which offer WPA3, whether in
/// their RSN element or, as a Freebox, in its override element: lapin
/// tells it beside the scan's code, which stays "WPA2" (the code the
/// join goes by). The C firmware knows WPA2 alone.
#[test]
fn the_list_of_networks_says_which_offer_wpa3() {
    let mut m = common::machine(&nabemu::testing::image());
    let networks = [
        ("Ancien", Wpa3::Off),
        ("Mixte", Wpa3::Transition),
        ("Freebox", Wpa3::Compat),
    ];
    for (i, (name, wpa3)) in networks.into_iter().enumerate() {
        let bssid = [2, 0, 0, 0, 0, 0xA0 + i as u8];
        let mut ap = AccessPoint::new(name, bssid, 6, Security::wpa2(PASSPHRASE));
        ap.wpa3 = wpa3;
        m.air.push(ap);
    }
    common::press(&mut m, 2000, 0);
    common::phone_looks_for(&mut m, "Nabaztag");
    phone_gets_an_address(&mut m);
    let page = fetch(&mut m, "/");
    let said = |name: &str| {
        let at = page
            .find(&format!("{name} - "))
            .unwrap_or_else(|| panic!("{name}: {page}"));
        page[at..].split(" - ").nth(1).unwrap().to_string()
    };
    let wpa3 = if nabemu::testing::is_lapin() {
        "WPA3"
    } else {
        "WPA2"
    };
    assert_eq!(said("Ancien"), "WPA2");
    assert_eq!(said("Mixte"), wpa3);
    assert_eq!(said("Freebox"), wpa3);
}

/// The whole first-time setup: fill in the page, and the rabbit leaves
/// setup mode and joins the network it was told about.
#[test]
fn settings_typed_in_the_page_take_the_rabbit_to_its_network() {
    let (m, page) = common::set_up_from_the_page(&nabemu::testing::image());
    assert!(page.starts_with("HTTP/1."), "{page}");

    let saved = &m.soc.flash[config::OFFSET..config::OFFSET + config::LENGTH];
    assert_eq!(saved[58..66], *b"Terrier\0");
    assert_eq!(saved[91], 64, "WPA2");
    assert_eq!(
        saved[175..207],
        wpa_psk(PASSPHRASE, "Terrier"),
        "the key was derived on the rabbit"
    );
    assert_eq!(m.events, []);
}

/// The firmware update page: post a `.sim`, the rabbit flashes itself
/// and restarts on the new image.
#[test]
fn a_firmware_posted_to_the_update_page_is_flashed() {
    let mut m = in_setup_mode();
    phone_gets_an_address(&mut m);
    let page = fetch(&mut m, "/u.htm");
    assert!(page.contains("Firmware update"), "{page}");

    let sim = artifact("Nab0013.01ca89.sim");
    let image = decode_sim(&sim).unwrap();
    m.visitor.as_mut().unwrap().post("/c", &sim);
    until_by(&mut m, 300_000, 20, "the reboot after the flash", restarted);
    assert_eq!(m.events, [Event::Reset(ResetCause::Watchdog)]);
    assert_eq!(m.soc.flash[..image.len()], image[..]);
}
