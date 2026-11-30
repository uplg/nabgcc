//! "WPA3 compatibility" (RSN overriding, WPA3 specification): an access
//! point that keeps old stations offers the pre-shared key alone in its
//! RSN element and WPA3 in override elements. Léonard's Freebox does:
//! the first rabbit that ran lapin joined it with WPA2, the passphrase
//! in its settings, because it read the RSN element alone.

mod common;

use common::{authorized, handshakes, ip_on_the_wire, on_network, sae_exchanges, until, wpa2};
use nabemu::Machine;
use nabemu::air::Wpa3;

/// A rabbit set up for WPA2, as the setup page leaves it, beside an
/// access point in WPA3 compatibility.
fn beside_a_freebox() -> Machine {
    let mut m = on_network(&nabemu::testing::image(), wpa2());
    m.air[0].wpa3 = Wpa3::Compat;
    m
}

/// lapin reads the override elements and joins with WPA3; the C
/// firmware, which knows nothing of them, joins with WPA2 as before.
#[test]
fn wpa3_compatibility_is_joined_with_wpa3() {
    let mut m = beside_a_freebox();
    until(&mut m, 30_000, "traffic through the access point", |m| {
        authorized(m) && ip_on_the_wire(m)
    });
    assert_eq!(handshakes(&m), 1);
    let wpa3 = if nabemu::testing::is_lapin() { 1 } else { 0 };
    assert_eq!(sae_exchanges(&m), wpa3, "{:?}", m.air[0].events);
    assert_eq!(m.events, [], "no restart");
}

/// An access point that leaves its override elements out of message 3
/// (or a beacon someone added them to): the station does not go on by
/// them. Message 3 is the access point's own word, under the key of the
/// password exchange: the next join goes by what it showed, the RSN
/// element, and the rabbit is on its network with WPA2.
#[test]
fn override_elements_message_3_does_not_bring_are_not_joined_by() {
    if !nabemu::testing::is_lapin() {
        return;
    }
    let mut m = beside_a_freebox();
    m.air[0].forget_overrides = true;
    until(&mut m, 60_000, "traffic through the access point", |m| {
        authorized(m) && ip_on_the_wire(m)
    });
    assert_eq!(sae_exchanges(&m), 1, "{:?}", m.air[0].events);
    assert_eq!(handshakes(&m), 1, "{:?}", m.air[0].events);
}

/// An access point that refuses the association by its override
/// element. No real one had been joined that way when lapin learned to,
/// and a rabbit has nobody to tell: after three joins that never got
/// their keys the network is joined by its RSN element alone, as a
/// station that never read the others, until the next start.
#[test]
fn override_elements_that_never_join_are_given_up() {
    if !nabemu::testing::is_lapin() {
        return;
    }
    let mut m = beside_a_freebox();
    m.air[0].refuse_overriding = true;
    until(&mut m, 120_000, "traffic through the access point", |m| {
        authorized(m) && ip_on_the_wire(m)
    });
    assert_eq!(sae_exchanges(&m), 3, "{:?}", m.air[0].events);
    assert!(
        m.console()
            .contains("wifi: RSN override never joined, the RSN element alone"),
        "{}",
        m.console()
    );
}
