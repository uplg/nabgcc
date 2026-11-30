//! Garenne, the rabbit's real application bytecode, on the emulated
//! rabbit. Garenne lives in another repository: the test runs when its
//! build is found (`NABEMU_GARENNE`, or clapier beside this
//! repository) and is skipped otherwise.

mod common;

use common::{find, garenne, garenne_log, on_network, on_wpa3_network, serve, wpa2};
use nabemu::Machine;

#[test]
fn garenne_wakes_up_and_reports_every_two_seconds() {
    let Some(bytecode) = garenne() else {
        return;
    };
    let mut m = on_network(&nabemu::testing::image(), wpa2());
    serve(&mut m, bytecode);
    m.run_until_ms(45_000);

    assert_eq!(m.events, [], "no reset");
    let log = garenne_log(&m);
    assert!(
        log.iter()
            .any(|l| l.contains("awake") && l.contains("ip=192.168.1.100")),
        "{log:#?}"
    );
    let pulses = log
        .iter()
        .filter(|l| l.contains("link=4") && l.contains("mac=0019db000001"))
        .count();
    assert!(pulses >= 5, "{pulses} pulses: {log:#?}");
}

/// What garenne answers to `lapin`, its question about the firmware
/// under it, or None with a garenne that does not know the verb (the
/// released one, which the CI fetches).
fn card(mut m: Machine) -> Option<String> {
    let bytecode = garenne()?;
    find(&bytecode, b"no identity card")?;
    serve(&mut m, bytecode);
    common::until(&mut m, 60_000, "garenne awake", |m| {
        garenne_log(m).iter().any(|l| l.contains("awake"))
    });
    m.lan.as_mut().unwrap().send_udp(4242, 9998, b"grn1 lapin");
    common::until(&mut m, 5_000, "garenne's answer", |m| {
        m.lan
            .as_ref()
            .unwrap()
            .datagrams
            .iter()
            .any(|d| d.to_port == 4242)
    });
    let lan = m.lan.as_ref().unwrap();
    let answer = lan.datagrams.iter().find(|d| d.to_port == 4242).unwrap();
    Some(String::from_utf8_lossy(&answer.payload).into_owned())
}

/// From where a rabbit sits nothing told lapin from the C firmware:
/// the same boot bytecode, the same `b=` to the server. lapin now
/// answers an identity card where the end of the settings is read: its
/// build, and what its link runs on. The C firmware has flash there.
#[test]
fn the_firmware_says_which_it_is_and_what_its_link_runs_on() {
    let Some(card) = card(on_network(&nabemu::testing::image(), wpa2())) else {
        return;
    };
    if nabemu::testing::is_lapin() {
        assert_eq!(
            card,
            "LAPN lapin0.2 up=1 link=wpa2 pw=1 key=16 akm=0004 over=---- sel=- ofail=0 strikes=0 held=0"
        );
    } else {
        assert_eq!(card, "no identity card: the C firmware");
    }
}

/// On a network that offers WPA3, with the key the setup page kept:
/// the card says WPA3, and that the link held.
#[test]
fn the_card_says_wpa3_where_the_link_runs_on_it() {
    if !nabemu::testing::is_lapin() {
        return;
    }
    let Some(card) = card(on_wpa3_network(&nabemu::testing::image())) else {
        return;
    };
    assert!(
        card.starts_with("LAPN lapin0.2 up=1 link=wpa3 pw=1 "),
        "{card}"
    );
    assert!(card.ends_with(" strikes=0 held=1"), "{card}");
}
