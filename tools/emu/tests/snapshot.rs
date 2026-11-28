//! A machine goes on from a snapshot as it would have gone on from
//! where the snapshot was taken (`Machine::snapshot`): the same bytes on
//! its serial port, the same frames on the air, the same flash, the
//! same restarts, requests and datagrams; and a copy shares nothing,
//! with the original nor with another copy. On the firmware under test
//! (`nabemu::testing`): r3, and lapin in the run on lapin.

mod common;

use common::{authorized, in_parallel, on_network, open, until};
use nabemu::lan::{Request, Response};
use nabemu::soc::ResetCause;
use nabemu::{Event, Machine, metal};

/// What a run did, to compare two of them.
#[derive(Debug, PartialEq)]
struct Seen {
    console: String,
    air: Vec<Vec<u8>>,
    events: String,
    ap_events: String,
    requests: Vec<Request>,
    datagrams: String,
    delivered_ms: Vec<u64>,
    flash: Vec<u8>,
    iram: Vec<u8>,
    xram: Vec<u8>,
    cycles: u64,
    instructions: u64,
    skipped: u64,
    stack_low: [u32; 32],
}

fn seen(m: &Machine) -> Seen {
    let lan = m.lan.as_ref().unwrap();
    Seen {
        console: m.console(),
        air: m.radio.borrow().tx.iter().map(|t| t.data.clone()).collect(),
        events: format!("{:?}", m.events),
        ap_events: format!("{:?}", m.air[0].events),
        requests: lan.requests.clone(),
        datagrams: format!("{:?}", lan.datagrams),
        delivered_ms: lan.delivered_ms.clone(),
        flash: m.soc.flash.clone(),
        iram: m.soc.iram.clone(),
        xram: m.soc.xram.clone(),
        cycles: m.soc.cycles,
        instructions: m.instructions,
        skipped: m.skipped,
        stack_low: m.stack_low,
    }
}

/// Two runs did the same; what they did, said.
fn assert_same(a: &Seen, b: &Seen) {
    assert_eq!(a.console, b.console);
    assert_eq!(a.events, b.events);
    assert_eq!(a.ap_events, b.ap_events);
    assert_eq!(a.air.len(), b.air.len(), "frames sent");
    assert!(a.air == b.air, "the frames differ");
    assert_eq!(a.requests, b.requests);
    assert_eq!(a.datagrams, b.datagrams);
    assert!(a.flash == b.flash, "the flash differs");
    assert!(a == b, "the machines differ");
}

/// The rabbit served a program that prints 4242, from its server's
/// handler.
fn server() -> impl FnMut(&Request) -> Response {
    let body = metal::boot_response(&metal::print_number(4242));
    move |_| Response::ok(body.clone())
}

fn served() -> Machine {
    let mut m = on_network(&nabemu::testing::image(), open());
    common::serve(&mut m, metal::boot_response(&metal::print_number(4242)));
    m
}

/// Snapshots taken booting, once the access point lets the rabbit in,
/// and while the server's answer is on its way (the host's TCP
/// connection open, the stick mid-transfer);
/// the original and two copies of each, on threads of their own, run
/// to 25 s: all the same. The copies are machines of their own: their
/// radio is not the original's.
#[test]
fn a_copy_goes_on_as_the_original_does() {
    let mut m = served();
    m.run_until_ms(800);
    let mut snapshots = vec![m.snapshot()];
    until(&mut m, 20_000, "let in", authorized);
    assert!(m.lan.as_ref().unwrap().requests.is_empty());
    snapshots.push(m.snapshot());
    while m.lan.as_ref().unwrap().requests.is_empty() {
        m.run_until_ms(m.soc.millis() + 1);
    }
    assert!(m.lan.as_ref().unwrap().delivered_ms.is_empty());
    snapshots.push(m.snapshot());
    m.run_until_ms(25_000);
    let original = seen(&m);
    assert!(
        original.console.contains("4242"),
        "the program never ran: the test lost its point"
    );
    let copies = in_parallel(snapshots.iter().flat_map(|s| [s, s]), |s| {
        let mut c = s.resume_serving(server());
        c.run_until_ms(25_000);
        (s.millis(), seen(&c))
    });
    for (at, copy) in &copies {
        eprintln!("from {at} ms");
        assert_same(&original, copy);
    }
    let c = snapshots[0].resume_serving(server());
    assert!(!std::rc::Rc::ptr_eq(&c.radio, &m.radio));
}

/// An update cut by a power loss after so many flash operations, from
/// power-on and from a snapshot taken before the first: the same
/// flash, the same restart, the same rabbit after it. r3 is written
/// over with itself (the same image, every word programmed again);
/// lapin, which leaves alone what it already holds, with its self-test.
#[test]
fn a_power_cut_from_a_snapshot_is_the_same_cut() {
    let file = nabemu::testing::image();
    let image = if nabemu::testing::is_lapin() {
        let Some(other) = common::lapin_target("selftest-full.bin") else {
            return;
        };
        other
    } else {
        nabemu::elf::decode_sim(&file).expect("r3's image")
    };
    let update = metal::flash_firmware(&image);
    let first = metal::boot_response(&update);
    let rabbit = || {
        let mut m = on_network(&file, open());
        common::serve_first(&mut m, &update);
        m
    };
    let server = || {
        let later = metal::boot_response(&metal::print_number(4242));
        let mut served = false;
        move |_: &Request| {
            let body = if std::mem::replace(&mut served, true) {
                &later
            } else {
                &first
            };
            Response::ok(body.clone())
        }
    };
    let run = |m: &mut Machine| {
        m.soc.cut_power_after_flash_ops = Some(1000);
        while !m.events.contains(&Event::Reset(ResetCause::PowerLoss)) {
            assert!(m.soc.millis() < 90_000, "never cut");
            m.run_until_ms(m.soc.millis() + 50);
        }
        let by = m.soc.millis() + 15_000;
        m.run_until_ms(by);
        seen(m)
    };
    let mut m = rabbit();
    while m.lan.as_ref().unwrap().requests.is_empty() {
        m.run_until_ms(m.soc.millis() + 50);
    }
    // The update is served, not yet written.
    assert_eq!(m.soc.flash_first_op, None);
    let snapshot = m.snapshot();
    let from_power_on = run(&mut rabbit());
    let from_snapshot = run(&mut snapshot.resume_serving(server()));
    assert_same(&from_power_on, &from_snapshot);
}

/// A copy given another server than the one that answered: refused.
#[test]
#[should_panic(expected = "not the same server")]
fn a_copy_with_another_server_is_refused() {
    let mut m = served();
    while m.lan.as_ref().unwrap().requests.is_empty() {
        m.run_until_ms(m.soc.millis() + 50);
    }
    m.snapshot()
        .resume_serving(|_| Response::ok(b"something else".to_vec()));
}

/// A phone on the rabbit's network: its network stack is not copied.
#[test]
#[should_panic(expected = "visitor")]
fn a_machine_with_a_visitor_is_not_copied() {
    let mut m = served();
    common::phone_looks_for(&mut m, "Nabaztag");
    m.snapshot();
}
