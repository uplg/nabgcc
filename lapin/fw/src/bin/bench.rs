//! A bench for the rabbit's processor: it replays the WPA3 password exchange of the
//! standard's test vector on the rabbit's processor, then what a TLS
//! handshake and its records cost (lapin 0.2), and reports on the serial
//! port, so the emulator can time each step (`tools/emu/tests/lapin.rs`)
//! and a real rabbit be timed the same way: flash `bench-full.bin`, read
//! the serial port, the time between two markers is a step's.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;

use lapin_core::p256::{self, Mul, Point, Verify};
use lapin_core::sae::{self, vector};
use lapin_core::{aes, gcm, sha256};
use lapin_fw::{clock, uart, watchdog};

/// A full record's plain text, in the external RAM where the firmware's
/// TLS keeps its own.
struct Record(UnsafeCell<[u8; 16384]>);
// SAFETY: one thread, and only `main` touches it.
unsafe impl Sync for Record {}
#[unsafe(link_section = ".xram.bench")]
static RECORD: Record = Record(UnsafeCell::new([0; 16384]));

/// RFC 6979 A.2.5's P-256 key and its signature of SHA-256("sample").
const KEY: [u8; 64] = *b"\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
const R: [u8; 32] = *b"\xef\xd4\x8b\x2a\xac\xb6\xa8\xfd\x11\x40\xdd\x9c\xd4\x5e\x81\xd6\x9d\x2c\x87\x7b\x56\xaa\xf9\x91\xc3\x4d\x0e\xa8\x4e\xaf\x37\x16";
const S: [u8; 32] = *b"\xf7\xcb\x1c\x94\x2d\x65\x7c\x41\xd4\x36\xc7\xa1\xb6\xe2\x9f\x65\xf3\xe9\x00\xdb\xb9\xaf\xf4\x06\x4d\xc4\xab\x2f\x84\x3a\xcd\xa8";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    lapin_fw::panicked()
}

/// The next step: the rescue core hands over with the watchdog running,
/// and each step takes well under its two seconds.
fn step(name: &[u8]) {
    watchdog::feed();
    uart::write(name);
}

fn verdict(name: &[u8], ok: bool) {
    uart::write(name);
    uart::write(if ok { b" ok\n" } else { b" WRONG\n" });
}

#[unsafe(no_mangle)]
extern "C" fn main() -> ! {
    lapin_fw::start::link();
    // The chip starts on its ring oscillator: the timings mean nothing
    // before the PLL gives the 32 MHz the firmware runs at.
    clock::init();
    uart::init();
    uart::write(b"lapin bench\n");

    step(b"> hunting\n");
    let element = sae::password_element_looping(&vector::ADDR1, &vector::ADDR2, vector::PASSWORD);
    step(b"> commit\n");
    let mut session = element.map(|e| sae::Session::new(e, &vector::RAND, &vector::MASK));
    let commit_ok = session
        .as_ref()
        .is_some_and(|s| s.commit().to_bytes() == vector::LOCAL_COMMIT);
    step(b"> shared\n");
    let peer = sae::Commit::from_bytes(&vector::PEER_COMMIT);
    let keys_ok = match (&mut session, &peer) {
        (Some(s), Some(p)) => {
            s.process_commit(p).is_ok() && s.pmk == vector::PMK && s.pmkid == vector::PMKID
        }
        _ => false,
    };
    step(b"> confirm\n");
    let confirm = session.as_ref().and_then(|s| s.confirm(1));
    step(b"> point\n");
    let point = sae::password_point(vector::SSID, vector::PASSWORD, vector::IDENTIFIER);
    step(b"> element\n");
    let h2e = point.map(|p| sae::password_element_from_point(&p, &vector::ADDR1B, &vector::ADDR2B));
    let h2e_ok = h2e.and_then(|e| e.to_bytes()) == Some(vector::ELEMENT);

    // TLS (lapin 0.2): its three public-key steps, then its records.
    step(b"> keygen\n");
    let scalar = [0x1234_5678; 8];
    let share = Mul::new(&Point::generator(), &scalar).step(Mul::UNITS);
    step(b"> ecdh\n");
    let shared = share.and_then(|q| Mul::new(&q, &scalar).step(Mul::UNITS));
    let ecdh_ok = shared.and_then(|p| p256::shared_x(&p)).is_some();
    step(b"> verify\n");
    let digest = sha256::sha256(&[b"sample"]);
    let mut v = Verify::IDLE;
    let verify_ok = Point::from_bytes(&KEY).is_some_and(|k| v.reset(&k, &digest, &R, &S))
        && loop {
            if let Some(ok) = v.step(Verify::UNITS) {
                break ok;
            }
        };
    // SAFETY: see `Record`.
    let record = unsafe { &mut *RECORD.0.get() };
    let g = gcm::Gcm::new(&[7; 16]);
    step(b"> gcm 1 KB\n");
    let tag = g.seal(&[1; 12], b"head5", &mut record[..1024]);
    step(b"> gcm 16 KB\n");
    g.seal(&[1; 12], b"head5", &mut record[..]);
    step(b"> ccm 1 KB\n");
    let a = aes::Aes::new(&[7; 16]);
    let mut t = [0u8; 16];
    aes::ccm_tag(&a, &[1; 12], b"head5", &mut record[..1024], false, &mut t);
    step(b"> sha256 16 KB\n");
    let h = sha256::sha256(&[&record[..]]);
    step(b"> done\n");

    verdict(b"ecdh", ecdh_ok);
    verdict(b"verify", verify_ok);
    verdict(b"records", tag != t && h != [0; 32]);
    verdict(b"commit", commit_ok);
    verdict(b"keys", keys_ok);
    verdict(b"confirm", confirm.is_some());
    verdict(b"hash-to-element", h2e_ok);
    uart::write(b"end\n");
    loop {
        watchdog::feed();
    }
}
