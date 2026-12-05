//! lapin's own natives (`docs/lapin-natives.md`): HMAC and SHA-256 for
//! the bytecode, TLS connections whose TCP the bytecode carries, the
//! keys the rabbit was given at setup, and the signature checks of the
//! programs and images it takes. A child of `host`, for the board's
//! fields.

use lapin_core::sha256::{hmac, sha256};
use lapin_core::tls::Tls;
use lapin_core::trust::{self, Keys, Stored};
use lapin_core::wifi::Mode;
use lapin_metal::op::*;
use lapin_metal::{Answer, Arg};

use super::Board;
use crate::{flash, uart, watchdog};

/// TLS connections at once: the line to the server and a fetch beside it.
pub const SLOTS: usize = 2;

/// The public-key work of a connection done in a turn of the main loop:
/// eight units of a scalar multiplication, about 40 ms on the rabbit,
/// so that the turn's other work (a record deciphered, the bytecode's
/// own) still leaves the codec its buffer (`tools/emu/tests/tls.rs`).
pub const STEP_UNITS: usize = 8;

/// garenne's own key in the settings (`clapier/docs/line.md`): what
/// "forget" clears besides lapin's block.
const GARENNE_KEY: usize = 0xE00;
const GARENNE_KEY_LEN: usize = 40;

/// What `lapin_take` hands over next.
#[derive(Clone, Copy)]
pub enum Pending {
    None,
    Digest([u8; 32]),
    Output(usize),
    Received(usize),
}

/// What the settings hold.
pub fn stored() -> Stored {
    trust::read(&flash::settings()[trust::AT..trust::AT + trust::LEN])
}

fn store(keys: &Keys) {
    flash::write_settings_at(trust::AT, &trust::write(keys));
}

/// Whether a settings write from a bytecode may touch these bytes: never
/// lapin's block, which only its natives write.
pub fn outside_keys(offset: usize, len: usize) -> bool {
    offset + len <= trust::AT || offset >= trust::AT + trust::RESERVED
}

/// The watchdog fed between the steps of a signature check (about 60 ms
/// each), which runs inside a native: the bytecode waits for it.
fn fed() {
    watchdog::feed();
}

impl Board {
    #[inline(never)]
    pub(super) fn native(&mut self, op: i32, args: &[Arg<'_>; 2], from_boot: bool) -> Answer {
        let bytes = |i: usize| args[i].bytes;
        let slot = usize::try_from(args[0].int).ok().filter(|&s| s < SLOTS);
        match op {
            HMACSHA256 | SHA256 => {
                let digest = match (bytes(0), bytes(1)) {
                    (Some(m), _) if op == SHA256 => sha256(&[m]),
                    (Some(k), Some(m)) => hmac(k, &[m]),
                    _ => return Answer::Nil,
                };
                self.pending = Pending::Digest(digest);
                Answer::Bytes(32)
            }
            CTEQ => {
                let same =
                    matches!((bytes(0), bytes(1)), (Some(a), Some(b)) if lapin_core::same(a, b));
                Answer::Int(same as i32)
            }
            TLSSTART => Answer::Int(self.tls_start(bytes(0).unwrap_or(&[]))),
            KEYSSET => Answer::Int(self.keys_set(bytes(0), bytes(1), from_boot)),
            KEYSROTATE => Answer::Int(match (stored(), bytes(0), bytes(1)) {
                (Stored::Keys(now), Some(st), Some(sig)) => {
                    match trust::rotate(&now, st, sig, &mut fed) {
                        Some(next) => {
                            store(&next);
                            next.generation as i32
                        }
                        None => -1,
                    }
                }
                _ => -1,
            }),
            _ => {
                let Some(s) = slot else {
                    return Answer::Int(-1);
                };
                self.tls_native(op, s, bytes(1))
            }
        }
    }

    fn tls_native(&mut self, op: i32, s: usize, data: Option<&[u8]>) -> Answer {
        let t = &mut self.tls[s];
        let state = t.state();
        match op {
            TLSPUT => {
                if state < 0 {
                    return Answer::Int(state);
                }
                let n = t.input(data.unwrap_or(&[]));
                // The next pin opened it: it is the current one now.
                if t.pin_used() == Some(1)
                    && let Stored::Keys(mut keys) = stored()
                    && keys.pins[1] != [0; 32]
                {
                    keys.pins = [keys.pins[1], [0; 32]];
                    store(&keys);
                    uart::write(b"lapin: next pin now current\n");
                }
                Answer::Int(if t.state() < 0 { t.state() } else { n as i32 })
            }
            TLSSEND => Answer::Int(if state < 0 {
                state
            } else {
                t.write(data.unwrap_or(&[])) as i32
            }),
            TLSGET | TLSRECV => {
                let n = if op == TLSGET {
                    t.output().len()
                } else {
                    t.read().len()
                };
                if n == 0 {
                    return Answer::Nil;
                }
                self.pending = if op == TLSGET {
                    Pending::Output(s)
                } else {
                    Pending::Received(s)
                };
                Answer::Bytes(n)
            }
            TLSSTATE => Answer::Int(state),
            TLSCLOSE => {
                t.close();
                Answer::Int(0)
            }
            _ => Answer::Nil,
        }
    }

    #[inline(never)]
    pub(super) fn take(&mut self, out: &mut [u8]) {
        match core::mem::replace(&mut self.pending, Pending::None) {
            Pending::Digest(d) => out.copy_from_slice(&d[..out.len()]),
            Pending::Output(s) => {
                let t = &mut self.tls[s];
                out.copy_from_slice(&t.output()[..out.len()]);
                t.sent(out.len());
            }
            Pending::Received(s) => {
                let t = &mut self.tls[s];
                out.copy_from_slice(&t.read()[..out.len()]);
                t.consumed(out.len());
            }
            Pending::None => {}
        }
    }

    /// A connection to the server the settings pin: its slot, or -1 when
    /// all are taken, -2 when the rabbit holds no pin, -3 for a name
    /// over 64 bytes.
    fn tls_start(&mut self, server: &[u8]) -> i32 {
        let pins = match stored() {
            Stored::Keys(k) if k.pins != [[0; 32]; 2] => k.pins,
            _ => return -2,
        };
        let Some(s) = self.tls.iter().position(Tls::free) else {
            return -1;
        };
        let mut random = [0u8; 64];
        self.random(&mut random);
        if self.tls[s].start(server, &pins, &random) {
            s as i32
        } else {
            -3
        }
    }

    /// From the setup page only (the boot bytecode, the rabbit its own
    /// access point: someone pressed its button): a pin and a program
    /// key, in hex, nil or empty for none; both none forgets them, and
    /// garenne's key with them. 0, or -1 for a pin or key that does not
    /// read, -2 when not asked from the setup page.
    fn keys_set(&mut self, pin: Option<&[u8]>, key: Option<&[u8]>, from_boot: bool) -> i32 {
        if !from_boot || self.station.mode != Mode::Master {
            return -2;
        }
        let (pin, key) = (pin.unwrap_or(&[]), key.unwrap_or(&[]));
        if pin.is_empty() && key.is_empty() {
            // Erased, as the flash leaves it: no "LKY1", no garenne key.
            let blank = [0xFFu8; trust::LEN];
            flash::write_settings_at(trust::AT, &blank);
            flash::write_settings_at(GARENNE_KEY, &blank[..GARENNE_KEY_LEN]);
            uart::write(b"lapin: keys forgotten\n");
            return 0;
        }
        let mut keys = Keys {
            generation: 0,
            pins: [[0; 32]; 2],
            program: [0; 64],
            seq: 0,
        };
        if !pin.is_empty() {
            let Some(p) = trust::parse_pin(pin) else {
                return -1;
            };
            keys.pins[0] = p;
        }
        if !key.is_empty() {
            let Some(k) = trust::parse_key(key) else {
                return -1;
            };
            keys.program = k;
        }
        store(&keys);
        uart::write(b"lapin: keys set\n");
        0
    }

    /// `Host::signed`: what of a program or image to take.
    #[inline(never)]
    pub(super) fn signed(&mut self, data: &[u8], firmware: bool, from_boot: bool) -> Option<usize> {
        let mark = if firmware {
            trust::FIRMWARE
        } else {
            trust::PROGRAM
        };
        // Its signature cut off where it has one.
        let bare = match data.len().checked_sub(trust::TRAILER) {
            Some(n) if data[data.len() - 4..] == *mark => n,
            _ => data.len(),
        };
        // An image sent from the setup page: the button was pressed, as
        // for the keys themselves.
        let by_hand = firmware && from_boot && self.station.mode == Mode::Master;
        let keys = match stored() {
            Stored::Keys(k) if k.program != [0; 64] => k,
            Stored::Broken if !by_hand => {
                uart::write(b"lapin: keys damaged\n");
                return None;
            }
            _ => return Some(bare),
        };
        if by_hand {
            return Some(bare);
        }
        // Taken at the highest number taken or above (the same garenne
        // at every start); the flash written only when it rises.
        let why: &[u8] = match trust::check(data, &keys.program, mark, &mut fed) {
            Some((body, seq)) if seq >= keys.seq => {
                if seq > keys.seq {
                    store(&Keys { seq, ..keys });
                }
                return Some(body);
            }
            Some(_) => b" older than one taken\n",
            None => b" not signed\n",
        };
        uart::write(if firmware {
            b"lapin: firmware".as_slice()
        } else {
            b"lapin: program"
        });
        uart::write(why);
        None
    }

    /// The public-key work of a connection, a step at a time
    /// ([`STEP_UNITS`]): one connection a turn of the main loop.
    #[inline(never)]
    pub(super) fn tls_work(&mut self) {
        if let Some(t) = self.tls.iter_mut().find(|t| t.busy()) {
            t.work(STEP_UNITS);
        }
    }

    #[inline(never)]
    pub(super) fn tls_forget(&mut self) {
        for t in self.tls.iter_mut() {
            t.clear();
        }
    }
}
