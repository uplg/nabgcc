//! A machine's state at a moment, from which as many copies as wanted
//! go on, each on its own: the tests that look at what follows several
//! things done at the same point (a power cut after this many flash
//! operations, or that many) run what leads there once.
//!
//! A [`Snapshot`] is data only, and holds nothing a machine shares: it
//! is `Send` and `Sync` (checked below, when this compiles), so it has
//! no `Rc` in it, and copies go on on other threads. What a machine
//! holds that is no data comes back made anew in each copy:
//!
//! - the Wi-Fi stick and the access points share a [`Radio`] through
//!   an `Rc`: the snapshot keeps the radio's content and the stick
//!   unlinked (an `Rt2573<()>`, in the USB port of a
//!   `Soc<Rt2573<()>>`); each copy gets a radio of its own, and its
//!   stick is linked to that one;
//! - smoltcp's state, in the host behind the access points, cannot be
//!   copied: the host keeps a journal of what it was given and what it
//!   answered, and the copy's host is given it all again, from its
//!   start;
//! - the server's handler is code: the copy is given one
//!   ([`Snapshot::resume_serving`]), as it was when the host was made,
//!   which is asked every request again and has to answer each as the
//!   original's did.
//!
//! The rest is copied as it is (`Clone`), and the parts that change
//! their link on the way (the board, its USB controller, the stick)
//! field by field, every field named: one added to them that the copy
//! forgets does not compile.
//!
//! What a snapshot cannot copy, it refuses, loudly: a device in the
//! USB port other than the stick, a stick linked to another radio than
//! the machine's, a visitor (a phone, with a network stack of its own),
//! a host that keeps no journal.

use std::cell::RefCell;
use std::rc::Rc;

use crate::air::AccessPoint;
use crate::cpu::Cpu;
use crate::lan::{self, Handler, Request, Response};
use crate::ohci::UsbDevice;
use crate::rt2573::{Radio, Rt2573};
use crate::soc::Soc;
use crate::{Event, Idle, Machine};

/// A machine's state, to go on from as many times as wanted
/// ([`Machine::snapshot`], [`Snapshot::resume`]).
pub struct Snapshot {
    cpu: Cpu,
    soc: Soc<Rt2573<()>>,
    radio: Radio,
    air: Vec<AccessPoint>,
    lan: Option<lan::Frozen>,
    next_air: u64,
    events: Vec<Event>,
    resets: u32,
    instructions: u64,
    stack_low: [u32; 32],
    stack_low_pc: [u32; 32],
    stack_high: [u32; 32],
    stack_low_words: Vec<u32>,
    masked_longest: u64,
    masked_since: Option<u64>,
    skip_idle: bool,
    idle: Option<Idle>,
    skipped: u64,
}

/// `$kind`, a machine or a snapshot, made of `$parts` and of the
/// machine's own counters and marks, copied from `$from` (the other
/// kind) as they are: the same fields both ways, every one named.
macro_rules! with_counters {
    ($from:expr, $kind:ident { $($part:ident: $value:expr,)* }) => {
        $kind {
            $($part: $value,)*
            next_air: $from.next_air,
            events: $from.events.clone(),
            resets: $from.resets,
            instructions: $from.instructions,
            stack_low: $from.stack_low,
            stack_low_pc: $from.stack_low_pc,
            stack_high: $from.stack_high,
            stack_low_words: $from.stack_low_words.clone(),
            masked_longest: $from.masked_longest,
            masked_since: $from.masked_since,
            skip_idle: $from.skip_idle,
            idle: $from.idle,
            skipped: $from.skipped,
        }
    };
}

// A snapshot shares nothing: no `Rc`, nothing of a thread's.
const _: () = {
    const fn shares_nothing<T: Send + Sync>() {}
    shares_nothing::<Snapshot>()
};

impl Machine {
    /// The machine's state now. Panics on what it cannot copy (see the
    /// module's documentation).
    pub fn snapshot(&self) -> Snapshot {
        assert!(
            self.visitor.is_none(),
            "a snapshot cannot copy a visitor (its network stack): take it before"
        );
        let stick = self.soc.ohci.device.as_ref().map(|device| {
            let stick = device
                .as_stick()
                .expect("a snapshot copies no device but the Wi-Fi stick");
            assert!(
                Rc::ptr_eq(stick.radio(), &self.radio),
                "the stick in the port is not on the machine's radio"
            );
            stick.with_radio(())
        });
        with_counters!(
            self,
            Snapshot {
                cpu: self.cpu.clone(),
                soc: self.soc.with_device(stick),
                radio: self.radio.borrow().clone(),
                air: self.air.clone(),
                lan: self.lan.as_ref().map(lan::Lan::freeze),
            }
        )
    }
}

impl Snapshot {
    /// The board's time when the snapshot was taken, in ms.
    pub fn millis(&self) -> u64 {
        self.soc.millis()
    }

    /// A machine in the state the snapshot holds, sharing nothing with
    /// the one it was taken of, nor with any other copy. For a machine
    /// without a host behind its access points.
    pub fn resume(&self) -> Machine {
        assert!(
            self.lan.is_none(),
            "a host is behind the access points: resume_serving, with its server"
        );
        self.machine(None)
    }

    /// The same, for a machine with a host behind its access points,
    /// whose server is `handler`, as it was when the host was made: it
    /// is asked again every request the host was asked, and has to
    /// answer each as it was answered (a server that answered nothing
    /// yet may be any).
    pub fn resume_serving(&self, handler: impl FnMut(&Request) -> Response + 'static) -> Machine {
        assert!(
            self.lan.is_some(),
            "no host is behind the access points: resume, with no server"
        );
        self.machine(Some(Box::new(handler)))
    }

    fn machine(&self, handler: Option<Handler>) -> Machine {
        // A radio of its own, and the stick linked to it.
        let own = Rc::new(RefCell::new(self.radio.clone()));
        let stick = self.soc.ohci.device.as_ref().map(|stick| {
            let device: Box<dyn UsbDevice> = Box::new(stick.with_radio(own.clone()));
            device
        });
        with_counters!(
            self,
            Machine {
                cpu: self.cpu.clone(),
                soc: self.soc.with_device(stick),
                radio: own,
                air: self.air.clone(),
                visitor: None,
                lan: self.lan.as_ref().zip(handler).map(|(l, h)| l.thaw(h)),
            }
        )
    }
}
