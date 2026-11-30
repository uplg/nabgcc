//! Where lapin's time goes, on the emulated rabbit: by Metal opcode (its
//! natives included) and by function, with the clocks spent waiting on
//! the external RAM, over the boot bytecode's start and garenne at work.
//! A measuring tool, not a test: ignored unless asked for.
//!
//!     cargo test --release --test vm_profile -- --ignored --nocapture
//!
//! The opcode is read where the interpreter's hot loop dispatches it:
//! the `cmp rN, #k` before its jump table (`ldr pc, [rX, rN, lsl #2]`),
//! found in `interp_go`'s code, where `rN` holds the opcode.

mod common;

use std::collections::{BTreeMap, HashMap};

use common::{garenne, garenne_log, lapin_target, wait};
use nabemu::Machine;
use nabemu::config::Config;
use nabemu::elf::Elf;
use nabemu::lan::{Lan, Response};

/// The opcodes' names, from the machine's own list.
fn op_names() -> HashMap<u32, String> {
    let path = format!("{}/../../lapin/metal/src/op.rs", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .filter_map(|l| {
            let l = l.strip_prefix("pub const ")?;
            let (name, rest) = l.split_once(": i32 = ")?;
            Some((rest.trim_end_matches(';').parse().ok()?, name.to_string()))
        })
        .collect()
}

/// The dispatch: the address of `cmp rN, #k` and `N`.
fn dispatch(elf: &Elf) -> (u32, usize) {
    let (&start, _) = elf
        .symbols
        .iter()
        .find(|(_, n)| n.contains("interp_go") && !n.contains("Thunk"))
        .expect("interp_go");
    let word = |a: u32| -> u32 {
        for (base, data) in &elf.segments {
            if a >= *base && ((a - base) as usize) + 4 <= data.len() {
                let o = (a - base) as usize;
                return u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            }
        }
        0
    };
    for a in (start..start + 0x400).step_by(4) {
        let i = word(a);
        // ldr pc, [rX, rN, lsl #2]
        if i & 0x0FF0_FFF0 == 0x0790_F100 {
            let n = (i & 0xF) as usize;
            // The `cmp rN, #k` a few instructions before.
            for b in (a - 16..a).step_by(4).rev() {
                let c = word(b);
                if c & 0x0FF0_F000 == 0x0350_0000 && ((c >> 16) & 0xF) as usize == n {
                    return (b, n);
                }
            }
        }
    }
    panic!(
        "no dispatch found in interp_go at {start:#x}: {:#x} {:?}",
        word(start),
        elf.segments
            .iter()
            .map(|(b, d)| (*b, d.len()))
            .collect::<Vec<_>>()
    );
}

#[derive(Default, Clone, Copy)]
struct Cost {
    count: u64,
    cycles: u64,
    wait: u64,
}

struct Profile {
    symbols: BTreeMap<u32, String>,
    at: u32,
    reg: usize,
    names: HashMap<u32, String>,
    by_op: BTreeMap<u32, Cost>,
    by_fn: HashMap<String, Cost>,
    op: u32,
    cycles: u64,
    wait: u64,
    vm: Cost,
}

impl Profile {
    fn new() -> Self {
        let elf = Elf::parse(&lapin_target("thumbv4t-none-eabi/release/lapin").unwrap()).unwrap();
        let (at, reg) = dispatch(&elf);
        Profile {
            symbols: elf.symbols,
            at,
            reg,
            names: op_names(),
            by_op: BTreeMap::new(),
            by_fn: HashMap::new(),
            op: u32::MAX,
            cycles: 0,
            wait: 0,
            vm: Cost::default(),
        }
    }

    /// Run `ms` of board time, counting.
    fn run(&mut self, m: &mut Machine, ms: u64) {
        let end = m.soc.millis() + ms;
        while m.soc.millis() < end {
            let pc = m.cpu.pc() & !1;
            if pc == self.at && !m.cpu.thumb() {
                self.op = m.cpu.r[self.reg];
                self.by_op.entry(self.op).or_default().count += 1;
            }
            let (c0, w0) = (m.soc.cycles, m.soc.ext_wait_total);
            m.step();
            let (dc, dw) = (m.soc.cycles - c0, m.soc.ext_wait_total - w0);
            self.cycles += dc;
            self.wait += dw;
            let name = self
                .symbols
                .range(..=pc)
                .next_back()
                .map_or("?", |(_, n)| n.as_str());
            let f = self.by_fn.entry(name.to_string()).or_default();
            f.count += 1;
            f.cycles += dc;
            f.wait += dw;
            if name.contains("lapin_metal") {
                let o = self.by_op.entry(self.op).or_default();
                o.cycles += dc;
                o.wait += dw;
                self.vm.cycles += dc;
                self.vm.wait += dw;
            }
        }
    }

    fn report(&self, title: &str) {
        let pct = |a: u64| a as f64 * 100.0 / self.cycles.max(1) as f64;
        let ms = |c: u64| c as f64 / 32_000.0;
        eprintln!(
            "\n== {title}: {:.0} ms, {:.1} % waiting on the external bus; the machine's code {:.1} % ({:.1} % of it waiting)",
            ms(self.cycles),
            pct(self.wait),
            pct(self.vm.cycles),
            self.vm.wait as f64 * 100.0 / self.vm.cycles.max(1) as f64
        );
        let ops: u64 = self.by_op.values().map(|c| c.count).sum();
        eprintln!("  {ops} opcodes dispatched");
        let mut rows: Vec<_> = self.by_op.iter().collect();
        rows.sort_by_key(|(_, c)| std::cmp::Reverse(c.cycles));
        eprintln!("  by opcode (cycles in the machine's code, natives included):");
        for (op, c) in rows.iter().take(30) {
            eprintln!(
                "    {:>12} {:>9} x {:6.1} cyc  {:5.1} %  wait {:4.1} %",
                self.names.get(op).map_or("?", |s| s.as_str()),
                c.count,
                c.cycles as f64 / c.count.max(1) as f64,
                pct(c.cycles),
                c.wait as f64 * 100.0 / c.cycles.max(1) as f64
            );
        }
        let mut rows: Vec<_> = self.by_fn.iter().collect();
        rows.sort_by_key(|(_, c)| std::cmp::Reverse(c.cycles));
        eprintln!("  by function:");
        for (f, c) in rows.iter().take(30) {
            eprintln!(
                "    {:5.1} %  wait {:4.1} %  {}",
                pct(c.cycles),
                c.wait as f64 * 100.0 / c.cycles.max(1) as f64,
                short(f)
            );
        }
    }
}

fn short(name: &str) -> String {
    name.replace("<lapin_fw::host::Board>", "")
        .replace("lapin_fw::wifi::link::Radio", "Radio")
}

/// A rabbit whose settings name garenne's server, which also serves a
/// short MP3 stream.
fn rabbit() -> Machine {
    let bytecode = garenne().expect("garenne (NABEMU_GARENNE)");
    let mut m = common::under_test();
    let mut config = Config::new(common::SSID, common::wpa2().0);
    config.server = "192.168.1.1/vl".into();
    config.install(&mut m.soc.flash);
    m.air.push(common::terrier(common::wpa2().1));
    let sound: Vec<u8> = (0..4 * 38)
        .flat_map(|_| {
            let mut frame = vec![0u8; 417];
            frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x64]);
            frame
        })
        .collect();
    let mut lan = Lan::new();
    lan.handler = Box::new(move |r| {
        if r.target.contains("stream.mp3") {
            Response::ok(sound.clone())
        } else {
            Response::ok(bytecode.clone())
        }
    });
    m.lan = Some(lan);
    m
}

#[test]
#[ignore]
fn profile() {
    let mut m = rabbit();
    let mut boot = Profile::new();
    while !garenne_log(&m).iter().any(|l| l.contains("awake")) && m.soc.millis() < 60_000 {
        boot.run(&mut m, 100);
    }
    boot.report(&format!(
        "power-on to garenne awake ({} ms)",
        m.soc.millis()
    ));

    let mut work = Profile::new();
    let commands: [&[u8]; 5] = [
        b"grn1 play /vl/stream.mp3",
        b"grn1 dance",
        b"grn1 ears 5 10",
        b"grn1 led 2 FF00FF",
        b"grn1 ping",
    ];
    for i in 0..30 {
        if i % 6 == 0 {
            let c = commands[(i / 6) % commands.len()];
            m.lan.as_mut().unwrap().send_udp(9998, 9998, c);
        }
        work.run(&mut m, 1000);
    }
    work.report("garenne at work, 30 s (play, dance, ears, led, ping)");
    wait(&mut m, 0);
    assert_eq!(m.events, [], "no reset");
}

/// The sound converters and `crypt` on 100 KB of `x`, as the scorecard's
/// "long strings" times them, over and over.
#[test]
#[ignore]
fn profile_natives() {
    let int = |v: i32| nabemu::metal::int(v);
    let mut code = vec![];
    // local 0 = strnew 100000
    code.extend(int(100_000));
    code.extend([62, 40, 0]);
    for _ in 0..4 {
        // adp2wav(s, 0, s, 100000 - 16384, 16384)
        code.extend([7, 0]);
        code.extend(int(0));
        code.extend([7, 0]);
        code.extend(int(100_000 - 64 * 256));
        code.extend(int(64 * 256));
        code.extend([138, 5]);
        // alaw2wav(s, 50000, s, 25000, nil... len 25000, a-law)
        code.extend([7, 0]);
        code.extend(int(50_000));
        code.extend([7, 0]);
        code.extend(int(25_000));
        code.extend(int(25_000));
        code.extend(int(0));
        code.extend([140, 5]);
        // crypt(s, 0, 100000, 7, 3)
        code.extend([7, 0]);
        code.extend(int(0));
        code.extend(int(100_000));
        code.extend(int(7));
        code.extend(int(3));
        code.extend([144, 5]);
    }
    code.extend([4, 1]);
    let mut function = vec![0, 1, 0];
    function.extend(code);
    let bc = nabemu::metal::bytecode(&[], &function);
    let mut m = common::machine(&nabemu::testing::image());
    m.serve(&bc);
    let mut p = Profile::new();
    // The served bytecode starts about 3.7 s after power-on.
    wait(&mut m, 4_000);
    p.run(&mut m, 2_000);
    p.report("adp2wav, alaw2wav and crypt");
}
