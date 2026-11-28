//! How the flash is shared between the rescue core and the application.
//!
//! The rescue core (`bin/rescue.rs`) holds the first 20 KB: the
//! processor's vectors, and a mode that raises a Wi-Fi network of its
//! own to take a new image when the application is missing, damaged,
//! or keeps restarting. An update that brings the same rescue core
//! rewrites the application alone, so a power cut in the middle no
//! longer kills the rabbit.
//!
//! The application (the firmware proper: `bin/lapin.rs`, and the bench
//! and self-test) starts at [`APP_BASE`] with a header the rescue core
//! checks before handing over:
//!
//! | Word | |
//! |---|---|
//! | 0 | [`MAGIC`] |
//! | 1 | length in bytes, header included |
//! | 2 | CRC-32 of word 3 and everything after it (filled in by `build.sh`) |
//! | 3 | address of its reset code, inside the application |
//!
//! A whole image (`lapin-full.bin`) is the rescue core, padded to
//! [`RESCUE_SIZE`] and ending on a trailer of its own ([`RESCUE_MAGIC`],
//! then the CRC-32 of the bytes before it), then the application.
//!
//! The rescue core is frozen: `build.sh` takes it from
//! `lapin/rescue/core.bin`, committed, not from the build, so that a
//! change in the code it shares with the application (the USB host,
//! the stick's driver, this file) never makes an ordinary update
//! rewrite the first sectors. `build.sh --refreeze` takes the core
//! built from the sources instead, on purpose; the rabbits already
//! out then take it only from an image built `--core-update`
//! ([`update_plan`]).
//!
//! The first flash, from the C firmware (r3), sends it `lapin-full.bin`
//! too, but has it write the rescue core alone: r3 writes the flash
//! with its watchdog unfed, and the core's five sectors take it half a
//! second where the whole image takes two. r3 restarts by a watchdog
//! reset, which leaves the external RAM as it was, the whole image in
//! its bytecode's heap; at its first start the rescue core finds no
//! application in the flash but that image in the external RAM, behind
//! a copy of its own bytes ([`image_in_ram`]), checks it, and writes the
//! application (`rescue::install_from_ram`).
//!
//! The two share four words at the bottom of the internal RAM, which
//! neither one's startup clears: see [`Slots`].

use crate::flash;

/// The application's first byte.
pub const APP_BASE: usize = flash::BASE + RESCUE_SIZE;
/// What the rescue core takes.
pub const RESCUE_SIZE: usize = 20 * 1024;
/// Where the application must end: the settings sector follows.
pub const APP_END: usize = flash::SETTINGS;
pub const HEADER_LEN: usize = 16;
/// "LAPA", little-endian.
pub const MAGIC: u32 = 0x4150_414C;
/// "LAPR", little-endian: the rescue core's trailer, as every build
/// has it (the core frozen in `lapin/rescue/core.bin`).
pub const RESCUE_MAGIC: u32 = 0x5250_414C;
/// "LAPU", little-endian: the same trailer in an image made to replace
/// the rescue core in place (`build.sh --core-update`), the one kind
/// of image an update writes the core from ([`update_plan`]).
pub const CORE_UPDATE: u32 = 0x5550_414C;

/// Restarts in a row without the application saying it is well, after
/// which the rescue core takes over.
pub const MAX_FAILED_BOOTS: u32 = 3;
/// What [`Slots::count_boot`] gives when the rescue core was asked for.
pub const ASKED: u32 = u32::MAX;

/// The words at the bottom of the internal RAM, kept across a restart
/// (not always across a power cut, which INTST's RSTSTATUS tells apart:
/// [`Slots::count_boot`]): `SLOT_MAGIC` there when the rest is
/// meaningful (`FRESH` when the next start counts 0), with the flags
/// of this start ([`BITTEN`], [`KEPT`], [`TRUSTED`]); the restarts
/// since the application last said it was well; and where the vectors
/// of the rescue core send interrupts and undefined instructions.
pub struct Slots;

const SLOTS: usize = 0x1000_0000;
const SLOT_MAGIC: u32 = 0x5A17_B007;
/// In the first word instead: the next start counts 0.
const FRESH: u32 = 0xF2E5_B007;
/// In the first word with either: RSTSTATUS was set at this start.
pub const BITTEN: u32 = 0x10;
/// The words were found marked at this start: the internal RAM kept
/// them across the reset.
pub const KEPT: u32 = 0x20;
/// RSTSTATUS has been seen set, at this start or one before it with
/// the words kept: the chip sets it, and a start that finds it clear
/// is a power-on.
pub const TRUSTED: u32 = 0x40;
const FLAGS: u32 = BITTEN | KEPT | TRUSTED;

fn slot(i: usize) -> crate::reg::Reg<u32> {
    // SAFETY: the four words below the linker's RAM, reserved for this
    // (see common.x); like a register, they are only ever accessed
    // volatile.
    unsafe { crate::reg::Reg::at(SLOTS + 4 * i) }
}

/// The words meaningful, with `restarts` counted, this start's flags
/// kept.
fn mark(restarts: u32) {
    slot(0).write(SLOT_MAGIC | slot(0).read() & FLAGS);
    slot(1).write(restarts);
}

impl Slots {
    /// Count one more start; returns how many in a row the application
    /// has had without saying it was well. `bitten`: the watchdog made
    /// this reset ([`crate::watchdog::bit_last`]). A watchdog reset
    /// whose words were lost counts 1.
    ///
    /// RSTSTATUS (manual table 11-2) is trusted only once it has been
    /// seen set: until then a start that finds it clear but the words
    /// kept counts as a watchdog reset, so that a chip that never sets
    /// it still has its failed starts counted, and the rescue core
    /// still takes over. Once trusted, a power-on counts 0 whatever the
    /// RAM kept. The price, on a chip that does set it: a short power
    /// cut that keeps the RAM, before its first watchdog reset, counts
    /// as a failed start (three in a row are needed).
    pub fn count_boot(bitten: bool) -> u32 {
        let first = slot(0).read();
        let kind = first & !FLAGS;
        let mut flags = if bitten { BITTEN | TRUSTED } else { 0 };
        // Words lost: a watchdog reset counts 1, a power-on 0.
        let mut n = bitten as u32;
        if kind == SLOT_MAGIC || kind == FRESH {
            flags |= KEPT | first & TRUSTED;
            n = 0;
            // Counted unless afresh, or clear on a chip that sets it.
            if kind == SLOT_MAGIC && flags & (BITTEN | TRUSTED) != TRUSTED {
                n = slot(1).read().saturating_add(1);
            }
        }
        slot(0).write(SLOT_MAGIC | flags);
        slot(1).write(n);
        n
    }

    /// This start's flags ([`BITTEN`], [`KEPT`], [`TRUSTED`]), and the
    /// restarts counted, for the console.
    pub fn report() -> (u32, u32) {
        (slot(0).read() & FLAGS, slot(1).read())
    }

    /// Start afresh, as after a power cut: the next start counts 0 (the
    /// rescue core handing back to the application gives it its three
    /// tries again). The flags go with it: a watchdog reset sets
    /// TRUSTED again, a power-on counts 0 after it anyway.
    pub fn fresh() {
        slot(0).write(FRESH);
    }

    /// Have the rescue core take over at the next start (the gesture
    /// that asks for it, in the application).
    pub fn ask_rescue() {
        mark(ASKED);
    }

    /// The application runs well: forget the restarts.
    pub fn confirm() {
        mark(0);
    }
}

/// CRC-32 (`lapin_core::crc::crc32`), the watchdog fed every 4 KB: the
/// words of `data` a load each (the flash and the RAM take an aligned
/// word in one access), the odd bytes at its ends one by one.
pub fn crc32(data: &[u8]) -> u32 {
    use lapin_core::crc::{crc_bytes, crc_table, crc_words};
    let table = crc_table();
    // SAFETY: any four bytes are a `u32`; `align_to` gives the words
    // only where they are aligned.
    let (head, words, tail) = unsafe { data.align_to::<u32>() };
    let mut c = crc_bytes(&table, !0, head);
    for chunk in words.chunks(1024) {
        crate::watchdog::feed();
        c = crc_words(&table, c, chunk);
    }
    !crc_bytes(&table, c, tail)
}

fn word(image: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?))
}

/// An application image, from its header: its length if it is whole,
/// its reset address inside it.
pub fn check_app(image: &[u8]) -> Option<usize> {
    if word(image, 0)? != MAGIC {
        return None;
    }
    let len = word(image, 4)? as usize;
    if !(HEADER_LEN..=APP_END - APP_BASE).contains(&len) || len > image.len() {
        return None;
    }
    let entry = (word(image, 12)? as usize).wrapping_sub(APP_BASE);
    if !(HEADER_LEN..len).contains(&entry) || entry % 4 != 0 {
        return None;
    }
    (crc32(&image[12..len]) == word(image, 8)?).then_some(len)
}

/// The application in the flash, if it is whole: its reset address.
pub fn installed_app() -> Option<u32> {
    let flash = installed_area();
    check_app(flash)?;
    word(flash, 12)
}

/// The external RAM: 1 MB of static RAM on the board's bus, which a
/// watchdog reset leaves as it was (only a power cut loses it).
const XRAM: usize = 0xD000_0000;
const XRAM_SIZE: usize = 1024 * 1024;

/// A whole image left in the external RAM whose rescue core is the one
/// in place, its application whole: where the image starts, and the
/// application's length. The C firmware's bytecode heap (from
/// 0xD001_0000) keeps the image it was sent there while it writes the
/// rescue core alone and restarts; the lowest one found is taken.
///
/// Every word of the external RAM is looked at, for the core's first
/// one (about 0.2 s, the watchdog fed); a match is compared with the
/// core in the flash, its bytes before the trailer as [`update_plan`]
/// compares them, and only then is its application's CRC computed. A
/// string of the C firmware's heap starts on a word, so the image does.
///
/// Read before this core uses any of the external RAM itself: its
/// buffers there are not touched before the rescue network comes up.
pub fn image_in_ram() -> Option<(usize, usize)> {
    // SAFETY: the external RAM is mapped (the bus is set up by
    // `board::init`) and nothing in this core holds a reference into
    // it yet; read as words, as the C firmware left them.
    let ram = unsafe { core::slice::from_raw_parts(XRAM as *const u32, XRAM_SIZE / 4) };
    // SAFETY: the flash is mapped and word aligned; see installed_rescue.
    let core = unsafe { core::slice::from_raw_parts(flash::BASE as *const u32, RESCUE_SIZE / 4) };
    let before_trailer = &core[..(RESCUE_SIZE - 8) / 4];
    let last = (XRAM_SIZE - RESCUE_SIZE - HEADER_LEN) / 4;
    for (i, chunk) in ram[..last].chunks(0x1_0000).enumerate() {
        crate::watchdog::feed();
        for (j, &w) in chunk.iter().enumerate() {
            let at = i * 0x1_0000 + j;
            if w != core[0] || ram[at..at + before_trailer.len()] != *before_trailer {
                continue;
            }
            let start = XRAM + 4 * at;
            // SAFETY: inside the external RAM, as above.
            let app = unsafe {
                core::slice::from_raw_parts(
                    (start + RESCUE_SIZE) as *const u8,
                    XRAM + XRAM_SIZE - start - RESCUE_SIZE,
                )
            };
            if let Some(len) = check_app(app) {
                return Some((start, len));
            }
        }
    }
    None
}

/// The application's place in the flash, as it is.
pub fn installed_area() -> &'static [u8] {
    // SAFETY: the flash is mapped and readable; only the rewrite
    // routines change it, which never come back.
    unsafe { core::slice::from_raw_parts(APP_BASE as *const u8, APP_END - APP_BASE) }
}

/// The rescue core as it is in the flash.
pub fn installed_rescue() -> &'static [u8] {
    // SAFETY: as above; the rescue core is never written by the
    // application's updates.
    unsafe { core::slice::from_raw_parts(flash::BASE as *const u8, RESCUE_SIZE) }
}

/// The first words of every image the C firmware's builds (r3's, and
/// Violet's before) have opened on, from its `sys/asm/init.s`, as the
/// flash holds them: five `ldr pc, [pc, #0x18]`, a `nop`, two `ldr pc,
/// [pc, #0x14]`, each vector with a literal of its own. lapin's vectors
/// share their literals, so they read otherwise whatever the build.
const C_VECTORS: [u8; 32] = *b"\x18\xf0\x9f\xe5\x18\xf0\x9f\xe5\x18\xf0\x9f\xe5\
    \x18\xf0\x9f\xe5\x18\xf0\x9f\xe5\x00\x00\xa0\xe1\x14\xf0\x9f\xe5\x14\xf0\x9f\xe5";

/// Whether `image` is the C firmware's: its vectors, and a length r3's
/// own check takes (4 KB up to the settings sector).
pub fn is_c_image(image: &[u8]) -> bool {
    (0x1000..=APP_END - flash::BASE).contains(&image.len()) && image[..32] == C_VECTORS
}

/// What part of `image` an update writes, from where; `None`: refused,
/// nothing written.
///
/// - A whole image whose rescue core is the one in place (its bytes
///   before the trailer), or an application image alone: the
///   application, if it is whole.
/// - A whole image with another rescue core: only if its trailer says
///   [`CORE_UPDATE`] (`build.sh --core-update`, a deliberate choice: a
///   power cut in its first 20 KB kills the rabbit, there is one
///   rescue core) and both its parts are whole: the whole flash. An
///   ordinary build ([`RESCUE_MAGIC`]) with another core is refused,
///   so that no everyday update ever writes the first sectors.
/// - The C firmware's image ([`is_c_image`]): the whole flash, as
///   before there was a rescue core, with the same risk (the way back
///   to the C, a documented exception).
/// - Anything else (lapin's image cut short or damaged, or not a
///   firmware at all): refused.
pub fn update_plan(image: &[u8]) -> Option<(usize, &[u8])> {
    let end = RESCUE_SIZE - 8;
    if image.len() > RESCUE_SIZE && image[..end] == installed_rescue()[..end] {
        let app = &image[RESCUE_SIZE..];
        let len = check_app(app)?;
        return Some((APP_BASE, &app[..len]));
    }
    if let Some(len) = check_app(image) {
        return Some((APP_BASE, &image[..len]));
    }
    if is_c_image(image) {
        return Some((flash::BASE, image));
    }
    // The trailer's CRC covers the core's bytes before it.
    if word(image, end) != Some(CORE_UPDATE) || word(image, end + 4) != Some(crc32(&image[..end])) {
        return None;
    }
    let len = check_app(&image[RESCUE_SIZE..])?;
    Some((flash::BASE, &image[..RESCUE_SIZE + len]))
}
