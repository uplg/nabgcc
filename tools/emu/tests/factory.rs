//! The factory test built into the C firmware's boot bytecode, step by
//! step: it exercises the ears, the tag reader, the loudspeaker and the
//! microphone, which makes it a good way to check them here. Run on r3,
//! whatever the firmware under test: lapin 0.2's boot has no factory
//! test (`lapin/boot.sh`; its `selftest` image does those checks).
//!
//! Button held more than seven seconds at power-on starts it; every
//! click moves to the next step, which begins two seconds later.

mod common;

use common::{GREEN, PCM_8K, UID, assert_the_note, find, note, press, until, wait};
use nabemu::Machine;
use nabemu::board::{LED_LEFT, LED_RIGHT};
use nabemu::rfid::Tag;
use nabemu::vs1003::{Format, adpcm_decode};

fn in_factory_test() -> Machine {
    common::in_factory_test(&common::r3())
}

/// Click until the test reaches the given step (the first click after
/// entering leads to step 2).
fn go_to_step(m: &mut Machine, step: u32) {
    for _ in 1..step {
        press(m, 200, 300);
    }
}

#[test]
fn step_2_swings_the_ears_in_opposite_directions() {
    let mut m = in_factory_test();
    go_to_step(&mut m, 2);
    wait(&mut m, 3000);
    let ears = m.soc.board.ears;
    assert_ne!(ears[0].direction, 0);
    assert_eq!(ears[0].direction, -ears[1].direction);
    assert!(ears[0].pulses > 0 && ears[1].pulses > 0);
}

#[test]
fn step_3_counts_seventeen_teeth_per_turn_on_each_ear() {
    let mut m = in_factory_test();
    go_to_step(&mut m, 3);
    until(&mut m, 20_000, "both ears measured", |m| {
        let c = m.console();
        c.contains("refpos0 17") && c.contains("refpos1 17")
    });
    // It lights the side leds green on a good count, then lets them go
    // dark as the turn goes on; no red, which would be a bad count.
    assert!(!m.console().contains("refpos0 16") && !m.console().contains("refpos0 18"));
    let leds = m.soc.board.leds;
    assert!([GREEN, [0, 0, 0]].contains(&leds[LED_LEFT]), "{leds:?}");
    assert!([GREEN, [0, 0, 0]].contains(&leds[LED_RIGHT]), "{leds:?}");
}

#[test]
fn step_4_turns_green_when_a_tag_is_shown() {
    let mut m = in_factory_test();
    go_to_step(&mut m, 4);
    wait(&mut m, 3000);
    assert_eq!(
        m.soc.board.leds,
        [[0, 0, 0]; 5],
        "nothing in front of the nose"
    );
    m.soc.board.rfid.tags.push(Tag::new(UID));
    wait(&mut m, 1000);
    assert_eq!(m.soc.board.leds, [GREEN; 5]);
    assert!(m.console().contains("RFID : "));
    m.soc.board.rfid.tags.clear();
    wait(&mut m, 1000);
    assert_eq!(m.soc.board.leds, [[0, 0, 0]; 5]);
}

#[test]
fn step_5_plays_a_tone() {
    let mut m = in_factory_test();
    go_to_step(&mut m, 5);
    wait(&mut m, 2500);
    let started = m.soc.millis();
    wait(&mut m, 4000);
    let codec = &m.soc.board.codec;
    let track = codec.current.as_ref().expect("something is playing");
    assert_eq!(track.format, PCM_8K);
    assert!(m.soc.board.amplifier, "the loudspeaker amplifier is on");
    // It is fed at the pace it plays: 16000 bytes a second, give or
    // take the buffer.
    let fed = track.data.len() as u64;
    let expected = (m.soc.millis() - started.min(track.started_ms).max(track.started_ms)) * 16;
    assert!(
        fed.abs_diff(expected) < 6000,
        "{fed} bytes fed, {expected} expected"
    );
    // And it is a tone, not silence: the samples swing both ways.
    let samples: Vec<i16> = track.data[44..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| i16::from_le_bytes(*b))
        .collect();
    assert!(samples.iter().any(|s| *s > 1000) && samples.iter().any(|s| *s < -1000));
}

#[test]
fn step_6_records_while_the_button_is_held_and_plays_it_back() {
    let mut m = in_factory_test();
    go_to_step(&mut m, 6);
    wait(&mut m, 2500);

    // Whistle a 500 Hz note at the microphone while holding the button.
    m.soc.board.codec.microphone.extend((0..16000).map(note));
    m.soc.board.button = true;
    wait(&mut m, 2000);
    assert_eq!(
        m.soc.board.leds[0],
        [126, 126, 0],
        "yellow while it records"
    );
    m.soc.board.button = false;
    wait(&mut m, 3000);

    let tracks = m.soc.board.codec.all_tracks();
    let playback = tracks
        .iter()
        .rev()
        .find(|t| matches!(t.format, Format::Wav { adpcm: true, .. }))
        .unwrap_or_else(|| {
            panic!(
                "no recording played back: {:?}",
                tracks.iter().map(|t| t.format).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        playback.format,
        Format::Wav {
            sample_rate: 8000,
            channels: 1,
            bits: 4,
            adpcm: true
        }
    );
    // What comes back is what went in: the note.
    let data = find(&playback.data, b"data").expect("a data chunk") + 8;
    let heard = adpcm_decode(&playback.data[data..]);
    assert!(heard.len() > 4000, "{} samples played back", heard.len());
    assert_the_note(&heard);
}
