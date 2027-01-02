// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/blk.rs

//! The place of a disk among those its driver serves ([`SubLocation`]): its
//! words, which the reply to `blk_labels::BLK_GET_DISK` carries, and its text
//! (`shared/blk-server/README.md` § Label 13: `BLK_GET_DISK`).

use super::Input;
use crate::blk_location::{MAX_USB_PORTS, SUB_LOCATION_WORDS, SubLocation};

/// The checks of a sub-location on `input`: on its first data words, and on the
/// bytes of its data words.
pub(super) fn holds(input: &Input<'_>)
{
    if let Some(at) = sub_location_words_hold([input.datum(0), input.datum(1), input.datum(2)])
    {
        let (text, len) = at.text();
        assert!(
            SubLocation::parse(text.get(..len).unwrap_or_default()) == Some(at),
            "a sub-location's text does not read back"
        );
    }
    if let Some(at) = sub_location_text_holds(input.body())
    {
        let (text, len) = at.text();
        assert!(
            text.get(..len) == Some(input.body()),
            "a sub-location was read from a text it does not write"
        );
    }
}

/// The ports the low [`MAX_USB_PORTS`] bytes of `word` hold: one or more from the
/// first byte on, then zeros to the word's end.
fn is_port_path(word: u64) -> bool
{
    let bytes = word.to_le_bytes();
    let count = bytes.iter().take_while(|&&port| port != 0).count();
    (1..=MAX_USB_PORTS).contains(&count) && bytes.iter().skip(count).all(|&port| port == 0)
}

/// [`SubLocation::from_words`] of `words` takes exactly the words a place has,
/// by its kind: none, a namespace from 1 to one below the broadcast ID, a target of
/// 8 bits and a unit of 14, a port below 32, or a path and a unit of 4 bits. Each
/// encodes to the same words. The place read, `None` when the words give none.
pub(crate) fn sub_location_words_hold(words: [u64; SUB_LOCATION_WORDS]) -> Option<SubLocation>
{
    let [kind, first, second] = words;
    let stands = match kind
    {
        0 => first == 0 && second == 0,
        1 => (1..0xFFFF_FFFF).contains(&first) && second == 0,
        2 => first < 256 && second < 16384,
        3 => first < 32 && second == 0,
        4 => is_port_path(first) && second < 16,
        _ => false,
    };
    let got = SubLocation::from_words(words);
    assert!(
        got.is_some() == stands,
        "a sub-location's words were taken out of their form, or refused in it"
    );
    let at = got?;
    assert!(
        SubLocation::to_words(at) == words && at.is_none() == (kind == 0),
        "a sub-location's words do not write back"
    );
    at
}

/// [`SubLocation::parse`] of any `text` gives a sub-location whose fields are in
/// their ranges, or none, which this returns.
pub(crate) fn sub_location_text_holds(text: &[u8]) -> Option<SubLocation>
{
    let at = SubLocation::parse(text)?;
    let stands = match at
    {
        SubLocation::Namespace(id) => (1..0xFFFF_FFFF).contains(&id),
        SubLocation::Scsi { lun, .. } => lun < 16384,
        SubLocation::Ahci(port) => port < 32,
        SubLocation::Usb { path, lun } =>
        {
            (1..=MAX_USB_PORTS).contains(&path.ports().count()) && lun < 16
        }
    };
    assert!(stands, "a text gave a sub-location out of its ranges");
    Some(at)
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::named_seeds;
    use crate::blk_location::SubLocation;

    // Defect caught: no seed that is a sub-location's words or one's text, so the
    // search starts from no input either read takes.
    #[test]
    fn the_seeds_hold_a_sub_locations_words_and_its_text()
    {
        let seeds = named_seeds();
        let body = |name: &str| {
            let (_, bytes) = seeds.iter().find(|(seed, _)| seed == name).unwrap();
            bytes[48..].to_vec()
        };
        assert!(SubLocation::parse(&body("sub-location-usb-text")).is_some());
        let words = body("sub-location-scsi-words");
        let word = |i: usize| u64::from_le_bytes(words[i * 8..i * 8 + 8].try_into().unwrap());
        assert!(matches!(
            SubLocation::from_words([word(0), word(1), word(2)]),
            Some(Some(_))
        ));
    }
}
