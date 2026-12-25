// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/property/acpid.rs

//! The checks of [`crate::acpid_request`]: acpid's requests to devmgr's
//! control thread, against the layouts `ipc::devmgr_labels` states. A
//! request is judged acceptable by a reading of its words apart from the
//! decoder's, and an accepted one must write back to the words it was read
//! from.

extern crate alloc;

use alloc::vec::Vec;

use ipc::{devmgr_errors as errors, devmgr_labels as labels};

use crate::acpi::SleepRegister;
use crate::acpid::{
    Address, ConfigOp, PrtMode, Space, Window, WindowKind, pins_from_word, window_from_words,
};
use crate::acpid_request::{HotplugEvent, Request, decode};

/// The labels a fuzz input's first byte names by its value.
const LABELS: [u64; 8] = [
    labels::ACPI_REGION_GRANT,
    labels::ACPI_PCI_CONFIG,
    labels::OSC_RESULT,
    labels::BRIDGE_WINDOWS,
    labels::PRT_TABLE,
    labels::QUERY_HOST_BRIDGE,
    labels::QUERY_ACPI_RESOURCES,
    labels::ACPI_HOTPLUG,
];

/// The message `input` states: its label, the entry of [`LABELS`] the first
/// byte names or that byte itself past them, and its data words, the
/// little-endian `u64`s that follow, at most a message's. `None` for an
/// empty input.
pub(crate) fn message(input: &[u8]) -> Option<(u64, Vec<u64>)>
{
    let (&first, rest) = input.split_first()?;
    let label = LABELS
        .get(usize::from(first))
        .copied()
        .unwrap_or(u64::from(first));
    let words = rest
        .as_chunks()
        .0
        .iter()
        .take(syscall_abi::MSG_DATA_WORDS_MAX)
        .map(|&word| u64::from_le_bytes(word))
        .collect();
    Some((label, words))
}

/// Check the contract of devmgr's decoder of acpid's requests on the message
/// `input` states: a label byte, then data words.
///
/// # Panics
///
/// When the decoder breaks its contract on `input`: a defect of the decoder.
pub fn acpid_holds(input: &[u8])
{
    if let Some((label, words)) = message(input)
    {
        request_holds(label, &words);
        for (triple, _) in words
            .as_chunks::<3>()
            .0
            .iter()
            .zip(0..labels::MAX_BRIDGE_WINDOWS)
        {
            let _ = window_holds(*triple);
        }
        for &word in &words
        {
            pins_hold(word);
        }
    }
}

/// [`decode`] accepts a request exactly when each word of its layout is
/// carried and in its range, and reads each word as itself.
pub(crate) fn request_holds(label: u64, words: &[u64])
{
    let decoded = decode(label, words);
    if !LABELS.contains(&label)
    {
        assert_eq!(
            decoded,
            Err(errors::UNKNOWN_OPCODE),
            "a label that is no acpid request"
        );
        return;
    }
    let Some(request) = decoded.as_ref().ok().filter(|_| acceptable(label, words))
    else
    {
        assert!(
            !acceptable(label, words) && decoded == Err(errors::INVALID_REQUEST),
            "a request judged against its layout"
        );
        return;
    };
    assert!(
        reads_as(request, label, words),
        "a request read as other words than it carries"
    );
}

/// Whether `words` hold a request of `label` by its layout.
fn acceptable(label: u64, words: &[u64]) -> bool
{
    let word = |i: usize| words.get(i).copied();
    let under = |i: usize, bound: u64| word(i).is_some_and(|w| w < bound);
    let bridge = under(1, 1 << 16) && under(2, 1 << 8);
    match label
    {
        labels::ACPI_REGION_GRANT => under(1, 2) && words.len() >= 4,
        labels::ACPI_PCI_CONFIG => under(1, 2) && under(2, 1 << 32) && words.len() >= 6,
        labels::OSC_RESULT =>
        {
            bridge && under(3, 2) && (4..7).all(|i| under(i, 1 << 32)) && words.len() >= 7
        }
        labels::BRIDGE_WINDOWS =>
        {
            let bound = labels::MAX_BRIDGE_WINDOWS as u64;
            bridge
                && word(3).is_some_and(|n| {
                    n <= bound
                        && (0..n).all(|i| {
                            pushed(words, i).is_some_and(|[kind, base, len]| {
                                kind < 3 && base.checked_add(len).is_some()
                            })
                        })
                })
        }
        labels::PRT_TABLE =>
        {
            bridge
                && under(3, 2)
                && (under(4, 1 << 32) || word(4) == Some(u64::MAX))
                && words.len() >= labels::PRT_TABLE_WORDS
        }
        labels::QUERY_HOST_BRIDGE => words.len() >= 2,
        labels::QUERY_ACPI_RESOURCES => under(1, 9) && word(1).is_some_and(|w| w > 4),
        labels::ACPI_HOTPLUG => under(1, 2) && under(2, 1 << 32),
        _ => false,
    }
}

/// The words of window `i` of a `BRIDGE_WINDOWS` push, after its 4 header
/// words.
fn pushed(words: &[u64], i: u64) -> Option<[u64; 3]>
{
    let at = usize::try_from(i).ok()?.checked_mul(3)?.checked_add(4)?;
    words.get(at..)?.first_chunk().copied()
}

/// Whether `request` writes back to the words of the acceptable request
/// `label`, `words`.
fn reads_as(request: &Request, label: u64, words: &[u64]) -> bool
{
    let holds = |i: usize, value: u64| words.get(i) == Some(&value);
    let bridge = |segment: u16, bus: u8| holds(1, u64::from(segment)) && holds(2, u64::from(bus));
    match request
    {
        Request::Region { space, base, len } =>
        {
            let space = match space
            {
                Space::Memory => labels::ACPI_SPACE_MEMORY,
                Space::Io => labels::ACPI_SPACE_IO,
            };
            label == labels::ACPI_REGION_GRANT
                && holds(1, space)
                && holds(2, *base)
                && holds(3, *len)
        }
        Request::Config {
            op,
            function,
            offset,
            width,
            value,
        } =>
        {
            let op = match op
            {
                ConfigOp::Read => labels::ACPI_CONFIG_READ,
                ConfigOp::Write => labels::ACPI_CONFIG_WRITE,
            };
            label == labels::ACPI_PCI_CONFIG
                && holds(1, op)
                && holds(2, address(*function))
                && holds(3, *offset)
                && holds(4, *width)
                && holds(5, *value)
        }
        Request::Osc {
            segment,
            bus,
            osc,
            asked,
        } =>
        {
            label == labels::OSC_RESULT
                && bridge(*segment, *bus)
                && holds(3, u64::from(osc.evaluated))
                && holds(4, u64::from(osc.status))
                && holds(5, u64::from(osc.control))
                && holds(6, u64::from(*asked))
        }
        Request::Windows {
            segment,
            bus,
            windows,
        } =>
        {
            label == labels::BRIDGE_WINDOWS
                && bridge(*segment, *bus)
                && windows_read_as(windows, words)
        }
        Request::Prt {
            segment,
            bus,
            bridge: behind,
            mode,
            table,
        } =>
        {
            let mode = match mode
            {
                PrtMode::Routes => labels::PRT_ROUTES,
                PrtMode::PicMode => labels::PRT_PIC_MODE,
            };
            label == labels::PRT_TABLE
                && bridge(*segment, *bus)
                && holds(3, mode)
                && holds(4, behind.map_or(labels::PRT_ROOT_BUS, address))
                && table
                    .iter()
                    .zip(words.iter().skip(5))
                    .all(|(&pins, &word)| lanes(pins) == word)
        }
        Request::HostBridge { ordinal } => label == labels::QUERY_HOST_BRIDGE && holds(1, *ordinal),
        Request::Sci | Request::Reset | Request::Sleep(_) =>
        {
            label == labels::QUERY_ACPI_RESOURCES
                && words.get(1).and_then(|&w| claim(w)).as_ref() == Some(request)
        }
        Request::Hotplug { event, port } =>
        {
            let event = match event
            {
                HotplugEvent::Added => labels::HOTPLUG_ADDED,
                HotplugEvent::Removed => labels::HOTPLUG_REMOVED,
            };
            label == labels::ACPI_HOTPLUG && holds(1, event) && holds(2, address(*port))
        }
    }
}

/// The claim of the register record `word` of `QUERY_ACPI_RESOURCES` names.
fn claim(word: u64) -> Option<Request>
{
    match word
    {
        labels::ACPI_SCI => Some(Request::Sci),
        labels::ACPI_RESET => Some(Request::Reset),
        labels::ACPI_SLEEP_CONTROL => Some(Request::Sleep(SleepRegister::Control)),
        labels::ACPI_SLEEP_STATUS => Some(Request::Sleep(SleepRegister::Status)),
        _ => None,
    }
}

/// Whether `windows` are the pushed windows of `words` that are not empty,
/// in order.
fn windows_read_as(windows: &[Window], words: &[u64]) -> bool
{
    let count = words.get(3).copied().unwrap_or(0);
    let mut read = windows.iter();
    let each = (0..count)
        .filter_map(|i| pushed(words, i))
        .filter(|&[_, _, len]| len != 0)
        .all(|triple| read.next().is_some_and(|w| triple_of(w) == Some(triple)));
    each && read.next().is_none()
}

/// The word `labels::pci_function` packs an address of a real device and
/// function into; a value no word holds for any other address.
fn address((segment, bus, device, function): Address) -> u64
{
    if device > 31 || function > 7
    {
        return u64::MAX;
    }
    (u64::from(segment) << 16)
        | (u64::from(bus) << 8)
        | (u64::from(device) << 3)
        | u64::from(function)
}

/// The words a window is pushed as; `None` for one that ends below its base.
fn triple_of(w: &Window) -> Option<[u64; 3]>
{
    let kind = match w.kind
    {
        WindowKind::Memory => labels::WINDOW_MEMORY,
        WindowKind::Io => labels::WINDOW_IO,
        WindowKind::Bus => labels::WINDOW_BUS,
    };
    Some([kind, w.base, w.end.checked_sub(w.base)?])
}

/// The word that holds `pins` in its 16-bit lanes, the first lowest.
fn lanes(pins: [u16; 4]) -> u64
{
    pins.iter()
        .rev()
        .fold(0, |word, &pin| (word << 16) | u64::from(pin))
}

/// [`window_from_words`] refuses an unknown kind and a length that overflows,
/// and reads any other window as its words. Returns it.
pub(crate) fn window_holds(words: [u64; 3]) -> Option<Window>
{
    let [kind, base, len] = words;
    let window = window_from_words(words);
    assert_eq!(
        window.is_some(),
        kind < 3 && base.checked_add(len).is_some(),
        "a window judged against its kind and end"
    );
    if let Some(w) = window
    {
        assert_eq!(triple_of(&w), Some(words), "a window read as other words");
    }
    window
}

/// [`pins_from_word`] reads a device's 4 pins from its word's lanes.
pub(crate) fn pins_hold(word: u64)
{
    assert_eq!(lanes(pins_from_word(word)), word, "a device's pins");
}
