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

use ipc::devmgr_errors as errors;
use ipc::devmgr_labels::{self as labels, RegistryOp};

use crate::acpid::{
    Address, ConfigOp, PrtMode, Space, Window, WindowKind, pins_from_word, window_from_words,
};
use crate::acpid_request::{HotplugEvent, Request, decode};
use crate::event_lines::Interrupt;
use firmware_tables::fadt::SleepRegister;

/// The operations a fuzz input's first byte names by its value: every one of
/// the registry's, the 8 whose requests [`decode`] reads first.
pub(crate) const OPS: [RegistryOp; 21] = [
    RegistryOp::RegionGrant,
    RegistryOp::PciConfig,
    RegistryOp::OscResult,
    RegistryOp::BridgeWindows,
    RegistryOp::PrtTable,
    RegistryOp::HostBridge,
    RegistryOp::AcpiResources,
    RegistryOp::Hotplug,
    RegistryOp::AcpiTable,
    RegistryOp::SetDriversDir,
    RegistryOp::ShutdownDevice,
    RegistryOp::BindDrivers,
    RegistryOp::MintClassSend,
    RegistryOp::Device,
    RegistryOp::WatchClass,
    RegistryOp::DeclineRestart,
    RegistryOp::DeviceLocation,
    RegistryOp::SleepStep,
    RegistryOp::WakeStep,
    RegistryOp::AbortStep,
    RegistryOp::DevicePhase,
];

/// The request `input` states: its operation, the entry of [`OPS`] the first
/// byte names, modulo their count, and its data words, the little-endian
/// `u64`s that follow, at most a message's. `None` for an empty input.
pub(crate) fn message(input: &[u8]) -> Option<(RegistryOp, Vec<u64>)>
{
    let (&first, rest) = input.split_first()?;
    let op = *OPS.get(usize::from(first).checked_rem(OPS.len())?)?;
    let words = rest
        .as_chunks()
        .0
        .iter()
        .take(syscall_abi::MSG_DATA_WORDS_MAX)
        .map(|&word| u64::from_le_bytes(word))
        .collect();
    Some((op, words))
}

/// Check the contract of devmgr's decoder of acpid's requests on the message
/// `input` states: an operation byte, then data words.
///
/// # Panics
///
/// When the decoder breaks its contract on `input`: a defect of the decoder.
pub fn acpid_holds(input: &[u8])
{
    if let Some((op, words)) = message(input)
    {
        request_holds(op, &words);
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

/// [`decode`] accepts a request exactly when it carries the words of its
/// layout alone, each in its range, and reads each word as itself.
pub(crate) fn request_holds(op: RegistryOp, words: &[u64])
{
    let decoded = decode(op, words);
    let Some(request) = decoded.as_ref().ok().filter(|_| acceptable(op, words))
    else
    {
        assert!(
            !acceptable(op, words) && decoded == Err(errors::INVALID_REQUEST),
            "a request judged against its layout"
        );
        return;
    };
    assert!(
        reads_as(request, op, words),
        "a request read as other words than it carries"
    );
}

/// Whether `words` hold a request for `op` by its layout.
fn acceptable(op: RegistryOp, words: &[u64]) -> bool
{
    let word = |i: usize| words.get(i).copied();
    let under = |i: usize, bound: u64| word(i).is_some_and(|w| w < bound);
    let bridge = under(0, 1 << 16) && under(1, 1 << 8);
    let carried = words.len();
    match op
    {
        RegistryOp::RegionGrant => under(0, 2) && carried == 3,
        RegistryOp::PciConfig => under(0, 2) && under(1, 1 << 32) && carried == 5,
        RegistryOp::OscResult =>
        {
            bridge && under(2, 2) && (3..6).all(|i| under(i, 1 << 32)) && carried == 6
        }
        RegistryOp::BridgeWindows =>
        {
            let bound = labels::MAX_BRIDGE_WINDOWS as u64;
            bridge
                && word(2).is_some_and(|n| {
                    n <= bound
                        && (0..n).all(|i| {
                            pushed(words, i).is_some_and(|[kind, base, len]| {
                                kind < 3 && base.checked_add(len).is_some()
                            })
                        })
                        && pushed_words(n) == Some(carried)
                })
        }
        RegistryOp::PrtTable =>
        {
            bridge
                && under(2, 2)
                && (under(3, 1 << 32) || word(3) == Some(u64::MAX))
                && carried == labels::PRT_TABLE_WORDS
        }
        RegistryOp::HostBridge => carried == 1,
        RegistryOp::AcpiResources =>
        {
            let register = under(0, 9) && word(0).is_some_and(|w| w > 4) && carried == 1;
            let line = word(0) == Some(9) && under(1, 1 << 32) && under(2, 2) && carried == 3;
            register || line
        }
        RegistryOp::Hotplug => under(0, 2) && under(1, 1 << 32) && carried == 2,
        RegistryOp::AcpiTable
        | RegistryOp::SetDriversDir
        | RegistryOp::ShutdownDevice
        | RegistryOp::BindDrivers
        | RegistryOp::MintClassSend
        | RegistryOp::Device
        | RegistryOp::WatchClass
        | RegistryOp::DeclineRestart
        | RegistryOp::DeviceLocation
        | RegistryOp::DevicePhase
        | RegistryOp::SleepStep
        | RegistryOp::WakeStep
        | RegistryOp::AbortStep => false,
    }
}

/// The words of a `BRIDGE_WINDOWS` push of `n` windows.
fn pushed_words(n: u64) -> Option<usize>
{
    usize::try_from(n).ok()?.checked_mul(3)?.checked_add(3)
}

/// The words of window `i` of a `BRIDGE_WINDOWS` push, after its 3 header
/// words.
fn pushed(words: &[u64], i: u64) -> Option<[u64; 3]>
{
    let at = usize::try_from(i).ok()?.checked_mul(3)?.checked_add(3)?;
    words.get(at..)?.first_chunk().copied()
}

/// Whether `request` writes back to the words of the acceptable request
/// `op`, `words`.
fn reads_as(request: &Request, op: RegistryOp, words: &[u64]) -> bool
{
    let holds = |i: usize, value: u64| words.get(i) == Some(&value);
    let bridge = |segment: u16, bus: u8| holds(0, u64::from(segment)) && holds(1, u64::from(bus));
    match request
    {
        Request::Region { space, base, len } =>
        {
            let space = match space
            {
                Space::Memory => labels::ACPI_SPACE_MEMORY,
                Space::Io => labels::ACPI_SPACE_IO,
            };
            op == RegistryOp::RegionGrant && holds(0, space) && holds(1, *base) && holds(2, *len)
        }
        Request::Config {
            op: access,
            function,
            offset,
            width,
            value,
        } =>
        {
            let access = match access
            {
                ConfigOp::Read => labels::ACPI_CONFIG_READ,
                ConfigOp::Write => labels::ACPI_CONFIG_WRITE,
            };
            op == RegistryOp::PciConfig
                && holds(0, access)
                && holds(1, address(*function))
                && holds(2, *offset)
                && holds(3, *width)
                && holds(4, *value)
        }
        Request::Osc {
            segment,
            bus,
            osc,
            asked,
        } =>
        {
            op == RegistryOp::OscResult
                && bridge(*segment, *bus)
                && holds(2, u64::from(osc.evaluated))
                && holds(3, u64::from(osc.status))
                && holds(4, u64::from(osc.control))
                && holds(5, u64::from(*asked))
        }
        Request::Windows {
            segment,
            bus,
            windows,
        } =>
        {
            op == RegistryOp::BridgeWindows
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
            op == RegistryOp::PrtTable
                && bridge(*segment, *bus)
                && holds(2, mode)
                && holds(3, behind.map_or(labels::PRT_ROOT_BUS, address))
                && table
                    .iter()
                    .zip(words.iter().skip(4))
                    .all(|(&pins, &word)| lanes(pins) == word)
        }
        Request::HostBridge { ordinal } => op == RegistryOp::HostBridge && holds(0, *ordinal),
        Request::Sci | Request::Reset | Request::Sleep(_) | Request::EventLine(_) =>
        {
            op == RegistryOp::AcpiResources && claim(words).as_ref() == Some(request)
        }
        Request::Hotplug { event, port } =>
        {
            let event = match event
            {
                HotplugEvent::Added => labels::HOTPLUG_ADDED,
                HotplugEvent::Removed => labels::HOTPLUG_REMOVED,
            };
            op == RegistryOp::Hotplug && holds(0, event) && holds(1, address(*port))
        }
    }
}

/// The claim of the resource the `words` of a `QUERY_ACPI_RESOURCES` name.
fn claim(words: &[u64]) -> Option<Request>
{
    match words
    {
        [labels::ACPI_SCI] => Some(Request::Sci),
        [labels::ACPI_RESET] => Some(Request::Reset),
        [labels::ACPI_SLEEP_CONTROL] => Some(Request::Sleep(SleepRegister::Control)),
        [labels::ACPI_SLEEP_STATUS] => Some(Request::Sleep(SleepRegister::Status)),
        &[labels::ACPI_EVENT_LINE, number, descriptor] => Some(Request::EventLine(Interrupt {
            number: u32::try_from(number).ok()?,
            isa: descriptor == labels::ACPI_EVENT_LINE_ISA,
        })),
        _ => None,
    }
}

/// Whether `windows` are the pushed windows of `words` that are not empty,
/// in order.
fn windows_read_as(windows: &[Window], words: &[u64]) -> bool
{
    let count = words.get(2).copied().unwrap_or(0);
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
