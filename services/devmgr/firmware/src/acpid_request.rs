// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/acpid_request.rs

//! The requests acpid sends devmgr that its control thread runs, decoded
//! from a message's label and the data words it carries
//! (`ipc::devmgr_labels` states each request's layout).
//!
//! The decode is over the words alone, so a word a request does not carry is
//! a refusal and never reads as 0. It checks what a word can say: a selector
//! among its values, a field in its width, a count in its bound. Whether the
//! sender may ask, and whether devmgr grants it, are judged elsewhere: the
//! badge and version by the registry worker, the rest by [`crate::acpid`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use ipc::devmgr_errors as errors;
use ipc::devmgr_labels as labels;

use crate::acpi::SleepRegister;
use crate::acpid::{
    Address, ConfigOp, Osc, PRT_DEVICES, PrtMode, PrtTable, Space, Window, prt_from_words,
    windows_from_words,
};

/// A hotplug event acpid posts for a slot the firmware drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugEvent
{
    /// The firmware reports a card in the slot (a device check).
    Added,
    /// The firmware asks for the slot's card to be ejected (an eject
    /// request).
    Removed,
}

/// One acpid request the control thread runs, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request
{
    /// `ACPI_REGION_GRANT`.
    Region
    {
        space: Space, base: u64, len: u64
    },
    /// `ACPI_PCI_CONFIG`.
    Config
    {
        op: ConfigOp,
        function: Address,
        offset: u64,
        width: u64,
        value: u64,
    },
    /// `OSC_RESULT`.
    Osc
    {
        segment: u16,
        bus: u8,
        osc: Osc,
        asked: u32,
    },
    /// `BRIDGE_WINDOWS`.
    Windows
    {
        segment: u16,
        bus: u8,
        windows: Vec<Window>,
    },
    /// `PRT_TABLE`; `bridge` is the PCI-to-PCI bridge whose table it is,
    /// `None` for the host bridge's root bus.
    Prt
    {
        segment: u16,
        bus: u8,
        bridge: Option<Address>,
        mode: PrtMode,
        table: Box<PrtTable>,
    },
    /// `QUERY_HOST_BRIDGE`.
    HostBridge
    {
        ordinal: u64
    },
    /// `QUERY_ACPI_RESOURCES` of `ACPI_SCI`.
    Sci,
    /// `QUERY_ACPI_RESOURCES` of `ACPI_SLEEP_CONTROL` or
    /// `ACPI_SLEEP_STATUS`.
    Sleep(SleepRegister),
    /// `QUERY_ACPI_RESOURCES` of `ACPI_RESET`.
    Reset,
    /// `ACPI_HOTPLUG`: `event` at the slot of the port at `port`.
    Hotplug
    {
        event: HotplugEvent, port: Address
    },
}

/// Decode the request of `label` whose message carries `words`, the version
/// word first.
///
/// # Errors
///
/// The reply label: `INVALID_REQUEST` for a request shorter than its layout
/// or with a word its layout does not allow, `UNKNOWN_OPCODE` for a label
/// that is none of these requests.
pub fn decode(label: u64, words: &[u64]) -> Result<Request, u64>
{
    match label
    {
        labels::ACPI_REGION_GRANT => region_request(words),
        labels::ACPI_PCI_CONFIG => config_request(words),
        labels::OSC_RESULT => osc_request(words),
        labels::BRIDGE_WINDOWS => windows_request(words),
        labels::PRT_TABLE => prt_request(words),
        labels::QUERY_HOST_BRIDGE => host_bridge_request(words),
        labels::QUERY_ACPI_RESOURCES => resources_request(words),
        labels::ACPI_HOTPLUG => hotplug_request(words),
        _ => return Err(errors::UNKNOWN_OPCODE),
    }
    .ok_or(errors::INVALID_REQUEST)
}

/// `ACPI_REGION_GRANT`; `None` for an unknown space.
fn region_request(words: &[u64]) -> Option<Request>
{
    let &[_, space, base, len, ..] = words
    else
    {
        return None;
    };
    let space = match space
    {
        labels::ACPI_SPACE_MEMORY => Space::Memory,
        labels::ACPI_SPACE_IO => Space::Io,
        _ => return None,
    };
    Some(Request::Region { space, base, len })
}

/// `ACPI_PCI_CONFIG`; `None` for an unknown access or a malformed address.
/// The offset and width are judged by [`crate::acpid::config_access`].
fn config_request(words: &[u64]) -> Option<Request>
{
    let &[_, op, function, offset, width, value, ..] = words
    else
    {
        return None;
    };
    let op = match op
    {
        labels::ACPI_CONFIG_READ => ConfigOp::Read,
        labels::ACPI_CONFIG_WRITE => ConfigOp::Write,
        _ => return None,
    };
    Some(Request::Config {
        op,
        function: unpack_function(function)?,
        offset,
        width,
        value,
    })
}

/// `OSC_RESULT`; `None` for a malformed bridge, an evaluated word other than
/// 0 and 1, or a dword wider than 32 bits.
fn osc_request(words: &[u64]) -> Option<Request>
{
    let &[_, segment, bus, evaluated, status, control, asked, ..] = words
    else
    {
        return None;
    };
    let (segment, bus) = bridge(segment, bus)?;
    let evaluated = match evaluated
    {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(Request::Osc {
        segment,
        bus,
        osc: Osc {
            evaluated,
            status: u32::try_from(status).ok()?,
            control: u32::try_from(control).ok()?,
        },
        asked: u32::try_from(asked).ok()?,
    })
}

/// `BRIDGE_WINDOWS`; `None` for a malformed bridge, a count above
/// `MAX_BRIDGE_WINDOWS` or past the words carried, or a malformed window.
fn windows_request(words: &[u64]) -> Option<Request>
{
    let &[_, segment, bus, count, ref triples @ ..] = words
    else
    {
        return None;
    };
    let (segment, bus) = bridge(segment, bus)?;
    let count = usize::try_from(count)
        .ok()
        .filter(|&c| c <= labels::MAX_BRIDGE_WINDOWS)?;
    Some(Request::Windows {
        segment,
        bus,
        windows: windows_from_words(triples.get(..count.checked_mul(3)?)?)?,
    })
}

// The words before the table: the version, the bridge's segment and bus, the
// mode, and the PCI-to-PCI bridge.
const _: () = assert!(labels::PRT_TABLE_WORDS == 5 + PRT_DEVICES);

/// `PRT_TABLE`; `None` for an unknown mode, or a malformed bridge or
/// PCI-to-PCI bridge.
fn prt_request(words: &[u64]) -> Option<Request>
{
    let &[_, segment, bus, mode, behind, ref table @ ..] = words
    else
    {
        return None;
    };
    let (segment, bus) = bridge(segment, bus)?;
    let mode = match mode
    {
        labels::PRT_ROUTES => PrtMode::Routes,
        labels::PRT_PIC_MODE => PrtMode::PicMode,
        _ => return None,
    };
    let bridge = match behind
    {
        labels::PRT_ROOT_BUS => None,
        word => Some(unpack_function(word)?),
    };
    Some(Request::Prt {
        segment,
        bus,
        bridge,
        mode,
        table: Box::new(prt_from_words(table.get(..PRT_DEVICES)?)?),
    })
}

/// `QUERY_HOST_BRIDGE`.
fn host_bridge_request(words: &[u64]) -> Option<Request>
{
    let &[_, ordinal, ..] = words
    else
    {
        return None;
    };
    Some(Request::HostBridge { ordinal })
}

/// The `QUERY_ACPI_RESOURCES` the control thread serves; `None` for one a
/// registry worker answers or none.
fn resources_request(words: &[u64]) -> Option<Request>
{
    let &[_, which, ..] = words
    else
    {
        return None;
    };
    match which
    {
        labels::ACPI_SCI => Some(Request::Sci),
        labels::ACPI_RESET => Some(Request::Reset),
        labels::ACPI_SLEEP_CONTROL => Some(Request::Sleep(SleepRegister::Control)),
        labels::ACPI_SLEEP_STATUS => Some(Request::Sleep(SleepRegister::Status)),
        _ => None,
    }
}

/// `ACPI_HOTPLUG`; `None` for an unknown event or a malformed address.
fn hotplug_request(words: &[u64]) -> Option<Request>
{
    let &[_, event, port, ..] = words
    else
    {
        return None;
    };
    let event = match event
    {
        labels::HOTPLUG_ADDED => HotplugEvent::Added,
        labels::HOTPLUG_REMOVED => HotplugEvent::Removed,
        _ => return None,
    };
    Some(Request::Hotplug {
        event,
        port: unpack_function(port)?,
    })
}

/// A host bridge's segment and bus words; `None` for one past its width.
fn bridge(segment: u64, bus: u64) -> Option<(u16, u8)>
{
    Some((u16::try_from(segment).ok()?, u8::try_from(bus).ok()?))
}

/// The address `labels::pci_function` packed into `word`; `None` when a
/// bit above the segment is set.
fn unpack_function(word: u64) -> Option<Address>
{
    labels::PciLocation::from_word(word).map(|at| (at.segment, at.bus, at.device, at.function))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::property;

    /// What a seed reaches, and how to tell.
    type Kind = (&'static str, fn(&Request) -> bool);

    #[test]
    fn every_checked_in_acpid_input_holds_the_decoders_contract()
    {
        let inputs = crate::tests::fuzz_inputs("devmgr-acpid", &["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for input in &inputs
        {
            property::acpid_holds(input);
        }
    }

    // Defect caught: seeds that no longer reach a request's acceptance, so
    // the fuzz target starts from refusals alone for it.
    #[test]
    fn the_seeds_reach_every_request()
    {
        let requests: Vec<Request> = crate::tests::fuzz_inputs("devmgr-acpid", &["seeds"])
            .iter()
            .filter_map(|s| {
                let (label, words) = property::acpid::message(s)?;
                decode(label, &words).ok()
            })
            .collect();
        let kinds: [Kind; 10] = [
            ("a region", |r| matches!(r, Request::Region { .. })),
            ("an access", |r| matches!(r, Request::Config { .. })),
            ("an _OSC", |r| matches!(r, Request::Osc { .. })),
            (
                "windows",
                |r| matches!(r, Request::Windows { windows, .. } if windows.len() > 1),
            ),
            ("a root table", |r| {
                matches!(r, Request::Prt { bridge: None, .. })
            }),
            ("a bridge's table", |r| {
                matches!(
                    r,
                    Request::Prt {
                        bridge: Some(_),
                        ..
                    }
                )
            }),
            ("a bridge", |r| matches!(r, Request::HostBridge { .. })),
            ("the SCI", |r| matches!(r, Request::Sci)),
            ("a sleep register", |r| matches!(r, Request::Sleep(_))),
            ("an event", |r| matches!(r, Request::Hotplug { .. })),
        ];
        for (what, kind) in kinds
        {
            assert!(requests.iter().any(kind), "{what}");
        }
    }

    // Defect caught: a request that carries fewer words than its layout is
    // served with the missing words read as 0.
    #[test]
    fn a_request_one_word_short_is_refused()
    {
        let mut prt = [0; labels::PRT_TABLE_WORDS];
        prt[4] = labels::PRT_ROOT_BUS;
        let whole: [(u64, &[u64]); 8] = [
            (labels::ACPI_REGION_GRANT, &[0; 4]),
            (labels::ACPI_PCI_CONFIG, &[0; 6]),
            (labels::OSC_RESULT, &[0; 7]),
            (labels::BRIDGE_WINDOWS, &[0, 0, 0, 2, 0, 0, 1, 1, 0, 1]),
            (labels::PRT_TABLE, &prt),
            (labels::QUERY_HOST_BRIDGE, &[0; 2]),
            (labels::QUERY_ACPI_RESOURCES, &[0, labels::ACPI_SCI]),
            (labels::ACPI_HOTPLUG, &[0; 3]),
        ];
        for (label, words) in whole
        {
            assert!(decode(label, words).is_ok(), "label {label}");
            assert_eq!(
                decode(label, &words[..words.len() - 1]),
                Err(errors::INVALID_REQUEST),
                "label {label}"
            );
        }
    }

    #[test]
    fn a_word_outside_its_layout_is_refused()
    {
        let wide = 1 << 32;
        let past = labels::MAX_BRIDGE_WINDOWS as u64 + 1;
        let mut windows = [0; 4 + 3 * (labels::MAX_BRIDGE_WINDOWS + 1)];
        windows[3] = past;
        let refused: [(u64, &[u64]); 13] = [
            (labels::ACPI_REGION_GRANT, &[0, 2, 0, 1]),
            (labels::ACPI_PCI_CONFIG, &[0, 2, 0, 0, 1, 0]),
            (labels::ACPI_PCI_CONFIG, &[0, 0, wide, 0, 1, 0]),
            (labels::OSC_RESULT, &[0, 0x1_0000, 0, 1, 0, 0, 0]),
            (labels::OSC_RESULT, &[0, 0, 0x100, 1, 0, 0, 0]),
            (labels::OSC_RESULT, &[0, 0, 0, 2, 0, 0, 0]),
            (labels::OSC_RESULT, &[0, 0, 0, 1, wide, 0, 0]),
            (labels::OSC_RESULT, &[0, 0, 0, 1, 0, 0, wide]),
            (labels::BRIDGE_WINDOWS, &windows),
            (labels::PRT_TABLE, &[2; labels::PRT_TABLE_WORDS]),
            (labels::QUERY_ACPI_RESOURCES, &[0, labels::ACPI_PM1A_EVT]),
            (labels::ACPI_HOTPLUG, &[0, 2, 0]),
            (labels::ACPI_HOTPLUG, &[0, 0, wide]),
        ];
        for (label, words) in refused
        {
            assert_eq!(
                decode(label, words),
                Err(errors::INVALID_REQUEST),
                "label {label} words {words:?}"
            );
        }
        assert_eq!(
            decode(labels::QUERY_DEVICE, &[0; 8]),
            Err(errors::UNKNOWN_OPCODE)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    //! Every request but `PRT_TABLE` and a `BRIDGE_WINDOWS` of more than one
    //! window is proven on any words, one label at a time: all of them
    //! in one problem take more than 12 GiB. A window is proven on any three
    //! words and a table's device on any word (`crate::acpid`'s `proofs`), so
    //! the loops over a push's windows and devices are left to the fuzz
    //! target `devmgr-acpid`, with a `PRT_TABLE`'s words before its table
    //! proven here over a table of zeros.

    use super::labels;
    use crate::property::acpid as property;

    /// A request of `label` with any words, at most `N`.
    fn holds_to<const N: usize>(label: u64)
    {
        let words: [u64; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        property::request_holds(label, &words[..len]);
    }

    /// Every label with no word: one that is no request, or a request too
    /// short. The loop is the search of the property's 8 labels.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_label_without_words_is_refused()
    {
        property::request_holds(kani::any(), &[]);
    }

    /// Every request of a fixed layout, one word past the longest, that of
    /// `OSC_RESULT`. The loops are those over the 6 labels, the property's 8
    /// labels and its 3 dwords.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_fixed_request_reads_as_its_layout()
    {
        for label in [
            labels::ACPI_REGION_GRANT,
            labels::ACPI_PCI_CONFIG,
            labels::OSC_RESULT,
            labels::QUERY_HOST_BRIDGE,
            labels::QUERY_ACPI_RESOURCES,
            labels::ACPI_HOTPLUG,
        ]
        {
            holds_to::<8>(label);
        }
    }

    /// A `BRIDGE_WINDOWS` of no window, of one, of one cut short, and of more
    /// than `MAX_BRIDGE_WINDOWS`, with any other words. The count is fixed in
    /// each: with any count the vector's growth takes more than 12 GiB. The
    /// loops are the walk over the window, by the decoder and by the property,
    /// the search of the property's 8 labels, that over the 5 cases, and the
    /// comparison of a window's 24 bytes.
    #[kani::proof]
    #[kani::unwind(25)]
    fn every_push_of_one_window_reads_as_its_words()
    {
        let over = labels::MAX_BRIDGE_WINDOWS as u64 + 1;
        for (count, len) in [(0, 4), (1, 7), (1, 6), (over, 7), (u64::MAX, 7)]
        {
            let mut words: [u64; 7] = kani::any();
            words[3] = count;
            property::request_holds(labels::BRIDGE_WINDOWS, &words[..len]);
        }
    }

    /// Every `PRT_TABLE` of at most its 37 words, any before the table and a
    /// table of zeros. The loops are the 32 devices'.
    #[kani::proof]
    #[kani::unwind(38)]
    fn every_table_push_reads_as_its_header()
    {
        let mut words = [0u64; labels::PRT_TABLE_WORDS];
        for word in words.iter_mut().take(5)
        {
            *word = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len <= words.len());
        property::request_holds(labels::PRT_TABLE, &words[..len]);
    }
}
