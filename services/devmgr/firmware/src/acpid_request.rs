// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/acpid_request.rs

//! The requests acpid sends devmgr that its control thread runs, decoded
//! from an admitted request's operation and data words (`ipc::devmgr_labels`
//! states each request's layout).
//!
//! The decode is over the words alone, so a request that carries other than
//! its layout's words is refused, and no word reads as 0 for being absent. It checks what a word can say: a selector
//! among its values, a field in its width, a count in its bound. Whether the
//! sender may ask, and whether devmgr grants it, are judged elsewhere: the
//! first by the request gate (`ipc::devmgr_labels::REGISTRY_TABLE`), the rest
//! by [`crate::acpid`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use ipc::devmgr_errors as errors;
use ipc::devmgr_labels::{self as labels, RegistryOp};

use crate::acpid::{
    Address, ConfigOp, Osc, PRT_DEVICES, PrtMode, PrtTable, Space, Window, prt_from_words,
    windows_from_words,
};
use crate::event_lines::Interrupt;
use firmware_tables::fadt::SleepRegister;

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
    /// `QUERY_ACPI_RESOURCES` of `ACPI_EVENT_LINE`.
    EventLine(Interrupt),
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

/// Decode the request for `op` that carries `words`.
///
/// # Errors
///
/// `INVALID_REQUEST`, the reply label, for a request of other words than its
/// layout's or with a word its layout does not allow, and for an operation
/// that is none of these requests.
pub fn decode(op: RegistryOp, words: &[u64]) -> Result<Request, u64>
{
    match op
    {
        RegistryOp::RegionGrant => region_request(words),
        RegistryOp::PciConfig => config_request(words),
        RegistryOp::OscResult => osc_request(words),
        RegistryOp::BridgeWindows => windows_request(words),
        RegistryOp::PrtTable => prt_request(words),
        RegistryOp::HostBridge => host_bridge_request(words),
        RegistryOp::AcpiResources => resources_request(words),
        RegistryOp::Hotplug => hotplug_request(words),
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
        | RegistryOp::AbortStep => None,
    }
    .ok_or(errors::INVALID_REQUEST)
}

/// `ACPI_REGION_GRANT`; `None` for an unknown space.
fn region_request(words: &[u64]) -> Option<Request>
{
    let &[space, base, len] = words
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
    let &[op, function, offset, width, value] = words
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
    let &[segment, bus, evaluated, status, control, asked] = words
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
/// `MAX_BRIDGE_WINDOWS` or other than the windows carried, or a malformed
/// window.
fn windows_request(words: &[u64]) -> Option<Request>
{
    let &[segment, bus, count, ref triples @ ..] = words
    else
    {
        return None;
    };
    let (segment, bus) = bridge(segment, bus)?;
    let count = usize::try_from(count)
        .ok()
        .filter(|&c| c <= labels::MAX_BRIDGE_WINDOWS)?;
    if triples.len() != count.checked_mul(3)?
    {
        return None;
    }
    Some(Request::Windows {
        segment,
        bus,
        windows: windows_from_words(triples)?,
    })
}

// The words before the table: the bridge's segment and bus, the mode, and the
// PCI-to-PCI bridge.
const _: () = assert!(labels::PRT_TABLE_WORDS == 4 + PRT_DEVICES);

/// `PRT_TABLE`; `None` for an unknown mode, a malformed bridge or
/// PCI-to-PCI bridge, or a table of other than [`PRT_DEVICES`] words.
fn prt_request(words: &[u64]) -> Option<Request>
{
    let &[segment, bus, mode, behind, ref table @ ..] = words
    else
    {
        return None;
    };
    if table.len() != PRT_DEVICES
    {
        return None;
    }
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
        table: Box::new(prt_from_words(table)?),
    })
}

/// `QUERY_HOST_BRIDGE`.
fn host_bridge_request(words: &[u64]) -> Option<Request>
{
    let &[ordinal] = words
    else
    {
        return None;
    };
    Some(Request::HostBridge { ordinal })
}

/// The `QUERY_ACPI_RESOURCES` the control thread serves; `None` for one a
/// registry worker answers ([`crate::worker_request::fixed_block`]) or none.
fn resources_request(words: &[u64]) -> Option<Request>
{
    match *words
    {
        [labels::ACPI_SCI] => Some(Request::Sci),
        [labels::ACPI_RESET] => Some(Request::Reset),
        [labels::ACPI_SLEEP_CONTROL] => Some(Request::Sleep(SleepRegister::Control)),
        [labels::ACPI_SLEEP_STATUS] => Some(Request::Sleep(SleepRegister::Status)),
        [labels::ACPI_EVENT_LINE, number, descriptor] => Some(Request::EventLine(Interrupt {
            number: u32::try_from(number).ok()?,
            isa: match descriptor
            {
                labels::ACPI_EVENT_LINE_GSI => false,
                labels::ACPI_EVENT_LINE_ISA => true,
                _ => return None,
            },
        })),
        _ => None,
    }
}

/// `ACPI_HOTPLUG`; `None` for an unknown event or a malformed address.
fn hotplug_request(words: &[u64]) -> Option<Request>
{
    let &[event, port] = words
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
                let (op, words) = property::acpid::message(s)?;
                decode(op, &words).ok()
            })
            .collect();
        let kinds: [Kind; 12] = [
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
            (
                "an event device's GSI",
                |r| matches!(r, Request::EventLine(i) if !i.isa),
            ),
            (
                "an event device's ISA IRQ",
                |r| matches!(r, Request::EventLine(i) if i.isa),
            ),
            ("an event", |r| matches!(r, Request::Hotplug { .. })),
        ];
        for (what, kind) in kinds
        {
            assert!(requests.iter().any(kind), "{what}");
        }
    }

    // Defect caught: a request that carries fewer words than its layout is
    // served with the missing words read as 0, or one that carries more is
    // served.
    #[test]
    fn a_request_one_word_short_or_long_is_refused()
    {
        let mut prt = [0; labels::PRT_TABLE_WORDS];
        prt[3] = labels::PRT_ROOT_BUS;
        let whole: [(RegistryOp, &[u64]); 9] = [
            (RegistryOp::RegionGrant, &[0; 3]),
            (RegistryOp::PciConfig, &[0; 5]),
            (RegistryOp::OscResult, &[0; 6]),
            (RegistryOp::BridgeWindows, &[0, 0, 2, 0, 0, 1, 1, 0, 1]),
            (RegistryOp::PrtTable, &prt),
            (RegistryOp::HostBridge, &[0; 1]),
            (RegistryOp::AcpiResources, &[labels::ACPI_SCI]),
            (
                RegistryOp::AcpiResources,
                &[labels::ACPI_EVENT_LINE, 35, labels::ACPI_EVENT_LINE_GSI],
            ),
            (RegistryOp::Hotplug, &[0; 2]),
        ];
        for (op, words) in whole
        {
            assert!(decode(op, words).is_ok(), "{op:?}");
            let mut long = words.to_vec();
            long.push(0);
            for sent in [&words[..words.len() - 1], &long]
            {
                assert_eq!(
                    decode(op, sent),
                    Err(errors::INVALID_REQUEST),
                    "{op:?} of {} words",
                    sent.len()
                );
            }
        }
    }

    #[test]
    fn a_word_outside_its_layout_is_refused()
    {
        let wide = 1 << 32;
        let past = labels::MAX_BRIDGE_WINDOWS as u64 + 1;
        let mut windows = [0; 3 + 3 * (labels::MAX_BRIDGE_WINDOWS + 1)];
        windows[2] = past;
        let refused: [(RegistryOp, &[u64]); 16] = [
            (RegistryOp::RegionGrant, &[2, 0, 1]),
            (RegistryOp::PciConfig, &[2, 0, 0, 1, 0]),
            (RegistryOp::PciConfig, &[0, wide, 0, 1, 0]),
            (RegistryOp::OscResult, &[0x1_0000, 0, 1, 0, 0, 0]),
            (RegistryOp::OscResult, &[0, 0x100, 1, 0, 0, 0]),
            (RegistryOp::OscResult, &[0, 0, 2, 0, 0, 0]),
            (RegistryOp::OscResult, &[0, 0, 1, wide, 0, 0]),
            (RegistryOp::OscResult, &[0, 0, 1, 0, 0, wide]),
            (RegistryOp::BridgeWindows, &windows),
            (RegistryOp::PrtTable, &[2; labels::PRT_TABLE_WORDS]),
            (RegistryOp::AcpiResources, &[labels::ACPI_PM1A_EVT]),
            (
                RegistryOp::AcpiResources,
                &[labels::ACPI_EVENT_LINE, wide, 0],
            ),
            (RegistryOp::AcpiResources, &[labels::ACPI_EVENT_LINE, 35, 2]),
            (RegistryOp::AcpiResources, &[labels::ACPI_SCI, 35, 0]),
            (RegistryOp::Hotplug, &[2, 0]),
            (RegistryOp::Hotplug, &[0, wide]),
        ];
        for (op, words) in refused
        {
            assert_eq!(
                decode(op, words),
                Err(errors::INVALID_REQUEST),
                "{op:?} words {words:?}"
            );
        }
        assert_eq!(
            decode(RegistryOp::Device, &[0]),
            Err(errors::INVALID_REQUEST)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    //! Every request but `PRT_TABLE` and a `BRIDGE_WINDOWS` of more than one
    //! window is proven on any words, one operation at a time: all of them
    //! in one problem take more than 12 GiB. A window is proven on any three
    //! words and a table's device on any word (`crate::acpid`'s `proofs`), so
    //! the loops over a push's windows and devices are left to the fuzz
    //! target `devmgr-acpid`, with a `PRT_TABLE`'s words before its table
    //! proven here over a table of zeros.

    use super::{RegistryOp, labels};
    use crate::property::acpid as property;

    /// A request for `op` with any words, at most `N`.
    fn holds_to<const N: usize>(op: RegistryOp)
    {
        let words: [u64; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        property::request_holds(op, &words[..len]);
    }

    /// Every operation with no word: one that is none of these requests, or a
    /// request too short. No loop runs past the property's 3 dwords.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_operation_without_words_is_refused()
    {
        let op: usize = kani::any();
        kani::assume(op < property::OPS.len());
        property::request_holds(property::OPS[op], &[]);
    }

    /// Every request of a fixed layout, one word past the longest, that of
    /// `OSC_RESULT`. The loops are those over the 6 operations and the
    /// property's 3 dwords.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_fixed_request_reads_as_its_layout()
    {
        for op in [
            RegistryOp::RegionGrant,
            RegistryOp::PciConfig,
            RegistryOp::OscResult,
            RegistryOp::HostBridge,
            RegistryOp::AcpiResources,
            RegistryOp::Hotplug,
        ]
        {
            holds_to::<7>(op);
        }
    }

    /// A `BRIDGE_WINDOWS` of no window, of one, of one cut short, of one with a
    /// word past it, and of more than `MAX_BRIDGE_WINDOWS`, with any other
    /// words. The count is fixed in each: with any count the vector's growth
    /// takes more than 12 GiB. The loops are the walk over the window, by the
    /// decoder and by the property, that over the 6 cases, and the comparison
    /// of a window's 24 bytes.
    #[kani::proof]
    #[kani::unwind(25)]
    fn every_push_of_one_window_reads_as_its_words()
    {
        let over = labels::MAX_BRIDGE_WINDOWS as u64 + 1;
        for (count, len) in [(0, 3), (1, 6), (1, 5), (1, 7), (over, 6), (u64::MAX, 6)]
        {
            let mut words: [u64; 7] = kani::any();
            words[2] = count;
            property::request_holds(RegistryOp::BridgeWindows, &words[..len]);
        }
    }

    /// Every `PRT_TABLE` of at most one word past its 36, any before the table
    /// and a table of zeros. The loops are the 32 devices'.
    #[kani::proof]
    #[kani::unwind(38)]
    fn every_table_push_reads_as_its_header()
    {
        let mut words = [0u64; labels::PRT_TABLE_WORDS + 1];
        for word in words.iter_mut().take(4)
        {
            *word = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len <= words.len());
        property::request_holds(RegistryOp::PrtTable, &words[..len]);
    }
}
