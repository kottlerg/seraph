// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/lib.rs

//! Host-testable start-up evaluation of acpid: the device initialization walk
//! ([`walk`]) and the PCI host bridges' `_OSC`, `_CRS` windows and `_PRT`
//! routes ([`bridge`]), run by the [`aml`] evaluator over any [`aml::Host`], and
//! where a served table sits in its region's mapping ([`table`]); the
//! decoding and evaluation of the power requests acpid serves ([`power`]);
//! the fixed and general-purpose events it dispatches ([`events`]); the
//! interrupt lines of the Generic Event Devices and the control-method power
//! buttons ([`event_device`]); the PCI hotplug events of the firmware's
//! `Notify` ([`hotplug`]); and the sequence around a sleep the machine wakes
//! from ([`sleep`]).
//!
//! The binary (`main.rs`) gives the evaluator a host that reaches the
//! hardware through the grants devmgr makes, logs the failures this library
//! returns, and pushes its results to devmgr.

pub mod bridge;
pub mod event_device;
pub mod events;
pub mod hotplug;
pub mod power;
pub mod sleep;
pub mod table;
pub mod walk;

#[cfg(test)]
mod sim;

use aml::encoding::Seg;
use aml::namespace::NodeId;
use aml::{Data, Fault};

/// One evaluation that did not give a usable value: the object whose child
/// was evaluated, the child's name, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure
{
    /// The device (or other object) the evaluated name is a child of.
    pub node: NodeId,
    /// The name evaluated (`_STA`, `_INI`, `_OSC`, ...).
    pub name: Seg,
    /// Why its value could not be used.
    pub why: Why,
}

/// Why an evaluation's value could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why
{
    /// The evaluation faulted.
    Fault(Fault),
    /// It returned a value of a type or shape the object's definition in the
    /// ACPI specification does not allow.
    Shape,
    /// It returned more than devmgr's interface carries
    /// (`ipc::devmgr_labels::MAX_BRIDGE_WINDOWS` windows).
    Bound,
}

/// Why a call acpid makes on devmgr (`main.rs`'s `devmgr` module)
/// returned no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError
{
    /// The IPC itself failed, with the kernel's error.
    Transport(i64),
    /// devmgr replied this status.
    Status(u64),
    /// A `SUCCESS` reply without the capability or a word its label
    /// promises.
    Malformed,
}

impl CallError
{
    /// Whether devmgr's policy refused the request
    /// (`devmgr_errors::REFUSED`).
    #[must_use]
    pub const fn refused(self) -> bool
    {
        matches!(self, Self::Status(ipc::devmgr_errors::REFUSED))
    }
}

/// The value a log line carries for the failure, in its form under
/// docs/coding-standards.md § Log Messages: the kernel's error as its signed
/// decimal (`err=-5`), devmgr's status as a reply label in hexadecimal
/// (`label=0x7`), or `malformed reply`.
impl core::fmt::Display for CallError
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::Transport(err) => write!(f, "err={err}"),
            Self::Status(label) => write!(f, "label={label:#x}"),
            Self::Malformed => f.write_str("malformed reply"),
        }
    }
}

/// Whether the `_HID` or `_CID` value `id` names the device id `name`: as an
/// id string, as an EISA id integer when `name` has that form (three letters,
/// four hexadecimal digits), or, for a `_CID`, as an element of a package of
/// either.
fn names_device(id: &Data, name: &[u8]) -> bool
{
    match id
    {
        Data::Integer(v) =>
        {
            <[u8; 7]>::try_from(name).is_ok_and(|name| *v == u64::from(bridge::eisa_id(name)))
        }
        Data::String(s) => s.as_slice() == name,
        Data::Package(ids) => ids
            .iter()
            .any(|i| matches!(i, Data::Integer(_) | Data::String(_)) && names_device(i, name)),
        Data::Uninitialized | Data::Buffer(_) | Data::Name(_) | Data::Ref(_) => false,
    }
}

/// The child of `node` named `name`, followed through aliases.
fn child(ns: &aml::Namespace, node: NodeId, name: Seg) -> Option<NodeId>
{
    ns.child(node, name).and_then(|id| ns.follow(id))
}

#[cfg(test)]
mod tests
{
    use super::CallError;

    #[test]
    fn call_error_display_gives_each_value_its_form()
    {
        assert_eq!(CallError::Transport(-5).to_string(), "err=-5");
        assert_eq!(
            CallError::Status(ipc::devmgr_errors::REFUSED).to_string(),
            "label=0x7"
        );
        assert_eq!(CallError::Malformed.to_string(), "malformed reply");
    }
}
