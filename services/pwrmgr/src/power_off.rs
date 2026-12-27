// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/power_off.rs

//! The register the core-death power-off writes, read from acpid's
//! `QUERY_SLEEP` answer (`ipc::acpid_labels::QUERY_SLEEP`): `PM1a_CNT`, or a
//! hardware-reduced platform's `SLEEP_CONTROL_REG` in the I/O or the memory
//! space, with what is written to it. The x86-64 binary binds the port or
//! maps the page at pwrmgr's start and makes the write on a core death.

use ipc::reply::{self, Fault};
use ipc::{IpcMessage, acpid_errors, acpid_labels};

/// The size of the page a memory register is mapped in.
pub const PAGE_SIZE: u64 = 0x1000;

/// Where the core-death power-off writes, and what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target
{
    /// `PM1a_CNT`, the block's first port: [`acpid_labels::pm1_control_writes`]
    /// of `slp_typ`, read-modify-write, two writes.
    Pm1aCnt
    {
        port: u16, slp_typ: u16
    },
    /// `SLEEP_CONTROL_REG` at port `port`: `value`, one byte.
    ControlPort
    {
        port: u16, value: u8
    },
    /// `SLEEP_CONTROL_REG` at physical `address`: `value`, one byte.
    ControlMemory
    {
        address: u64, value: u8
    },
}

impl Target
{
    /// Read the target from `QUERY_SLEEP`'s words: `register` (`data[2]`,
    /// an `acpid_labels::SLEEP_REGISTER_*`), `address` (`data[0]`, the port
    /// or the physical address) and `slp_typ` (`data[1]`). `None` for an
    /// unknown register, a port past 0xFFFF, a zero address, or a sleep type
    /// past [`acpid_labels::SLP_TYP_MAX`].
    #[must_use]
    pub fn from_answer(register: u64, address: u64, slp_typ: u64) -> Option<Self>
    {
        if slp_typ > acpid_labels::SLP_TYP_MAX || address == 0
        {
            return None;
        }
        let slp_typ = u16::try_from(slp_typ).ok()?;
        match register
        {
            acpid_labels::SLEEP_REGISTER_PM1A_CNT => Some(Self::Pm1aCnt {
                port: u16::try_from(address).ok()?,
                slp_typ,
            }),
            acpid_labels::SLEEP_REGISTER_CONTROL_IO => Some(Self::ControlPort {
                port: u16::try_from(address).ok()?,
                value: acpid_labels::sleep_control_value(slp_typ),
            }),
            acpid_labels::SLEEP_REGISTER_CONTROL_MEMORY => Some(Self::ControlMemory {
                address,
                value: acpid_labels::sleep_control_value(slp_typ),
            }),
            _ => None,
        }
    }
}

/// The register acpid's `QUERY_SLEEP` reply `answer` names, and the
/// capability over it, which the caller then owns.
///
/// # Errors
///
/// [`Fault::Refused`] with acpid's code (no sleep register, or no usable
/// `\_S5_`), [`Fault::Malformed`] for any other reply, one whose words
/// [`Target::from_answer`] refuses among them; every capability the reply
/// delivered is deleted with `delete` first.
pub fn read_answer(answer: &IpcMessage, mut delete: impl FnMut(u64))
-> Result<(Target, u64), Fault>
{
    let refusals = [acpid_errors::INVALID_REQUEST, acpid_errors::NO_DEVICE];
    let ([address, slp_typ, register], [cap]) =
        reply::take_with::<3, 1>(answer, &refusals, &mut delete)?;
    let Some(target) = Target::from_answer(register, address, slp_typ)
    else
    {
        delete(cap);
        return Err(Fault::Malformed);
    };
    Ok((target, cap))
}

/// The page of a memory register at physical `address`, and the register's
/// offset in it.
#[must_use]
pub const fn page_and_offset(address: u64) -> (u64, u64)
{
    (address & !(PAGE_SIZE - 1), address & (PAGE_SIZE - 1))
}

/// The form a log line gives the register, after the words of its event
/// (docs/coding-standards.md § Log Messages): the register's name, then its
/// location and the value written, each as `key=value`, in hexadecimal.
impl core::fmt::Display for Target
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match *self
        {
            Self::Pm1aCnt { port, slp_typ } =>
            {
                write!(f, "PM1a_CNT port={port:#x} slp_typ={slp_typ:#x}")
            }
            Self::ControlPort { port, value } =>
            {
                write!(f, "SLEEP_CONTROL_REG port={port:#x} value={value:#x}")
            }
            Self::ControlMemory { address, value } =>
            {
                write!(f, "SLEEP_CONTROL_REG address={address:#x} value={value:#x}")
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: an answer read as the wrong register, or the control
    // register given PM1a_CNT's value (or the reverse).
    #[test]
    fn each_register_is_read_with_its_own_value()
    {
        assert_eq!(
            Target::from_answer(acpid_labels::SLEEP_REGISTER_PM1A_CNT, 0x604, 5),
            Some(Target::Pm1aCnt {
                port: 0x604,
                slp_typ: 5
            })
        );
        assert_eq!(
            Target::from_answer(acpid_labels::SLEEP_REGISTER_CONTROL_IO, 0x404, 5),
            Some(Target::ControlPort {
                port: 0x404,
                value: 0x34
            })
        );
        assert_eq!(
            Target::from_answer(acpid_labels::SLEEP_REGISTER_CONTROL_MEMORY, 0xFEA0_0200, 0),
            Some(Target::ControlMemory {
                address: 0xFEA0_0200,
                value: 0x20
            })
        );
    }

    // Defect caught: a malformed answer armed, whose write would reach a port
    // or address acpid did not name, or carry a sleep type past the field.
    #[test]
    fn a_malformed_answer_is_refused()
    {
        let memory = acpid_labels::SLEEP_REGISTER_CONTROL_MEMORY;
        assert_eq!(Target::from_answer(3, 0x404, 5), None);
        assert_eq!(
            Target::from_answer(acpid_labels::SLEEP_REGISTER_CONTROL_IO, 0x1_0000, 5),
            None
        );
        assert_eq!(
            Target::from_answer(acpid_labels::SLEEP_REGISTER_PM1A_CNT, 0x1_0604, 5),
            None
        );
        assert_eq!(Target::from_answer(memory, 0, 5), None);
        assert_eq!(Target::from_answer(memory, 0xFEA0_0200, 8), None);
        assert_eq!(Target::from_answer(memory, 0xFEA0_0200, u64::MAX), None);
    }

    // Defect caught: a capability of an answer pwrmgr does not use left in its
    // CSpace: the second of two, one on a refusal, or the one of an answer
    // whose words name no register.
    #[test]
    fn an_answer_gives_its_register_and_capability_or_every_capability_is_deleted()
    {
        let pm1a = [0x604, 5, acpid_labels::SLEEP_REGISTER_PM1A_CNT];
        let target = Target::Pm1aCnt {
            port: 0x604,
            slp_typ: 5,
        };
        let refused = Err(Fault::Refused(acpid_errors::NO_DEVICE));
        for (label, words, caps, expected) in [
            (acpid_errors::SUCCESS, &pm1a[..], &[7][..], Ok((target, 7))),
            (acpid_errors::SUCCESS, &pm1a, &[7, 8], Err(Fault::Malformed)),
            (acpid_errors::SUCCESS, &pm1a, &[], Err(Fault::Malformed)),
            (
                acpid_errors::SUCCESS,
                &pm1a[..2],
                &[7],
                Err(Fault::Malformed),
            ),
            (
                acpid_errors::SUCCESS,
                &[0x604, 5, 3],
                &[7],
                Err(Fault::Malformed),
            ),
            (acpid_errors::NO_DEVICE, &[], &[], refused),
            (acpid_errors::NO_DEVICE, &[], &[7], Err(Fault::Malformed)),
        ]
        {
            let answer = caps
                .iter()
                .fold(IpcMessage::builder(label).words(0, words), |b, &cap| {
                    b.cap(cap)
                })
                .build();
            let mut deleted = Vec::new();
            assert_eq!(read_answer(&answer, |cap| deleted.push(cap)), expected);
            let left: &[u64] = if expected.is_ok() { &[] } else { caps };
            assert_eq!(deleted, left, "label {label}, words {words:?}");
        }
    }

    #[test]
    fn a_memory_register_splits_into_its_page_and_offset()
    {
        assert_eq!(page_and_offset(0xFEA0_0201), (0xFEA0_0000, 0x201));
        assert_eq!(page_and_offset(0xFEA0_1000), (0xFEA0_1000, 0));
    }

    // Defect caught: the register logged in its `Debug` form, whose port is
    // decimal, not hexadecimal (docs/coding-standards.md § Log Messages).
    #[test]
    fn a_register_is_shown_in_the_log_form_of_its_values()
    {
        let pm1a = Target::Pm1aCnt {
            port: 0x604,
            slp_typ: 5,
        };
        assert_eq!(format!("{pm1a}"), "PM1a_CNT port=0x604 slp_typ=0x5");
        let port = Target::ControlPort {
            port: 0x404,
            value: 0x34,
        };
        assert_eq!(format!("{port}"), "SLEEP_CONTROL_REG port=0x404 value=0x34");
        let memory = Target::ControlMemory {
            address: 0xfed8_0000,
            value: 0x34,
        };
        assert_eq!(
            format!("{memory}"),
            "SLEEP_CONTROL_REG address=0xfed80000 value=0x34"
        );
    }
}
