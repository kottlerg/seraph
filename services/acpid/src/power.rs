// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/power.rs

//! acpid's power requests (`ipc::acpid_labels`): their decoding, and the
//! evaluation the sleep sequence needs (ACPI 6.5 § 7.4.2 and § 16.1.6): the
//! state's `SLP_TYPa` from its `\_Sx_` package and `\_PTS`. The binary
//! performs the register writes, whose values
//! `ipc::acpid_labels::pm1_control_writes` gives, or, on a hardware-reduced
//! platform, [`reduced_writes`].
//!
//! Only `PM1a_CNT` is written: devmgr serves no `PM1b` block, and no
//! platform acpid runs on declares one.

use aml::{Data, Evaluator, Fault};
use ipc::log_flush::Flush;
use ipc::{acpid_errors, acpid_labels, devmgr_labels};

use crate::Why;

/// A request acpid serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request
{
    /// `SLEEP` of the state, which is S5, and the flush its writes wait
    /// on: an orderly end's or a plain barrier.
    Sleep(u8, Flush),
    /// `QUERY_SLEEP` of the state, which is S5.
    QuerySleep(u8),
    /// `RESET`, and the flush its write waits on.
    Reset(Flush),
    /// `WAIT_EVENT`.
    WaitEvent,
}

/// Decode a request of `label` sent with `badge`, whose words are
/// `version` (`data[0]`), `arg` (`data[1]`) and `end` (`data[2]`): the
/// opcode first, then the authority, then the version, then the arguments.
///
/// # Errors
///
/// The `acpid_errors` code to reply: `UNKNOWN_OPCODE`, `UNAUTHORIZED` for
/// a badge that is no client badge carrying `POWER_AUTHORITY`
/// (`acpid_labels::served_on`), `LABEL_VERSION_MISMATCH`, or
/// `INVALID_REQUEST` for a sleep state other than S5 (`SLEEP` and
/// `QUERY_SLEEP`) or an end other than `END_ORDERLY` and `END_ABRUPT`
/// (`SLEEP` and `RESET`).
pub fn decode(label: u64, badge: u64, version: u64, arg: u64, end: u64) -> Result<Request, u64>
{
    if label != acpid_labels::SLEEP
        && label != acpid_labels::QUERY_SLEEP
        && label != acpid_labels::RESET
        && label != acpid_labels::WAIT_EVENT
    {
        return Err(acpid_errors::UNKNOWN_OPCODE);
    }
    if !acpid_labels::served_on(label, badge)
    {
        return Err(acpid_errors::UNAUTHORIZED);
    }
    if version != u64::from(ipc::ACPID_LABELS_VERSION)
    {
        return Err(acpid_errors::LABEL_VERSION_MISMATCH);
    }
    if label == acpid_labels::WAIT_EVENT
    {
        return Ok(Request::WaitEvent);
    }
    if label != acpid_labels::RESET && arg != acpid_labels::STATE_S5
    {
        return Err(acpid_errors::INVALID_REQUEST);
    }
    if label == acpid_labels::QUERY_SLEEP
    {
        return Ok(Request::QuerySleep(5));
    }
    let flush = match end
    {
        acpid_labels::END_ORDERLY => Flush::OrderlyEnd,
        acpid_labels::END_ABRUPT => Flush::Barrier,
        _ => return Err(acpid_errors::INVALID_REQUEST),
    };
    if label == acpid_labels::RESET
    {
        return Ok(Request::Reset(flush));
    }
    Ok(Request::Sleep(5, flush))
}

/// A sleep register of a hardware-reduced platform (ACPI 6.5 § 4.8.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReducedRegister
{
    /// `SLEEP_STATUS_REG`.
    Status,
    /// `SLEEP_CONTROL_REG`.
    Control,
}

/// The writes that enter the state of `SLP_TYPa` `slp_typ` on a
/// hardware-reduced platform, in order: `WAK_STS` to `SLEEP_STATUS_REG`,
/// which clears a wake status left from before, then
/// [`acpid_labels::sleep_control_value`] to `SLEEP_CONTROL_REG`. A platform
/// that declares no status register takes the second write alone.
#[must_use]
pub const fn reduced_writes(slp_typ: u16) -> [(ReducedRegister, u8); 2]
{
    [
        (ReducedRegister::Status, acpid_labels::SLEEP_STATUS_WAK_STS),
        (
            ReducedRegister::Control,
            acpid_labels::sleep_control_value(slp_typ),
        ),
    ]
}

/// Where a byte register devmgr served lies: a port, or a physical address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place
{
    Port(u16),
    Memory(u64),
}

/// A byte register devmgr served (`devmgr_labels::QUERY_ACPI_RESOURCES` of
/// `ACPI_RESET`, `ACPI_SLEEP_CONTROL` or `ACPI_SLEEP_STATUS`): where it
/// lies, and the value the FADT gives with it (`RESET_VALUE`, else 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Served
{
    pub place: Place,
    pub value: u8,
}

/// The byte register of a `QUERY_ACPI_RESOURCES` reply whose `data[3]` is
/// `space`, `data[0]` `address` and `data[2]` `value`: a port in the I/O
/// space, a physical address in the memory space. `None` for another
/// space, a port past 0xFFFF, or a value wider than a byte.
#[must_use]
pub fn served_register(space: u64, address: u64, value: u64) -> Option<Served>
{
    let place = match space
    {
        devmgr_labels::ACPI_SPACE_IO => Place::Port(u16::try_from(address).ok()?),
        devmgr_labels::ACPI_SPACE_MEMORY => Place::Memory(address),
        _ => return None,
    };
    Some(Served {
        place,
        value: u8::try_from(value).ok()?,
    })
}

/// What a `QUERY_SLEEP` hands its caller beside the `SLP_TYPa`: a
/// derivation of acpid's capability over the register its `SLEEP` writes,
/// which register (`acpid_labels::SLEEP_REGISTER_*`), and its port or
/// physical address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Derived
{
    pub cap: u64,
    pub register: u64,
    pub address: u64,
}

/// The ASL path of sleep state `state`'s package, `\_S5_` for S5.
fn package_path(state: u8) -> String
{
    format!("\\_S{state}_")
}

/// The `SLP_TYPa` of sleep state `state`: element 0 of its `\_Sx_`
/// package; `Ok(None)` when the tables define no such package.
///
/// # Errors
///
/// [`Why::Fault`] when evaluating the package faults, and [`Why::Shape`]
/// when it is no package, or its first element is no integer of at most
/// [`acpid_labels::SLP_TYP_MAX`].
pub fn sleep_type(ev: &mut Evaluator<'_>, state: u8) -> Result<Option<u16>, Why>
{
    let Some(node) = ev.namespace().find(&package_path(state))
    else
    {
        return Ok(None);
    };
    let elements = match ev.evaluate(node, Vec::new())
    {
        Ok(Data::Package(elements)) => elements,
        Ok(_) => return Err(Why::Shape),
        Err(fault) => return Err(Why::Fault(fault)),
    };
    match elements.first()
    {
        Some(&Data::Integer(v)) if v <= acpid_labels::SLP_TYP_MAX =>
        {
            u16::try_from(v).map(Some).map_err(|_| Why::Shape)
        }
        _ => Err(Why::Shape),
    }
}

/// Run `\_PTS(state)`, the "prepare to sleep" method, when the tables
/// define it; the fault when it faults. The sleep goes on either way.
pub fn prepare(ev: &mut Evaluator<'_>, state: u8) -> Option<Fault>
{
    let node = ev.namespace().find("\\_PTS")?;
    ev.evaluate(node, vec![Data::Integer(u64::from(state))])
        .err()
}

#[cfg(test)]
mod tests
{
    use aml::{Evaluator, FaultKind};

    use super::*;
    use crate::sim::{self, Sim, name, package};

    /// The badge of `acpid.power`: a client badge carrying the power right.
    fn power_badge() -> u64
    {
        ipc::badge::Badge::with_identity_bits(
            ipc::badge::Kind::CLIENT,
            acpid_labels::POWER_AUTHORITY,
            1,
        )
        .raw()
    }

    /// `ZeroOp`, an integer element.
    const ZERO: u8 = 0x00;
    /// `OneOp`.
    const ONE: u8 = 0x01;

    /// A `BytePrefix` constant.
    fn byte(v: u8) -> Vec<u8>
    {
        vec![0x0A, v]
    }

    /// `Method (\_PTS, 1) { body }`.
    fn pts(body: &[u8]) -> Vec<u8>
    {
        let mut out = vec![0x14];
        out.extend(sim::pkg(&[&b"\\_PTS"[..], &[1], body].concat()));
        out
    }

    fn s5_of(body: &[u8]) -> Result<Option<u16>, Why>
    {
        let mut ns = sim::namespace(&[sim::table(body)]);
        let mut host = Sim::new();
        sleep_type(&mut Evaluator::new(&mut ns, &mut host), 5)
    }

    #[test]
    fn decode_checks_the_opcode_then_the_authority_then_the_version_then_the_state()
    {
        let auth = power_badge();
        let v = u64::from(ipc::ACPID_LABELS_VERSION);
        let s5 = acpid_labels::STATE_S5;
        let abrupt = acpid_labels::END_ABRUPT;
        assert_eq!(
            decode(acpid_labels::SLEEP, auth, v, s5, abrupt),
            Ok(Request::Sleep(5, Flush::Barrier))
        );
        assert_eq!(
            decode(acpid_labels::QUERY_SLEEP, auth, v, s5, abrupt),
            Ok(Request::QuerySleep(5))
        );
        assert_eq!(
            decode(acpid_labels::RESET, auth, v, 0, abrupt),
            Ok(Request::Reset(Flush::Barrier))
        );
        assert_eq!(
            decode(acpid_labels::WAIT_EVENT, auth, v, 9, abrupt),
            Ok(Request::WaitEvent)
        );
        assert_eq!(
            decode(acpid_labels::WAIT_EVENT, 1, v, 0, abrupt),
            Err(acpid_errors::UNAUTHORIZED)
        );
        assert_eq!(
            decode(acpid_labels::WAIT_EVENT, auth, v + 1, 0, abrupt),
            Err(acpid_errors::LABEL_VERSION_MISMATCH)
        );
        // The deny twin's badge, 1, carries no right; the power right on
        // another kind is no client badge's.
        assert_eq!(
            decode(acpid_labels::SLEEP, 1, v + 1, 3, abrupt),
            Err(acpid_errors::UNAUTHORIZED)
        );
        let other_kind = ipc::badge::Badge::with_identity_bits(
            ipc::badge::Kind::new::<1>(),
            acpid_labels::POWER_AUTHORITY,
            1,
        )
        .raw();
        assert_eq!(
            decode(acpid_labels::SLEEP, other_kind, v, s5, abrupt),
            Err(acpid_errors::UNAUTHORIZED)
        );
        assert_eq!(
            decode(acpid_labels::RESET, 1, v, 0, abrupt),
            Err(acpid_errors::UNAUTHORIZED)
        );
        assert_eq!(
            decode(0x77, 1, v, 0, abrupt),
            Err(acpid_errors::UNKNOWN_OPCODE)
        );
        assert_eq!(
            decode(acpid_labels::SLEEP, auth, v + 1, 3, abrupt),
            Err(acpid_errors::LABEL_VERSION_MISMATCH)
        );
        // S3, and a state past S5.
        assert_eq!(
            decode(acpid_labels::SLEEP, auth, v, 3, abrupt),
            Err(acpid_errors::INVALID_REQUEST)
        );
        assert_eq!(
            decode(acpid_labels::SLEEP, auth, v, 6, abrupt),
            Err(acpid_errors::INVALID_REQUEST)
        );
        // QUERY_SLEEP is gated and checked as SLEEP is: the deny twin's
        // badge, a stale version, and a state other than S5.
        assert_eq!(
            decode(acpid_labels::QUERY_SLEEP, 1, v, s5, abrupt),
            Err(acpid_errors::UNAUTHORIZED)
        );
        assert_eq!(
            decode(acpid_labels::QUERY_SLEEP, auth, v + 1, s5, abrupt),
            Err(acpid_errors::LABEL_VERSION_MISMATCH)
        );
        assert_eq!(
            decode(acpid_labels::QUERY_SLEEP, auth, v, 3, abrupt),
            Err(acpid_errors::INVALID_REQUEST)
        );
    }

    // Defect caught: an orderly power-off or reset whose flush is a plain
    // barrier (logd then keeps the ring, and the next boot shows the
    // previous boot's lines as if it had crashed), an abrupt one that clears
    // the ring, or an end word that is neither taken as one of them.
    #[test]
    fn decode_reads_the_end_of_sleep_and_reset_and_refuses_another()
    {
        let auth = power_badge();
        let v = u64::from(ipc::ACPID_LABELS_VERSION);
        let s5 = acpid_labels::STATE_S5;
        let orderly = acpid_labels::END_ORDERLY;
        assert_eq!(
            decode(acpid_labels::SLEEP, auth, v, s5, orderly),
            Ok(Request::Sleep(5, Flush::OrderlyEnd))
        );
        assert_eq!(
            decode(acpid_labels::RESET, auth, v, 0, orderly),
            Ok(Request::Reset(Flush::OrderlyEnd))
        );
        for end in [2, u64::MAX]
        {
            assert_eq!(
                decode(acpid_labels::SLEEP, auth, v, s5, end),
                Err(acpid_errors::INVALID_REQUEST)
            );
            assert_eq!(
                decode(acpid_labels::RESET, auth, v, 0, end),
                Err(acpid_errors::INVALID_REQUEST)
            );
            // QUERY_SLEEP and WAIT_EVENT carry no end.
            assert_eq!(
                decode(acpid_labels::QUERY_SLEEP, auth, v, s5, end),
                Ok(Request::QuerySleep(5))
            );
            assert_eq!(
                decode(acpid_labels::WAIT_EVENT, auth, v, 0, end),
                Ok(Request::WaitEvent)
            );
        }
    }

    #[test]
    fn every_captured_q35_configuration_gives_s5_type_zero_and_riscv_virt_none()
    {
        for config in ["x86-default", "x86-rootport", "x86-rootport-native"]
        {
            let mut ns = sim::fixture(config);
            let mut host = Sim::new();
            sim::run_module_code(&mut ns, &mut host);
            let mut ev = Evaluator::new(&mut ns, &mut host);
            assert_eq!(sleep_type(&mut ev, 5), Ok(Some(0)), "{config}");
            // q35 defines no _PTS.
            assert_eq!(prepare(&mut ev, 5), None, "{config}");
        }
        let mut ns = sim::fixture("riscv64-rootport");
        let mut host = Sim::new();
        assert_eq!(
            sleep_type(&mut Evaluator::new(&mut ns, &mut host), 5),
            Ok(None)
        );
    }

    // Defect caught: the control register written before the status one
    // (a stale WAK_STS then left set as the platform enters the state), or a
    // value other than the specification's.
    #[test]
    fn a_reduced_sleep_clears_wak_sts_then_writes_the_control_value()
    {
        assert_eq!(
            reduced_writes(5),
            [
                (ReducedRegister::Status, 0x80),
                (ReducedRegister::Control, 0x34)
            ]
        );
        assert_eq!(reduced_writes(0)[1], (ReducedRegister::Control, 0x20));
    }

    #[test]
    fn s5_type_is_element_zero_of_at_most_seven()
    {
        let pkg = |a: Vec<u8>| name(b"\\_S5_", &package(&[a, vec![ZERO]]));
        assert_eq!(s5_of(&pkg(byte(7))), Ok(Some(7)));
        assert_eq!(s5_of(&pkg(vec![ONE])), Ok(Some(1)));
        assert_eq!(s5_of(&pkg(byte(8))), Err(Why::Shape));
        // No package, an empty one, a first element that is no integer.
        assert_eq!(s5_of(&name(b"\\_S5_", &byte(5))), Err(Why::Shape));
        assert_eq!(s5_of(&name(b"\\_S5_", &package(&[]))), Err(Why::Shape));
        assert_eq!(
            s5_of(&name(b"\\_S5_", &package(&[sim::buffer(&[5])]))),
            Err(Why::Shape)
        );
        // Another state's package is not S5's.
        assert_eq!(s5_of(&name(b"\\_S4_", &package(&[vec![ZERO]]))), Ok(None));
    }

    #[test]
    fn prepare_runs_pts_with_the_state_and_reports_its_fault()
    {
        // _PTS stores its argument in \PTSA: Store (Arg0, \PTSA).
        let body = [
            name(b"\\PTSA", &byte(0)),
            pts(&[&[0x70, 0x68][..], b"\\PTSA"].concat()),
        ]
        .concat();
        let mut ns = sim::namespace(&[sim::table(&body)]);
        let mut host = Sim::new();
        let mut ev = Evaluator::new(&mut ns, &mut host);
        assert_eq!(prepare(&mut ev, 5), None);
        assert_eq!(ev.evaluate_path("\\PTSA", Vec::new()), Ok(Data::Integer(5)));

        // Divide (1, 0): the fault is reported.
        let mut ns = sim::namespace(&[sim::table(&pts(&[0x78, 0x01, 0x00, 0x00, 0x60]))]);
        let mut ev = Evaluator::new(&mut ns, &mut host);
        assert!(matches!(prepare(&mut ev, 5), Some(f) if f.kind == FaultKind::DivideByZero));
    }

    // Defect caught: a register devmgr serves in the memory space taken for
    // a port, or the reset value dropped, so a RESET to a memory-space
    // RESET_REG writes nothing or writes the wrong byte.
    #[test]
    fn a_served_register_decodes_to_its_port_or_its_memory_byte_and_value()
    {
        let served = |place, value| Some(Served { place, value });
        assert_eq!(
            served_register(devmgr_labels::ACPI_SPACE_IO, 0xCF9, 6),
            served(Place::Port(0xCF9), 6)
        );
        assert_eq!(
            served_register(devmgr_labels::ACPI_SPACE_MEMORY, 0xFEA0_0202, 0x42),
            served(Place::Memory(0xFEA0_0202), 0x42)
        );
        // A memory address above the port range stays an address.
        assert_eq!(
            served_register(devmgr_labels::ACPI_SPACE_MEMORY, 0x1_0000_0000, 0),
            served(Place::Memory(0x1_0000_0000), 0)
        );
        // A port past 0xFFFF, a value wider than a byte, another space.
        assert_eq!(
            served_register(devmgr_labels::ACPI_SPACE_IO, 0x1_0000, 6),
            None
        );
        assert_eq!(
            served_register(devmgr_labels::ACPI_SPACE_IO, 0xCF9, 0x100),
            None
        );
        assert_eq!(served_register(7, 0xCF9, 6), None);
    }
}
