// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/iommu_gate.rs

//! The request gate of the IOMMU drivers' service.
//!
//! devmgr alone holds a SEND on an IOMMU driver's endpoint, so the phase runs
//! the loop both drivers serve theirs with (`iommu_core::service::serve`) on
//! an endpoint of svctest's own, over a backend that translates nothing, and
//! asserts that it answers a request its table (`ipc::iommu_labels::TABLE`)
//! admits and refuses the ones it does not, each cap they carry deleted: an
//! unknown label, a word or a cap too few or too many, and a badge of another
//! kind. No label of the table needs a right, so there is no refusal for a
//! missing one. The serving thread, which never returns, stays parked in its
//! receive until svctest exits.

use std::sync::{Mutex, PoisonError};

use iommu_core::service;
use iommu_core::{
    Access, Backend, BackendError, CapOps, Fault, Lock, MemoryCap, RemapEntry, Service, UnitInfo,
    Units,
};
use ipc::IpcMessage;
use ipc::iommu_labels::{self, LABELS, TABLE};
use ipc::recv_guard::RecvFailureStage;

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// The phase's name.
const PHASE: &str = "iommu_gate";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: iommu_gate_phase,
    }]
}

/// A backend of no unit, which the service never calls to translate.
struct NoUnits;

impl Backend for NoUnits
{
    type Domain = ();

    fn init_unit(&mut self, _unit: usize) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn disable_all(&mut self) {}

    fn commit(&mut self) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn attach(&mut self, _unit: usize, _bdf: u16, _did: u32) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn map(
        &mut self,
        _domain: &mut (),
        _iova: u64,
        _phys: u64,
        _len: u64,
        _access: Access,
    ) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn map_msi(&mut self, _domain: &mut (), _file: u64) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn unmap(&mut self, _domain: &mut (), _iova: u64, _len: u64) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn block(&mut self, _domain: &mut ()) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn query(&self, _unit: usize) -> UnitInfo
    {
        UnitInfo {
            width_bits: 0,
            domain_ids: 0,
        }
    }

    fn poll_faults(&mut self, _record: &mut dyn FnMut(Fault)) {}

    fn remap_enable(
        &mut self,
        _entries: u32,
        _extended: bool,
        _table: u64,
    ) -> Result<bool, BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn remap_disable(&mut self) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn remap_set(&mut self, _handle: u16, _entry: RemapEntry) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }

    fn remap_clear(&mut self, _handle: u16) -> Result<(), BackendError>
    {
        Err(BackendError::Invalid)
    }
}

/// The service's cap operations, which take no cap for a memory cap, so it
/// keeps none.
struct KeepNone;

impl CapOps for KeepNone
{
    fn memory(&self, _cap: u64) -> Option<MemoryCap>
    {
        None
    }

    fn delete(&self, cap: u64)
    {
        let _ = syscall::cap_delete(cap);
    }

    fn room(&self) -> bool
    {
        true
    }
}

/// The service, as the serving thread locks it.
struct Shared(Mutex<Service<NoUnits, KeepNone>>);

impl Lock<Service<NoUnits, KeepNone>> for Shared
{
    fn with<R>(&self, f: impl FnOnce(&mut Service<NoUnits, KeepNone>) -> R) -> R
    {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The serving loop's `RecvGuard` hook.
fn diag(stage: RecvFailureStage, err: i64)
{
    let stage = match stage
    {
        RecvFailureStage::First => "first failure",
        RecvFailureStage::Fatal => "fatal",
    };
    std::os::seraph::log!("{PHASE}: receive {stage} failed, err={err}");
}

/// Serve a fresh endpoint with the IOMMU drivers' loop on a thread of its own,
/// and return the endpoint, whose Receive right the thread keeps using.
fn serve() -> u64
{
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: creating the service endpoint failed"));
    let service = Service::new(NoUnits, KeepNone, Units(Vec::new()))
        .unwrap_or_else(|| panic!("{PHASE}: no memory for the service"));
    let shared = Shared(Mutex::new(service));
    std::thread::Builder::new()
        .name("iommu-gate".to_owned())
        .spawn(move || {
            let ipc_buf = std::os::seraph::current_ipc_buf();
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            unsafe { service::serve(endpoint, ipc_buf, &shared, diag) }
        })
        .unwrap_or_else(|e| panic!("{PHASE}: spawning the server failed: {e}"));
    endpoint
}

fn iommu_gate_phase(_caps: &Caps)
{
    let endpoint = serve();
    // devmgr's SEND on a driver's endpoint is un-badged.
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
        .unwrap_or_else(|e| panic!("{PHASE}: deriving the SEND failed: {e}"));
    let stop = syscall::cap_derive_badge(
        endpoint,
        syscall::RIGHTS_EP_SEND_GRANT,
        ipc::stop_labels::STOP_BADGE,
    )
    .unwrap_or_else(|e| panic!("{PHASE}: deriving the badged SEND failed: {e}"));

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let taken =
        unsafe { ipc::ipc_call(send, &IpcMessage::new(iommu_labels::TAKE_FAULTS), ipc_buf) }
            .unwrap_or_else(|e| panic!("{PHASE}: TAKE_FAULTS failed: {e}"));
    assert_eq!(
        (taken.label, taken.word(0)),
        (ipc::iommu_errors::SUCCESS, 0),
        "{PHASE}: an admitted request was not served"
    );

    let check = |send| GateCheck {
        table: &TABLE,
        send,
        server: "the IOMMU service",
        phase: PHASE,
    };
    let (client, other_kind) = (check(send), check(stop));
    client.refuses_unknown_label();
    for label in LABELS
    {
        client.refuses_extra_words(label);
        client.refuses_extra_caps(label);
        other_kind.refuses_wrong_kind(label);
        if label != iommu_labels::TAKE_FAULTS && label != iommu_labels::COMMIT
        {
            client.refuses_too_few_words(label);
        }
    }
    client.refuses_too_few_caps(iommu_labels::MAP);
    for cap in [send, stop]
    {
        let _ = syscall::cap_delete(cap);
    }
}
