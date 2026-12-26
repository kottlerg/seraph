// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/resolve.rs

//! The resolution of a published name to a fresh capability on its endpoint, and what a derive
//! that fails does to the name's registry entry.
//!
//! The capability operations are svcmgr's, passed in as `derive` and `delete`; the state of the
//! registry they leave is what is here, host-tested.

use ipc::svcmgr_errors;
use registry::{Registry, Resolved, Resolver};
use syscall_abi::SyscallError;

/// Resolve `name` in `registry` for `resolver` to the capability `derive` makes from the entry.
///
/// A derive that fails with `InvalidCapability` found the stored capability gone: its publisher's
/// endpoint was revoked. The entry is then removed and its capability passed to `delete`, so a
/// later resolution answers `UNKNOWN_NAME` and the name can be published again. Any other failure
/// (svcmgr's `CSpace` short of a slot, or of the memory to grow) says nothing about the
/// publisher, and the entry stays for a later resolution.
///
/// # Errors
/// `svcmgr_errors::UNKNOWN_NAME` when the registry holds no such name for `resolver`, and
/// `svcmgr_errors::INSUFFICIENT_CAPS` when the derive failed, whether or not the entry was removed.
pub fn resolve(
    registry: &mut Registry,
    name: &[u8],
    resolver: Resolver,
    derive: impl FnOnce(&Resolved) -> Result<u64, i64>,
    delete: impl FnOnce(u64),
) -> Result<u64, u64>
{
    let Some(found) = registry.lookup(name, resolver)
    else
    {
        return Err(svcmgr_errors::UNKNOWN_NAME);
    };
    derive(&found).map_err(|e| {
        if e == SyscallError::InvalidCapability as i64
        {
            let _ = registry.remove(name);
            delete(found.cap);
        }
        svcmgr_errors::INSUFFICIENT_CAPS
    })
}

#[cfg(test)]
mod tests
{
    use super::*;
    use registry::Visibility;

    /// A registry holding `timed` at capability 7.
    fn published() -> Registry
    {
        let mut registry = Registry::new();
        registry
            .publish(b"timed", 7, Visibility::Public)
            .expect("published");
        registry
    }

    /// Resolve `timed` with a derive that returns `derived`: the answer, and the capabilities
    /// deleted.
    fn resolve_timed(
        registry: &mut Registry,
        derived: Result<u64, i64>,
    ) -> (Result<u64, u64>, Vec<u64>)
    {
        let mut deleted = Vec::new();
        let answer = resolve(
            registry,
            b"timed",
            Resolver::Query,
            |found| {
                assert_eq!(found.cap, 7);
                derived
            },
            |cap| deleted.push(cap),
        );
        (answer, deleted)
    }

    // Defect caught: a derive svcmgr's own CSpace had no slot for unpublishes a live service's
    // name for the rest of the boot.
    #[test]
    fn a_derive_refused_for_a_shortage_keeps_the_name()
    {
        for e in [
            SyscallError::OutOfMemory,
            SyscallError::QuotaExceeded,
            SyscallError::InvalidState,
        ]
        {
            let mut registry = published();
            assert_eq!(
                resolve_timed(&mut registry, Err(e as i64)),
                (Err(svcmgr_errors::INSUFFICIENT_CAPS), Vec::new())
            );
            assert_eq!(resolve_timed(&mut registry, Ok(40)), (Ok(40), Vec::new()));
        }
    }

    // Defect caught: a name whose publisher is gone answers INSUFFICIENT_CAPS for good, and
    // refuses its next publisher.
    #[test]
    fn a_derive_from_a_revoked_cap_removes_the_name()
    {
        let mut registry = published();
        assert_eq!(
            resolve_timed(&mut registry, Err(SyscallError::InvalidCapability as i64)),
            (Err(svcmgr_errors::INSUFFICIENT_CAPS), vec![7])
        );
        let again = resolve(
            &mut registry,
            b"timed",
            Resolver::Query,
            |_| panic!("the name resolved after its removal"),
            |_| panic!("nothing to delete"),
        );
        assert_eq!(again, Err(svcmgr_errors::UNKNOWN_NAME));
        assert!(registry.publish(b"timed", 9, Visibility::Public).is_ok());
    }
}
