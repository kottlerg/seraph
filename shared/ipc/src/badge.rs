// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/badge.rs

//! The kind and rights badge layout: an identity in bits 0..=47, a rights
//! field in bits 48..=59 and a kind in bits 60..=63, which
//! docs/capability-model.md § Kind and rights pattern specifies for every
//! endpoint that gates labels on its callers' badges. Every such endpoint
//! mints and decodes its badges through this module.
//!
//! [`Badge`] reads any `u64` as the three fields and encodes them back;
//! [`Kind`] and [`Rights`] hold a field's value within its width. A kind or a
//! rights constant built with [`Kind::new`] or [`Rights::bit`] past its field
//! fails the build, and [`KindRights`] lists the kinds an endpoint defines with
//! the rights each defines, which [`kinds_hold`] checks at build time.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::{
    acpid_labels, blk_labels, crashd_labels, devmgr_labels, driver_power_labels, fb_labels,
    input_labels, log_labels, memmgr_labels, procmgr_labels, pwrmgr_labels, rtc_labels,
    serial_labels, sessiond_labels, stop_labels, svcmgr_labels, swapd_labels, vfsd_labels,
    viewd_labels,
};

/// Width of a badge's identity field, in bits: bits 0..=47.
pub const IDENTITY_BITS: u32 = 48;

/// Width of a badge's rights field, in bits: bits 48..=59.
pub const RIGHTS_BITS: u32 = 12;

/// Width of a badge's kind field, in bits: bits 60..=63.
pub const KIND_BITS: u32 = 4;

/// Mask of the identity field, which holds the low [`IDENTITY_BITS`] bits.
pub const IDENTITY_MASK: u64 = (1u64 << IDENTITY_BITS) - 1;

/// Mask of a rights value: [`RIGHTS_BITS`] bits.
const RIGHTS_MASK: u16 = (1u16 << RIGHTS_BITS) - 1;

/// The number of kind codes: [`KIND_BITS`] bits.
const KIND_CODES: u8 = 1u8 << KIND_BITS;

/// The badge bit of the rights field's bit 0.
const RIGHTS_SHIFT: u32 = IDENTITY_BITS;

/// The badge bit of the kind field's bit 0.
const KIND_SHIFT: u32 = IDENTITY_BITS + RIGHTS_BITS;

const _: () = core::assert!(KIND_SHIFT + KIND_BITS == u64::BITS);

/// What a badge is on its endpoint: a value below `2^KIND_BITS`.
///
/// [`Kind::CLIENT`] (0) is a plain client badge; each endpoint defines its
/// other kinds (docs/capability-model.md § Kind and rights pattern).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind(u8);

impl Kind
{
    /// Kind 0: a plain client badge, a client's own SEND on the endpoint.
    pub const CLIENT: Self = Self(0);

    /// The kind of code `CODE`. A code past the kind field fails the build,
    /// so a kind constant always fits it.
    #[must_use]
    pub const fn new<const CODE: u8>() -> Self
    {
        const {
            core::assert!(CODE < KIND_CODES, "a kind code past the 4-bit kind field");
        };
        Self(CODE)
    }

    /// The kind of code `code`; `None` when `code` is past the kind field.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self>
    {
        if code < KIND_CODES
        {
            Some(Self(code))
        }
        else
        {
            None
        }
    }

    /// The kind's code, below `2^KIND_BITS`.
    #[must_use]
    pub const fn code(self) -> u8
    {
        self.0
    }
}

/// A set of rights: a value below `2^RIGHTS_BITS`, each bit one right whose
/// meaning is the kind's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rights(u16);

impl Rights
{
    /// No right.
    pub const NONE: Self = Self(0);

    /// The one right of bit `BIT`. A bit past the rights field fails the
    /// build, so a rights constant always fits it.
    #[must_use]
    pub const fn bit<const BIT: u32>() -> Self
    {
        const {
            core::assert!(BIT < RIGHTS_BITS, "a right past the 12-bit rights field");
        };
        Self(1u16 << BIT)
    }

    /// The first `COUNT` rights, bits 0 to `COUNT - 1`: the rights of a kind
    /// counted but not yet named. A count past the rights field fails the build.
    #[must_use]
    pub const fn first<const COUNT: u32>() -> Self
    {
        const {
            core::assert!(
                COUNT <= RIGHTS_BITS,
                "more rights than the 12-bit rights field"
            );
        };
        Self(RIGHTS_MASK >> RIGHTS_BITS.saturating_sub(COUNT))
    }

    /// The rights of `raw`; `None` when `raw` sets a bit past the rights
    /// field.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Option<Self>
    {
        if raw & !RIGHTS_MASK == 0
        {
            Some(Self(raw))
        }
        else
        {
            None
        }
    }

    /// The rights as bits, below `2^RIGHTS_BITS`.
    #[must_use]
    pub const fn raw(self) -> u16
    {
        self.0
    }

    /// The rights of `self` and of `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self
    {
        Self(self.0 | other.0)
    }

    /// Whether `self` holds every right of `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool
    {
        self.0 & other.0 == other.0
    }

    /// Whether `self` holds some right of `other`; never for an empty set.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool
    {
        self.0 & other.0 != 0
    }
}

/// A badge in the kind and rights layout: a kind, rights and an identity.
///
/// Every `u64` is a badge ([`Badge::from_raw`]), so a server reads any
/// delivered badge. The zero badge, kind 0 with no rights over identity 0, is
/// also what an un-badged capability delivers, so a minter whose badge must
/// differ from an un-badged source's sets one of the three.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Badge(u64);

impl Badge
{
    /// The badge of `kind` carrying `rights` over `identity`; `None` when
    /// `identity` is past the identity field.
    #[must_use]
    pub const fn new(kind: Kind, rights: Rights, identity: u64) -> Option<Self>
    {
        if identity & !IDENTITY_MASK != 0
        {
            return None;
        }
        Some(Self(
            ((kind.0 as u64) << KIND_SHIFT) | ((rights.0 as u64) << RIGHTS_SHIFT) | identity,
        ))
    }

    /// The badge of `kind` carrying `rights` over the low [`IDENTITY_BITS`]
    /// bits of `word`, its higher bits discarded: a minter's badge over an
    /// identity drawn as a whole random word, which needs no refusal.
    #[must_use]
    pub const fn with_identity_bits(kind: Kind, rights: Rights, word: u64) -> Self
    {
        Self(
            ((kind.0 as u64) << KIND_SHIFT)
                | ((rights.0 as u64) << RIGHTS_SHIFT)
                | (word & IDENTITY_MASK),
        )
    }

    /// A client badge with no right over 48 random bits of nonzero identity,
    /// for a minter that tells its clients apart by the exact badge: a random
    /// identity, unlike a count, tells a client nothing of how many the minter
    /// has served, and a nonzero one is no un-badged SEND's (0). `None` when
    /// the kernel's entropy draw fails.
    #[must_use]
    pub fn draw_client() -> Option<Self>
    {
        Self::client_from(|| syscall::random_u64().ok())
    }

    /// [`Badge::draw_client`] over the words `random` gives, drawn again while
    /// the identity is 0, at 2^-48 a draw.
    fn client_from(mut random: impl FnMut() -> Option<u64>) -> Option<Self>
    {
        loop
        {
            let badge = Self::with_identity_bits(Kind::CLIENT, Rights::NONE, random()?);
            if badge.identity() != 0
            {
                return Some(badge);
            }
        }
    }

    /// The badge `raw` is: its kind, rights and identity, each within its
    /// field.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self
    {
        Self(raw)
    }

    /// The badge as the `u64` a capability carries.
    #[must_use]
    pub const fn raw(self) -> u64
    {
        self.0
    }

    /// The badge's kind, from bits 60..=63.
    #[must_use]
    pub const fn kind(self) -> Kind
    {
        Kind((self.0 >> KIND_SHIFT) as u8)
    }

    /// The badge's rights, from bits 48..=59.
    #[must_use]
    pub const fn rights(self) -> Rights
    {
        Rights(((self.0 >> RIGHTS_SHIFT) as u16) & RIGHTS_MASK)
    }

    /// The badge's identity, from bits 0..=47.
    #[must_use]
    pub const fn identity(self) -> u64
    {
        self.0 & IDENTITY_MASK
    }

    /// Whether the badge is of `kind` and carries every right of `rights`:
    /// the test a server makes before it serves a label that `kind` and
    /// `rights` gate.
    #[must_use]
    pub const fn grants(self, kind: Kind, rights: Rights) -> bool
    {
        self.kind().0 == kind.0 && self.rights().contains(rights)
    }
}

/// A kind an endpoint defines, with the rights it defines for that kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindRights
{
    /// The kind.
    pub kind: Kind,
    /// Every right the endpoint defines for the kind.
    pub rights: Rights,
}

/// Whether `kinds`, the kinds one endpoint defines, define kind 0 and no
/// kind twice. Every kind and right already fits its field, by [`Kind`]'s and
/// [`Rights`]' construction.
#[must_use]
pub const fn kinds_hold(kinds: &[KindRights]) -> bool
{
    let mut seen: u16 = 0;
    let mut rest = kinds;
    while let Some((first, tail)) = rest.split_first()
    {
        let Some(bit) = 1u16.checked_shl(first.kind.0 as u32)
        else
        {
            return false;
        };
        if seen & bit != 0
        {
            return false;
        }
        seen |= bit;
        rest = tail;
    }
    seen & 1 != 0
}

/// The kind of code `CODE` defining its first `RIGHTS` rights: an entry, in a
/// row of [`ENDPOINT_KINDS`], of a kind its endpoint does not yet define.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "every kind the table counts is defined now; a row names the next kind the \
                  table counts ahead of its definition with it"
    )
)]
const fn counted<const CODE: u8, const RIGHTS: u32>() -> KindRights
{
    KindRights {
        kind: Kind::new::<CODE>(),
        rights: Rights::first::<RIGHTS>(),
    }
}

/// The kinds the table in docs/capability-model.md § Kind and rights pattern
/// specifies for every verb-gated endpoint, a row per row of the table, in its
/// order, and one per endpoint of a row that names several. Each row stands
/// for the table's counts: kind 0 first and the others in the table's order,
/// each defining as many rights as the table counts for it. A kind an endpoint
/// defines is its own kind and rights constants; a kind it does not yet define
/// is counted.
const ENDPOINT_KINDS: &[&[KindRights]] = &[
    // procmgr's main endpoint: the client, the process handle, the release
    // token, the launcher handle, the job-control handle, the view installer,
    // the session creator, the job root, the verified-index handle and the
    // tree creator.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: procmgr_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: procmgr_labels::PROCESS_HANDLE,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::RELEASE_TOKEN,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::LAUNCHER_HANDLE,
            rights: procmgr_labels::LAUNCHER_RIGHTS,
        },
        KindRights {
            kind: procmgr_labels::JOB_CONTROL_HANDLE,
            rights: procmgr_labels::JOB_CONTROL_RIGHTS,
        },
        KindRights {
            kind: procmgr_labels::VIEW_INSTALLER,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::SESSION_CREATOR,
            rights: procmgr_labels::SESSION_CREATOR_RIGHTS,
        },
        KindRights {
            kind: procmgr_labels::JOB_ROOT,
            rights: procmgr_labels::JOB_ROOT_RIGHTS,
        },
        KindRights {
            kind: procmgr_labels::VERIFIED_INDEX,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::TREE_CREATOR,
            rights: procmgr_labels::TREE_CREATOR_RIGHTS,
        },
    ],
    // procmgr's crash endpoint and a debugger's bindings: the process's own
    // binding, a thread's crash binding and a debugger's binding.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::THREAD_CRASH_BINDING,
            rights: Rights::NONE,
        },
        KindRights {
            kind: procmgr_labels::DEBUGGER_BINDING,
            rights: Rights::NONE,
        },
    ],
    // memmgr: the client, the node handle and the object handle.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: memmgr_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: memmgr_labels::NODE_HANDLE,
            rights: memmgr_labels::NODE_HANDLE_RIGHTS,
        },
        KindRights {
            kind: memmgr_labels::OBJECT_HANDLE,
            rights: Rights::NONE,
        },
    ],
    // svcmgr's service endpoint: the client, with its publish and handover
    // rights.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: svcmgr_labels::CLIENT_RIGHTS,
    }],
    // svcmgr's stop endpoint: the client and the stop kind.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: stop_labels::STOP_AUTHORITY,
            rights: Rights::NONE,
        },
    ],
    // sessiond's service endpoint: the client, with its operator, console and
    // remote rights.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: sessiond_labels::CLIENT_RIGHTS,
    }],
    // sessiond's shutdown endpoint: the client, with its one right.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: sessiond_labels::SHUTDOWN_AUTHORITY,
    }],
    // sessiond's stop endpoint, a stop source: the client and the stop kind.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: stop_labels::STOP_AUTHORITY,
            rights: Rights::NONE,
        },
    ],
    // A server session's declared endpoint: the client, whose rights are
    // those its server's profile declares, any of the field's.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: Rights::first::<RIGHTS_BITS>(),
    }],
    // sessiond's resolve endpoint: the client, whose one right names the client
    // session's `uses` entry by its index.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: sessiond_labels::RESOLVER_RIGHTS,
    }],
    // The stopsrc fixture's endpoint, a stop source: the client and the stop
    // kind.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: stop_labels::STOP_AUTHORITY,
            rights: Rights::NONE,
        },
    ],
    // logd's master endpoint: the client, the session minter and the crash
    // report.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: log_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: log_labels::SESSION_MINTER,
            rights: Rights::NONE,
        },
        KindRights {
            kind: log_labels::CRASH_REPORT,
            rights: Rights::NONE,
        },
    ],
    // A session's log endpoint (logd): the client, the session minter, the
    // session service, the session reader and the crash report, none with a
    // right.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: log_labels::SESSION_MINTER,
            rights: Rights::NONE,
        },
        KindRights {
            kind: log_labels::SESSION_SERVICE,
            rights: Rights::NONE,
        },
        KindRights {
            kind: log_labels::SESSION_READER,
            rights: Rights::NONE,
        },
        KindRights {
            kind: log_labels::CRASH_REPORT,
            rights: Rights::NONE,
        },
    ],
    // vfsd's service endpoint: the client and the session minter.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: vfsd_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: vfsd_labels::SESSION_MINTER,
            rights: Rights::NONE,
        },
    ],
    // viewd's request endpoint: the node (client) kind, the sessiond kind, the
    // leader resolver, a job badge and a volume placer.
    &[
        KindRights {
            kind: viewd_labels::NODE,
            rights: Rights::NONE,
        },
        KindRights {
            kind: viewd_labels::SESSIOND,
            rights: Rights::NONE,
        },
        KindRights {
            kind: viewd_labels::RESOLVER,
            rights: viewd_labels::RESOLVER_RIGHT_JOBS,
        },
        KindRights {
            kind: viewd_labels::JOB,
            rights: viewd_labels::JOB_RIGHT_LAUNCH.union(viewd_labels::JOB_RIGHT_LEADER),
        },
        KindRights {
            kind: viewd_labels::VOLUME,
            rights: viewd_labels::VOLUME_RIGHT_ADD,
        },
    ],
    // devmgr's registry: the client, the class badge and the device badge.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: devmgr_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: devmgr_labels::CLASS,
            rights: devmgr_labels::CLASS_RIGHTS,
        },
        KindRights {
            kind: devmgr_labels::DEVICE,
            rights: Rights::NONE,
        },
    ],
    // A kept driver's control endpoint: the client, with its suspend and
    // resume rights.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: driver_power_labels::CLIENT_RIGHTS,
    }],
    // virtio-blk's service and grant endpoints, and svctest's ramdisk: the
    // client (a partition or the whole disk), the region, the driver's own
    // threads and the grant.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: blk_labels::CLIENT_RIGHTS,
        },
        KindRights {
            kind: blk_labels::REGION,
            rights: Rights::NONE,
        },
        KindRights {
            kind: blk_labels::DRIVER,
            rights: Rights::NONE,
        },
        KindRights {
            kind: blk_labels::GRANT,
            rights: Rights::NONE,
        },
    ],
    // pwrmgr's service endpoint: the client, with its shutdown and suspend
    // rights.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: pwrmgr_labels::CLIENT_RIGHTS,
    }],
    // The single-right endpoints: acpid, crashd, the framebuffer, input and
    // rtc, a row each; the hardware RNG's row is asserted in
    // `shared/hwrng-protocol`, which this crate cannot depend on.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: acpid_labels::CLIENT_RIGHTS,
    }],
    &[KindRights {
        kind: Kind::CLIENT,
        rights: crashd_labels::CLIENT_RIGHTS,
    }],
    &[KindRights {
        kind: Kind::CLIENT,
        rights: fb_labels::CLIENT_RIGHTS,
    }],
    &[KindRights {
        kind: Kind::CLIENT,
        rights: input_labels::CLIENT_RIGHTS,
    }],
    &[KindRights {
        kind: Kind::CLIENT,
        rights: rtc_labels::CLIENT_RIGHTS,
    }],
    // swapd's endpoint: the client and the redirect kind.
    &[
        KindRights {
            kind: Kind::CLIENT,
            rights: Rights::NONE,
        },
        KindRights {
            kind: swapd_labels::REDIRECT,
            rights: Rights::NONE,
        },
    ],
    // serial.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: serial_labels::CLIENT_RIGHTS,
    }],
    // timed.
    &[KindRights {
        kind: Kind::CLIENT,
        rights: Rights::NONE,
    }],
];

/// Whether every row of `endpoints` holds ([`kinds_hold`]).
const fn endpoints_hold(endpoints: &[&[KindRights]]) -> bool
{
    let mut rest = endpoints;
    while let Some((first, tail)) = rest.split_first()
    {
        if !kinds_hold(first)
        {
            return false;
        }
        rest = tail;
    }
    true
}

const _: () = core::assert!(
    endpoints_hold(ENDPOINT_KINDS),
    "an endpoint's kinds define no kind 0 or one kind twice"
);

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a drawn client badge with a kind or a right among its
    // random bits, whose every request its minter's gate refuses or, worse,
    // serves as an authority's; or one of identity 0, an un-badged SEND's.
    #[test]
    fn a_drawn_badge_is_a_clients_with_no_right_and_an_identity()
    {
        let mut words = [0, 0xFFFF << 48, u64::MAX].into_iter();
        let badge = Badge::client_from(|| words.next());
        assert_eq!(badge, Badge::new(Kind::CLIENT, Rights::NONE, IDENTITY_MASK));
        assert!(badge.is_some());
        assert_eq!(Badge::client_from(|| None), None);
    }

    // Defect caught: an encoder that spills an identity bit past bit 47 into
    // the rights field instead of refusing it, so an identity minter mints
    // authority.
    #[test]
    fn an_identity_past_48_bits_is_refused()
    {
        assert_eq!(
            Badge::new(Kind::CLIENT, Rights::NONE, 1 << IDENTITY_BITS),
            None
        );
        assert_eq!(Badge::new(Kind::CLIENT, Rights::NONE, u64::MAX), None);
        assert!(Badge::new(Kind::CLIENT, Rights::NONE, IDENTITY_MASK).is_some());
    }

    // Defect caught: a checked constructor that admits a value past its field,
    // which the encoder would then spill into the next field.
    #[test]
    fn a_kind_or_rights_value_past_its_field_is_refused()
    {
        assert_eq!(Kind::from_code(16), None);
        assert_eq!(Kind::from_code(15).map(Kind::code), Some(15));
        assert_eq!(Rights::from_raw(1 << RIGHTS_BITS), None);
        assert_eq!(Rights::from_raw(0x0FFF).map(Rights::raw), Some(0x0FFF));
    }

    // Defect caught: a badge whose fields do not survive an encode and a
    // decode at the fields' widest values.
    #[test]
    fn a_badge_round_trips_its_kind_rights_and_identity()
    {
        let rights = Rights::bit::<0>().union(Rights::bit::<11>());
        let badge = Badge::new(Kind::new::<15>(), rights, IDENTITY_MASK).unwrap();
        let back = Badge::from_raw(badge.raw());
        assert_eq!(back.kind(), Kind::new::<15>());
        assert_eq!(back.rights(), rights);
        assert_eq!(back.identity(), IDENTITY_MASK);
    }

    // Defect caught: a draw's high bits spilling into the rights or the kind,
    // so a random identity mints authority.
    #[test]
    fn identity_bits_keep_the_low_48_bits_and_the_given_kind_and_rights()
    {
        let rights = Rights::bit::<3>();
        let badge = Badge::with_identity_bits(Kind::new::<2>(), rights, u64::MAX);
        assert_eq!(badge.kind(), Kind::new::<2>());
        assert_eq!(badge.rights(), rights);
        assert_eq!(badge.identity(), IDENTITY_MASK);
        assert_eq!(
            Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, (1 << IDENTITY_BITS) | 5),
            Badge::new(Kind::CLIENT, Rights::NONE, 5).unwrap()
        );
    }

    // Defect caught: a gate that serves a label on a badge of the wrong kind,
    // or on one missing a right the label needs.
    #[test]
    fn a_badge_grants_only_its_own_kind_with_the_rights_it_carries()
    {
        let handle = Kind::new::<1>();
        let held = Rights::bit::<0>().union(Rights::bit::<2>());
        let badge = Badge::new(handle, held, 7).unwrap();
        assert!(badge.grants(handle, Rights::NONE));
        assert!(badge.grants(handle, Rights::bit::<2>()));
        assert!(badge.grants(handle, held));
        assert!(!badge.grants(handle, Rights::bit::<1>()));
        assert!(!badge.grants(Kind::CLIENT, Rights::NONE));
    }

    // Defect caught: an any-of check that asks for every right, or that a set
    // shares a right with the empty set, so a row needing one of several
    // rights refuses a badge holding one or admits a badge holding none.
    #[test]
    fn rights_intersect_when_they_share_a_right_and_never_with_none()
    {
        let one = Rights::bit::<1>();
        let held = Rights::bit::<0>().union(one);
        assert!(held.intersects(one.union(Rights::bit::<5>())));
        assert!(!held.intersects(Rights::bit::<5>()));
        assert!(!held.intersects(Rights::NONE));
        assert!(!Rights::NONE.intersects(Rights::NONE));
    }

    // Defect caught: a count of rights placed off the low bits, or one off.
    #[test]
    fn the_first_rights_are_the_low_bits_of_the_field()
    {
        assert_eq!(Rights::first::<0>(), Rights::NONE);
        assert_eq!(Rights::first::<3>().raw(), 0b111);
        assert_eq!(Rights::first::<12>().raw(), 0x0FFF);
    }

    // Defect caught: an endpoint's kinds accepted with a kind defined twice or
    // with no plain client kind.
    #[test]
    fn an_endpoint_without_kind_0_or_with_a_kind_twice_does_not_hold()
    {
        let client = counted::<0, 1>();
        let handle = counted::<1, 0>();
        assert!(kinds_hold(&[client, handle]));
        assert!(kinds_hold(&[handle, client]));
        assert!(!kinds_hold(&[handle]));
        assert!(!kinds_hold(&[]));
        assert!(!kinds_hold(&[client, handle, counted::<1, 2>()]));
    }
}

/// Proofs of the badge layout's contract (`crate::property`, docs/testing.md
/// § Bounded verification) on every value: a badge is one word and its
/// fields three, so the proofs take every value of each. No loop.
#[cfg(kani)]
mod proofs
{
    use crate::property;

    /// A decode of any `u64` yields each field within its width, read at its
    /// bits, and encodes back to the same word.
    #[kani::proof]
    fn every_word_decodes_to_fields_within_their_widths()
    {
        property::badge_holds(kani::any());
    }

    /// Encode and decode are inverse on valid fields, and the constructors
    /// refuse every value past its field.
    #[kani::proof]
    fn every_valid_field_set_round_trips()
    {
        property::badge_round_trip_holds(kani::any(), kani::any(), kani::any());
    }

    /// A badge over any word's identity bits is the badge over the word's low
    /// 48 bits, its kind and rights untouched.
    #[kani::proof]
    fn every_word_keeps_its_identity_bits_alone()
    {
        property::badge_identity_bits_hold(kani::any(), kani::any(), kani::any());
    }

    /// Two rights sets share a right exactly when a bit is set in both.
    #[kani::proof]
    fn every_rights_pair_intersects_exactly_on_a_shared_bit()
    {
        property::rights_intersect_holds(kani::any(), kani::any());
    }
}
