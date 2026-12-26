// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/app_create.rs

//! The pure parts of procmgr's creation from an app
//! (services/procmgr/docs/ipc-interface.md § Label 39: `CREATE_FROM_APP`,
//! § Label 40: `QUERY_IDENTITY`): the label's refused and reserved flags, the
//! split of its caps, the rule a hidden entry and a program of the creator's
//! own app are held to, the identity procmgr records on the child and
//! answers `QUERY_IDENTITY` from, the scope a tree gives a root, which
//! `QUERY_IDENTITY` and `QUERY_ROOT` (§ Label 59) answer, the identities
//! of ended processes `QUERY_SENDER_IDENTITY` (§ Label 61) answers from, and
//! the rule an agent's creator is held to (§ Label 62: `CREATE_UNSEALED`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use ipc::procmgr_labels::{
    self, IDENTITY_AGENT, IDENTITY_INTERPRETED, IDENTITY_OF_APP, IDENTITY_OF_INTERPRETER,
    IDENTITY_OWN_PROGRAM, IDENTITY_RECORDED, IdentityAnswer, IdentityRecord, RECENT_IDENTITIES,
    ROOT_LABEL_MAX, RootScope, TRUST_SCOPE_MACHINE, TRUST_SCOPE_SYSTEM,
};
use objsig::Holder;
use objsig::app::{Digest, ident};
use objsig::enrol::Pin;

use crate::request_caps::{CreateCaps, CreateTailCaps, split_create_caps};

// The wire bounds on an identifier, an entry name and a program path are the
// seal format's: a longer bound would admit names no seal holds, a shorter
// one refuse names a seal holds.
const _: () = assert!(
    procmgr_labels::CREATE_APP_IDENTIFIER_MAX == ident::IDENTIFIER_MAX
        && procmgr_labels::CREATE_APP_ENTRY_MAX == ident::ENTRY_NAME_MAX
        && procmgr_labels::CREATE_APP_PATH_MAX == ident::PATH_MAX
);

/// Whether a `CREATE_FROM_APP` label is refused before anything is read: it
/// sets a reserved bit (`procmgr_labels::CREATE_APP_RESERVED_MASK`), or a
/// create flag an app may not take (`procmgr_labels::CREATE_APP_REFUSED`).
#[must_use]
pub const fn label_refused(label: u64) -> bool
{
    label & (procmgr_labels::CREATE_APP_RESERVED_MASK | procmgr_labels::CREATE_APP_REFUSED) != 0
}

/// Whether a `CREATE_UNSEALED` label is refused before anything is read: it
/// sets a reserved bit (`procmgr_labels::CREATE_UNSEALED_RESERVED_MASK`), or
/// a create flag an app may not take, which an agent of an app may not take
/// either (`procmgr_labels::CREATE_APP_REFUSED`).
#[must_use]
pub const fn unsealed_label_refused(label: u64) -> bool
{
    label & (procmgr_labels::CREATE_UNSEALED_RESERVED_MASK | procmgr_labels::CREATE_APP_REFUSED)
        != 0
}

/// The caps of a `CREATE_FROM_APP` request labelled `label`: the app's
/// directory as the create's source cap, the interpreter's directory, nonzero
/// when `procmgr_labels::CREATE_APP_INTERPRETER` is set and zero otherwise,
/// and the rest split as a `CREATE_FROM_FILE` request's after its source cap
/// ([`split_create_caps`]).
///
/// `None` when the split refuses the caps, the directory is zero, or the
/// label flags an interpreter whose cap is zero or missing; the caller then
/// releases every transferred cap and refuses the request.
#[must_use]
pub fn split_app_caps(caps: &[u64], label: u64) -> Option<(u64, CreateCaps<'_>)>
{
    let tail = CreateTailCaps::of_create(label);
    if label & procmgr_labels::CREATE_APP_INTERPRETER == 0
    {
        return split_create_caps(caps, tail).map(|split| (0, split));
    }
    let (&directory, rest) = caps.split_first()?;
    if directory == 0
    {
        return None;
    }
    // The interpreter's directory stands where the split takes its source
    // cap, so the caps after it are placed as a create's after its source.
    let mut split = split_create_caps(rest, tail)?;
    let interpreter = split.source;
    split.source = directory;
    Some((interpreter, split))
}

/// What procmgr records of one app: the pin of the root its seal chains to,
/// the seal hash it verified, the app's identifier and the entry's name. They
/// are kept in one allocation on procmgr's heap, so a process's table entry
/// grows by a few words for each record.
#[derive(Debug, PartialEq, Eq)]
pub struct AppRecord
{
    /// The pin, the seal hash, the identifier and the entry's name, in that
    /// order.
    bytes: Vec<u8>,
    /// The identifier's length; the entry's name is the bytes after it.
    identifier_len: usize,
}

/// The length of a pin and of a seal hash.
const DIGEST: usize = 64;

impl AppRecord
{
    /// The record of `identifier`'s entry `entry`, its seal verified under
    /// `pin` with the hash `seal_hash`; `None` when procmgr's heap cannot
    /// hold it.
    #[must_use]
    pub fn new(pin: &Pin, seal_hash: &Digest, identifier: &[u8], entry: &[u8]) -> Option<Self>
    {
        let len = (2 * DIGEST)
            .checked_add(identifier.len())?
            .checked_add(entry.len())?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        for part in [&pin[..], &seal_hash[..], identifier, entry]
        {
            bytes.extend_from_slice(part);
        }
        Some(Self {
            bytes,
            identifier_len: identifier.len(),
        })
    }

    /// The pin of the root the seal chains to.
    #[must_use]
    pub fn pin(&self) -> Pin
    {
        self.bytes
            .first_chunk::<DIGEST>()
            .copied()
            .unwrap_or([0; DIGEST])
    }

    /// The seal hash: the SHA-512 of the verified seal's body.
    #[must_use]
    pub fn seal_hash(&self) -> Digest
    {
        self.bytes
            .get(DIGEST..)
            .and_then(<[u8]>::first_chunk::<DIGEST>)
            .copied()
            .unwrap_or([0; DIGEST])
    }

    /// The app's identifier, the seal's own.
    #[must_use]
    pub fn identifier(&self) -> &[u8]
    {
        let end = (2 * DIGEST).saturating_add(self.identifier_len);
        self.bytes.get(2 * DIGEST..end).unwrap_or_default()
    }

    /// The entry's name.
    #[must_use]
    pub fn entry(&self) -> &[u8]
    {
        let start = (2 * DIGEST).saturating_add(self.identifier_len);
        self.bytes.get(start..).unwrap_or_default()
    }

    /// A copy of the record; `None` when procmgr's heap cannot hold it.
    #[must_use]
    pub fn copied(&self) -> Option<Self>
    {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(self.bytes.len()).ok()?;
        bytes.extend_from_slice(&self.bytes);
        Some(Self {
            bytes,
            identifier_len: self.identifier_len,
        })
    }

    /// Whether the record is the app (`pin`, `identifier`) names: its
    /// identity, whatever release its seal hash names.
    #[must_use]
    pub fn is_app(&self, pin: &Pin, identifier: &[u8]) -> bool
    {
        self.bytes.get(..DIGEST) == Some(&pin[..]) && self.identifier() == identifier
    }

    /// The record as a `QUERY_IDENTITY` answer with `flags`, which hold
    /// `IDENTITY_RECORDED`, and the scope `scope` gives its root.
    fn answer<'a>(
        &'a self,
        flags: u64,
        scope: impl FnOnce(&Pin) -> RootScope<'a>,
    ) -> IdentityAnswer<'a>
    {
        let pin = self.pin();
        IdentityAnswer::Recorded(IdentityRecord {
            flags,
            root: scope(&pin),
            pin,
            seal_hash: self.seal_hash(),
            identifier: self.identifier(),
            entry: self.entry(),
        })
    }
}

/// The identity procmgr records on a process created from an app
/// (docs/application-model.md § Identity): the app and its entry, the
/// interpreter that runs an interpreted entry, whether the process runs a
/// program of its creator's app or is its creator's agent, whose record it
/// then carries, and whether it may create agents.
#[derive(Debug, PartialEq, Eq)]
pub struct AppIdentity
{
    /// The app the process was created from, and its entry.
    pub app: AppRecord,
    /// The interpreter of an interpreted entry: its app and its entry.
    pub interpreter: Option<AppRecord>,
    /// The process runs a program of its creator's app
    /// (`procmgr_labels::CREATE_APP_OWN_PROGRAM`).
    pub own_program: bool,
    /// The process is an agent of its creator's app
    /// (`procmgr_labels::CREATE_UNSEALED`): it runs an executable procmgr did
    /// not verify.
    pub agent: bool,
    /// The process may create agents, in a tree that carries the unsealed
    /// mark (`crate::ProcessTable::agent_identity`): its entry's seal carries
    /// `runs-unsealed`, or it is an agent itself.
    pub creates_agents: bool,
    /// The scope the process's tree gives the app's root and the root's
    /// label, read when the process was created. It holds for the process's
    /// whole life: the tree's set is fixed when the entry is inserted, a set
    /// is never written after it is recorded, and the boot store never
    /// changes. `QUERY_SENDER_IDENTITY` answers from it, also after the
    /// process has ended, when its set may have ended too.
    pub root: RecordedRoot,
}

/// A [`RootScope`] held by value: the scope and the label's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedRoot
{
    scope: u64,
    label: [u8; ROOT_LABEL_MAX],
    len: u8,
}

impl RecordedRoot
{
    /// No scope and no label.
    pub const NONE: Self = Self {
        scope: 0,
        label: [0; ROOT_LABEL_MAX],
        len: 0,
    };

    /// The value of `root`; [`Self::NONE`] for a label past
    /// [`ROOT_LABEL_MAX`], which no anchor holds.
    #[must_use]
    pub fn of(root: RootScope<'_>) -> Self
    {
        let mut label = [0; ROOT_LABEL_MAX];
        match (
            label.get_mut(..root.label.len()),
            u8::try_from(root.label.len()),
        )
        {
            (Some(into), Ok(len)) =>
            {
                into.copy_from_slice(root.label);
                Self {
                    scope: root.scope,
                    label,
                    len,
                }
            }
            _ => Self::NONE,
        }
    }

    /// The root as a reply carries it.
    #[must_use]
    pub fn scope(&self) -> RootScope<'_>
    {
        RootScope {
            scope: self.scope,
            label: self.label.get(..usize::from(self.len)).unwrap_or_default(),
        }
    }
}

impl AppIdentity
{
    /// The identity of a process created from `app`, run by `interpreter`
    /// when its entry is interpreted, which creates no agent: an entry whose
    /// seal carries `runs-unsealed` sets [`Self::creates_agents`].
    #[must_use]
    pub const fn new(app: AppRecord, interpreter: Option<AppRecord>) -> Self
    {
        Self {
            app,
            interpreter,
            own_program: false,
            agent: false,
            creates_agents: false,
            root: RecordedRoot::NONE,
        }
    }

    /// The identity, its app's root given `root`, the scope the process's
    /// tree gives it.
    #[must_use]
    pub fn with_root(self, root: RecordedRoot) -> Self
    {
        Self { root, ..self }
    }

    /// The flags of the identity's [`IDENTITY_OF_APP`] answer.
    #[must_use]
    pub const fn app_flags(&self) -> u64
    {
        let mut flags = IDENTITY_RECORDED;
        if self.interpreter.is_some()
        {
            flags |= IDENTITY_INTERPRETED;
        }
        if self.own_program
        {
            flags |= IDENTITY_OWN_PROGRAM;
        }
        if self.agent
        {
            flags |= IDENTITY_AGENT;
        }
        flags
    }

    /// The identity of a process that runs a program of the app whose
    /// process carries `creator`: the creator's app and entry, marked as a
    /// program of its app, with no interpreter, since the program is the
    /// app's own code. A program creates no agent: `runs-unsealed` is its
    /// entry's, and the program is no entry. `None` when procmgr's heap
    /// cannot hold the copy.
    #[must_use]
    pub fn own_program_of(creator: &Self) -> Option<Self>
    {
        Some(Self {
            app: creator.app.copied()?,
            interpreter: None,
            own_program: true,
            agent: false,
            creates_agents: false,
            root: RecordedRoot::NONE,
        })
    }

    /// The identity of an agent of the process that carries `creator`: the
    /// creator's app and entry, marked an agent, with no interpreter, since
    /// the agent runs its own code, and the right to create agents, which
    /// only a creator that holds it creates one with
    /// (`crate::ProcessTable::agent_identity`). `None` when procmgr's heap cannot hold the
    /// copy.
    #[must_use]
    pub fn agent_of(creator: &Self) -> Option<Self>
    {
        Some(Self {
            app: creator.app.copied()?,
            interpreter: None,
            own_program: false,
            agent: true,
            creates_agents: true,
            root: creator.root,
        })
    }
}

/// The `QUERY_IDENTITY` answer for `selector` of a process whose recorded
/// identity is `identity`, its record's root given the scope `scope` reads
/// from the process's tree ([`root_scope`]): `IdentityAnswer::Unrecorded`
/// when the process has no such record. `None` for a selector that is
/// neither `IDENTITY_OF_APP` nor `IDENTITY_OF_INTERPRETER`, which procmgr
/// refuses `INVALID_ARGUMENT`.
#[must_use]
pub fn answer<'a>(
    identity: Option<&'a AppIdentity>,
    selector: u64,
    scope: impl FnOnce(&Pin) -> RootScope<'a>,
) -> Option<IdentityAnswer<'a>>
{
    let interpreting = || identity.and_then(|identity| identity.interpreter.as_ref());
    match selector
    {
        IDENTITY_OF_APP => Some(identity.map_or(IdentityAnswer::Unrecorded, |identity| {
            identity.app.answer(identity.app_flags(), scope)
        })),
        IDENTITY_OF_INTERPRETER =>
        {
            Some(interpreting().map_or(IdentityAnswer::Unrecorded, |record| {
                record.answer(IDENTITY_RECORDED, scope)
            }))
        }
        _ => None,
    }
}

/// The scope a tree gives a root and the root's label, from the holder of its
/// anchor and that anchor's label (`objsig::root_holder`): the boot store
/// makes it a system root, the tree's anchor set, built from the machine's
/// trust files (`TRUST_EXTEND`), a machine root, and a root neither holds
/// has none. An anchor's label is 1 to 32 bytes of UTF-8 with no NUL, as its
/// parser takes it, so it fits the reply.
#[must_use]
pub fn root_scope(held: Option<(Holder, &str)>) -> RootScope<'_>
{
    match held
    {
        Some((Holder::Store, label)) => RootScope {
            scope: TRUST_SCOPE_SYSTEM,
            label: label.as_bytes(),
        },
        Some((Holder::Set, label)) => RootScope {
            scope: TRUST_SCOPE_MACHINE,
            label: label.as_bytes(),
        },
        None => RootScope::NONE,
    }
}

/// The `QUERY_SENDER_IDENTITY` answer of a live process whose recorded
/// identity is `identity`: its app's record with its recorded root
/// ([`AppIdentity::root`]), or `IdentityAnswer::Unrecorded` for a process not
/// created from an app.
#[must_use]
pub fn sender_answer(identity: Option<&AppIdentity>) -> IdentityAnswer<'_>
{
    identity.map_or(IdentityAnswer::Unrecorded, |identity| {
        identity
            .app
            .answer(identity.app_flags(), |_| identity.root.scope())
    })
}

/// The identities of the last [`RECENT_IDENTITIES`] ended processes created
/// from an app, which `QUERY_SENDER_IDENTITY` answers from once a sender has
/// ended (services/procmgr/docs/ipc-interface.md § Label 61). Each keeps the
/// process's badge and the span of its life, since a badge drawn again after
/// its process ended names another process: the span tells the two apart.
/// The ring keeps the app's record, its answer's flags and its recorded root,
/// not the interpreter's record, which the answer does not carry.
#[derive(Default)]
pub struct EndedIdentities
{
    /// Oldest first.
    ring: VecDeque<EndedIdentity>,
}

/// One ended process's identity ([`EndedIdentities`]).
struct EndedIdentity
{
    badge: u64,
    created_us: u64,
    ended_us: u64,
    flags: u64,
    app: AppRecord,
    root: RecordedRoot,
}

impl EndedIdentities
{
    /// An empty ring. It allocates nothing until the first [`Self::record`].
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            ring: VecDeque::new(),
        }
    }

    /// Keep `identity`, of the process `badge` created at `created_us`, in
    /// microseconds since boot, whose teardown has begun, in place of the
    /// oldest when the ring holds [`RECENT_IDENTITIES`]. Its life goes on
    /// until [`Self::end`], since its threads run until its teardown stops
    /// them. When the heap cannot grow the
    /// ring, the oldest makes room; an empty ring that cannot grow drops the
    /// identity, so a later ask is refused rather than procmgr failing.
    pub fn record(&mut self, badge: u64, created_us: u64, identity: AppIdentity)
    {
        if self.ring.len() >= RECENT_IDENTITIES
        {
            let _ = self.ring.pop_front();
        }
        // A pop leaves its room, so the push after it does not allocate.
        if self.ring.try_reserve(1).is_err() && self.ring.pop_front().is_none()
        {
            return;
        }
        self.ring.push_back(EndedIdentity {
            badge,
            created_us,
            ended_us: u64::MAX,
            flags: identity.app_flags(),
            app: identity.app,
            root: identity.root,
        });
    }

    /// End the life of the process `badge`, whose identity
    /// [`Self::record`] keeps, at `ended_us`, in microseconds since boot.
    /// Nothing changes when the ring keeps no identity of the badge that has
    /// not ended.
    pub fn end(&mut self, badge: u64, ended_us: u64)
    {
        if let Some(e) = self
            .ring
            .iter_mut()
            .find(|e| e.badge == badge && e.ended_us == u64::MAX)
        {
            e.ended_us = ended_us;
        }
    }

    /// The `IDENTITY_OF_APP` answer of the ended process that held `badge`
    /// at `at_us`: created at or before it, ended after it. `None` when the
    /// ring keeps none.
    #[must_use]
    pub fn answer(&self, badge: u64, at_us: u64) -> Option<IdentityAnswer<'_>>
    {
        self.ring
            .iter()
            .find(|e| e.badge == badge && e.created_us <= at_us && at_us < e.ended_us)
            .map(|e| e.app.answer(e.flags, |_| e.root.scope()))
    }

    /// How many identities the ring keeps.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.ring.len()
    }

    /// Whether the ring keeps none.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.ring.is_empty()
    }
}

/// Whether a request sent on the badge `sender`, as received, from a creator
/// whose recorded identity is `creator` may create from the hidden entry of
/// the app (`pin`, `identifier`): a request on a session creator
/// (`procmgr_labels::SESSION_CREATOR`) carrying
/// `procmgr_labels::SESSION_RIGHT_HIDDEN_ENTRY`, which starts a profile's
/// hidden entry whatever its holder's identity, or a process of the app's own
/// identity, its recorded root pin and identifier the app's
/// (docs/application-model.md § Manifest entries). An interpreted creator's
/// identity is its script's app's.
#[must_use]
pub fn hidden_admitted(
    sender: u64,
    creator: Option<&AppIdentity>,
    pin: &Pin,
    identifier: &[u8],
) -> bool
{
    let sender = ipc::badge::Badge::from_raw(sender);
    let by_session = sender.kind() == procmgr_labels::SESSION_CREATOR
        && sender
            .rights()
            .contains(procmgr_labels::SESSION_RIGHT_HIDDEN_ENTRY);
    by_session || creator.is_some_and(|creator| creator.app.is_app(pin, identifier))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::procmgr_labels::{
        CREATE_APP_INTERPRETER, CREATE_APP_OWN_PROGRAM, CREATE_ARGV_ENV, CREATE_DEATH_RELAY,
        CREATE_FROM_APP, CREATE_MEMORY_MAX, CREATE_PINNED, CREATE_PRIVATE_IMAGE, CREATE_RESTORE,
    };

    fn record(identifier: &[u8], entry: &[u8]) -> AppRecord
    {
        AppRecord::new(&[1; 64], &[2; 64], identifier, entry).unwrap()
    }

    /// A tree that gives no root a scope.
    fn unscoped<'a>(_: &Pin) -> RootScope<'a>
    {
        RootScope::NONE
    }

    /// The identity of an app `identifier`'s entry `main`, its root a
    /// machine root labelled `site`.
    fn identity(identifier: &[u8]) -> AppIdentity
    {
        AppIdentity::new(record(identifier, b"main"), None).with_root(RecordedRoot::of(RootScope {
            scope: TRUST_SCOPE_MACHINE,
            label: b"site",
        }))
    }

    /// The identifier an answer names, or `None` for no record.
    fn named(answer: Option<IdentityAnswer<'_>>) -> Option<&[u8]>
    {
        match answer?
        {
            IdentityAnswer::Recorded(record) => Some(record.identifier),
            IdentityAnswer::Unrecorded => None,
        }
    }

    // Defect caught: an ended process answered for a moment outside its
    // life, so a badge drawn again for a later process, or held by an
    // earlier one, answers that process's app; or an answer that drops the
    // root recorded at the create once the tree's set may have ended.
    #[test]
    fn an_ended_identity_answers_only_within_its_life()
    {
        let mut ended = EndedIdentities::new();
        ended.record(0x20, 100, identity(b"org.example.first"));
        // Until its teardown has stopped it, it may still send.
        assert_eq!(
            named(ended.answer(0x20, 1 << 40)),
            Some(&b"org.example.first"[..])
        );
        ended.end(0x21, 150);
        ended.end(0x20, 200);
        ended.record(0x20, 300, identity(b"org.example.second"));
        ended.end(0x20, 400);
        assert_eq!(named(ended.answer(0x20, 99)), None);
        assert_eq!(
            named(ended.answer(0x20, 100)),
            Some(&b"org.example.first"[..])
        );
        assert_eq!(
            named(ended.answer(0x20, 199)),
            Some(&b"org.example.first"[..])
        );
        assert_eq!(named(ended.answer(0x20, 200)), None);
        assert_eq!(named(ended.answer(0x20, 299)), None);
        assert_eq!(
            named(ended.answer(0x20, 300)),
            Some(&b"org.example.second"[..])
        );
        assert_eq!(named(ended.answer(0x21, 150)), None);
        let Some(IdentityAnswer::Recorded(record)) = ended.answer(0x20, 150)
        else
        {
            panic!("no record");
        };
        assert_eq!(record.root.scope, TRUST_SCOPE_MACHINE);
        assert_eq!(record.root.label, b"site");
        assert_eq!(record.flags, IDENTITY_RECORDED);
        assert_eq!(record.entry, b"main");
    }

    // Defect caught: a ring that grows past its bound, or that drops the
    // newest identity rather than the oldest, so a sender that ended last is
    // the one not answered.
    #[test]
    fn the_ring_keeps_the_newest_recent_identities()
    {
        let mut ended = EndedIdentities::new();
        let extra = 3u64;
        for i in 0..RECENT_IDENTITIES as u64 + extra
        {
            ended.record(0x100 + i, 10 * i, identity(b"org.example.app"));
            ended.end(0x100 + i, 10 * i + 5);
        }
        assert_eq!(ended.len(), RECENT_IDENTITIES);
        // The bytes each kept identity holds in the ring, beside its record's
        // heap bytes, which docs/limits.md states.
        assert_eq!(core::mem::size_of::<EndedIdentity>(), 112);
        for i in 0..extra
        {
            assert_eq!(named(ended.answer(0x100 + i, 10 * i)), None, "{i}");
        }
        let last = RECENT_IDENTITIES as u64 + extra - 1;
        assert!(named(ended.answer(0x100 + extra, 10 * extra)).is_some());
        assert!(named(ended.answer(0x100 + last, 10 * last)).is_some());
    }

    // Defect caught: the answer of a live process naming an interpreter's
    // or a creator's app as its own, or losing the flags QUERY_IDENTITY
    // gives the same process.
    #[test]
    fn a_senders_answer_carries_its_apps_flags()
    {
        assert_eq!(sender_answer(None), IdentityAnswer::Unrecorded);
        let interpreted = AppIdentity::new(
            record(b"org.example.script", b"run"),
            Some(record(b"org.example.sh", b"sh")),
        );
        let IdentityAnswer::Recorded(read) = sender_answer(Some(&interpreted))
        else
        {
            panic!("no record");
        };
        assert_eq!(read.identifier, b"org.example.script");
        assert_eq!(read.flags, IDENTITY_RECORDED | IDENTITY_INTERPRETED);
        assert_eq!(
            Some(read),
            match answer(Some(&interpreted), IDENTITY_OF_APP, unscoped)
            {
                Some(IdentityAnswer::Recorded(record)) => Some(record),
                _ => None,
            }
        );
    }

    // Defect caught: a create flag an app may not take, or a reserved bit,
    // passed to a create that would pin the child, hand it device memory or
    // restore it; or one of the app's own flags refused.
    #[test]
    fn only_an_apps_flags_pass_the_label_check()
    {
        let fine = CREATE_FROM_APP
            | CREATE_APP_INTERPRETER
            | CREATE_APP_OWN_PROGRAM
            | CREATE_PRIVATE_IMAGE
            | CREATE_ARGV_ENV
            | CREATE_MEMORY_MAX;
        assert!(!label_refused(fine));
        for refused in [CREATE_PINNED, CREATE_RESTORE, 1 << 40, 1 << 63]
        {
            assert!(label_refused(fine | refused), "{refused:#x}");
        }
    }

    // Defect caught: an agent created pinned, with device memory or from a
    // checkpoint, or with an app create's own flags, which name a seal; or a
    // flag an agent's create takes refused.
    #[test]
    fn only_an_agents_flags_pass_its_label_check()
    {
        use ipc::procmgr_labels::{CREATE_CREATOR_NAMED, CREATE_UNSEALED};
        let fine = CREATE_UNSEALED
            | CREATE_PRIVATE_IMAGE
            | CREATE_ARGV_ENV
            | CREATE_MEMORY_MAX
            | CREATE_DEATH_RELAY
            | CREATE_CREATOR_NAMED;
        assert!(!unsealed_label_refused(fine));
        for refused in [
            CREATE_PINNED,
            CREATE_RESTORE,
            CREATE_APP_INTERPRETER,
            CREATE_APP_OWN_PROGRAM,
            1 << 40,
            1 << 63,
        ]
        {
            assert!(unsealed_label_refused(fine | refused), "{refused:#x}");
        }
    }

    // Defect caught: the interpreter's directory taken as the creator
    // endpoint, or a tail cap taken from the wrong place once the
    // interpreter's directory shifts the caps after it.
    #[test]
    fn an_interpreter_directory_shifts_the_caps_after_it()
    {
        let label = CREATE_FROM_APP | CREATE_APP_INTERPRETER | CREATE_ARGV_ENV | CREATE_DEATH_RELAY;
        let caps = [10, 11, 12, 13];
        let (interpreter, split) = split_app_caps(&caps, label).unwrap();
        assert_eq!(
            (
                interpreter,
                split.source,
                split.creator,
                split.argv_env,
                split.relay
            ),
            (11, 10, 0, 12, 13)
        );
        let (interpreter, split) = split_app_caps(&[10, 12], CREATE_FROM_APP).unwrap();
        assert_eq!((interpreter, split.source, split.creator), (0, 10, 12));
        assert!(split_app_caps(&[10], CREATE_FROM_APP | CREATE_APP_INTERPRETER).is_none());
        assert!(split_app_caps(&[0, 11], CREATE_FROM_APP | CREATE_APP_INTERPRETER).is_none());
        assert!(split_app_caps(&[10, 0], CREATE_FROM_APP | CREATE_APP_INTERPRETER).is_none());
    }

    // Defect caught: a hidden entry started by a creator of another app, or
    // of the same identifier under another root, or by one with no recorded
    // identity at all.
    #[test]
    fn a_hidden_entry_is_admitted_for_the_apps_own_identity_alone()
    {
        let own = AppIdentity::new(record(b"test.seraph.hidden", b"shown"), None);
        assert!(hidden_admitted(
            0x50,
            Some(&own),
            &[1; 64],
            b"test.seraph.hidden"
        ));
        assert!(!hidden_admitted(
            0x50,
            Some(&own),
            &[9; 64],
            b"test.seraph.hidden"
        ));
        assert!(!hidden_admitted(
            0x50,
            Some(&own),
            &[1; 64],
            b"test.seraph.other"
        ));
        assert!(!hidden_admitted(
            0x50,
            None,
            &[1; 64],
            b"test.seraph.hidden"
        ));
    }

    // Defect caught: a session creator refused a profile's hidden entry, one
    // without the hidden-entry right admitted, or a badge of another kind
    // carrying the same rights bits admitted.
    #[test]
    fn a_session_creator_with_the_hidden_entry_right_starts_any_hidden_entry()
    {
        use ipc::badge::{Badge, Kind, Rights};
        use procmgr_labels::{
            LAUNCHER_HANDLE, LAUNCHER_RIGHTS, SESSION_CREATOR, SESSION_CREATOR_RIGHTS,
            SESSION_RIGHT_HIDDEN_ENTRY, SESSION_RIGHT_VIEW_INSTALLER,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let other = AppIdentity::new(record(b"test.seraph.other", b"shown"), None);
        for rights in [SESSION_CREATOR_RIGHTS, SESSION_RIGHT_HIDDEN_ENTRY]
        {
            let sender = badge(SESSION_CREATOR, rights);
            assert!(hidden_admitted(
                sender,
                None,
                &[1; 64],
                b"test.seraph.hidden"
            ));
            assert!(hidden_admitted(
                sender,
                Some(&other),
                &[1; 64],
                b"test.seraph.hidden"
            ));
        }
        let refused = [
            badge(SESSION_CREATOR, Rights::NONE),
            badge(SESSION_CREATOR, SESSION_RIGHT_VIEW_INSTALLER),
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
        ];
        for sender in refused
        {
            assert!(
                !hidden_admitted(sender, None, &[1; 64], b"test.seraph.hidden"),
                "{sender:#x}"
            );
        }
    }

    // Defect caught: an interpreted process answered as uninterpreted, a
    // program of the creator's app answered as an entry launch, or an unknown
    // selector answered at all.
    #[test]
    fn the_identity_answers_its_records_and_flags()
    {
        let script = AppIdentity::new(
            record(b"test.seraph.script", b"run"),
            Some(record(b"test.seraph.interp", b"interp")),
        );
        let Some(IdentityAnswer::Recorded(app)) = answer(Some(&script), IDENTITY_OF_APP, unscoped)
        else
        {
            panic!("no record of the app");
        };
        assert_eq!(app.flags, IDENTITY_RECORDED | IDENTITY_INTERPRETED);
        assert_eq!(
            (app.identifier, app.entry),
            (&b"test.seraph.script"[..], &b"run"[..])
        );
        let Some(IdentityAnswer::Recorded(interp)) =
            answer(Some(&script), IDENTITY_OF_INTERPRETER, unscoped)
        else
        {
            panic!("no record of the interpreter");
        };
        assert_eq!(
            (interp.flags, interp.entry),
            (IDENTITY_RECORDED, &b"interp"[..])
        );
        let child = AppIdentity::own_program_of(&script).unwrap();
        let Some(IdentityAnswer::Recorded(own)) = answer(Some(&child), IDENTITY_OF_APP, unscoped)
        else
        {
            panic!("no record of the program's app");
        };
        assert_eq!(own.flags, IDENTITY_RECORDED | IDENTITY_OWN_PROGRAM);
        assert_eq!(
            (own.identifier, own.entry),
            (&b"test.seraph.script"[..], &b"run"[..])
        );
        assert_eq!(
            answer(None, IDENTITY_OF_APP, unscoped),
            Some(IdentityAnswer::Unrecorded)
        );
        let plain = AppIdentity::new(record(b"test.seraph.identity", b"report"), None);
        assert_eq!(
            answer(Some(&plain), IDENTITY_OF_INTERPRETER, unscoped),
            Some(IdentityAnswer::Unrecorded)
        );
        assert_eq!(answer(Some(&plain), 2, unscoped), None);
    }

    // Defect caught: an agent answered as its creator, or as a program of the
    // creator's app, so a view service admits it as one; an agent recorded
    // with its creator's interpreter, or without the right its creator held;
    // a program of the creator's app given the right to create agents.
    #[test]
    fn an_agent_answers_its_creators_record_flagged_an_agent()
    {
        let creator = AppIdentity {
            creates_agents: true,
            ..AppIdentity::new(
                record(b"test.seraph.creator", b"run"),
                Some(record(b"test.seraph.interp", b"interp")),
            )
        };
        let agent = AppIdentity::agent_of(&creator).unwrap();
        assert!(agent.agent && agent.creates_agents && !agent.own_program);
        assert_eq!(agent.interpreter, None);
        let Some(IdentityAnswer::Recorded(read)) = answer(Some(&agent), IDENTITY_OF_APP, unscoped)
        else
        {
            panic!("no record of the agent's app");
        };
        assert_eq!(read.flags, IDENTITY_RECORDED | IDENTITY_AGENT);
        assert_eq!(
            (read.identifier, read.entry),
            (&b"test.seraph.creator"[..], &b"run"[..])
        );
        assert_eq!(
            answer(Some(&agent), IDENTITY_OF_INTERPRETER, unscoped),
            Some(IdentityAnswer::Unrecorded)
        );
        let program = AppIdentity::own_program_of(&creator).unwrap();
        assert!(!program.creates_agents && !program.agent);
    }

    // Defect caught: a record answered with the scope of another root than
    // its own (the app's for its interpreter's), a store root answered as a
    // machine root, or a root no anchor holds answered with a scope.
    #[test]
    fn a_record_carries_the_scope_its_own_root_is_given()
    {
        let interpreter = AppRecord::new(&[9; 64], &[2; 64], b"test.seraph.interp", b"i").unwrap();
        let script = AppIdentity::new(record(b"test.seraph.script", b"run"), Some(interpreter));
        let scope = |pin: &Pin| {
            root_scope(match pin[0]
            {
                1 => Some((Holder::Store, "local build root")),
                9 => Some((Holder::Set, "Example machine")),
                _ => None,
            })
        };
        let roots = [IDENTITY_OF_APP, IDENTITY_OF_INTERPRETER].map(|selector| {
            match answer(Some(&script), selector, scope)
            {
                Some(IdentityAnswer::Recorded(record)) => record.root,
                other => panic!("{other:?}"),
            }
        });
        assert_eq!(
            roots,
            [
                RootScope {
                    scope: TRUST_SCOPE_SYSTEM,
                    label: b"local build root",
                },
                RootScope {
                    scope: TRUST_SCOPE_MACHINE,
                    label: b"Example machine",
                },
            ]
        );
        assert_eq!(root_scope(None), RootScope::NONE);
    }
}
