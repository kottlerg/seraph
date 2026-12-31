// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/app_read.rs

//! The pure parts of procmgr's reads of an app's files
//! (services/procmgr/docs/ipc-interface.md § `READ_APP_FILE`): the
//! identifiers a seal's records name, under which procmgr verifies it; the
//! seal cache, which holds the roots of the seals procmgr verified; the bound
//! on a seal object's length and on the file a read hands over; and the
//! request's deadline, which bounds every call the read makes on a server
//! its sender chose.

use alloc::vec::Vec;
use core::time::Duration;

use held_disk::{Next, Waiter};
use namespace_protocol::NsError;
use objsig::app::MAX_LISTINGS;
use objsig::app::store::LISTING_PREFIX;
use objsig::app::{Digest, ROOT_MAX, ident};
use objsig::enrol::Pin;
use objsig::{Role, RoleSet, Signed, Usage, trailer};
use syscall_abi::SyscallError;

// The wire bound on a `READ_APP_FILE` path is the seal format's: a longer
// bound would admit paths no seal lists, a shorter one refuse paths a seal
// lists.
const _: () = assert!(ipc::procmgr_labels::READ_APP_FILE_PATH_MAX == ident::PATH_MAX);

/// How long one app request, or one request on a signed statement
/// (`OPEN_INDEX`, `READ_MEMBER`, `TRUST_EXTEND`), may wait, in all, on the
/// servers its caps name: 30 s from its start. Each call it makes on them is
/// given what remains, at most `per_call_ms` ([`Deadline::call`]), so a
/// client whose server answers slowly holds a request worker for this long at
/// most.
pub const APP_REQUEST_DEADLINE_MS: u64 = 30_000;

/// The longest seal object procmgr reads, `objsig::app::SEAL_OBJECT_MAX`
/// (about 160 KiB). A longer object is not a seal procmgr verifies; one this
/// long takes about 160 KiB of its sender's account for the read.
pub const SEAL_OBJECT_MAX: u64 = objsig::app::SEAL_OBJECT_MAX as u64;

// The bound stays within what one read asks of its sender's account: under
// 256 KiB.
const _: () = assert!(SEAL_OBJECT_MAX < 256 * 1024);

/// How many verified seal roots the seal cache holds: 8, so at most
/// `8 * ROOT_MAX`, 256 KiB, of procmgr's heap.
pub const SEAL_CACHE_LEN: usize = 8;

/// The deadline of one request: when its calls on servers its sender chose
/// must stop, a system sleep's device phase not counted. It counts from the
/// later of the request's start and the end of the last phase procmgr knows of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline
{
    /// The request's start, on procmgr's clock.
    began: Duration,
    bound: Duration,
}

impl Deadline
{
    /// A deadline that has passed, so no call is made under it: what the
    /// read of a boot module, which calls no server, is given.
    pub const PASSED: Self = Self {
        began: Duration::ZERO,
        bound: Duration::ZERO,
    };

    /// The deadline `ms` milliseconds after `now_ns`.
    #[must_use]
    pub const fn after(now_ns: u64, ms: u64) -> Self
    {
        Self {
            began: Duration::from_nanos(now_ns),
            bound: Duration::from_millis(ms),
        }
    }

    /// The bounds of a call made at `now`, of at most `per_call_ms`, when the
    /// last phase procmgr knows of ended at `ended`.
    #[must_use]
    pub fn call(&self, now: Duration, per_call_ms: u32, ended: Option<Duration>) -> CallBounds
    {
        let began = self.began.max(ended.unwrap_or_default());
        let left = self.bound.saturating_sub(now.saturating_sub(began));
        let left_ns = u64::try_from(left.as_nanos()).unwrap_or(u64::MAX);
        let timeout_ms = call_timeout_within(left_ns, per_call_ms);
        if timeout_ms == Some(per_call_ms)
        {
            CallBounds {
                timeout_ms,
                began: now,
                bound: Duration::from_millis(u64::from(per_call_ms)),
            }
        }
        else
        {
            CallBounds {
                timeout_ms,
                began,
                bound: self.bound,
            }
        }
    }
}

/// The bounds of one call on a server a sender chose ([`Deadline::call`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallBounds
{
    /// The call's timeout: `None` when less than a millisecond of the request's
    /// deadline remains, so the call is not made.
    pub timeout_ms: Option<u32>,
    /// The start and the length of the bound that ends the call, the call's own
    /// or the request's: what a phase must have overlapped for the server not to
    /// be given up.
    pub began: Duration,
    pub bound: Duration,
}

/// What [`call_through_phases`] knows of the device phases of system sleeps.
pub trait Phases: Waiter
{
    /// The latest end of a phase that devmgr stated.
    fn ended(&self) -> Option<Duration>;
}

impl Phases for held_disk::Sleeps
{
    fn ended(&self) -> Option<Duration>
    {
        Self::ended(self)
    }
}

/// Make `attempt`, a call given its timeout in milliseconds, within
/// `per_call_ms` and `deadline`, and make it again when a bound ended it
/// (`WouldBlock`) in whose time a device phase was open, an open one waited out
/// first (`held_disk::expired`). A call may so be carried out twice, the first
/// time with its answer lost: `attempt` makes each sending complete by itself.
/// An answer that is `held`, which gives back what it carries, is asked for again
/// until `deadline` passes (`held_disk::held_off`).
///
/// # Errors
/// `attempt`'s; `WouldBlock` once the server is given up.
pub fn call_through_phases<T>(
    phases: &impl Phases,
    deadline: Deadline,
    per_call_ms: u32,
    held: impl Fn(&T) -> bool,
    mut attempt: impl FnMut(u32) -> Result<T, i64>,
) -> Result<T, i64>
{
    const UNANSWERED: i64 = SyscallError::WouldBlock as i64;
    loop
    {
        let call = deadline.call(phases.now(), per_call_ms, phases.ended());
        let answer = call.timeout_ms.map_or(Err(UNANSWERED), &mut attempt);
        let next = match &answer
        {
            Ok(reply) if held(reply) => held_disk::held_off(phases, call.began, call.bound),
            Err(UNANSWERED) => held_disk::expired(phases, call.began, call.bound),
            _ => return answer,
        };
        if !matches!(next, Next::Again { .. })
        {
            return answer.and(Err(UNANSWERED));
        }
    }
}

/// The timeout, in milliseconds, of a call given at most `per_call_ms` and
/// `left_ns` nanoseconds: the lesser, or `None`, so the call is not made,
/// when `left_ns` is less than a millisecond. A timeout of 0 would leave the
/// call unbounded, so none is ever returned.
fn call_timeout_within(left_ns: u64, per_call_ms: u32) -> Option<u32>
{
    let whole_ms = left_ns.checked_div(1_000_000)?;
    if whole_ms == 0
    {
        return None;
    }
    Some(u32::try_from(whole_ms).map_or(per_call_ms, |ms| ms.min(per_call_ms)))
}

/// What is left of the time one request may wait, in all, on a server its
/// sender chose. A [`Deadline`] bounds a request that does little else; this
/// bounds one whose own work between its calls, such as a capture's, has a
/// length of its own and is not the server's to answer for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitBudget
{
    left_ns: u64,
}

impl WaitBudget
{
    /// A budget of `ms` milliseconds.
    #[must_use]
    pub const fn new(ms: u64) -> Self
    {
        Self {
            left_ns: ms.saturating_mul(1_000_000),
        }
    }

    /// The timeout of the next call, in milliseconds: `per_call_ms`, or what
    /// is left when that is less. `None` when less than a millisecond is
    /// left, so the call is not made.
    #[must_use]
    pub fn call_timeout(&self, per_call_ms: u32) -> Option<u32>
    {
        call_timeout_within(self.left_ns, per_call_ms)
    }

    /// The budget once a call has taken `waited_ns`.
    #[must_use]
    pub const fn after_call(self, waited_ns: u64) -> Self
    {
        Self {
            left_ns: self.left_ns.saturating_sub(waited_ns),
        }
    }
}

/// Whether a sender whose signature policy is `policy` may read an app's
/// files: its policy holds the app role, as a launcher's does.
#[must_use]
pub const fn reads_apps(policy: RoleSet) -> bool
{
    policy.contains(Role::App)
}

/// The most records a signed object carries (`objsig::trailer::MAX_RECORDS`),
/// so the most identifiers its records name.
const RECORDS_MAX: usize = 8;

const _: () = assert!(trailer::MAX_RECORDS == 8);

/// The identifiers the records of the signed seal `signed` name in the app
/// role over the body whose SHA-512 is `seal_hash`, each once, in record
/// order: at most `trailer::MAX_RECORDS`. The
/// verifier needs the identifier before it checks a record
/// (`objsig::app::verify_seal`), and a record that does not verify names an
/// identifier no record will verify under, so procmgr tries each; no byte of
/// the body is read before a record over it verifies.
#[must_use]
pub fn seal_identifiers<'a>(signed: &Signed<'a>, seal_hash: &Digest) -> Identifiers<'a>
{
    let mut out = Identifiers {
        names: [None; RECORDS_MAX],
    };
    let mut count = 0usize;
    for record in signed.records()
    {
        let name = record.attrs.name;
        if !record.attrs.roles.contains(Role::App)
            || record.attrs.body_hash != *seal_hash
            || !ident::is_identifier(name)
            || out.iter().any(|seen| seen == name)
        {
            continue;
        }
        let Some(slot) = out.names.get_mut(count)
        else
        {
            break;
        };
        *slot = Some(name);
        count = count.saturating_add(1);
    }
    out
}

/// The identifiers [`seal_identifiers`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identifiers<'a>
{
    names: [Option<&'a [u8]>; RECORDS_MAX],
}

impl<'a> Identifiers<'a>
{
    /// The identifiers, in record order.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + use<'a>
    {
        self.names.into_iter().map_while(|name| name)
    }
}

/// Whether `body`, a seal's body, is the one `seal_hash` names: its SHA-512.
/// Hashing reads no byte as a seal, so procmgr checks it before any record
/// verifies.
#[must_use]
pub fn is_seal_body(body: &[u8], seal_hash: &Digest) -> bool
{
    crypto::sha512(body) == *seal_hash
}

/// The seal hash of a seal whose body is `body`: its SHA-512.
#[must_use]
pub fn seal_hash_of(body: &[u8]) -> Digest
{
    crypto::sha512(body)
}

/// Whether `bytes` is the file a seal's line names by its `length` and
/// SHA-512 `digest` (`objsig::app::Line`). A file over one block is
/// checked the same way, whole: procmgr reads such a file whole, so its hash
/// tree, which lets a reader check one block alone, adds nothing.
#[must_use]
pub fn is_line_file(bytes: &[u8], length: u64, digest: &Digest) -> bool
{
    u64::try_from(bytes.len()).ok() == Some(length) && crypto::sha512(bytes) == *digest
}

/// Whether an object of `length` bytes, a line's file or the image a create
/// names, is one procmgr reads: 1 to `max` bytes, `max` being
/// `ipc::procmgr_labels::READ_VERIFIED_IMAGE_MAX`. A file of no bytes has no
/// frame to hand over.
#[must_use]
pub const fn line_is_readable(length: u64, max: u64) -> bool
{
    length != 0 && length <= max
}

/// The code a walk to an app's file, the seal or a sub-listing that ended
/// with `error` is answered with: `FILE_MISMATCH` when the name is absent, or
/// a component the path passes through is not a directory, either of which is
/// an object the seal names and the directory does not hold there;
/// `IO_ERROR` for every other refusal and for a reply the protocol does not
/// allow.
#[must_use]
pub fn lookup_refusal(error: NsError) -> u64
{
    if matches!(error, NsError::NotFound | NsError::NotADirectory)
    {
        ipc::procmgr_errors::FILE_MISMATCH
    }
    else
    {
        ipc::procmgr_errors::IO_ERROR
    }
}

/// The longest sub-listing name: `seal.` and the three digits of the last
/// index (`MAX_LISTINGS` is at most 255).
const LISTING_NAME_MAX: usize = LISTING_PREFIX.len() + 3;

const _: () = assert!(MAX_LISTINGS <= 255);

/// The name of the sub-listing at `index` of a seal's root in the app's
/// directory: `seal.` and the index in decimal, with no leading zero
/// (`objsig::app::store::LISTING_PREFIX`). `None` past
/// `objsig::app::MAX_LISTINGS`.
#[must_use]
pub fn listing_name(index: usize) -> Option<ListingName>
{
    if index >= MAX_LISTINGS
    {
        return None;
    }
    let mut name = ListingName {
        bytes: [0u8; LISTING_NAME_MAX],
        len: 0,
    };
    let prefix = LISTING_PREFIX.as_bytes();
    name.bytes.get_mut(..prefix.len())?.copy_from_slice(prefix);
    let mut digits = [0u8; 3];
    let mut rest = index;
    let mut count = 0usize;
    loop
    {
        *digits.get_mut(count)? = b'0'.checked_add(u8::try_from(rest.checked_rem(10)?).ok()?)?;
        count = count.saturating_add(1);
        rest = rest.checked_div(10)?;
        if rest == 0
        {
            break;
        }
    }
    for (at, digit) in digits.iter().take(count).rev().enumerate()
    {
        *name.bytes.get_mut(prefix.len().saturating_add(at))? = *digit;
    }
    name.len = prefix.len().saturating_add(count);
    Some(name)
}

/// A sub-listing's name ([`listing_name`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListingName
{
    bytes: [u8; LISTING_NAME_MAX],
    len: usize,
}

impl ListingName
{
    /// The name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// A seal root procmgr verified, kept under its seal hash, the pin of the
/// root it verified under and the usage that root had.
#[derive(Debug)]
struct CachedSeal
{
    seal_hash: Digest,
    pin: Pin,
    usage: Usage,
    root: Vec<u8>,
    /// The value of the cache's clock at the entry's last use.
    used: u64,
}

/// The seal cache: the roots of the last [`SEAL_CACHE_LEN`] seals procmgr
/// verified, each under the triple (seal hash, root pin, the root's usage),
/// the least recently used replaced. A hit stands for the verification it
/// skips: the trust store procmgr verifies against is fixed for its life, the
/// seal hash is the SHA-512 of the very body that was verified, and a
/// verification reads of its root only its key, which the pin names, and its
/// usage (`objsig::root_usage`), so the same triple verifies the same bytes
/// the same way whatever anchor set beside the store gave the root. A reader
/// looks up the usage its own anchors give the pin's root, so a seal verified
/// under a root of one tree's set is no hit for a reader whose anchors lack
/// that root. The identifier is the root's own, which a request that names
/// one compares.
#[derive(Debug, Default)]
pub struct SealCache
{
    slots: Vec<CachedSeal>,
    clock: u64,
}

impl SealCache
{
    /// An empty cache.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            slots: Vec::new(),
            clock: 0,
        }
    }

    /// The root cached under (`seal_hash`, `pin`, `usage`), marked as the
    /// most recently used.
    pub fn get(&mut self, seal_hash: &Digest, pin: &Pin, usage: Usage) -> Option<&[u8]>
    {
        let tick = self.tick();
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.seal_hash == *seal_hash && slot.pin == *pin && slot.usage == usage)?;
        slot.used = tick;
        Some(&slot.root)
    }

    /// Keep `root`, verified under `pin` of usage `usage` with the seal hash
    /// `seal_hash`, replacing the least recently used entry when the cache is full.
    /// Returns whether the root is kept: `false` for a root longer than
    /// [`ROOT_MAX`], which no verified seal has, or when procmgr's heap
    /// cannot hold the copy, so the next read verifies it again.
    pub fn insert(&mut self, seal_hash: &Digest, pin: &Pin, usage: Usage, root: &[u8]) -> bool
    {
        if root.len() > ROOT_MAX
        {
            return false;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(root.len()).is_err()
        {
            return false;
        }
        copy.extend_from_slice(root);
        let used = self.tick();
        let entry = CachedSeal {
            seal_hash: *seal_hash,
            pin: *pin,
            usage,
            root: copy,
            used,
        };
        let same = |slot: &CachedSeal| {
            slot.seal_hash == *seal_hash && slot.pin == *pin && slot.usage == usage
        };
        if let Some(slot) = self.slots.iter_mut().find(|slot| same(slot))
        {
            *slot = entry;
            return true;
        }
        if self.slots.len() < SEAL_CACHE_LEN
        {
            if self.slots.try_reserve(1).is_err()
            {
                return false;
            }
            self.slots.push(entry);
            return true;
        }
        match self.slots.iter_mut().min_by_key(|slot| slot.used)
        {
            Some(oldest) =>
            {
                *oldest = entry;
                true
            }
            None => false,
        }
    }

    /// The cache's clock, advanced: each use and each insert takes the next
    /// value, so the least recently used entry has the least.
    fn tick(&mut self) -> u64
    {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use super::*;
    use objsig::{Arch, Attributes, RecordSpec, encode_trailer, split};

    // Defect caught: a call given the whole per-call bound after the
    // request's deadline is nearly spent, so a slow server holds a worker
    // past the deadline; or a call made once the deadline has passed.
    #[test]
    fn each_call_is_given_what_remains_of_the_deadline_at_most()
    {
        let deadline = Deadline::after(1_000_000_000, APP_REQUEST_DEADLINE_MS);
        let timeout = |deadline: Deadline, now_ns| {
            deadline
                .call(Duration::from_nanos(now_ns), 10_000, None)
                .timeout_ms
        };
        assert_eq!(timeout(deadline, 1_000_000_000), Some(10_000));
        assert_eq!(timeout(deadline, 26_000_000_000), Some(5_000));
        assert_eq!(timeout(deadline, 30_999_999_999), None);
        assert_eq!(timeout(deadline, 40_000_000_000), None);
        assert_eq!(timeout(Deadline::PASSED, 0), None);
    }

    /// A clock with one device phase, which each call, question and pause moves.
    struct OnePhase
    {
        now: Cell<Duration>,
        phase: (Duration, Duration),
        ended: Cell<Option<Duration>>,
    }

    impl OnePhase
    {
        fn new(from_s: u64, to_s: u64) -> Self
        {
            Self {
                now: Cell::new(Duration::ZERO),
                phase: (Duration::from_secs(from_s), Duration::from_secs(to_s)),
                ended: Cell::new(None),
            }
        }

        fn open(&self) -> bool
        {
            self.phase.0 <= self.now.get() && self.now.get() < self.phase.1
        }

        /// A call on a server that answers `after`, or never, when the phase is
        /// closed.
        fn call(&self, timeout_ms: u32, after: Option<Duration>) -> Result<(), i64>
        {
            let end = self.now.get() + Duration::from_millis(u64::from(timeout_ms));
            let from = if self.open()
            {
                self.phase.1
            }
            else
            {
                self.now.get()
            };
            let answered = after.map(|after| from + after).filter(|&answered| {
                let held = from < self.phase.0 && self.phase.0 < answered;
                !held && answered <= end
            });
            self.now.set(answered.unwrap_or(end));
            answered.map(|_| ()).ok_or(SyscallError::WouldBlock as i64)
        }
    }

    impl Waiter for OnePhase
    {
        fn now(&self) -> Duration
        {
            self.now.get()
        }

        fn phase(&self, _since: Duration) -> held_disk::Phase
        {
            self.now.set(self.now.get() + Duration::from_millis(1));
            if self.open()
            {
                return held_disk::Phase::Open;
            }
            if self.now.get() < self.phase.1
            {
                return held_disk::Phase::Unknown;
            }
            self.ended.set(Some(self.phase.1));
            held_disk::Phase::Ended { at: self.phase.1 }
        }

        fn may_stay(&self) -> bool
        {
            true
        }

        fn pause(&self)
        {
            self.now.set(self.now.get() + held_disk::POLL);
        }
    }

    impl Phases for OnePhase
    {
        fn ended(&self) -> Option<Duration>
        {
            self.ended.get()
        }
    }

    // Defect caught: a create or an app's read failed while a sleep holds the
    // disk of a healthy server; its deadline spent on the phase, so the calls
    // after it are not made; or a stuck server waited for past its bound.
    #[test]
    fn a_read_outlasts_a_device_phase_and_a_stuck_server_does_not()
    {
        let ms = Duration::from_millis;
        let deadline = Deadline::after(0, APP_REQUEST_DEADLINE_MS);
        let call = |world: &OnePhase, after| {
            call_through_phases(
                world,
                deadline,
                10_000,
                |()| false,
                |timeout| world.call(timeout, after),
            )
        };
        // Held from its first second to its 78th, longer than the deadline.
        let world = OnePhase::new(1, 78);
        for _ in 0..4
        {
            assert_eq!(call(&world, Some(ms(5_000))), Ok(()));
        }
        assert!(world.now.get() < Duration::from_secs(78) + ms(21_000));
        // No phase: the call's bound, then what is left of the deadline.
        let quiet = OnePhase::new(1_000, 1_001);
        for ends in [10, 20, 30, 30]
        {
            assert!(call(&quiet, None).is_err());
            assert!(quiet.now.get() >= Duration::from_millis(ends * 1_000 - 10));
            assert!(quiet.now.get() < Duration::from_secs(ends) + ms(10));
        }
        // A server stuck across a phase is given up one call's bound after it.
        let held = OnePhase::new(1, 78);
        assert!(call(&held, None).is_err());
        assert!(held.now.get() >= Duration::from_secs(88));
        assert!(held.now.get() < Duration::from_secs(89));
    }

    // Defect caught: a call that failed for another reason than its bound made
    // again, or one made at all under a deadline that has passed.
    #[test]
    fn only_an_unanswered_call_is_made_again()
    {
        let world = OnePhase::new(0, 5);
        let calls = Cell::new(0);
        let refused = SyscallError::InvalidCapability as i64;
        let made = |deadline| {
            call_through_phases(
                &world,
                deadline,
                10_000,
                |()| false,
                |_| {
                    calls.set(calls.get() + 1);
                    Err::<(), i64>(refused)
                },
            )
        };
        assert_eq!(made(Deadline::after(0, 30_000)), Err(refused));
        assert_eq!(calls.get(), 1);
        world.now.set(Duration::from_secs(6));
        assert_eq!(made(Deadline::PASSED), Err(SyscallError::WouldBlock as i64));
        assert_eq!(calls.get(), 1);
    }

    // Defect caught: a lookup its server answered `Held` failed because the phase
    // ended before the question to devmgr or just after the call, though the
    // server asked for it again; or a server that always answers so holding the
    // request past its deadline.
    #[test]
    fn an_answer_that_is_held_is_asked_for_again_within_the_deadline()
    {
        let ms = Duration::from_millis;
        let end = Duration::from_secs(5);
        let made = |world: &OnePhase, admits: Option<Duration>| {
            let deadline = Deadline::after(
                u64::try_from(world.now.get().as_nanos()).unwrap(),
                APP_REQUEST_DEADLINE_MS,
            );
            call_through_phases(
                world,
                deadline,
                10_000,
                |held| *held,
                |_| {
                    world.now.set(world.now.get() + ms(1));
                    Ok(admits.is_none_or(|admits| world.now.get() < admits))
                },
            )
        };
        for before in [0, 1, 50, 99, 3_000]
        {
            let world = OnePhase::new(1, 5);
            world.now.set(end.checked_sub(ms(before)).unwrap());
            assert_eq!(made(&world, Some(end)), Ok(false), "{before}");
            assert!(world.now.get() < end + ms(300), "{before}");
        }
        let world = OnePhase::new(1_000, 1_001);
        assert_eq!(made(&world, None), Err(SyscallError::WouldBlock as i64));
        assert!(world.now.get() >= ms(APP_REQUEST_DEADLINE_MS - 200));
        assert!(world.now.get() < ms(APP_REQUEST_DEADLINE_MS) + ms(200));
    }

    // Defect caught: a server that answers each call just within its own
    // bound holding a request for as many of them as its answers cause, or a
    // call given no time, which would wait without a bound.
    #[test]
    fn a_wait_budget_is_what_its_calls_leave_of_it()
    {
        let mut budget = WaitBudget::new(25_000);
        assert_eq!(budget.call_timeout(10_000), Some(10_000));
        budget = budget.after_call(9_000_000_000).after_call(9_000_000_000);
        assert_eq!(budget.call_timeout(10_000), Some(7_000));
        budget = budget.after_call(6_999_500_000);
        assert_eq!(budget.call_timeout(10_000), None);
        budget = budget.after_call(u64::MAX);
        assert_eq!(budget.call_timeout(10_000), None);
    }

    // Defect caught: a sub-listing read under another name than the store
    // gives it, a leading zero or a reversed number among them, so a seal
    // with listings past the tenth fails every read through them.
    #[test]
    fn a_sub_listing_is_named_by_its_index_in_decimal()
    {
        let name = |index| listing_name(index).map(|name| name.as_bytes().to_vec());
        assert_eq!(name(0).as_deref(), Some(&b"seal.0"[..]));
        assert_eq!(name(12).as_deref(), Some(&b"seal.12"[..]));
        assert_eq!(name(254).as_deref(), Some(&b"seal.254"[..]));
        assert_eq!(name(MAX_LISTINGS), None);
    }

    // Defect caught: a file of the line's hash but another length, or the
    // line's length but another hash, handed over as the app's.
    #[test]
    fn a_file_is_the_lines_only_with_its_length_and_hash()
    {
        let file = b"the app's data";
        let digest = crypto::sha512(file);
        let length = file.len() as u64;
        assert!(is_line_file(file, length, &digest));
        assert!(!is_line_file(&file[..4], length, &digest));
        assert!(!is_line_file(&file[..4], 4, &digest));
        assert!(!is_line_file(b"the app's dat!", length, &digest));
        assert!(!line_is_readable(0, 16));
        assert!(line_is_readable(16, 16));
        assert!(!line_is_readable(17, 16));
    }

    // Defect caught: a directory server's malformed reply, or a refusal
    // other than an absent name, reported as an app whose store differs
    // from its seal; or an absent file, or one whose directory is a file in
    // the store, reported as a failed call.
    #[test]
    fn only_an_object_the_store_lacks_is_a_file_mismatch()
    {
        use ipc::procmgr_errors::{FILE_MISMATCH, IO_ERROR};
        assert_eq!(lookup_refusal(NsError::NotFound), FILE_MISMATCH);
        assert_eq!(lookup_refusal(NsError::NotADirectory), FILE_MISMATCH);
        assert_eq!(lookup_refusal(NsError::PermissionDenied), IO_ERROR);
        assert_eq!(lookup_refusal(NsError::IoError), IO_ERROR);
    }

    fn attrs<'a>(name: &'a [u8], roles: &[Role], body_hash: [u8; 64]) -> Attributes<'a>
    {
        Attributes {
            body_len: 4,
            security_version: 0,
            roles: RoleSet::of(roles),
            arch: Arch::X86_64,
            body_hash,
            name,
        }
    }

    // Defect caught: an identifier taken from a record outside the app role
    // or over another body, which no record verifies under, spending a
    // verification; one tried twice; or a name that is not an identifier
    // handed to the verifier.
    #[test]
    fn the_identifiers_are_those_of_app_records_over_the_seal_each_once()
    {
        let body = b"root";
        let hash = crypto::sha512(body);
        let other = crypto::sha512(b"other");
        let signature = [0u8; trailer::SIGNATURE_LEN];
        let record = |attrs| RecordSpec {
            signer_key_id: [0; objsig::KEY_ID_LEN],
            attrs,
            certificates: &[],
            signature: &signature,
        };
        let records = [
            record(attrs(b"org.example.one", &[Role::App], hash)),
            record(attrs(b"org.example.data", &[Role::Data], hash)),
            record(attrs(b"org.example.one", &[Role::App], hash)),
            record(attrs(b"org.example.elsewhere", &[Role::App], other)),
            record(attrs(b"Not An Identifier", &[Role::App], hash)),
            record(attrs(b"org.example.two", &[Role::App], hash)),
        ];
        let mut object = vec![0u8; 64 * 1024];
        object[..body.len()].copy_from_slice(body);
        let len = encode_trailer(body, &records, &mut object[body.len()..]).unwrap();
        let signed = split(&object[..body.len() + len]).unwrap();
        let found: Vec<&[u8]> = seal_identifiers(&signed, &hash).iter().collect();
        assert_eq!(found, [&b"org.example.one"[..], b"org.example.two"]);
        assert!(is_seal_body(signed.body(), &hash));
        assert!(!is_seal_body(signed.body(), &other));
    }

    // Defect caught: a hit under the seal hash alone, so a seal verified
    // under one root answers a read under another, or under the root's pin
    // alone, so a seal verified where the root may certify answers a reader
    // whose anchors give it another usage; an entry kept past its turn while
    // a newer one is dropped; or more entries than the bound.
    #[test]
    fn the_seal_cache_keeps_the_last_used_roots_under_hash_pin_and_usage()
    {
        let app = Usage {
            roles: RoleSet::of(&[Role::App]),
            certify: true,
        };
        let direct = Usage {
            certify: false,
            ..app
        };
        let mut cache = SealCache::new();
        let key = |n: u8| ([n; 64], [n.wrapping_add(100); 64]);
        for n in 0..u8::try_from(SEAL_CACHE_LEN).unwrap()
        {
            let (hash, pin) = key(n);
            assert!(cache.insert(&hash, &pin, app, &[n]));
        }
        let (hash0, pin0) = key(0);
        assert_eq!(cache.get(&hash0, &pin0, app), Some(&[0u8][..]));
        assert_eq!(cache.get(&hash0, &pin0, direct), None);
        assert_eq!(cache.get(&hash0, &[7; 64], app), None);
        let (hash9, pin9) = key(9);
        assert!(cache.insert(&hash9, &pin9, app, &[9]));
        assert_eq!(cache.slots.len(), SEAL_CACHE_LEN);
        let (hash1, pin1) = key(1);
        assert_eq!(cache.get(&hash1, &pin1, app), None);
        assert_eq!(cache.get(&hash0, &pin0, app), Some(&[0u8][..]));
        assert_eq!(cache.get(&hash9, &pin9, app), Some(&[9u8][..]));
        assert!(!cache.insert(&hash1, &pin1, app, &vec![0u8; ROOT_MAX + 1]));
    }
}
