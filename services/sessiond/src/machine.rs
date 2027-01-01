// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/machine.rs

//! The machine profiles of a provisioning statement: the configuration
//! reader's records, decoded under the parser rule, and judged as image
//! profiles are and within image policy's ceiling
//! (docs/session-supervision.md § The configuration reader;
//! services/sessiond/docs/configuration.md § Machine profiles).
//!
//! sessiond decodes no text of the statement. Each record is decoded alone
//! (`sessiond_config::record::decode`), which trusts no count, length or
//! mask the reader wrote, and its profile is then judged:
//!
//! - image policy's `machine-config.sections` names `profiles`, and its
//!   `machine-config.profile-fields` names every key the profile sets;
//! - its name is no image profile's, taken or refused, and no other machine
//!   profile's;
//! - image policy's rules over a profile, and sessiond's own, as for an image
//!   profile (`crate::profiles`);
//! - its owner is the one the owner registry records for its name under the
//!   statement's root, or a new one the registry records
//!   (services/sessiond/docs/owner-registry.md);
//! - the rules over the set (`sessiond_config::set::check`), over the image
//!   profiles taken and the machine profiles together, so a machine profile
//!   may require an image profile and use its endpoints.
//!
//! A profile refused is logged and the others go on, as image profiles do.

use held_disk::Wait;
use sessiond_config::launch;
use sessiond_config::policy::{self, MachineConfig, Policy};
use sessiond_config::profile::{self, Profile};
use sessiond_config::record::{self, BUFFER_SIZE, RECORD_SIZE, SPACES_AT};
use sessiond_config::set;
use sessiond_owners::{
    Attached, Key, Kind, Label, OWNER_ID_LEN, Origin, OwnerId, PIN_LEN, Registry, Source,
    admit_machine_profile,
};

use crate::profiles::{Loaded, Machine, Record, Use};

/// What a statement's apply took.
pub struct Judged
{
    /// The machine profiles taken.
    pub machine: Machine,
    /// How many profile records the reader wrote that were refused.
    pub refused: usize,
}

/// Why no record of the buffer is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unjudged
{
    /// The buffer's header did not decode.
    Header(record::Fault),
    /// The image's texts were not kept, so no profile is judged beside them.
    NoTexts,
}

/// Judge the records of `buffer`, a private copy of the reader's, of the
/// statement of `sequence` verified under the root `pin`, beside the image
/// profiles of `loaded`, sessiond holding the test seeds `held` (bit `i` for
/// `sessiond_labels::TEST_SEEDS[i]`), each new owner recorded through `owners`:
/// its profile records, then its space records (`crate::spaces::statement`).
///
/// # Errors
/// [`Unjudged`]; a refused profile is logged and counted instead.
pub fn judge(
    loaded: &Loaded,
    buffer: &[u8; BUFFER_SIZE],
    (sequence, pin): (u64, &[u8; PIN_LEN]),
    held: u8,
    owners: &mut Owners<'_>,
) -> Result<Judged, Unjudged>
{
    let (header, rest) = buffer
        .split_first_chunk::<RECORD_SIZE>()
        .ok_or(Unjudged::Header(record::Fault::Magic))?;
    let counts = record::decode_header(header).map_err(Unjudged::Header)?;
    let count = counts.profiles;
    let policy = policy::decode(&loaded.texts.policy).map_err(|_| Unjudged::NoTexts)?;
    let Some(machine) = policy.machine
    else
    {
        return Err(Unjudged::NoTexts);
    };
    let image: Vec<Profile<'_>> = loaded
        .records
        .iter()
        .zip(&loaded.texts.profiles)
        .filter_map(|(record, text)| profile::decode(record.name.as_bytes(), text).ok())
        .collect();
    if image.len() != loaded.records.len()
    {
        return Err(Unjudged::NoTexts);
    }
    let source = Source {
        origin: Origin::Machine,
        pin: *pin,
    };
    let (records, order) = if machine.admits_section("profiles")
    {
        judge_profiles(
            loaded,
            (&image, &policy, &machine),
            (rest, count),
            (source, held),
            owners,
        )
    }
    else
    {
        if count != 0
        {
            std::os::seraph::log!(
                warn: "image policy admits no machine profile: the statement's {count} are refused"
            );
        }
        (Vec::new(), Vec::new())
    };
    let refused = count.saturating_sub(records.len());
    let slots = buffer
        .get(SPACES_AT..)
        .unwrap_or_default()
        .as_chunks::<RECORD_SIZE>()
        .0;
    let judged = crate::spaces::Statement {
        loaded,
        machine: &records,
        admitted: machine.admits_section("spaces"),
        source,
    };
    let (spaces, _) = crate::spaces::statement(&judged, (slots, counts.spaces), owners);
    Ok(Judged {
        machine: Machine {
            records,
            order,
            sequence,
            spaces,
        },
        refused,
    })
}

/// Judge the first `count` profile records of `rest`, the buffer past its
/// header, beside the image profiles `image` of `loaded`, under image
/// policy `policy` and its `machine` admission, each new owner keyed by
/// `source` and recorded through `owners`, sessiond holding the test seeds
/// `held`: the records taken, and the indices
/// of the machine boot profiles in start order.
fn judge_profiles(
    loaded: &Loaded,
    (image, policy, machine): (&[Profile<'_>], &Policy<'_>, &MachineConfig<'_>),
    (rest, count): (&[u8], usize),
    (source, held): (Source, u8),
    owners: &mut Owners<'_>,
) -> (Vec<Record>, Vec<usize>)
{
    let judge = Judge {
        policy,
        machine,
        labels: &loaded.texts.names,
        source,
        held,
    };
    let mut taken: Vec<(Profile<'_>, OwnerId)> = Vec::new();
    for (index, chunk) in rest
        .as_chunks::<RECORD_SIZE>()
        .0
        .iter()
        .take(count)
        .enumerate()
    {
        if let Some(admitted) = judge.admit(index, chunk, &taken, owners)
            && taken.try_reserve(1).is_ok()
        {
            taken.push(admitted);
        }
    }
    judge_set(loaded, image, &taken, policy)
}

/// What one record is judged against.
struct Judge<'a>
{
    policy: &'a Policy<'a>,
    machine: &'a MachineConfig<'a>,
    /// The name of every image profile, taken or refused.
    labels: &'a [Label],
    /// The statement's origin and root, which key a machine profile's owner.
    source: Source,
    /// The test seeds sessiond holds, bit `i` for
    /// `sessiond_labels::TEST_SEEDS[i]`.
    held: u8,
}

impl Judge<'_>
{
    /// The profile of the record `chunk`, the `index`th, with its owner,
    /// when it is admitted beside `taken`, each new owner recorded in
    /// the registry of `owners`; `None`, logged, otherwise.
    fn admit<'b>(
        &self,
        index: usize,
        chunk: &'b [u8; RECORD_SIZE],
        taken: &[(Profile<'b>, OwnerId)],
        owners: &mut Owners<'_>,
    ) -> Option<(Profile<'b>, OwnerId)>
    {
        let decoded = match record::decode(chunk)
        {
            Ok(decoded) => decoded,
            Err(fault) =>
            {
                std::os::seraph::log!(warn: "machine profile record {index} refused: {fault:?}");
                return None;
            }
        };
        let profile = decoded.profile;
        let name = profile.name;
        let refuse = |why: core::fmt::Arguments<'_>| {
            std::os::seraph::log!(warn: "machine profile {name} refused: {why}");
        };
        if let Some(key) = decoded.first_unadmitted(|key| self.machine.admits_profile_field(key))
        {
            refuse(format_args!(
                "image policy admits no machine profile setting {key}"
            ));
            return None;
        }
        let Some(label) = Label::new(name.as_bytes())
        else
        {
            refuse(format_args!("its name is not a label"));
            return None;
        };
        if admit_machine_profile(&label, self.labels).is_err()
            || taken.iter().any(|(other, _)| other.name == name)
        {
            refuse(format_args!("another profile has its name"));
            return None;
        }
        if let Err(conflict) = policy::check_profile(&profile, self.policy)
        {
            refuse(format_args!("against image policy: {conflict:?}"));
            return None;
        }
        if profile.sets().next().is_none()
        {
            refuse(format_args!("its app leader has no set to start from"));
            return None;
        }
        if profile.lacks_test_seeds(self.held)
        {
            refuse(format_args!("it needs a test seed sessiond does not hold"));
            return None;
        }
        if !launch::bounds_view(profile.memory_max, profile.services_share)
        {
            refuse(format_args!(
                "its view service needs a finite memory_max with services_share below it"
            ));
            return None;
        }
        let key = Key {
            kind: Kind::MachineProfile,
            label,
            source: self.source,
        };
        match owner(owners, key)
        {
            Ok(Attached::Recorded(owner)) => Some((profile, owner)),
            Ok(Attached::Made(owner)) =>
            {
                let hex = owner.hex();
                std::os::seraph::log!(
                    "machine profile {name} given the new owner {}",
                    core::str::from_utf8(&hex).unwrap_or_default()
                );
                Some((profile, owner))
            }
            Err(unowned) =>
            {
                refuse(format_args!("{unowned}"));
                None
            }
        }
    }
}

/// Why [`owner`] gives no owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unowned
{
    /// No owner identifier was drawn.
    NoDraw,
    /// The owner registry gives no owner.
    Registry(sessiond_owners::Refusal),
}

impl core::fmt::Display for Unowned
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::NoDraw => f.write_str("no owner identifier was drawn"),
            Self::Registry(refusal) => write!(f, "the owner registry gives no owner: {refusal:?}"),
        }
    }
}

/// The owner registry, and the wait that a batch of new owners' writes has
/// together, since whoever makes the batch holds the registry's lock until the
/// last is made.
pub struct Owners<'a>
{
    pub registry: &'a mut Registry,
    pub writes: Wait<'static>,
}

/// The owner of `key` that the registry of `owners` records, or a new one drawn
/// at random that it records, writing its file within the batch's wait. The write
/// is of the same bytes over the same file each time, so it may be made twice
/// (`crate::state`).
///
/// # Errors
/// [`Unowned`].
pub fn owner(owners: &mut Owners<'_>, key: Key) -> Result<Attached, Unowned>
{
    let fresh = draw_owner().ok_or(Unowned::NoDraw)?;
    let Owners { registry, writes } = owners;
    registry
        .attach(key, fresh, |file| {
            writes.run(crate::sleeps::unread, || {
                crate::state::write(sessiond_owners::PATH, file)
            })
        })
        .map_err(Unowned::Registry)
}

/// A new owner's identifier, drawn from the kernel's random source; `None`
/// when a draw fails.
fn draw_owner() -> Option<OwnerId>
{
    let mut bytes = [0u8; OWNER_ID_LEN];
    for chunk in bytes.chunks_mut(8)
    {
        let word = syscall::random_u64().ok()?.to_le_bytes();
        chunk.copy_from_slice(word.get(..chunk.len())?);
    }
    Some(OwnerId::from_bytes(bytes))
}

/// Judge the set of the image profiles `image`, by their records' indices in
/// `loaded`, and the machine profiles `taken` (`set::check`), log each
/// machine profile it refuses, and keep a record of each other: the records,
/// which take the indices after the image profiles', and the indices of the
/// machine boot profiles in start order. The image profiles passed the same
/// rules alone, and a member added refuses none of them.
fn judge_set(
    loaded: &Loaded,
    image: &[Profile<'_>],
    taken: &[(Profile<'_>, OwnerId)],
    policy: &Policy<'_>,
) -> (Vec<Record>, Vec<usize>)
{
    let base = loaded.records.len();
    let owners: Vec<[u8; OWNER_ID_LEN]> = loaded
        .records
        .iter()
        .map(|record| record.owner.to_bytes())
        .chain(taken.iter().map(|(_, owner)| owner.to_bytes()))
        .collect();
    let profiles: Vec<&Profile<'_>> = image.iter().chain(taken.iter().map(|(p, _)| p)).collect();
    let members: Vec<set::Member<'_>> = profiles
        .iter()
        .zip(&owners)
        .map(|(profile, owner)| set::Member::new(profile, owner))
        .collect();
    let mut faults = vec![None; members.len()];
    let mut order = vec![0usize; members.len()];
    let placed = set::check(&members, policy, &mut faults, &mut order).unwrap_or(0);
    // The index each taken machine profile's record has, `None` for one
    // refused.
    let mut index = vec![None; taken.len()];
    let mut records = Vec::new();
    for (((profile, owner), fault), slot) in taken
        .iter()
        .zip(faults.get(base..).unwrap_or_default())
        .zip(index.iter_mut())
    {
        match fault
        {
            Some(set::Fault::Requires(required)) => std::os::seraph::log!(
                warn: "machine profile {} refused: it requires {required}, which no boot profile taken is",
                profile.name
            ),
            Some(set::Fault::Uses(endpoint)) => std::os::seraph::log!(
                warn: "machine profile {} refused: it uses {endpoint}, which no profile taken serves it",
                profile.name
            ),
            Some(set::Fault::Cycle) => std::os::seraph::log!(
                warn: "machine profile {} refused: its requirements form a cycle",
                profile.name
            ),
            None =>
            {
                *slot = Some(base.saturating_add(records.len()));
                records.push(crate::profiles::record(profile, *owner, policy));
            }
        }
    }
    // The index of the record of the member named `name`.
    let index_of = |name: &str| {
        let at = profiles.iter().position(|p| p.name == name)?;
        if at < base
        {
            Some(at)
        }
        else
        {
            index.get(at.saturating_sub(base)).copied().flatten()
        }
    };
    let mut requires = Vec::new();
    let mut uses = Vec::new();
    for ((profile, _), slot) in taken.iter().zip(&index)
    {
        if slot.is_none()
        {
            continue;
        }
        requires.push(profile.requires().filter_map(index_of).collect::<Vec<_>>());
        uses.push(
            profile
                .uses()
                .filter_map(|used| {
                    let server = index_of(used.profile)?;
                    let endpoints = match server.checked_sub(base)
                    {
                        None => &loaded.records.get(server)?.endpoints,
                        Some(at) => &records.get(at)?.endpoints,
                    };
                    let endpoint = endpoints.iter().position(|e| e == used.endpoint)?;
                    Some(Use {
                        name: String::from(used.name),
                        server,
                        endpoint,
                        rights: ipc::badge::Rights::from_raw(used.rights)?,
                    })
                })
                .collect::<Vec<_>>(),
        );
    }
    for ((record, requires), uses) in records.iter_mut().zip(requires).zip(uses)
    {
        record.requires = requires;
        record.uses = uses;
    }
    let order = order
        .get(..placed)
        .unwrap_or_default()
        .iter()
        .filter_map(|&at| at.checked_sub(base))
        .filter_map(|at| index.get(at).copied().flatten())
        .collect();
    (records, order)
}
