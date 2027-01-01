// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/spaces.rs

//! Spaces (docs/filesystem-layout.md § Owners): storage with an owner of its
//! own, defined by the image's spaces file ([`SPACES_PATH`]) or a
//! provisioning statement's, and granted to profiles by name
//! (services/sessiond/docs/configuration.md § Spaces).
//!
//! The image's file is read at start through procmgr's verified read in the
//! configuration role, and a grant names an image profile taken. A
//! statement's spaces reach sessiond as the configuration reader's space
//! records (`sessiond_config::record::decode_space`), only when image
//! policy's `machine-config.sections` names `spaces`, and a grant names an
//! image profile or a machine profile taken. A space that shares the name of
//! a space the image's file defines is refused, whether the image's was taken
//! or not: the image's keeps the name. Each space taken is
//! given the owner the owner registry records for its name under its source,
//! or a new one the registry records
//! (services/sessiond/docs/owner-registry.md). A grant that names no profile
//! taken, and a space left with no grant, are refused, each logged; the
//! others go on.

use std::io;

use sessiond_config::SPACES_PATH;
use sessiond_config::record::{self, RECORD_SIZE};
use sessiond_owners::{Attached, Key, Kind, Label, Origin, Registry, Source};

use namespace_protocol::rights::{self, NamespaceRights};
use sessiond_table::OwnerStorage;

use crate::machine::Owners;
use crate::profiles::{Loaded, Record, Space};

/// The rights of a space's root granted for read alone: look up, list, stat
/// and read, no write and no change to a directory.
const READ_ONLY: u32 = rights::LOOKUP | rights::READDIR | rights::STAT | rights::READ;

/// The roots of the spaces granted to the profile `record` that `vfsd` mints
/// (`OWNER_ROOT`) on the vfsd session `session`, each at its grant's rights
/// and named by its space's name: none for a profile whose sessions keep no
/// owner storage. A root vfsd refuses is logged and left out, and the session
/// opens without that space.
pub fn roots<'a>(
    vfsd: &crate::vfsd::Vfsd,
    loaded: &'a Loaded,
    session: u64,
    record: &Record,
) -> Vec<(&'a str, u64)>
{
    let mut roots = Vec::new();
    if record.owner_storage == OwnerStorage::Unused
    {
        return roots;
    }
    for (space, read_only) in loaded.spaces_of(&record.name)
    {
        let granted = if read_only
        {
            NamespaceRights::from_raw(READ_ONLY)
        }
        else
        {
            NamespaceRights::ALL
        };
        match vfsd.owner_root_at(session, space.owner.to_bytes(), granted)
        {
            Ok(root) if roots.try_reserve(1).is_ok() => roots.push((space.name.as_str(), root)),
            Ok(root) =>
            {
                let _ = syscall::cap_delete(root);
            }
            Err(code) => std::os::seraph::log!(
                warn: "a session of {}: space {} left out, vfsd refused its root, code {code:#x}",
                record.name,
                space.name
            ),
        }
    }
    roots
}

/// Take the image's spaces into `loaded`: those of [`SPACES_PATH`], each
/// granted to the image profiles of `loaded` it names, its owner found or
/// made in `registry`, and the name of every space the file defines, taken
/// or refused. An image with no such file has none; a file not read or
/// refused is logged and gives none. The writes that record new owners are
/// bounded together ([`crate::trust::bounded`]): once the bound passes, a
/// space whose owner is not recorded is refused.
pub fn image(loaded: &mut Loaded, registry: &mut Registry)
{
    let data = match crate::profiles::read(SPACES_PATH)
    {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{SPACES_PATH} not read, no image space is taken: {:?}", e.kind());
            return;
        }
    };
    let spaces = match sessiond_config::spaces::decode(data.bytes())
    {
        Ok(spaces) => spaces,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "{SPACES_PATH} refused at line {}, no image space is taken: {:?}",
                e.line,
                e.kind
            );
            return;
        }
    };
    let source = Source {
        origin: Origin::Image,
        pin: *data.root_pin(),
    };
    let mut taken = Vec::new();
    let mut names = Vec::new();
    let mut owners = Owners {
        registry,
        writes: crate::trust::state_wait(),
    };
    for space in spaces.spaces()
    {
        if names.try_reserve(1).is_ok()
        {
            names.push(String::from(space.name));
        }
        let grants = grants(
            &space,
            |name| loaded.records.iter().any(|r| r.name == name),
            |name| held(taken.iter(), name),
        );
        if let Some(space) = take(space.name, grants, source, &mut owners)
            && taken.try_reserve(1).is_ok()
        {
            taken.push(space);
        }
    }
    loaded.spaces = taken;
    loaded.image_space_names = names;
}

/// What a statement's spaces are judged against.
pub struct Statement<'a>
{
    /// The image's profiles and spaces.
    pub loaded: &'a Loaded,
    /// The statement's machine profiles taken.
    pub machine: &'a [Record],
    /// Whether image policy's `machine-config.sections` names `spaces`.
    pub admitted: bool,
    /// The statement's origin and root, which key a space's owner.
    pub source: Source,
}

/// The spaces of the first `count` space records of `slots`, the reader's,
/// judged by `statement`, each owner found or made through `owners`: those
/// taken, and how many records were refused.
pub fn statement(
    statement: &Statement<'_>,
    (slots, count): (&[[u8; RECORD_SIZE]], usize),
    owners: &mut Owners<'_>,
) -> (Vec<Space>, usize)
{
    if !statement.admitted
    {
        if count != 0
        {
            std::os::seraph::log!(
                warn: "image policy admits no space of a statement: the statement's {count} are refused"
            );
        }
        return (Vec::new(), count);
    }
    let profile_taken = |name: &str| {
        statement.loaded.records.iter().any(|r| r.name == name)
            || statement.machine.iter().any(|r| r.name == name)
    };
    let mut taken: Vec<Space> = Vec::new();
    for (index, slot) in slots.iter().take(count).enumerate()
    {
        let space = match record::decode_space(slot)
        {
            Ok(space) => space,
            Err(fault) =>
            {
                std::os::seraph::log!(warn: "space record {index} refused: {fault:?}");
                continue;
            }
        };
        let name = space.name;
        if statement
            .loaded
            .image_space_names
            .iter()
            .any(|image| image == name)
        {
            std::os::seraph::log!(
                warn: "space {name} of the statement refused: an image space has its name"
            );
            continue;
        }
        if taken.iter().any(|other| other.name == name)
        {
            std::os::seraph::log!(warn: "space {name} of the statement refused: another space has its name");
            continue;
        }
        let grants = grants(&space, profile_taken, |profile| {
            held(statement.loaded.spaces.iter().chain(&taken), profile)
        });
        if let Some(space) = take(name, grants, statement.source, owners)
            && taken.try_reserve(1).is_ok()
        {
            taken.push(space);
        }
    }
    let refused = count.min(slots.len()).saturating_sub(taken.len());
    (taken, refused)
}

/// How many of `spaces` are granted to the profile `profile`.
fn held<'s>(spaces: impl Iterator<Item = &'s Space>, profile: &str) -> usize
{
    spaces
        .filter(|space| space.grants.iter().any(|(name, _)| name == profile))
        .count()
}

/// The grants of `space` that `judge_grant` keeps, `taken` saying whether
/// a profile of the grant's name was taken and `held` how many spaces are
/// granted to it already, each as its profile's name and whether for read
/// alone; each other is logged.
fn grants(
    space: &sessiond_config::spaces::Space<'_>,
    taken: impl Fn(&str) -> bool,
    held: impl Fn(&str) -> usize,
) -> Vec<(String, bool)>
{
    use sessiond_config::spaces::{SPACES_MAX, Unheld, judge_grant};
    let mut kept = Vec::new();
    for grant in space.grants()
    {
        let (name, profile) = (space.name, grant.profile);
        match judge_grant(taken(profile).then(|| held(profile)))
        {
            Ok(()) =>
            {}
            Err(Unheld::NoProfile) =>
            {
                std::os::seraph::log!(
                    warn: "space {name}: its grant to {profile} refused: no profile {profile} was taken"
                );
                continue;
            }
            Err(Unheld::Full) =>
            {
                std::os::seraph::log!(
                    warn: "space {name}: its grant to {profile} refused: {profile} holds {SPACES_MAX} spaces already"
                );
                continue;
            }
        }
        if kept.try_reserve(1).is_ok()
        {
            kept.push((String::from(grant.profile), grant.read_only));
        }
    }
    kept
}

/// The space `name` with `grants`, defined under `source`, its owner found
/// or made through `owners`; `None`, logged, when it has no grant or no owner.
fn take(
    name: &str,
    grants: Vec<(String, bool)>,
    source: Source,
    owners: &mut Owners<'_>,
) -> Option<Space>
{
    let refuse = |why: core::fmt::Arguments<'_>| {
        std::os::seraph::log!(warn: "space {name} refused: {why}");
    };
    if grants.is_empty()
    {
        refuse(format_args!("no profile taken holds it"));
        return None;
    }
    let Some(label) = Label::new(name.as_bytes())
    else
    {
        refuse(format_args!("its name is not a label"));
        return None;
    };
    let key = Key {
        kind: Kind::Space,
        label,
        source,
    };
    let owner = match crate::machine::owner(owners, key)
    {
        Ok(Attached::Recorded(owner)) => owner,
        Ok(Attached::Made(owner)) =>
        {
            let hex = owner.hex();
            std::os::seraph::log!(
                "space {name} given the new owner {}",
                core::str::from_utf8(&hex).unwrap_or_default()
            );
            owner
        }
        Err(unowned) =>
        {
            refuse(format_args!("{unowned}"));
            return None;
        }
    };
    let mut kept = String::new();
    if kept.try_reserve_exact(name.len()).is_err()
    {
        refuse(format_args!("no memory to keep it"));
        return None;
    }
    kept.push_str(name);
    Some(Space {
        name: kept,
        owner,
        grants,
    })
}
