// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/profiles.rs

//! The image's profiles, image policy and image grants, read once at start
//! through procmgr's verified read in the configuration role
//! (services/sessiond/docs/configuration.md), and judged: what sessiond keeps
//! of each profile it takes ([`Record`]), and the order the boot profiles
//! start in.
//!
//! A file procmgr refuses, or that its decoder refuses, is logged naming its
//! path and changes nothing; so is a profile that image policy, the set of
//! profiles or sessiond itself refuses. Each profile taken is given its owner,
//! derived from the pin of the root that verified its file and its name
//! (docs/filesystem-layout.md § Owners), so it reads no stored state. Image
//! policy that cannot be read is logged and taken as empty: no interface
//! opens a profile, every rank is 0, and the shutdown grace is clamped to
//! `SHUTDOWN_GRACE_CEILING_MS` less `policy::SHUTDOWN_DESTROY_MARGIN_MS`
//! alone.

use std::fs;
use std::io;
use std::os::seraph::fs::DirEntryExt;
use std::os::seraph::{VerifiedData, VerifiedRole, namespace_lookup_file, read_verified};
use std::sync::OnceLock;

use objsig::{INDEX_NAME, Index};
use sessiond_config::launch::{self, Budget};
use sessiond_config::profile::{
    self, Administration, EndpointRestart, Leader, OnExit, Persist, Preset, Profile, Restart,
    Start, Trust,
};
use sessiond_config::{grants, policy, set};

use ipc::badge::Rights;
use sessiond_config::{
    GRANTS_DIR, GRANTS_SUFFIX, MACHINE_GRANTS_PATH, POLICY_PATH, PROFILE_SUFFIX, PROFILES_DIR,
};
use sessiond_owners::{Label, OwnerId};
use sessiond_table::OwnerStorage;
use unnamed_files::{MAX_DIR_ENTRIES, scan};

/// What sessiond keeps of a profile it took.
pub struct Record
{
    /// The profile's name.
    pub name: String,
    /// The owner of its sessions' persistent storage, derived from the
    /// profile (`OwnerId::of_image_profile`).
    pub owner: OwnerId,
    /// Its sessions' leader.
    pub leader: LeaderRecord,
    /// When its sessions start.
    pub start: Start,
    /// Its preset: a server's session view holds only what its leader's
    /// entry is composed to (`viewd_labels::VIEW_SERVER`).
    pub preset: Preset,
    /// The indices of the profiles it requires.
    pub requires: Vec<usize>,
    /// Its sessions' budget nodes.
    pub budget: Budget,
    /// Its restart limit and backoff; `None` when it does not restart.
    pub restart: Option<Restart>,
    /// The shutdown step's wait for its sessions, clamped
    /// (`policy::shutdown_grace_ms`).
    pub grace_ms: u64,
    /// How long a session of it hung up by the loss of owner storage has
    /// before it is ended: its `hangup_grace`, in milliseconds.
    pub hangup_ms: u64,
    /// Whether its sessions use owner storage, so none starts while no mount
    /// is at `/data/owners`: those of a profile of `persist = none` keep
    /// their owner's storage in the view service's memory instead.
    pub owner_storage: OwnerStorage,
    /// Its sessions run from private images of their programs.
    pub private_image: bool,
    /// Its sessions' processes may declare themselves undebuggable or
    /// core-less.
    pub debug_opt_out: bool,
    /// Its sessions' processes of an entry carrying `runs-unsealed`, below
    /// the leader, may create agents: its `unsealed`.
    pub unsealed: bool,
    /// The log entries a reader of its sessions is shown: its `log_scope` as
    /// its text states it, which each open of a session's log endpoint
    /// resolves to the session's read scope
    /// (`sessiond_config::profile::LogScope::read_scope`).
    pub log_scope: String,
    /// Its rank `r` in image policy.
    pub rank: u32,
    /// The install paths of its sessions' sets, in the profile's order,
    /// which the view service's `INIT` names.
    pub sets: Vec<String>,
    /// The SHA-512 of its image grants' body, when the signed index of
    /// [`GRANTS_DIR`] names its grants file and that file decoded: its
    /// sessions' `INIT` names it (`viewd_labels::VIEW_GRANTS`), and the
    /// view service takes no other body.
    pub grants: Option<[u8; 64]>,
    /// The ids of the interfaces image policy binds it to.
    pub interfaces: Vec<String>,
    /// The ids of the interfaces whose recovery console image policy names
    /// it: opened in place of a profile that uses owner storage while no
    /// mount is at `/data/owners`.
    pub recovers: Vec<String>,
    /// The names of the endpoints its sessions serve, in its `endpoints`
    /// order.
    pub endpoints: Vec<String>,
    /// Whether each restart keeps its endpoints or renews them, its
    /// `endpoint_restart` (`crate::endpoints`).
    pub endpoint_restart: EndpointRestart,
    /// The test seeds its sessions' view service receives by name
    /// (`NAMED_CAPS`) and grants to a launch whose grant names them, bit `i`
    /// for `sessiond_labels::TEST_SEEDS[i]`: its `seeds`. No leader receives
    /// one.
    pub seeds: u8,
    /// What sessiond does when its leader ends: its `on_exit`.
    pub on_exit: OnExit,
    /// The trust scopes its sessions accept: its `trust`. A session's tree
    /// is given the machine scope only when it names that scope
    /// (`crate::trust`).
    pub trust: Trust,
    /// The endpoints its sessions are clients of, in its `uses` order;
    /// filled after the records, as `requires` is.
    pub uses: Vec<Use>,
    /// What of the machine its sessions administer: its `administration`.
    /// A session of `machine` is handed the crash-read capability
    /// (`Sessiond::open_view`).
    pub administration: Administration,
}

/// An endpoint a profile uses.
pub struct Use
{
    /// `<profile>:<endpoint>`, the name its SEND arrives under, or its resolver
    /// when the server's `endpoint_restart` is `revoke`.
    pub name: String,
    /// The index of the record of the profile serving it.
    pub server: usize,
    /// The index of the endpoint in that record's `endpoints`.
    pub endpoint: usize,
    /// The rights the badge of its SEND carries.
    pub rights: Rights,
}

/// What a session's leader is created from: an app's entry, created by
/// `CREATE_FROM_APP` from the row of the session's sets naming the app.
pub struct LeaderRecord
{
    /// The app's identifier.
    pub identifier: String,
    /// The entry's name.
    pub entry: String,
}

impl Record
{
    /// Whether its sessions' processes may opt out of debug and core: its
    /// `debug_opt_out`.
    pub const fn opt_out(&self) -> crate::calls::OptOut
    {
        if self.debug_opt_out
        {
            crate::calls::OptOut::Allowed
        }
        else
        {
            crate::calls::OptOut::Denied
        }
    }

    /// Whether its sessions' processes may create agents: its `unsealed`.
    pub const fn unsealed(&self) -> crate::calls::Unsealed
    {
        if self.unsealed
        {
            crate::calls::Unsealed::Allowed
        }
        else
        {
            crate::calls::Unsealed::Denied
        }
    }

    /// Whether image policy binds the profile to the interface `id`.
    pub fn binds(&self, id: &str) -> bool
    {
        self.interfaces.iter().any(|bound| bound == id)
    }

    /// Whether image policy names the profile the recovery console of the
    /// interface `id`.
    pub fn recovers(&self, id: &str) -> bool
    {
        self.recovers.iter().any(|recovered| recovered == id)
    }
}

/// The profiles sessiond took, and the order the boot profiles start in.
///
/// A profile's index names it for the life of sessiond: the image profiles
/// take the first indices, at start, and the machine profiles of the
/// statement sessiond applies the indices after them, once
/// (`crate::machine`); no profile is removed.
#[derive(Default)]
pub struct Loaded
{
    /// Every image profile taken, by its index.
    pub records: Vec<Record>,
    /// The indices of the image's boot profiles, in start order.
    pub order: Vec<usize>,
    /// Image policy's admission of the machine's statement; `None` when it
    /// admits none.
    pub machine: Option<crate::trust::Admission>,
    /// What a statement's machine profiles are judged beside: kept only when
    /// image policy admits a statement.
    pub texts: Texts,
    /// The machine profiles of the statement sessiond applied, set once.
    pub statement: OnceLock<Machine>,
    /// The SHA-512 of image policy's grants ceiling, when it decoded and
    /// image policy admits a statement whose sections name its grants: each
    /// session given the statement has its view service read the
    /// statement's grants of its profile and take the ceiling at this
    /// digest (`viewd_labels::VIEW_MACHINE_GRANTS`).
    pub ceiling: Option<[u8; 64]>,
    /// The image's spaces taken, ascending by name (`crate::spaces`).
    pub spaces: Vec<Space>,
    /// The name of every space the image's spaces file defines, taken or
    /// refused: a statement's space of one of them is refused
    /// (`crate::spaces`).
    pub image_space_names: Vec<String>,
}

/// A space sessiond took (docs/filesystem-layout.md § Owners): its name, its
/// owner, and the profiles it is granted to.
pub struct Space
{
    /// The space's name, which places it at `/spaces/<name>`.
    pub name: String,
    /// The space's owner, which the owner registry records.
    pub owner: OwnerId,
    /// Each grant: the name of a profile taken, and whether for read alone.
    pub grants: Vec<(String, bool)>,
}

/// The texts a statement's machine profiles are judged beside, each kept as
/// procmgr verified it: image policy's, and each image profile's taken, by
/// its record's index, which the judge decodes again.
#[derive(Default)]
pub struct Texts
{
    /// Image policy's text; empty when it was not read.
    pub policy: Vec<u8>,
    /// Each image profile's text, by its record's index.
    pub profiles: Vec<Vec<u8>>,
    /// The name of every profile the signed index of [`PROFILES_DIR`] names,
    /// taken or refused: a machine profile of one of them is refused
    /// (`crate::machine`), so a refused image profile's name, which image
    /// policy may bind, is not the statement's to take.
    pub names: Vec<Label>,
}

/// The machine profiles sessiond applied, by their index less the image
/// profiles' count.
pub struct Machine
{
    /// Every machine profile taken.
    pub records: Vec<Record>,
    /// The indices of the machine boot profiles, in start order.
    pub order: Vec<usize>,
    /// The `sequence` of the statement they came from.
    pub sequence: u64,
    /// The statement's spaces taken, ascending by name: none shares a name
    /// with an image space (`crate::spaces`).
    pub spaces: Vec<Space>,
}

impl Loaded
{
    /// The record of the profile of index `profile`, an image profile's or
    /// a machine profile's.
    pub fn record(&self, profile: usize) -> Option<&Record>
    {
        self.records.get(profile).or_else(|| {
            let at = profile.checked_sub(self.records.len())?;
            self.statement.get()?.records.get(at)
        })
    }

    /// Every profile's record, by its index: the image profiles', then the
    /// machine profiles'.
    pub fn all(&self) -> impl Iterator<Item = &Record>
    {
        let machine = self
            .statement
            .get()
            .map_or(&[][..], |m| m.records.as_slice());
        self.records.iter().chain(machine)
    }

    /// Each space granted to the profile named `profile`, the image's then
    /// the statement's, with whether for read alone.
    pub fn spaces_of<'a, 'p>(
        &'a self,
        profile: &'p str,
    ) -> impl Iterator<Item = (&'a Space, bool)> + use<'a, 'p>
    {
        let machine = self
            .statement
            .get()
            .map_or(&[][..], |m| m.spaces.as_slice());
        self.spaces.iter().chain(machine).filter_map(move |space| {
            let (_, read_only) = space.grants.iter().find(|(name, _)| name == profile)?;
            Some((space, *read_only))
        })
    }

    /// The index of the profile named `name`.
    pub fn find(&self, name: &[u8]) -> Option<usize>
    {
        self.all().position(|r| r.name.as_bytes() == name)
    }
}

/// Read image policy, the image profiles and the image grants, and judge
/// them, sessiond holding the test seeds `held` (bit `i` for
/// `sessiond_labels::TEST_SEEDS[i]`): the profiles taken and the order of
/// the boot profiles. Allocation failures refuse the file or profile they
/// meet, logged.
pub fn load(held: u8) -> Loaded
{
    let policy_data = match read(POLICY_PATH)
    {
        Ok(data) => Some(data),
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "{POLICY_PATH} not read, no interface opens a profile: {:?}",
                e.kind()
            );
            None
        }
    };
    let policy = match policy::decode(policy_data.as_ref().map_or(&[][..], VerifiedData::bytes))
    {
        Ok(policy) => policy,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "{POLICY_PATH} refused at line {}, no interface opens a profile: {:?}",
                e.line,
                e.kind
            );
            // The empty text decodes.
            policy::decode(b"").unwrap_or_else(|_| unreachable_policy())
        }
    };
    let (names, files) = read_profiles();
    let mut taken: Vec<(Profile<'_>, OwnerId)> = Vec::new();
    for (name, data) in &files
    {
        let Some(profile) = judge(name, data, &policy, held)
        else
        {
            continue;
        };
        let Some(owner) = owner(name, data)
        else
        {
            continue;
        };
        if taken.try_reserve(1).is_err()
        {
            std::os::seraph::log!(warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX}: no memory to keep it");
            continue;
        }
        taken.push((profile, owner));
    }
    let mut loaded = Loaded {
        machine: policy.machine.as_ref().map(crate::trust::Admission::of),
        ..judge_set(&taken, &policy)
    };
    if loaded.machine.is_some()
    {
        loaded.texts = keep_texts(&loaded.records, policy_data.as_ref(), &files, names);
    }
    read_grants(&mut loaded);
    let ceiling = read_machine_grants();
    // A statement's grants reach a session only when image policy admits a
    // statement whose sections name them, and under a ceiling that decoded.
    if policy
        .machine
        .as_ref()
        .is_some_and(|machine| machine.admits_section("grants"))
    {
        loaded.ceiling = ceiling;
    }
    loaded
}

/// Copies of image policy's text `policy` and of the text in `files` of each
/// profile of `records`, by its index, which a statement's apply decodes
/// again, with `names`, the image profiles' names. A copy not made, or names
/// not known (`None`), is logged, and leaves no text kept: no machine profile
/// is taken then (`crate::machine`).
fn keep_texts(
    records: &[Record],
    policy: Option<&VerifiedData>,
    files: &[(String, VerifiedData)],
    names: Option<Vec<Label>>,
) -> Texts
{
    let Some(names) = names
    else
    {
        std::os::seraph::log!(warn: "the image profiles' names are not known: no machine profile is taken");
        return Texts::default();
    };
    let copy = |bytes: &[u8]| {
        let mut kept = Vec::new();
        kept.try_reserve_exact(bytes.len()).ok()?;
        kept.extend_from_slice(bytes);
        Some(kept)
    };
    let mut profiles = Vec::new();
    let kept = profiles.try_reserve_exact(records.len()).is_ok()
        && records.iter().all(|record| {
            files
                .iter()
                .find(|(name, _)| *name == record.name)
                .and_then(|(_, data)| copy(data.bytes()))
                .map(|text| profiles.push(text))
                .is_some()
        });
    if let (true, Some(policy)) = (kept, copy(policy.map_or(&[][..], VerifiedData::bytes)))
    {
        Texts {
            policy,
            profiles,
            names,
        }
    }
    else
    {
        std::os::seraph::log!(warn: "no memory to keep the image's texts: no machine profile is taken");
        Texts::default()
    }
}

/// The empty policy's decode cannot fail; this stands in for its error arm.
fn unreachable_policy() -> policy::Policy<'static>
{
    std::os::seraph::log!(error: "the empty image policy did not decode");
    crate::setup_failed()
}

/// Decode the profile `name` from `data` and judge it alone, against
/// `policy` and against the test seeds sessiond holds, `held`: the
/// profile, or `None`, logged.
fn judge<'a>(
    name: &'a str,
    data: &'a VerifiedData,
    policy: &policy::Policy<'_>,
    held: u8,
) -> Option<Profile<'a>>
{
    let profile = match profile::decode(name.as_bytes(), data.bytes())
    {
        Ok(profile) => profile,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused at line {}: {:?}",
                e.line,
                e.kind
            );
            return None;
        }
    };
    if let Err(conflict) = policy::check_profile(&profile, policy)
    {
        std::os::seraph::log!(
            warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused against image policy: {conflict:?}"
        );
        return None;
    }
    if profile.sets().next().is_none()
    {
        // The leader is created from the row of its session's sets that
        // names its app.
        let Leader { identifier, entry } = profile.leader;
        std::os::seraph::log!(
            warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused: its app leader ({identifier} {entry}) has no set to start from"
        );
        return None;
    }
    if profile.lacks_test_seeds(held)
    {
        // Only sessiond's usertest-image recipe seeds it with the test seeds
        // (`sessiond_labels::TEST_SEEDS_ARG`).
        std::os::seraph::log!(
            warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused: it needs a test seed sessiond does not hold"
        );
        return None;
    }
    if !launch::bounds_view(profile.memory_max, profile.services_share)
    {
        // Every session runs a view service in its services node.
        std::os::seraph::log!(
            warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused: its view service needs a finite memory_max with services_share below it"
        );
        return None;
    }
    Some(profile)
}

/// The owner of the image profile `name`, whose file procmgr verified as
/// `data`: derived from the pin of the root that verified it and the name;
/// `None`, logged, for a name that is not a label, which the decoder's name
/// form excludes.
fn owner(name: &str, data: &VerifiedData) -> Option<OwnerId>
{
    let Some(label) = Label::new(name.as_bytes())
    else
    {
        std::os::seraph::log!(warn: "{PROFILES_DIR}/{name}{PROFILE_SUFFIX} refused: its name is not a label");
        return None;
    };
    Some(OwnerId::of_image_profile(data.root_pin(), &label))
}

/// Judge the set `taken`, each profile with its owner (`set::check`), log
/// each profile it refuses, and keep a record of each other.
fn judge_set(taken: &[(Profile<'_>, OwnerId)], policy: &policy::Policy<'_>) -> Loaded
{
    let owners: Vec<_> = taken.iter().map(|(_, owner)| owner.to_bytes()).collect();
    let members: Vec<set::Member<'_>> = taken
        .iter()
        .zip(&owners)
        .map(|((p, _), owner)| set::Member::new(p, owner))
        .collect();
    let mut faults = vec![None; members.len()];
    let mut order = vec![0usize; members.len()];
    let placed = set::check(&members, policy, &mut faults, &mut order).unwrap_or(0);
    // The index each taken profile's record has, `None` for one refused.
    let mut index = vec![None; taken.len()];
    let mut records = Vec::new();
    for (((profile, owner), fault), slot) in taken.iter().zip(&faults).zip(index.iter_mut())
    {
        match fault
        {
            Some(set::Fault::Requires(required)) =>
            {
                std::os::seraph::log!(
                    warn: "{PROFILES_DIR}/{}{PROFILE_SUFFIX} refused: it requires {required}, which no boot profile taken is",
                    profile.name
                );
            }
            Some(set::Fault::Uses(endpoint)) =>
            {
                std::os::seraph::log!(
                    warn: "{PROFILES_DIR}/{}{PROFILE_SUFFIX} refused: it uses {endpoint}, which no profile taken serves it",
                    profile.name
                );
            }
            Some(set::Fault::Cycle) =>
            {
                std::os::seraph::log!(
                    warn: "{PROFILES_DIR}/{}{PROFILE_SUFFIX} refused: its requirements form a cycle",
                    profile.name
                );
            }
            None =>
            {
                *slot = Some(records.len());
                records.push(record(profile, *owner, policy));
            }
        }
    }
    // Every required profile was taken (`set::check`).
    for ((profile, _), slot) in taken.iter().zip(&index)
    {
        let Some(at) = *slot
        else
        {
            continue;
        };
        let requires = profile
            .requires()
            .filter_map(|name| taken.iter().position(|(p, _)| p.name == name))
            .filter_map(|i| index.get(i).copied().flatten())
            .collect();
        if let Some(record) = records.get_mut(at)
        {
            record.requires = requires;
        }
    }
    // Every use is served by a taken profile (`set::check`).
    for ((profile, _), slot) in taken.iter().zip(&index)
    {
        let Some(at) = *slot
        else
        {
            continue;
        };
        let uses = profile
            .uses()
            .filter_map(|used| {
                let server = records.iter().position(|r| r.name == used.profile)?;
                let endpoint = records
                    .get(server)?
                    .endpoints
                    .iter()
                    .position(|e| e == used.endpoint)?;
                Some(Use {
                    name: String::from(used.name),
                    server,
                    endpoint,
                    rights: Rights::from_raw(used.rights)?,
                })
            })
            .collect();
        if let Some(record) = records.get_mut(at)
        {
            record.uses = uses;
        }
    }
    let order = order
        .get(..placed)
        .unwrap_or_default()
        .iter()
        .filter_map(|&i| index.get(i).copied().flatten())
        .collect();
    Loaded {
        records,
        order,
        ..Loaded::default()
    }
}

/// The record of the taken profile `profile`, of the owner `owner`; its
/// `requires` filled after.
pub fn record(profile: &Profile<'_>, owner: OwnerId, policy: &policy::Policy<'_>) -> Record
{
    let Leader { identifier, entry } = profile.leader;
    let leader = LeaderRecord {
        identifier: String::from(identifier),
        entry: String::from(entry),
    };
    Record {
        name: String::from(profile.name),
        owner,
        leader,
        start: profile.start,
        preset: profile.preset,
        requires: Vec::new(),
        budget: launch::budget(profile.memory_max, profile.services_share),
        restart: profile.restart,
        grace_ms: policy::shutdown_grace_ms(profile, policy),
        hangup_ms: profile.hangup_grace_ms,
        owner_storage: match profile.persist
        {
            Persist::Owner => OwnerStorage::Used,
            Persist::None => OwnerStorage::Unused,
        },
        private_image: profile.private_image,
        debug_opt_out: profile.debug_opt_out,
        unsealed: profile.unsealed,
        log_scope: String::from(profile.log_scope_value()),
        rank: policy.rank(profile.name),
        sets: profile.sets().map(String::from).collect(),
        grants: None,
        interfaces: policy
            .interfaces()
            .filter_map(|(id, mut profiles)| {
                profiles
                    .any(|p| p == profile.name)
                    .then(|| String::from(id))
            })
            .collect(),
        recovers: policy
            .lines()
            .filter_map(|line| match line
            {
                policy::Line::Recovery {
                    id,
                    profile: recovery,
                } => (recovery == profile.name).then(|| String::from(id)),
                policy::Line::Interface { .. }
                | policy::Line::Rank { .. }
                | policy::Line::ShutdownGraceMax(_)
                | policy::Line::Clients { .. }
                | policy::Line::MachineConfig(_)
                | policy::Line::MachineTrust(_)
                | policy::Line::OwnerTrust(_)
                | policy::Line::Ceiling { .. } => None,
            })
            .collect(),
        endpoints: profile
            .endpoints()
            .map(|declared| String::from(declared.endpoint))
            .collect(),
        endpoint_restart: profile.endpoint_restart,
        uses: Vec::new(),
        seeds: profile.seeds,
        on_exit: profile.on_exit,
        trust: profile.trust,
        administration: profile.administration,
    }
}

/// The names of the profiles whose files the signed index of
/// [`PROFILES_DIR`] names, `None` when the index was not read or the names not
/// kept, and those files, each with its profile's name; a file not read is
/// logged and left out.
fn read_profiles() -> (Option<Vec<Label>>, Vec<(String, VerifiedData)>)
{
    let mut files = Vec::new();
    let Some(dir) = IndexedDir::open(PROFILES_DIR)
    else
    {
        return (None, files);
    };
    let mut names = Some(Vec::new());
    dir.report_unnamed();
    for file in dir.names()
    {
        let Some(name) = file.strip_suffix(PROFILE_SUFFIX)
        else
        {
            std::os::seraph::log!(warn: "{PROFILES_DIR}/{file}: not a profile, not read");
            continue;
        };
        // No machine profile has a name that is no label.
        if let Some(label) = Label::new(name.as_bytes())
        {
            names = names.and_then(|mut names: Vec<Label>| {
                names.try_reserve(1).ok()?;
                names.push(label);
                Some(names)
            });
        }
        if let Some(data) = dir.read(file)
            && files.try_reserve(1).is_ok()
        {
            files.push((String::from(name), data));
        }
    }
    (names, files)
}

/// Read and decode the image grants the signed index of [`GRANTS_DIR`]
/// names, refusing, logged, a file that does not decode or whose profile was
/// not taken, and keeping for its profile the digest of each body that
/// decoded, which the profile's sessions' view service takes the grants at
/// (`crate::view`). A directory the image lacks holds no grants.
fn read_grants(loaded: &mut Loaded)
{
    let Some(dir) = IndexedDir::open(GRANTS_DIR)
    else
    {
        return;
    };
    dir.report_unnamed();
    for file in dir.names()
    {
        let Some(name) = file.strip_suffix(GRANTS_SUFFIX)
        else
        {
            std::os::seraph::log!(warn: "{GRANTS_DIR}/{file}: not image grants, not read");
            continue;
        };
        let Some(data) = dir.read(file)
        else
        {
            continue;
        };
        match grants::decode(name.as_bytes(), data.bytes())
        {
            Err(e) => std::os::seraph::log!(
                warn: "{GRANTS_DIR}/{file} refused at line {}: {:?}",
                e.line,
                e.kind
            ),
            Ok(_) => match loaded
                .find(name.as_bytes())
                .and_then(|i| loaded.records.get_mut(i))
            {
                Some(record) => record.grants = Some(*data.body_digest()),
                None =>
                {
                    std::os::seraph::log!(warn: "{GRANTS_DIR}/{file} refused: no profile {name} was taken");
                }
            },
        }
    }
}

/// Read and decode image policy's grants ceiling, [`MACHINE_GRANTS_PATH`],
/// through procmgr's verified read alone, as image policy is read: the
/// SHA-512 of the body that decoded, which each session's view service
/// takes the ceiling at (`crate::view`). A file that does not decode is
/// refused, logged. An image with no such file has an empty ceiling, under
/// which a machine grant gives no ask: `None` for each.
fn read_machine_grants() -> Option<[u8; 64]>
{
    match read(MACHINE_GRANTS_PATH)
    {
        Ok(data) => match grants::decode_ceiling(data.bytes())
        {
            Ok(_) => Some(*data.body_digest()),
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "{MACHINE_GRANTS_PATH} refused at line {}, no machine grant gives an ask: {:?}",
                    e.line,
                    e.kind
                );
                None
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "{MACHINE_GRANTS_PATH} not read, no machine grant gives an ask: {:?}",
                e.kind()
            );
            None
        }
    }
}

/// A configuration directory under its signed index
/// (docs/signing.md § Configuration, Directory index).
struct IndexedDir
{
    /// The directory's install path.
    dir: &'static str,
    /// The index's verified body, which [`Index::parse`] accepted.
    index: VerifiedData,
}

impl IndexedDir
{
    /// Read the index of `dir` and check that it parses; `None` when the
    /// image has no such directory, and, logged, when the index is refused.
    fn open(dir: &'static str) -> Option<Self>
    {
        let index_name = std::str::from_utf8(INDEX_NAME).ok()?;
        let index = match read_in(dir, index_name)
        {
            Ok(index) => index,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "{dir}/{index_name} not read: {:?}", e.kind());
                return None;
            }
        };
        if Index::parse(index.bytes()).is_err()
        {
            std::os::seraph::log!(warn: "{dir}/{index_name} refused: not an index");
            return None;
        }
        Some(Self { dir, index })
    }

    /// The names the index holds, in its order.
    fn names(&self) -> impl Iterator<Item = &str>
    {
        // Parsed in `open`, so this parse succeeds and every name, a
        // canonical component, is UTF-8.
        Index::parse(self.index.bytes())
            .into_iter()
            .flat_map(Index::names)
            .filter_map(|name| std::str::from_utf8(name).ok())
    }

    /// The file `name` of the directory, its body the one the index holds
    /// for it; `None`, logged, otherwise.
    fn read(&self, name: &str) -> Option<VerifiedData>
    {
        let data = match read_in(self.dir, name)
        {
            Ok(data) => data,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "{}/{name} not read: {:?}", self.dir, e.kind());
                return None;
            }
        };
        let matches = Index::parse(self.index.bytes())
            .is_ok_and(|index| index.matches_digest(name.as_bytes(), data.body_digest()));
        if !matches
        {
            std::os::seraph::log!(warn: "{}/{name}: body does not match the signed index", self.dir);
            return None;
        }
        Some(data)
    }

    /// Log the files of the directory that are neither the index nor named by
    /// it, which are not read: a line for each of the first
    /// `unnamed_files::UNNAMED_KEPT`, and one with the count of the others. A
    /// listing cut at [`MAX_DIR_ENTRIES`], and a directory that cannot be
    /// listed, are logged once. The whole listing is bounded in time
    /// ([`crate::trust::bounded`]), so its filesystem driver, which sessiond
    /// does not trust, holds sessiond's start no longer than that.
    fn report_unnamed(&self)
    {
        let Ok(index) = Index::parse(self.index.bytes())
        else
        {
            return;
        };
        let scanned = crate::trust::bounded(|| {
            scan(fs::read_dir(self.dir)?, |entry| {
                let name = entry.file_name_ref().as_encoded_bytes();
                name == INDEX_NAME || index.contains(name)
            })
        });
        let unnamed = match scanned
        {
            Ok(unnamed) => unnamed,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "cannot list {}: {:?}", self.dir, e.kind());
                return;
            }
        };
        for entry in &unnamed.kept
        {
            std::os::seraph::log!(
                warn: "{}/{}: not named by the index",
                self.dir,
                String::from_utf8_lossy(entry.file_name_ref().as_encoded_bytes())
            );
        }
        if unnamed.more != 0
        {
            std::os::seraph::log!(
                warn: "{}: {} more entries not named by the index",
                self.dir,
                unnamed.more
            );
        }
        if unnamed.cut
        {
            std::os::seraph::log!(
                warn: "{}: only its first {MAX_DIR_ENTRIES} entries listed",
                self.dir
            );
        }
    }
}

/// Read `<dir>/<name>` through procmgr's verified read in the configuration
/// role.
fn read_in(dir: &str, name: &str) -> io::Result<VerifiedData>
{
    let mut path = String::new();
    path.try_reserve_exact(dir.len().saturating_add(1).saturating_add(name.len()))
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    path.push_str(dir);
    path.push('/');
    path.push_str(name);
    read(&path)
}

/// Read the file at `path` through procmgr's verified read in the
/// configuration role, which refuses one signed in another. The walk to it is
/// bounded ([`crate::trust::bounded`]); procmgr bounds the read, on a
/// deadline of its own.
pub(crate) fn read(path: &str) -> io::Result<VerifiedData>
{
    let (cap, size) =
        crate::trust::bounded(|| namespace_lookup_file(std::os::seraph::root_dir_cap(), path))?;
    read_verified(cap, size, path, VerifiedRole::Configuration)
}
