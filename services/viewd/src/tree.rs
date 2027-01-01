// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tree.rs

//! The view's namespace: its tree, served through
//! `namespace_protocol::dispatch_request_or_forward`, and the forwarded
//! entries' caps (services/viewd/docs/view.md).
//!
//! viewd's own nodes are the root, `/apps`, `/commands` with a file per
//! name, `/settings`, `/containers`, `/groups`, `/self`, `/volumes` and
//! `/spaces`. Every other entry is forwarded: `/files`, the settings
//! directories, the containers with their `state` and `cache`, and the groups
//! from the owner root, each made on
//! first use (`viewd_compose::container_path`, `group_path`), `/temp`,
//! `/runtime` and `/scratch` to the roots of the tmpfs trees
//! (`crate::tmpfs`), an app's entry to the root of its app tree, served
//! from its store directory (`crate::apps`), and a volume of `/volumes` to
//! the root placed for it (`crate::volumes`), and a space of `/spaces` to
//! the `files` directory below its root (`SPACES`). An entry's cap is walked to
//! when a walk first reaches it, outside every lock, and held until a
//! forward to it fails as stale, when it is dropped and walked to again. A
//! volume's root is held from its placement for the session's life: no walk
//! reaches it again, so a forward to it that fails as stale fails the walk.
//!
//! A launch view (`crate::launch`) is served on the same endpoint: a node
//! id is a view's serial, 0 for the session view, above the node in it
//! ([`NODE_BITS`]). A launch view's root lists only what its grant holds,
//! each entry at its session path and on the same node or forwarded cap as
//! in the session view, its rights narrowed to read-only where the grant
//! holds it so; `/volumes` is listed when the grant holds a volume, and
//! lists those it holds, and `/spaces` so for the spaces, which the session
//! view lists when the session holds any; `/apps` lists the child's own apps unless `/apps`
//! is granted, `/settings` lists `common` when granted and the app's own when
//! its entry declares `settings`, and `/tmp` is `/temp` at a second name.
//! A view's own app (`crate::launch::Owned`, the leader's in the session
//! view) gives it `/self`, whose `bundle`, `settings`, `state` and `cache`
//! are its `/apps/<own id>`, `/settings/<own id>` and
//! `/containers/<own id>/state` and `/cache` at a second name, on the same
//! forwarded caps; and, when its entry declares `storage`, the app's
//! container alone in `/containers` and its groups in `/groups`. The
//! session view holds no other app's container. An entry a view does not
//! hold is absent: not listed, and a lookup of it answers `NotFound`. A
//! node of a freed view names nothing.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};

use fs_session::ends::Ends;
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::viewd_errors;
use ipc::viewd_labels::{self as vl, ViewOp};
use namespace_protocol::rights::{EXEC, LOOKUP, MUTATE_DIR, READ, READDIR, STAT, WRITE};
use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeOp, NodeRequest, NodeStat, NsError,
};
use syscall_abi::SyscallError;
use viewd_compose::forwards::{self, Forwards};
use viewd_compose::jobs::SERIAL_BITS;
use viewd_compose::launch::{Access, Entry, Holdings, Session};
use viewd_compose::named::Table as NamedTable;
use viewd_compose::rules::SessionRules;
use viewd_compose::spaces::Table as SpacesTable;
use viewd_compose::{SETTINGS_COMMON, View};

use crate::apps::Apps;
use crate::bound::{Bound, CALL_TIMEOUT_MS};
use crate::launch::{Launches, Owned, Served};
use crate::tmpfs::Tmpfs;
use crate::tmpfs::pages::{JobScratch, RUNTIME, SCRATCH, TEMP};
use crate::walk::{self, Unreached};

/// The rights of `/commands`, whose entries are viewd's own: walked and
/// listed.
const OWN_DIR: NamespaceRights = NamespaceRights::from_raw(LOOKUP | READDIR | STAT);

/// The rights of a command's file: its name, nothing in it.
const COMMAND_FILE: NamespaceRights = NamespaceRights::from_raw(STAT);

/// The rights of a read-only forwarded directory: an app's store directory.
const READ_ONLY: NamespaceRights = NamespaceRights::from_raw(LOOKUP | READDIR | STAT | READ | EXEC);

/// The rights of a forwarded directory of the owner's storage, and of the
/// roots of the tmpfs trees.
const READ_WRITE: NamespaceRights =
    NamespaceRights::from_raw(LOOKUP | READDIR | STAT | READ | WRITE | MUTATE_DIR);

/// The node of `/apps`.
const APPS: u64 = 1;
/// The node of `/commands`.
const COMMANDS: u64 = 2;
/// The node of `/settings`.
const SETTINGS: u64 = 3;
/// The node of `/containers`.
const CONTAINERS: u64 = 4;
/// The node of `/groups`.
const GROUPS: u64 = 5;
/// The node of `/self`.
const SELF: u64 = 6;
/// The node of `/volumes`.
const VOLUMES: u64 = 7;
/// The node of `/spaces`.
const SPACES: u64 = 8;
/// The node of the first name of `/commands`; name `j` is node
/// `COMMAND_BASE + j`.
const COMMAND_BASE: u64 = 0x1000;

/// The bits of a node id that name the node in its view; the bits above
/// them name the view, 0 the session view.
const NODE_BITS: u32 = 16;

/// The node bits of a node id.
const NODE_MASK: u64 = (1 << NODE_BITS) - 1;

const _: () = assert!(COMMAND_BASE + viewd_compose::COMMANDS_MAX as u64 <= NODE_MASK + 1);
const _: () = assert!(NODE_BITS + SERIAL_BITS <= namespace_protocol::NODE_ID_BITS);

/// The path of `/files` in the owner root.
pub(crate) const FILES_PATH: &[u8] = b"files";

/// A forwarded entry of the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target
{
    /// `/apps/<identifier>` of the view's app at this index.
    App(usize),
    /// `/files`.
    Files,
    /// `/settings/common`.
    SettingsCommon,
    /// `/settings/<identifier>` of the view's app at this index.
    Settings(usize),
    /// `/temp`, the session scratch.
    Temp,
    /// `/runtime`, the rendezvous tree.
    Runtime,
    /// `/scratch`, the leader's job scratch.
    Scratch,
    /// `/scratch` of a launch view, its job's.
    JobScratch(JobScratch),
    /// `/containers/<identifier>` of the view's app at this index, for the
    /// session's instance.
    Container(usize),
    /// Its container's `state`.
    State(usize),
    /// Its container's `cache`.
    Cache(usize),
    /// `/groups/<group>` of the group at this index in the session's
    /// table.
    Group(usize),
    /// `/volumes/<name>` of the session's volume at this index, whose root
    /// the session's table of volumes holds.
    Volume(usize),
    /// `/spaces/<name>` of the session's space at this index: the `files`
    /// directory below the space's root.
    Space(usize),
}

impl Target
{
    /// Whether a walk to the entry, or a forward to it, may wait on a
    /// server the namespace thread does not control: every entry but the
    /// tmpfs trees', whose thread serves from memory and calls no server
    /// a client reaches.
    const fn waits_outside(self) -> bool
    {
        !matches!(
            self,
            Self::Temp | Self::Runtime | Self::Scratch | Self::JobScratch(_)
        )
    }
}

/// A name of a view's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Root
{
    Apps,
    Commands,
    Files,
    Settings,
    Temp,
    Runtime,
    /// `/volumes`, the session's volumes.
    Volumes,
    /// `/spaces`, the session's spaces.
    Spaces,
    Scratch,
    /// `/tmp`, `/temp` at a second name, in a launch view alone.
    Tmp,
    Containers,
    Groups,
    /// `/self`, the view's own app's entries at a second name.
    OwnSelf,
}

/// The names of a view's root, in the order it lists them.
const ROOTS: [(&[u8], Root); 13] = [
    (b"apps", Root::Apps),
    (b"commands", Root::Commands),
    (b"files", Root::Files),
    (b"settings", Root::Settings),
    (b"containers", Root::Containers),
    (b"groups", Root::Groups),
    (b"temp", Root::Temp),
    (b"runtime", Root::Runtime),
    (b"volumes", Root::Volumes),
    (b"spaces", Root::Spaces),
    (b"scratch", Root::Scratch),
    (b"tmp", Root::Tmp),
    (b"self", Root::OwnSelf),
];

/// Whether the walk to `path`, a launch's working directory, absolute and
/// of plain components, may wait on a server the view service does not
/// control: every path but one under a tmpfs tree's root (`/temp`, `/tmp`,
/// `/runtime`, `/scratch`), whose walk its thread serves from memory
/// ([`Target::waits_outside`]).
pub(crate) fn may_wait_outside(path: &[u8]) -> bool
{
    let first = path
        .split(|&byte| byte == b'/')
        .find(|component| !component.is_empty());
    let root = first.and_then(|name| ROOTS.iter().find(|&&(root, _)| root == name));
    !matches!(
        root,
        Some((_, Root::Temp | Root::Tmp | Root::Runtime | Root::Scratch))
    )
}

/// The names of `/self`, in the order it lists them.
const SELF_NAMES: [&[u8]; 4] = [b"bundle", b"settings", b"state", b"cache"];

/// The view a node is of.
enum Scope<'v>
{
    /// The session view, the leader's, with the leader's own app once
    /// `ADOPT_LEADER` read it; in a server session, with the holdings the
    /// leader's entry was composed to (`Viewd::session_holdings`), which
    /// bound it as a launch view's grant bounds its view, and the apps its
    /// `/apps` lists once adopted (`Launches::server_apps`).
    Session(Option<&'v Owned>, Option<Holdings>, Option<&'v [usize]>),
    /// A launch view.
    Launch(Arc<Served>),
}

impl Scope<'_>
{
    /// The view's own app, when it has one.
    fn owned(&self) -> Option<&Owned>
    {
        match self
        {
            Self::Session(owned, ..) => *owned,
            Self::Launch(served) => Some(&served.owned),
        }
    }

    /// Whether the view's own app's entry holds its storage, the container
    /// and the groups.
    fn holds_storage(&self) -> bool
    {
        self.owned().is_some_and(|owned| owned.own.storage)
    }

    /// Whether the view's own app's entry holds its settings.
    fn holds_settings(&self) -> bool
    {
        self.owned().is_some_and(|owned| owned.own.settings)
    }

    /// How the view holds `/settings/common`, which the session view holds
    /// when it lists `/settings`, and a server session's as its holdings do.
    fn common(&self) -> Option<Access>
    {
        self.holdings().map_or(Some(Access::ReadWrite), |held| {
            held.access(Entry::SettingsCommon)
        })
    }

    /// The holdings that bound the view: a launch view's grant's, and a
    /// server session's; `None` for the session view of any other session,
    /// which holds the whole session.
    fn holdings(&self) -> Option<&Holdings>
    {
        match self
        {
            Self::Session(_, held, _) => held.as_ref(),
            Self::Launch(served) => Some(&served.grant.holdings),
        }
    }

    /// How the view holds the root entry `root`, which the session view
    /// holds when its session does; `None` when the view does not hold it.
    fn access(&self, root: Root) -> Option<Access>
    {
        let own = |held: bool| held.then_some(Access::ReadWrite);
        match (self, root)
        {
            (_, Root::Containers | Root::Groups) => own(self.holds_storage()),
            (_, Root::OwnSelf) => own(self.owned().is_some()),
            (Self::Session(_, None, _), _) => Some(Access::ReadWrite),
            (Self::Session(owned, Some(holdings), _), _) => match root
            {
                // Read-only, as a launch view's; before `ADOPT_LEADER` for
                // sessiond's walk to the leader's bundle alone, since no
                // process of the session runs before it.
                Root::Apps => Some(Access::ReadOnly),
                Root::Scratch => own(owned.is_some()),
                Root::Commands => holdings.access(Entry::Commands),
                Root::Files => holdings.access(Entry::Files),
                Root::Settings => self.common().max(own(self.holds_settings())),
                Root::Temp => holdings.access(Entry::Temp),
                Root::Runtime => holdings.access(Entry::Runtime),
                Root::Volumes => listed(holdings.volumes()),
                Root::Spaces => listed(holdings.spaces()),
                Root::Tmp | Root::Containers | Root::Groups | Root::OwnSelf => None,
            },
            (Self::Launch(served), _) =>
            {
                let holdings = &served.grant.holdings;
                match root
                {
                    Root::Apps => Some(Access::ReadOnly),
                    Root::Commands => holdings.access(Entry::Commands),
                    Root::Files => holdings.access(Entry::Files),
                    Root::Settings => self.common().max(own(self.holds_settings())),
                    Root::Temp => holdings.access(Entry::Temp),
                    Root::Runtime => holdings.access(Entry::Runtime),
                    Root::Scratch => Some(Access::ReadWrite),
                    Root::Tmp if served.grant.tmp => holdings.access(Entry::Temp),
                    Root::Volumes => listed(holdings.volumes()),
                    Root::Spaces => listed(holdings.spaces()),
                    Root::Tmp | Root::Containers | Root::Groups | Root::OwnSelf => None,
                }
            }
        }
    }

    /// How the view holds the session's space at `index`: the session view
    /// holds every space, read-write, its root bounding what a walk in it
    /// reaches, but a server session's as its holdings do.
    fn space(&self, index: usize) -> Option<Access>
    {
        self.holdings()
            .map_or(Some(Access::ReadWrite), |held| held.space(index))
    }

    /// How the view holds the session's volume at `index`: the session
    /// view holds every volume, read-write, but a server session's as its
    /// holdings do.
    fn volume(&self, index: usize) -> Option<Access>
    {
        self.holdings()
            .map_or(Some(Access::ReadWrite), |held| held.volume(index))
    }

    /// The indexes in the session view of the apps `/apps` lists, in
    /// order; `None` for every app of the session view.
    fn apps(&self) -> Option<&[usize]>
    {
        match self
        {
            Self::Launch(served) if served.grant.holdings.access(Entry::Apps).is_none() =>
            {
                Some(&served.apps)
            }
            Self::Session(_, _, apps) => *apps,
            Self::Launch(_) => None,
        }
    }

    /// The names `/self` lists, in order: `bundle`, and those its entry's
    /// declarations hold.
    fn self_names(&self) -> impl Iterator<Item = &'static [u8]> + '_
    {
        SELF_NAMES.into_iter().filter(|name| match *name
        {
            b"settings" => self.holds_settings(),
            b"state" | b"cache" => self.holds_storage(),
            _ => self.owned().is_some(),
        })
    }
}

/// How a view holds the directory that lists the parts of one kind it holds,
/// `masks` (read-write, read-only): read-write when it holds any read-write,
/// read-only when it holds only read-only ones, and `None` when it holds none.
const fn listed(masks: (u64, u64)) -> Option<Access>
{
    match masks
    {
        (0, 0) => None,
        (0, _) => Some(Access::ReadOnly),
        _ => Some(Access::ReadWrite),
    }
}

/// `rights` as a view that holds an entry at `access` holds them: without
/// a right past [`READ_ONLY`]'s for a read-only one.
const fn narrowed(rights: NamespaceRights, access: Access) -> NamespaceRights
{
    match access
    {
        Access::ReadWrite => rights,
        Access::ReadOnly => NamespaceRights::from_raw(rights.raw() & READ_ONLY.raw()),
    }
}

/// A forwarded entry's cap, deleted when the last holder drops it: a walk
/// that forwards to it holds it for its call, so a cap dropped as stale
/// meanwhile is never deleted, and its slot never reused, under that call.
#[derive(Debug)]
struct Held
{
    target: Target,
    cap: u64,
}

impl Drop for Held
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.cap);
    }
}

/// A volume of the session: its name under `/volumes` and its root, held
/// for the session's life.
struct Volume
{
    name: Vec<u8>,
    root: Arc<Held>,
}

/// The view of one session, read-only after `INIT` apart from the
/// forwarded entries' caps and the volumes placed.
pub(crate) struct Viewd
{
    view: View,
    /// The store directory of each set, by the set's index.
    stores: Vec<Vec<u8>>,
    /// The owner root, when the session holds owner storage.
    owner: Option<u64>,
    /// The namespace endpoint, which the node caps are minted from.
    namespace: u64,
    /// The tmpfs backend, whose trees' roots `/temp`, `/runtime` and
    /// `/scratch` are.
    tmpfs: &'static Tmpfs,
    /// The apps backend, whose trees' roots the `/apps/<identifier>` are.
    apps: &'static Apps,
    /// The forwarded entries' caps walked to so far.
    forwards: Mutex<Vec<Arc<Held>>>,
    /// The launch views' calls in flight (`viewd_compose::forwards`). Its
    /// own lock, held for an admission or a release and never across a
    /// call, and never with another.
    admissions: Mutex<Forwards>,
    /// The session's volumes, in the order they were placed, each at its
    /// index for the session's life; at most `viewd_labels::VOLUMES_MAX`.
    volumes: Mutex<Vec<Volume>>,
    /// The jobs and launch views.
    launches: Launches,
    /// The session's image and machine grants, each when `INIT` named them
    /// and they were taken, and the scope of each root its view composed:
    /// the rules of its launches (`viewd_compose::rules`).
    rules: SessionRules,
    /// The session's named capabilities, which `NAMED_CAPS` handed over
    /// before `INIT`: a launch grants copies of them
    /// (`viewd_compose::named`).
    named: NamedTable,
    /// The session's spaces, the roots `SPACES` handed over before `INIT`,
    /// each held for the session's life.
    spaces: SpacesTable,
    /// Whether the session is a server's (`viewd_labels::VIEW_SERVER`), whose
    /// session view holds only what the leader's entry is composed to.
    server: bool,
}

impl Viewd
{
    /// The view `view` of sets whose store directories are `stores`, with
    /// the owner root `owner`, served on `namespace`, its
    /// in-memory trees `tmpfs`'s and its app trees `apps`'s, its launches
    /// ruled by `rules` and granting of the named capabilities `named`, and
    /// holding the spaces `spaces`; its job badges end through `ends`.
    pub(crate) fn new(
        view: View,
        stores: Vec<Vec<u8>>,
        (owner, tmpfs, apps): (Option<u64>, &'static Tmpfs, &'static Apps),
        namespace: u64,
        (rules, named): (SessionRules, NamedTable),
        (spaces, server): (SpacesTable, bool),
        ends: Ends,
    ) -> Self
    {
        Self {
            view,
            stores,
            owner,
            namespace,
            tmpfs,
            apps,
            forwards: Mutex::new(Vec::new()),
            admissions: Mutex::new(Forwards::new()),
            volumes: Mutex::new(Vec::new()),
            launches: Launches::new(ends),
            rules,
            named,
            spaces,
            server,
        }
    }

    /// The session's named capabilities.
    pub(crate) const fn named(&self) -> &NamedTable
    {
        &self.named
    }

    /// What rules the session's launches: its grants and its roots' scopes.
    pub(crate) const fn rules(&self) -> &SessionRules
    {
        &self.rules
    }

    /// The jobs and launch views.
    pub(crate) const fn launches(&self) -> &Launches
    {
        &self.launches
    }

    /// Make the `/scratch` of a new job, charged through `handle`, as
    /// [`Tmpfs::start_job`].
    pub(crate) fn start_scratch(&self, handle: u64) -> Result<JobScratch, u64>
    {
        self.tmpfs.start_job(handle)
    }

    /// End the job's `/scratch` `scratch`, as [`Tmpfs::end_job`], and drop
    /// the cap held for it, which names nothing from then on; a walk to it
    /// meanwhile holds none ([`Self::hold`]).
    pub(crate) fn end_scratch(&self, scratch: JobScratch)
    {
        self.tmpfs.end_job(scratch);
        let target = Target::JobScratch(scratch);
        self.forwards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|held| held.target != target);
    }

    /// What the session holds beyond what every session holds.
    pub(crate) fn session(&self) -> Session
    {
        Session {
            owner: self.owner.is_some(),
            spaces: self.spaces.len(),
        }
    }

    /// The root entries the session view holds, the leader's: the whole
    /// session's, but in a server session (`viewd_labels::VIEW_SERVER`) those
    /// the leader's entry was composed to at `ADOPT_LEADER`, and none before
    /// it, so the view is restricted before the leader runs.
    pub(crate) fn session_holdings(&self) -> Holdings
    {
        self.holdings_over(self.launches.server_holdings())
    }

    /// [`Self::session_holdings`] over `server`, what a server session's view
    /// holds once its leader is adopted, read by a caller that has the
    /// launches' state locked, which `session_holdings` locks.
    pub(crate) fn holdings_over(&self, server: Option<Holdings>) -> Holdings
    {
        if self.server
        {
            return server.unwrap_or_default();
        }
        Holdings::session(self.session())
    }

    /// Whether the session is a server's (`viewd_labels::VIEW_SERVER`).
    pub(crate) const fn is_server(&self) -> bool
    {
        self.server
    }

    /// The index of the session's volume `name`, when one is placed.
    pub(crate) fn volume_index(&self, name: &[u8]) -> Option<usize>
    {
        self.volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .position(|volume| volume.name == name)
    }

    /// The index of the session's space `name`, when it holds one.
    pub(crate) fn space_index(&self, name: &[u8]) -> Option<usize>
    {
        self.spaces.index(name)
    }

    /// The name of the `nth` space the view `scope` holds, in the order
    /// `SPACES` named them.
    fn space_listed(&self, scope: &Scope<'_>, nth: usize) -> Option<&[u8]>
    {
        (0..self.spaces.len())
            .filter(|&index| scope.space(index).is_some())
            .nth(nth)
            .and_then(|index| self.spaces.get(index))
            .map(|(name, _)| name)
    }

    /// How many volumes the session holds.
    pub(crate) fn volumes_placed(&self) -> usize
    {
        self.volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Place `root` as the session's volume `name`, for the session's life.
    ///
    /// # Errors
    ///
    /// `ALREADY_PLACED` for a name the session holds and `LIMIT` past
    /// `VOLUMES_MAX`; `root` is deleted on both.
    pub(crate) fn place_volume(&self, name: &[u8], root: u64) -> Result<(), u64>
    {
        let mut volumes = self.volumes.lock().unwrap_or_else(PoisonError::into_inner);
        let placed = if volumes.iter().any(|volume| volume.name == name)
        {
            Err(viewd_errors::ALREADY_PLACED)
        }
        else if volumes.len() >= vl::VOLUMES_MAX
        {
            Err(viewd_errors::LIMIT)
        }
        else
        {
            let target = Target::Volume(volumes.len());
            volumes.push(Volume {
                name: name.to_vec(),
                root: Arc::new(Held { target, cap: root }),
            });
            Ok(volumes.len().wrapping_sub(1))
        };
        drop(volumes);
        match placed
        {
            // The launches' lock, taken after the volumes' is released.
            Ok(index) =>
            {
                self.launches.place_server_volume(index, name);
                Ok(())
            }
            Err(code) =>
            {
                let _ = syscall::cap_delete(root);
                Err(code)
            }
        }
    }

    /// The root of the session's volume at `index`, when one is placed.
    fn volume_root(&self, index: usize) -> Option<Arc<Held>>
    {
        self.volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(index)
            .map(|volume| Arc::clone(&volume.root))
    }

    /// The name of the `nth` volume the view `scope` holds, in the order
    /// they were placed.
    fn volume_listed(&self, scope: &Scope<'_>, nth: usize) -> Option<Vec<u8>>
    {
        self.volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .enumerate()
            .filter(|&(index, _)| scope.volume(index).is_some())
            .nth(nth)
            .map(|(_, volume)| volume.name.clone())
    }

    /// A node cap on the root of the launch view `serial`, minted on the
    /// namespace endpoint with the leader's root's rights, which each entry
    /// narrows; `None` when it cannot be made.
    pub(crate) fn launch_root(&self, serial: u32) -> Option<u64>
    {
        let node = NodeId::new(u64::from(serial) << NODE_BITS)?;
        syscall::cap_derive_badge(
            self.namespace,
            syscall_abi::RIGHTS_EP_SEND_GRANT,
            namespace_protocol::pack(node, crate::LEADER_RIGHTS),
        )
        .ok()
    }

    /// A node cap on the root of the tree of the view's app at `index`, a
    /// launched child's bundle; `None` when it cannot be made.
    pub(crate) fn bundle(&self, index: usize) -> Option<u64>
    {
        self.apps.root(index, READ_ONLY)
    }

    /// The view the node `node` is of, and the node in it; `None` for a
    /// launch view no longer held.
    fn scope(&self, node: NodeId) -> Option<(Scope<'_>, u64)>
    {
        let raw = node.raw();
        let serial = u32::try_from(raw >> NODE_BITS).ok()?;
        let scope = if serial == 0
        {
            Scope::Session(
                self.launches.leader(),
                self.server.then(|| self.session_holdings()),
                self.launches.server_apps(),
            )
        }
        else
        {
            Scope::Launch(self.launches.served(serial)?)
        };
        Some((scope, raw & NODE_MASK))
    }

    /// The composed view.
    pub(crate) const fn view(&self) -> &View
    {
        &self.view
    }

    /// The store directory of the view's app at `index`: its install path.
    pub(crate) fn app_directory(&self, index: usize) -> Option<Vec<u8>>
    {
        let app = self.view.apps().get(index)?;
        let store = self.stores.get(app.set)?;
        Some(viewd_compose::store_dir(store, &app.seal_hash))
    }

    /// The names of the root of the view `scope`, in order, each with how
    /// the view holds it: those the session's owner storage
    /// gives it, and those of them a launch view's grant holds.
    fn root_names<'s>(
        &'s self,
        scope: &'s Scope<'_>,
    ) -> impl Iterator<Item = (&'static [u8], Root, Access)> + 's
    {
        let owned = self.owner.is_some();
        ROOTS.into_iter().filter_map(move |(name, root)| {
            let in_session = match root
            {
                Root::Files | Root::Settings => owned,
                Root::Apps
                | Root::Commands
                | Root::Temp
                | Root::Runtime
                | Root::Volumes
                | Root::Scratch
                | Root::Containers
                | Root::Groups
                | Root::OwnSelf => true,
                Root::Tmp => !matches!(scope, Scope::Session(..)),
                Root::Spaces => !self.spaces.is_empty(),
            };
            let access = scope.access(root).filter(|_| in_session)?;
            Some((name, root, access))
        })
    }

    /// The cap of `target` held, when one is.
    fn held(&self, target: Target) -> Option<Arc<Held>>
    {
        self.forwards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|held| held.target == target)
            .cloned()
    }

    /// Hold `cap` for `target`: the cap held for it already, when a walk
    /// held one meanwhile, and `cap` is deleted.
    fn hold(&self, target: Target, cap: u64) -> Arc<Held>
    {
        let fresh = Arc::new(Held { target, cap });
        let mut forwards = self.forwards.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = forwards.iter().find(|held| held.target == target)
        {
            return Arc::clone(held);
        }
        // A job's `/scratch` ended since the walk is not held: [`Self::end_scratch`]
        // ends it before it takes this lock, so the cap is never left held.
        if let Target::JobScratch(scratch) = target
            && !self.tmpfs.holds_job(scratch)
        {
            return fresh;
        }
        forwards.push(Arc::clone(&fresh));
        fresh
    }

    /// Drop the held cap `cap` from the table: the next walk that reaches its
    /// entry walks to it again. A volume's root is not in the table, and
    /// stays.
    fn forget(&self, cap: u64)
    {
        self.forwards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|held| held.cap != cap);
    }

    /// Walk to `target`'s directory: a tmpfs tree's is its root, a node cap
    /// minted on the tmpfs endpoint, and an app's the root of its app tree, a
    /// node cap minted on the apps endpoint. A volume is not walked to: its
    /// root is the one placed ([`Tree::forwarded`]).
    fn walk_to(&self, bound: &Bound, target: Target, ipc_buf: *mut u64) -> Result<u64, Unreached>
    {
        let tree = |id| self.tmpfs.root(id, READ_WRITE).ok_or(Unreached::Failed);
        match target
        {
            Target::Temp => tree(TEMP),
            Target::Runtime => tree(RUNTIME),
            Target::Scratch => tree(SCRATCH),
            // A job's tree ends with the job, after which its `/scratch` is
            // absent from the views left of it.
            Target::JobScratch(scratch) => self
                .tmpfs
                .job_root(scratch, READ_WRITE)
                .ok_or(Unreached::Absent),
            Target::App(index) => self.apps.root(index, READ_ONLY).ok_or(Unreached::Absent),
            Target::Volume(_) => Err(Unreached::Absent),
            Target::Space(index) =>
            {
                let (_, root) = self.spaces.get(index).ok_or(Unreached::Absent)?;
                walk::directory(bound, root, FILES_PATH, READ_WRITE, ipc_buf)
            }
            Target::Files =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                walk::directory(bound, owner, FILES_PATH, READ_WRITE, ipc_buf)
            }
            Target::SettingsCommon =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                walk::made_directory(bound, owner, SETTINGS_COMMON, ipc_buf)
            }
            Target::Settings(index) =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                let app = self.view.apps().get(index).ok_or(Unreached::Absent)?;
                let path = viewd_compose::settings_path(&app.pin, &app.identifier);
                walk::made_directory(bound, owner, &path, ipc_buf)
            }
            Target::Container(index) =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                let path = self.container(index).ok_or(Unreached::Absent)?;
                // Its `state` and `cache` are made with it, so a walk below
                // `/containers/<identifier>` finds them.
                for part in [b"state".as_slice(), b"cache"]
                {
                    let made = walk::made_directory(
                        bound,
                        owner,
                        &[&path, b"/".as_slice(), part].concat(),
                        ipc_buf,
                    )?;
                    let _ = syscall::cap_delete(made);
                }
                walk::made_directory(bound, owner, &path, ipc_buf)
            }
            Target::State(index) | Target::Cache(index) =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                let path = self.container(index).ok_or(Unreached::Absent)?;
                let part: &[u8] = if matches!(target, Target::State(_))
                {
                    b"/state"
                }
                else
                {
                    b"/cache"
                };
                walk::made_directory(bound, owner, &[path.as_slice(), part].concat(), ipc_buf)
            }
            Target::Group(index) =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                let (pin, group) = self.launches.group(index).ok_or(Unreached::Absent)?;
                walk::made_directory(
                    bound,
                    owner,
                    &viewd_compose::group_path(&pin, &group),
                    ipc_buf,
                )
            }
        }
    }

    /// The path in the owner's storage of the container of the view's app
    /// at `index` for the session's instance; `None` before `ADOPT_LEADER`
    /// named the instance.
    fn container(&self, index: usize) -> Option<Vec<u8>>
    {
        let app = self.view.apps().get(index)?;
        let instance = self.launches.instance()?;
        Some(viewd_compose::container_path(
            &app.pin,
            &app.identifier,
            instance,
        ))
    }

    /// Serve the admitted namespace request `request` and leave its reply in
    /// `reply`. A walk forwarded to an entry whose cap
    /// is stale (`InvalidCapability`, `NoReceiver`) is walked again once,
    /// to the entry's cap walked to anew. The walks and the forwards the
    /// request makes end within one [`Bound`] of [`CALL_TIMEOUT_MS`], so a server
    /// holds the thread no longer for one request, and a held disk until the
    /// sleep's device phase is over. The request keeps its admission while it
    /// waits.
    fn serve_node(&self, request: &NodeRequest<'_>, ipc_buf: *mut u64, reply: &mut Reply)
    {
        let bound = Bound::start(CALL_TIMEOUT_MS);
        for pass in 0..2
        {
            let mut tree = Tree {
                viewd: self,
                bound: &bound,
                ipc_buf,
                forwarded: None,
                job: None,
                admission: None,
            };
            let Some(walk) = namespace_protocol::dispatch_request_or_forward(
                &mut tree,
                request,
                self.namespace,
                reply,
            )
            else
            {
                return;
            };
            match bound.lookup(walk.cap(), &walk.request(), ipc_buf)
            {
                Err(e) if is_stale(e) =>
                {
                    self.forget(walk.cap());
                    if pass == 0
                    {
                        continue;
                    }
                    walk.reply(Err(NsError::IoError), reply);
                }
                Err(_) => walk.reply(Err(NsError::IoError), reply),
                Ok(answer) => walk.reply(Ok(answer), reply),
            }
            return;
        }
    }
}

/// Whether a forward's call failed because its cap no longer reaches a
/// server: the server's endpoint is gone, or no thread receives on it.
fn is_stale(error: i64) -> bool
{
    error == SyscallError::InvalidCapability as i64 || error == SyscallError::NoReceiver as i64
}

/// The backend one request is dispatched through: the view, and the
/// forwarded entry's cap the dispatch reached, held until the forward ends.
struct Tree<'v>
{
    viewd: &'v Viewd,
    /// The bound of the request's walks and forwards.
    bound: &'v Bound,
    ipc_buf: *mut u64,
    forwarded: Option<Arc<Held>>,
    /// The job of the launch view the request's node is of; `None` for
    /// the session view's.
    job: Option<u32>,
    /// The admission of the request's call, held until the forward ends.
    admission: Option<Admission<'v>>,
}

/// One admitted call of a launch view's, released when dropped.
struct Admission<'v>
{
    viewd: &'v Viewd,
    admitted: Option<forwards::Admitted>,
}

impl Drop for Admission<'_>
{
    fn drop(&mut self)
    {
        if let Some(admitted) = self.admitted.take()
        {
            self.viewd
                .admissions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .release(admitted);
        }
    }
}

impl Tree<'_>
{
    /// The forwarded entry of `target`, walked to when no cap is held for
    /// it; a volume's, its placed root.
    fn forwarded(&mut self, target: Target, rights: NamespaceRights) -> Result<EntryView, NsError>
    {
        self.admit(target)?;
        let held = if let Target::Volume(index) = target
        {
            self.viewd.volume_root(index).ok_or(NsError::NotFound)?
        }
        else if let Some(held) = self.viewd.held(target)
        {
            held
        }
        else
        {
            let cap = self
                .viewd
                .walk_to(self.bound, target, self.ipc_buf)
                .map_err(Unreached::ns_error)?;
            self.viewd.hold(target, cap)
        };
        let cap = held.cap;
        self.forwarded = Some(held);
        Ok(EntryView {
            target: EntryTarget::Forwarded { cap },
            kind: NodeKind::Dir,
            size_hint: 0,
            max_rights: rights,
            visible_requires: NamespaceRights::NONE,
        })
    }

    /// Admit the call a launch view's request makes to `target`, a walk
    /// to it or a forward, before it is made: held until the request ends.
    /// A session view's request, and one to an entry whose server is the
    /// view service's own tmpfs, takes none.
    ///
    /// # Errors
    ///
    /// `Busy` when the job's calls, or every launch view's, are at their bound
    /// (`viewd_compose::forwards`), or `Held` when calls it waits behind wait
    /// for disks a sleep holds: the walk is answered at once, and its client may
    /// send it again.
    fn admit(&mut self, target: Target) -> Result<(), NsError>
    {
        let Some(job) = self.job
        else
        {
            return Ok(());
        };
        if self.admission.is_some() || !target.waits_outside()
        {
            return Ok(());
        }
        let admitted = self
            .viewd
            .admissions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(job)
            .map_err(|_| {
                if crate::bound::is_held()
                {
                    NsError::Held
                }
                else
                {
                    NsError::Busy
                }
            })?;
        self.admission = Some(Admission {
            viewd: self.viewd,
            admitted: Some(admitted),
        });
        Ok(())
    }

    /// One of viewd's own entries, the node `node` of the view whose
    /// serial is `view`.
    const fn local(
        view: u64,
        node: u64,
        kind: NodeKind,
        rights: NamespaceRights,
    ) -> Result<EntryView, NsError>
    {
        match NodeId::new((view << NODE_BITS) | node)
        {
            Some(node) => Ok(EntryView {
                target: EntryTarget::Local(node),
                kind,
                size_hint: 0,
                max_rights: rights,
                visible_requires: NamespaceRights::NONE,
            }),
            None => Err(NsError::IoError),
        }
    }

    /// Whether the view `scope` lists the app at `index` in `/apps`.
    fn lists_app(scope: &Scope<'_>, index: usize) -> bool
    {
        scope
            .apps()
            .is_none_or(|apps| apps.binary_search(&index).is_ok())
    }

    /// The root entry `name` of the view `scope`, whose serial is `view`.
    fn root_entry(
        &mut self,
        scope: &Scope<'_>,
        view: u64,
        name: &[u8],
    ) -> Result<EntryView, NsError>
    {
        let Some((_, root, access)) = self
            .viewd
            .root_names(scope)
            .find(|(present, _, _)| *present == name)
        else
        {
            return Err(NsError::NotFound);
        };
        // A walk narrows each step by its parent's rights, so `/apps`,
        // `/settings`, `/containers`, `/groups`, `/self`, `/volumes` and
        // `/spaces` carry their entries' rights. The request gate admits
        // only walks, stats and listings, so the rights past those reach
        // nothing on viewd's own nodes.
        let rights = |base| narrowed(base, access);
        match root
        {
            Root::Apps => Self::local(view, APPS, NodeKind::Dir, READ_ONLY),
            Root::Commands => Self::local(view, COMMANDS, NodeKind::Dir, OWN_DIR),
            Root::Settings => Self::local(view, SETTINGS, NodeKind::Dir, rights(READ_WRITE)),
            Root::Containers => Self::local(view, CONTAINERS, NodeKind::Dir, READ_WRITE),
            Root::Groups => Self::local(view, GROUPS, NodeKind::Dir, READ_WRITE),
            Root::OwnSelf => Self::local(view, SELF, NodeKind::Dir, READ_WRITE),
            Root::Files => self.forwarded(Target::Files, rights(READ_WRITE)),
            Root::Temp | Root::Tmp => self.forwarded(Target::Temp, rights(READ_WRITE)),
            Root::Runtime => self.forwarded(Target::Runtime, rights(READ_WRITE)),
            Root::Volumes => Self::local(view, VOLUMES, NodeKind::Dir, rights(READ_WRITE)),
            Root::Spaces => Self::local(view, SPACES, NodeKind::Dir, rights(READ_WRITE)),
            Root::Scratch => match scope
            {
                Scope::Session(..) => self.forwarded(Target::Scratch, READ_WRITE),
                Scope::Launch(served) =>
                {
                    self.forwarded(Target::JobScratch(served.scratch), READ_WRITE)
                }
            },
        }
    }

    /// Whether the view `scope` holds its own directory `node`: each but
    /// the root and `/apps` only when its root lists it.
    fn holds_dir(&self, scope: &Scope<'_>, node: u64) -> bool
    {
        let root = match node
        {
            0 | APPS => return true,
            COMMANDS => Root::Commands,
            SETTINGS => Root::Settings,
            CONTAINERS => Root::Containers,
            GROUPS => Root::Groups,
            SELF => Root::OwnSelf,
            VOLUMES => Root::Volumes,
            SPACES => Root::Spaces,
            _ => return false,
        };
        self.viewd
            .root_names(scope)
            .any(|(_, present, _)| present == root)
    }

    /// The index in the session view of the view `scope`'s own app, when
    /// `name` is its identifier.
    fn own_named(&self, scope: &Scope<'_>, name: &[u8]) -> Option<usize>
    {
        let owned = scope.owned()?;
        let app = self.viewd.view.apps().get(owned.app)?;
        (app.identifier == name).then_some(owned.app)
    }

    /// The index in the session's table of the group `name` the view
    /// `scope` holds, when it holds one of that name.
    fn group_named(&self, scope: &Scope<'_>, name: &[u8]) -> Option<usize>
    {
        let owned = scope.owned().filter(|_| scope.holds_storage())?;
        owned.groups.iter().copied().find(|&group| {
            self.viewd
                .launches()
                .group(group)
                .is_some_and(|(_, held)| held == name)
        })
    }

    /// The index of the command node `node`, when it is one.
    fn command_of(&self, node: u64) -> Option<usize>
    {
        let index = usize::try_from(node.checked_sub(COMMAND_BASE)?).ok()?;
        (index < self.viewd.view.commands().len()).then_some(index)
    }
}

impl NamespaceBackend for Tree<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let (scope, node) = self.viewd.scope(dir).ok_or(NsError::NotFound)?;
        if !self.holds_dir(&scope, node)
        {
            return Err(NsError::NotFound);
        }
        // A call in a launch view is counted against its job once the job
        // has a process; the walk of the leader's launch to its child's
        // working directory comes before (`Launches::counts`).
        self.job = match &scope
        {
            Scope::Session(..) => None,
            Scope::Launch(served) =>
            {
                Some(served.job).filter(|&job| self.viewd.launches.counts(job))
            }
        };
        let viewd = self.viewd;
        let view = &viewd.view;
        let serial = dir.raw() >> NODE_BITS;
        // A launch view, and a server session's view, holds its own app's
        // settings alone.
        let launched = scope.holdings().is_some();
        match node
        {
            0 => self.root_entry(&scope, serial, name),
            APPS => match view.app(name)
            {
                Some((index, _)) if Self::lists_app(&scope, index) =>
                {
                    self.forwarded(Target::App(index), READ_ONLY)
                }
                _ => Err(NsError::NotFound),
            },
            COMMANDS => match view.commands().iter().position(|c| c.name == name)
            {
                Some(index) => Self::local(
                    serial,
                    COMMAND_BASE.saturating_add(index as u64),
                    NodeKind::File,
                    COMMAND_FILE,
                ),
                None => Err(NsError::NotFound),
            },
            SETTINGS if name == b"common" =>
            {
                let access = scope.common().ok_or(NsError::NotFound)?;
                self.forwarded(Target::SettingsCommon, narrowed(READ_WRITE, access))
            }
            // A launch view holds its own app's settings alone, by its
            // entry's declaration.
            SETTINGS if launched => match self.own_named(&scope, name)
            {
                Some(app) if scope.holds_settings() =>
                {
                    self.forwarded(Target::Settings(app), READ_WRITE)
                }
                _ => Err(NsError::NotFound),
            },
            SETTINGS => match view.app(name)
            {
                Some((index, _)) => self.forwarded(Target::Settings(index), READ_WRITE),
                None => Err(NsError::NotFound),
            },
            // Every view holds its own app's container alone.
            CONTAINERS => match self.own_named(&scope, name)
            {
                Some(app) if scope.holds_storage() =>
                {
                    self.forwarded(Target::Container(app), READ_WRITE)
                }
                _ => Err(NsError::NotFound),
            },
            GROUPS => match self.group_named(&scope, name)
            {
                Some(group) => self.forwarded(Target::Group(group), READ_WRITE),
                None => Err(NsError::NotFound),
            },
            VOLUMES =>
            {
                let index = viewd.volume_index(name).ok_or(NsError::NotFound)?;
                let access = scope.volume(index).ok_or(NsError::NotFound)?;
                self.forwarded(Target::Volume(index), narrowed(READ_WRITE, access))
            }
            SPACES =>
            {
                let index = viewd.space_index(name).ok_or(NsError::NotFound)?;
                let access = scope.space(index).ok_or(NsError::NotFound)?;
                self.forwarded(Target::Space(index), narrowed(READ_WRITE, access))
            }
            SELF =>
            {
                let app = scope.owned().ok_or(NsError::NotFound)?.app;
                let (target, rights) = match name
                {
                    b"bundle" => (Target::App(app), READ_ONLY),
                    b"settings" => (Target::Settings(app), READ_WRITE),
                    b"state" => (Target::State(app), READ_WRITE),
                    b"cache" => (Target::Cache(app), READ_WRITE),
                    _ => return Err(NsError::NotFound),
                };
                if !scope.self_names().any(|held| held == name)
                {
                    return Err(NsError::NotFound);
                }
                self.forwarded(target, rights)
            }
            _ => Err(NsError::NotFound),
        }
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let index = usize::try_from(idx).map_err(|_| NsError::InvalidOffset)?;
        let (scope, node) = self.viewd.scope(dir).ok_or(NsError::NotFound)?;
        if !self.holds_dir(&scope, node)
        {
            return Err(NsError::NotFound);
        }
        let viewd = self.viewd;
        let view = &viewd.view;
        let app_name = |at: usize| view.apps().get(at).map(|app| app.identifier.as_slice());
        let own_name = || scope.owned().and_then(|owned| app_name(owned.app));
        let (name, kind): (Option<Cow<'_, [u8]>>, NodeKind) = match node
        {
            0 => (
                viewd
                    .root_names(&scope)
                    .nth(index)
                    .map(|(name, _, _)| Cow::Borrowed(name)),
                NodeKind::Dir,
            ),
            APPS => (
                match scope.apps()
                {
                    None => app_name(index),
                    Some(apps) => apps.get(index).and_then(|&at| app_name(at)),
                }
                .map(Cow::Borrowed),
                NodeKind::Dir,
            ),
            COMMANDS => (
                view.commands()
                    .get(index)
                    .map(|c| Cow::Borrowed(c.name.as_slice())),
                NodeKind::File,
            ),
            SETTINGS => (
                match &scope
                {
                    Scope::Session(_, None, _) => match index.checked_sub(1)
                    {
                        None => Some(b"common".as_slice()),
                        Some(app) => app_name(app),
                    },
                    Scope::Session(_, Some(_), _) | Scope::Launch(_) =>
                    {
                        let common = scope.common().map(|_| b"common".as_slice());
                        let own = own_name().filter(|_| scope.holds_settings());
                        [common, own].into_iter().flatten().nth(index)
                    }
                }
                .map(Cow::Borrowed),
                NodeKind::Dir,
            ),
            CONTAINERS => (
                own_name()
                    .filter(|_| index == 0 && scope.holds_storage())
                    .map(Cow::Borrowed),
                NodeKind::Dir,
            ),
            GROUPS => (
                scope
                    .owned()
                    .and_then(|owned| owned.groups.get(index))
                    .and_then(|&group| viewd.launches().group(group))
                    .map(|(_, group)| Cow::Owned(group)),
                NodeKind::Dir,
            ),
            SELF => (
                scope.self_names().nth(index).map(Cow::Borrowed),
                NodeKind::Dir,
            ),
            VOLUMES => (
                viewd.volume_listed(&scope, index).map(Cow::Owned),
                NodeKind::Dir,
            ),
            SPACES => (
                viewd.space_listed(&scope, index).map(Cow::Borrowed),
                NodeKind::Dir,
            ),
            _ => return Err(NsError::NotADirectory),
        };
        match name
        {
            Some(name) => EntryName::new(&name, kind, NamespaceRights::NONE)
                .map(Some)
                .ok_or(NsError::IoError),
            None => Ok(None),
        }
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        false
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        let (scope, node) = self.viewd.scope(node).ok_or(NsError::NotFound)?;
        let kind = match node
        {
            0 | APPS | COMMANDS | SETTINGS | CONTAINERS | GROUPS | SELF | VOLUMES | SPACES
                if self.holds_dir(&scope, node) =>
            {
                NodeKind::Dir
            }
            raw if self.command_of(raw).is_some() && self.holds_dir(&scope, COMMANDS) =>
            {
                NodeKind::File
            }
            _ => return Err(NsError::NotFound),
        };
        Ok(NodeStat {
            size: 0,
            mtime_us: 0,
            kind,
        })
    }

    fn read_inline(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _max_len: usize,
        _dst: &mut [u8],
    ) -> Result<usize, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn read_memory(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _cookie: u64,
    ) -> Result<MemoryReply, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn release_memory(&mut self, _file: NodeId, _cookie: u64) {}

    fn close(&mut self, _node: NodeId) {}
}

/// The namespace operation `op` is; `None` for an operation of another of
/// viewd's endpoints (`ViewOp::served_on`).
const fn node_op(op: ViewOp) -> Option<NodeOp>
{
    match op
    {
        ViewOp::Lookup => Some(NodeOp::Lookup),
        ViewOp::Stat => Some(NodeOp::Stat),
        ViewOp::Readdir => Some(NodeOp::Readdir),
        ViewOp::Forward => Some(NodeOp::Forward),
        ViewOp::Init
        | ViewOp::Resolve
        | ViewOp::ResolveApp
        | ViewOp::JobBadge
        | ViewOp::LaunchView
        | ViewOp::AdoptLeader
        | ViewOp::Referrals
        | ViewOp::Ticket
        | ViewOp::VolumePlacer
        | ViewOp::AddVolume
        | ViewOp::InheritView
        | ViewOp::ResolveInJob
        | ViewOp::ResolveAppInJob
        | ViewOp::NamedCaps
        | ViewOp::Spaces => None,
    }
}

/// Serve the namespace endpoint `namespace` on `viewd`'s view for viewd's
/// lifetime, beside the other receivers. A receive that keeps failing exits
/// viewd (`ipc::recv_guard`), and sessiond ends the session.
pub(crate) fn serve_namespace(viewd: &'static Viewd, namespace: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The other receivers (`NAMESPACE_THREADS`) receive on it too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(namespace, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate(&vl::TABLE, &msg)
        {
            Err(refused) => reply.set(refused.reply()),
            Ok(admitted) =>
            {
                if let Some(op) = node_op(admitted.op())
                {
                    viewd.serve_node(&NodeRequest::new(op, &admitted), ipc_buf, &mut reply);
                }
                else
                {
                    crate::delete_caps(admitted.caps());
                    reply.set(crate::wrong_kind());
                }
            }
        }
    }
}
