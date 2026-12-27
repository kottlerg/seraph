// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/view.rs

//! The views view installers stage for the processes an app's entry made
//! (`procmgr_labels::INSTALL_VIEW`; services/procmgr/docs/ipc-interface.md
//! § Label 50), and the root an installer is minted over (§ Label 49): the
//! root, cwd and bundle caps and the granted table of each view,
//! the rounds that build one, the checks of each round and their order, and
//! the parent walk that bounds an installer to its root and the processes
//! below it. A view
//! lives on the table, not in its process's entry, from its `OPEN` until its
//! process's start takes it or its process's teardown or an `ABORT` drops it.
//! The caps are slot indices of procmgr's `CSpace`; procmgr deletes those a
//! dropped view returns.

use ipc::badge::Badge;
use ipc::bootstrap::NamedWindow;
use ipc::procmgr_errors;
use ipc::procmgr_labels::{
    INSTALLS_OPEN_MAX, LAUNCHER_HANDLE, LAUNCHER_RIGHT_DESTROY, PROCESS_HANDLE,
};
use process_abi::{GRANTED_MAX, GRANTED_NAME_MAX, GrantedCap};

use crate::ProcessTable;

// The granted table holds every name a named round carries.
const _: () = assert!(GRANTED_NAME_MAX == ipc::bootstrap::NAME_MAX);

/// The view an installer stages for one process.
#[derive(Debug, PartialEq, Eq)]
pub struct StagedView
{
    /// The process the view is for.
    child: u64,
    /// The root badge of the installer that opened it.
    opener: u64,
    /// Whether a `COMMIT` sealed it, after which no round changes it.
    committed: bool,
    root: u64,
    cwd: u64,
    bundle: u64,
    granted: [GrantedCap; GRANTED_MAX],
    granted_count: usize,
}

impl StagedView
{
    /// The root cap, `0` for none.
    #[must_use]
    pub fn root(&self) -> u64
    {
        self.root
    }

    /// The cwd cap, `0` for none.
    #[must_use]
    pub fn cwd(&self) -> u64
    {
        self.cwd
    }

    /// The bundle cap, `0` for none.
    #[must_use]
    pub fn bundle(&self) -> u64
    {
        self.bundle
    }

    /// The granted entries, in the order they were staged.
    #[must_use]
    pub fn granted(&self) -> &[GrantedCap]
    {
        self.granted.get(..self.granted_count).unwrap_or_default()
    }

    /// Whether a `COMMIT` sealed the view.
    #[must_use]
    pub fn committed(&self) -> bool
    {
        self.committed
    }

    /// Every cap the view holds: the root, cwd and bundle caps that are set,
    /// then each granted cap. procmgr deletes them when it drops the view.
    pub fn caps(&self) -> impl Iterator<Item = u64> + '_
    {
        [self.root, self.cwd, self.bundle]
            .into_iter()
            .filter(|&cap| cap != 0)
            .chain(self.granted().iter().map(|entry| entry.cap))
    }

    /// Whether an entry of the table is named `name`.
    fn grants(&self, name: &[u8]) -> bool
    {
        self.granted().iter().any(|entry| entry.name() == name)
    }
}

/// The most caps one view holds: its root, cwd and bundle caps and a
/// granted table's.
pub const VIEW_CAPS_MAX: usize = 3 + GRANTED_MAX;

/// The caps of a view a round dropped, which procmgr deletes: empty when the
/// round dropped none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DroppedCaps
{
    caps: [u64; VIEW_CAPS_MAX],
    len: usize,
}

impl DroppedCaps
{
    /// The caps `view` holds ([`StagedView::caps`]).
    fn of(view: &StagedView) -> Self
    {
        let mut dropped = Self::default();
        for (slot, cap) in dropped.caps.iter_mut().zip(view.caps())
        {
            *slot = cap;
            dropped.len = dropped.len.saturating_add(1);
        }
        dropped
    }

    /// The dropped caps.
    #[must_use]
    pub fn caps(&self) -> &[u64]
    {
        self.caps.get(..self.len).unwrap_or_default()
    }
}

/// One `INSTALL_VIEW` round, with the caps it carries after its cap[0].
pub enum Round<'a>
{
    /// `INSTALL_OPEN`: the root, cwd and bundle caps, `0` for each the round
    /// does not carry.
    Open
    {
        /// The root cap.
        root: u64,
        /// The cwd cap.
        cwd: u64,
        /// The bundle cap.
        bundle: u64,
    },
    /// `INSTALL_GRANTS`: the named caps.
    Grants(&'a NamedWindow),
    /// `INSTALL_COMMIT`.
    Commit,
    /// `INSTALL_ABORT`.
    Abort,
}

impl ProcessTable
{
    /// The root of the view installer a `MINT_VIEW_INSTALLER` mints over
    /// (services/procmgr/docs/ipc-interface.md § Label 49): the process the
    /// handle of badge `handle` names, which the handle carries the
    /// authority to destroy.
    ///
    /// # Errors
    /// In this order: `UNAUTHORIZED` for a handle that is neither a process
    /// handle nor a launcher handle with `LAUNCHER_RIGHT_DESTROY` (a narrowed
    /// launcher, a job-control handle, a handle of another kind);
    /// `INVALID_BADGE` when the process has ended or a destroy has begun on
    /// it.
    pub fn installer_root(&self, handle: Badge) -> Result<u64, u64>
    {
        let destroys = handle.kind() == PROCESS_HANDLE
            || (handle.kind() == LAUNCHER_HANDLE
                && handle.rights().contains(LAUNCHER_RIGHT_DESTROY));
        if !destroys
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        let root = handle.identity();
        if self.find_by_badge(root).is_some_and(|entry| !entry.doomed)
        {
            Ok(root)
        }
        else
        {
            Err(procmgr_errors::INVALID_BADGE)
        }
    }

    /// Apply `round` from the view installer of `root` to the view of
    /// `child`. On success the round's caps belong to the view, and the
    /// return is the caps of the view the round dropped, which the caller
    /// deletes: an `ABORT`'s, or those of the install an `OPEN` replaced, open
    /// by an installer whose root has ended. On a refusal nothing changes, and the round's caps
    /// stay the caller's.
    ///
    /// # Errors
    /// In this order: `INVALID_BADGE` when `root` or `child` names no live
    /// process, or one a destroy has begun on; `ALREADY_STARTED` when the
    /// child has started; `UNAUTHORIZED` when no app's entry made the child
    /// or it is neither `root` nor below it ([`Self::covers`]);
    /// `COMMITTED` when the child's view is committed; `UNAUTHORIZED` when
    /// an installer of another live root opened it; `INVALID_ARGUMENT` for
    /// an `OPEN` with an install open, another round with none, or a
    /// granted name the table or the round already holds; `LIMIT` for an
    /// `OPEN` past `INSTALLS_OPEN_MAX` open installs of `root`, or
    /// grants past `GRANTED_MAX`; `OUT_OF_MEMORY` when the heap cannot
    /// hold a new view.
    pub fn install_round(
        &mut self,
        root: u64,
        child: u64,
        round: &Round<'_>,
    ) -> Result<DroppedCaps, u64>
    {
        let live = |badge| self.find_by_badge(badge).filter(|entry| !entry.doomed);
        if live(root).is_none()
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        let Some(entry) = live(child)
        else
        {
            return Err(procmgr_errors::INVALID_BADGE);
        };
        if entry.started
        {
            return Err(procmgr_errors::ALREADY_STARTED);
        }
        if entry.app.is_none() || !self.covers(root, child)
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        let at = self.views.iter().position(|view| view.child == child);
        // An install whose opener has ended is none: no installer of that
        // root can reach it again.
        let open = at
            .and_then(|i| self.views.get(i))
            .filter(|view| view.committed || live(view.opener).is_some());
        if open.is_some_and(|view| view.committed)
        {
            return Err(procmgr_errors::COMMITTED);
        }
        if open.is_some_and(|view| view.opener != root)
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        match (round, open.is_some())
        {
            (Round::Open { .. }, true)
            | (Round::Grants(_) | Round::Commit | Round::Abort, false) =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            (
                &Round::Open {
                    root: root_cap,
                    cwd,
                    bundle,
                },
                false,
            ) => self.open_view(root, child, at, [root_cap, cwd, bundle]),
            (Round::Grants(window), true) =>
            {
                let view = at
                    .and_then(|i| self.views.get_mut(i))
                    .ok_or(procmgr_errors::INVALID_ARGUMENT)?;
                stage_grants(view, window).map(|()| DroppedCaps::default())
            }
            (Round::Commit, true) =>
            {
                if let Some(view) = at.and_then(|i| self.views.get_mut(i))
                {
                    view.committed = true;
                }
                Ok(DroppedCaps::default())
            }
            (Round::Abort, true) => Ok(at.map_or_else(DroppedCaps::default, |i| {
                DroppedCaps::of(&self.views.remove(i))
            })),
        }
    }

    /// Open a view of `child` for the installer of `root` holding `caps`
    /// (root, cwd, bundle), in place of `stale`, the index of an install
    /// whose opener has ended, whose caps are returned.
    fn open_view(
        &mut self,
        root: u64,
        child: u64,
        stale: Option<usize>,
        [root_cap, cwd, bundle]: [u64; 3],
    ) -> Result<DroppedCaps, u64>
    {
        let opened = self
            .views
            .iter()
            .filter(|view| !view.committed && view.opener == root)
            .count();
        if opened >= usize::from(INSTALLS_OPEN_MAX)
        {
            return Err(procmgr_errors::LIMIT);
        }
        let view = StagedView {
            child,
            opener: root,
            committed: false,
            root: root_cap,
            cwd,
            bundle,
            granted: [GrantedCap::EMPTY; GRANTED_MAX],
            granted_count: 0,
        };
        if let Some(slot) = stale.and_then(|i| self.views.get_mut(i))
        {
            let dropped = DroppedCaps::of(slot);
            *slot = view;
            return Ok(dropped);
        }
        self.views
            .try_reserve(1)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        self.views.push(view);
        Ok(DroppedCaps::default())
    }

    /// Whether `child` is `root` or below it: the walk up from `child`
    /// through its parents reaches `root`. The walk takes at most one step
    /// per live entry, so a cycle the table never holds still ends.
    #[must_use]
    pub fn covers(&self, root: u64, child: u64) -> bool
    {
        let mut at = if self.find_by_badge(child).is_some()
        {
            child
        }
        else
        {
            0
        };
        for _ in 0..=self.len()
        {
            if at == 0
            {
                return false;
            }
            if at == root
            {
                return true;
            }
            at = self.find_by_badge(at).map_or(0, |entry| entry.parent);
        }
        false
    }

    /// Whether `child` may start: no app's entry made it, or its view is
    /// committed. A process an app's entry made starts only with the view
    /// a session's view installer committed for it.
    #[must_use]
    pub fn view_ready(&self, child: u64) -> bool
    {
        self.find_by_badge(child)
            .is_some_and(|entry| entry.app.is_none())
            || self
                .views
                .iter()
                .any(|view| view.child == child && view.committed)
    }

    /// `child`'s view, committed or not.
    #[must_use]
    pub fn staged_view(&self, child: u64) -> Option<&StagedView>
    {
        self.views.iter().find(|view| view.child == child)
    }

    /// Record that the caps of `child`'s committed view are in the child: the
    /// view keeps none of them, and stays ready ([`Self::view_ready`]) until
    /// the start takes it, so a start that fails after the copy can be
    /// retried without a view.
    pub fn view_delivered(&mut self, child: u64)
    {
        if let Some(view) = self.views.iter_mut().find(|view| view.child == child)
        {
            view.root = 0;
            view.cwd = 0;
            view.bundle = 0;
            view.granted = [GrantedCap::EMPTY; GRANTED_MAX];
            view.granted_count = 0;
        }
    }

    /// Take `child`'s view from the table: at its start, once the view is
    /// delivered ([`Self::view_delivered`]), and at its teardown, which
    /// deletes the caps it still holds.
    pub fn take_view(&mut self, child: u64) -> Option<StagedView>
    {
        let at = self.views.iter().position(|view| view.child == child)?;
        Some(self.views.remove(at))
    }
}

/// Stage `window`'s named caps after `view`'s granted entries.
fn stage_grants(view: &mut StagedView, window: &NamedWindow) -> Result<(), u64>
{
    for (i, (name, _)) in window.entries().enumerate()
    {
        let repeated = window.entries().take(i).any(|(earlier, _)| earlier == name);
        if repeated || view.grants(name)
        {
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
    }
    let count = view
        .granted_count
        .checked_add(window.len())
        .filter(|&count| count <= GRANTED_MAX)
        .ok_or(procmgr_errors::LIMIT)?;
    let slots = view
        .granted
        .get_mut(view.granted_count..count)
        .ok_or(procmgr_errors::LIMIT)?;
    for (slot, (name, cap)) in slots.iter_mut().zip(window.entries())
    {
        let len = u8::try_from(name.len()).map_err(|_| procmgr_errors::INVALID_ARGUMENT)?;
        let bytes = slot
            .name
            .get_mut(..name.len())
            .ok_or(procmgr_errors::INVALID_ARGUMENT)?;
        bytes.copy_from_slice(name);
        slot.len = len;
        slot.cap = cap;
    }
    view.granted_count = count;
    Ok(())
}

#[cfg(test)]
mod tests
{
    use ipc::badge::{Badge, Kind, Rights};
    use ipc::procmgr_errors::{
        ALREADY_STARTED, COMMITTED, INVALID_ARGUMENT, INVALID_BADGE, LIMIT, UNAUTHORIZED,
    };
    use ipc::procmgr_labels::{
        INSTALLS_OPEN_MAX, InstallRound, JOB_CONTROL_HANDLE, LAUNCHER_HANDLE,
        LAUNCHER_RIGHT_DESTROY, LAUNCHER_RIGHTS, PROCESS_HANDLE, SESSION_CREATOR,
        SESSION_CREATOR_RIGHTS, VIEW_INSTALLER, install_grants,
    };
    use process_abi::GRANTED_MAX;

    use super::{DroppedCaps, Round};
    use crate::ProcessTable;
    use crate::app_create::{AppIdentity, AppRecord};
    use crate::tests::entry_with_badge;

    const ROOT: u64 = 0x100;
    const MID: u64 = 0x200;
    const CHILD: u64 = 0x300;
    const OTHER: u64 = 0x400;

    fn app() -> AppIdentity
    {
        AppIdentity::new(
            AppRecord::new(&[1; 64], &[2; 64], b"test.seraph.view", b"main").unwrap(),
            None,
        )
    }

    /// `badge` under `parent`, made by `app`'s entry when it is given.
    fn add(table: &mut ProcessTable, badge: u64, parent: u64, app: Option<AppIdentity>)
    {
        let mut entry = entry_with_badge(badge);
        entry.parent = parent;
        entry.app = app;
        table.insert(entry).unwrap();
    }

    /// ROOT above MID above CHILD, CHILD made by an app's entry; OTHER,
    /// made by an app's entry, under none of them.
    fn tree() -> ProcessTable
    {
        let mut table = ProcessTable::new();
        add(&mut table, ROOT, 0, None);
        add(&mut table, MID, ROOT, None);
        add(&mut table, CHILD, MID, Some(app()));
        add(&mut table, OTHER, 0, Some(app()));
        table
    }

    const fn open(root: u64, cwd: u64, bundle: u64) -> Round<'static>
    {
        Round::Open { root, cwd, bundle }
    }

    /// The window of a `GRANTS` round naming `caps` with `names`.
    fn window(names: &[&[u8]], caps: &[u64]) -> ipc::bootstrap::NamedWindow
    {
        match InstallRound::decode(&install_grants(1, names, caps).unwrap())
        {
            Some(InstallRound::Grants(window)) => window,
            _ => panic!("no GRANTS round"),
        }
    }

    // Defect caught: an installer minted over a handle that cannot destroy
    // the process it names (a launcher narrowed without its destroy right, a
    // job-control handle, a handle of another kind), so a holder of a narrowed
    // handle installs the views below a process it could not end; one minted
    // over an ended process or one a destroy has begun on; the kind checked
    // after the process, so a refusal names another cause.
    #[test]
    fn an_installer_is_minted_only_over_a_handle_that_destroys_a_live_root()
    {
        let mut table = tree();
        let handle = |kind: Kind, rights: Rights, of: u64| Badge::new(kind, rights, of).unwrap();
        assert_eq!(
            table.installer_root(handle(PROCESS_HANDLE, Rights::NONE, ROOT)),
            Ok(ROOT)
        );
        assert_eq!(
            table.installer_root(handle(LAUNCHER_HANDLE, LAUNCHER_RIGHTS, CHILD)),
            Ok(CHILD)
        );
        assert_eq!(
            table.installer_root(handle(LAUNCHER_HANDLE, LAUNCHER_RIGHT_DESTROY, MID)),
            Ok(MID)
        );
        // Every launcher right but the destroy, the destroy of its children
        // among them.
        let narrowed =
            Rights::from_raw(LAUNCHER_RIGHTS.raw() & !LAUNCHER_RIGHT_DESTROY.raw()).unwrap();
        for refused in [
            handle(LAUNCHER_HANDLE, narrowed, ROOT),
            handle(JOB_CONTROL_HANDLE, Rights::NONE, ROOT),
            handle(SESSION_CREATOR, SESSION_CREATOR_RIGHTS, ROOT),
            handle(VIEW_INSTALLER, Rights::NONE, ROOT),
            // Refused for its kind before its process is looked up.
            handle(JOB_CONTROL_HANDLE, Rights::NONE, 0x999),
        ]
        {
            assert_eq!(table.installer_root(refused), Err(UNAUTHORIZED));
        }
        assert_eq!(
            table.installer_root(handle(PROCESS_HANDLE, Rights::NONE, 0x999)),
            Err(INVALID_BADGE)
        );
        table.find_mut_by_badge(MID).unwrap().doomed = true;
        assert_eq!(
            table.installer_root(handle(LAUNCHER_HANDLE, LAUNCHER_RIGHTS, MID)),
            Err(INVALID_BADGE)
        );
    }

    // Defect caught: a round served on a child no app's entry made, outside
    // the installer's subtree, or already started, so an installer reaches a
    // process its session did not launch or one already running; the checks
    // out of the order the interface states, so a refusal names another cause.
    #[test]
    fn a_round_is_refused_for_its_first_failed_check_in_order()
    {
        let mut table = tree();
        let round = open(0, 0, 0);
        assert_eq!(
            table.install_round(0x999, CHILD, &round).err(),
            Some(INVALID_BADGE)
        );
        assert_eq!(
            table.install_round(ROOT, 0x999, &round).err(),
            Some(INVALID_BADGE)
        );
        assert_eq!(
            table.install_round(ROOT, MID, &round).err(),
            Some(UNAUTHORIZED)
        );
        assert_eq!(
            table.install_round(ROOT, OTHER, &round).err(),
            Some(UNAUTHORIZED)
        );
        assert_eq!(
            table.install_round(CHILD, OTHER, &round).err(),
            Some(UNAUTHORIZED)
        );
        table.find_mut_by_badge(CHILD).unwrap().started = true;
        // Started before anything else about the child.
        assert_eq!(
            table.install_round(OTHER, CHILD, &round).err(),
            Some(ALREADY_STARTED)
        );
        table.find_mut_by_badge(CHILD).unwrap().started = false;
        table.find_mut_by_badge(CHILD).unwrap().doomed = true;
        assert_eq!(
            table.install_round(ROOT, CHILD, &round).err(),
            Some(INVALID_BADGE)
        );
        table.find_mut_by_badge(CHILD).unwrap().doomed = false;
        table.find_mut_by_badge(ROOT).unwrap().doomed = true;
        assert_eq!(
            table.install_round(ROOT, CHILD, &round).err(),
            Some(INVALID_BADGE)
        );
        table.find_mut_by_badge(ROOT).unwrap().doomed = false;
        // Both ancestors are installers' roots.
        assert_eq!(
            table.install_round(MID, CHILD, &round).ok(),
            Some(DroppedCaps::default())
        );
    }

    // Defect caught: a round out of the OPEN, GRANTS, COMMIT order served, an
    // install another live installer opened changed, a committed view
    // changed, or a start let through before the commit, so a process runs
    // with a view no installer finished.
    #[test]
    fn a_view_is_built_by_its_opener_in_order_and_sealed_by_its_commit()
    {
        let mut table = tree();
        let names: [&[u8]; 2] = [b"logs", b"view-installs"];
        let grants = window(&names, &[21, 22]);
        assert_eq!(
            table
                .install_round(ROOT, CHILD, &Round::Grants(&grants))
                .err(),
            Some(INVALID_ARGUMENT)
        );
        assert_eq!(
            table.install_round(ROOT, CHILD, &Round::Commit).err(),
            Some(INVALID_ARGUMENT)
        );
        assert_eq!(
            table.install_round(ROOT, CHILD, &Round::Abort).err(),
            Some(INVALID_ARGUMENT)
        );
        assert!(!table.view_ready(CHILD));
        assert!(table.view_ready(MID));
        assert_eq!(
            table.install_round(ROOT, CHILD, &open(11, 12, 0)).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, CHILD, &open(13, 0, 0)).err(),
            Some(INVALID_ARGUMENT)
        );
        assert_eq!(
            table.install_round(MID, CHILD, &Round::Commit).err(),
            Some(UNAUTHORIZED)
        );
        assert_eq!(
            table
                .install_round(ROOT, CHILD, &Round::Grants(&grants))
                .ok(),
            Some(DroppedCaps::default())
        );
        assert!(!table.view_ready(CHILD));
        assert_eq!(
            table.install_round(ROOT, CHILD, &Round::Commit).ok(),
            Some(DroppedCaps::default())
        );
        assert!(table.view_ready(CHILD));
        for round in [
            open(0, 0, 0),
            Round::Grants(&grants),
            Round::Commit,
            Round::Abort,
        ]
        {
            assert_eq!(
                table.install_round(ROOT, CHILD, &round).err(),
                Some(COMMITTED)
            );
            assert_eq!(
                table.install_round(MID, CHILD, &round).err(),
                Some(COMMITTED)
            );
        }
        let view = table.take_view(CHILD).unwrap();
        assert!(view.committed());
        assert_eq!((view.root(), view.cwd(), view.bundle()), (11, 12, 0));
        let staged: Vec<_> = view
            .granted()
            .iter()
            .map(|e| (e.name().to_vec(), e.cap))
            .collect();
        assert_eq!(
            staged,
            [(b"logs".to_vec(), 21), (b"view-installs".to_vec(), 22)]
        );
        assert_eq!(view.caps().collect::<Vec<_>>(), [11, 12, 21, 22]);
        assert!(table.take_view(CHILD).is_none());
        assert!(!table.view_ready(CHILD));
        // The start's copy, which leaves the view ready and holding no cap.
        table.views.push(view);
        table.view_delivered(CHILD);
        assert!(table.view_ready(CHILD));
        assert_eq!(table.take_view(CHILD).unwrap().caps().count(), 0);
    }

    // Defect caught: a granted name staged twice, so the child's lookup by
    // name finds one of two caps; a table grown past GRANTED_MAX; a refused
    // round that kept part of its entries.
    #[test]
    fn a_grant_is_refused_for_a_repeated_name_and_past_the_table()
    {
        let mut table = tree();
        assert_eq!(
            table.install_round(ROOT, CHILD, &open(0, 0, 0)).ok(),
            Some(DroppedCaps::default())
        );
        let first = window(&[b"a", b"b"], &[1, 2]);
        assert_eq!(
            table
                .install_round(ROOT, CHILD, &Round::Grants(&first))
                .ok(),
            Some(DroppedCaps::default())
        );
        for names in [[&b"c"[..], b"c"], [b"c", b"a"]]
        {
            let repeated = window(&names, &[3, 4]);
            assert_eq!(
                table
                    .install_round(ROOT, CHILD, &Round::Grants(&repeated))
                    .err(),
                Some(INVALID_ARGUMENT)
            );
        }
        let mut next = 0u64;
        let mut name = || {
            next += 1;
            alloc::format!("n{next}").into_bytes()
        };
        // Fill the table to GRANTED_MAX, three entries a round at most.
        let mut held = 2;
        while held < GRANTED_MAX
        {
            let take = (GRANTED_MAX - held).min(3);
            let names: Vec<Vec<u8>> = (0..take).map(|_| name()).collect();
            let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
            let caps: Vec<u64> = (0..take)
                .map(|i| 100 + u64::try_from(held + i).unwrap())
                .collect();
            let round = window(&refs, &caps);
            assert_eq!(
                table
                    .install_round(ROOT, CHILD, &Round::Grants(&round))
                    .ok(),
                Some(DroppedCaps::default())
            );
            held += take;
        }
        let past = window(&[b"past"], &[99]);
        assert_eq!(
            table
                .install_round(ROOT, CHILD, &Round::Grants(&past))
                .err(),
            Some(LIMIT)
        );
        let aborted = table.install_round(ROOT, CHILD, &Round::Abort).unwrap();
        assert_eq!(aborted.caps().len(), GRANTED_MAX);
        assert!(
            aborted
                .caps()
                .iter()
                .all(|&cap| cap != 99 && cap != 3 && cap != 4)
        );
        assert!(table.take_view(CHILD).is_none());
    }

    // Defect caught: one installer holding more open installs than
    // INSTALLS_OPEN_MAX, so a holder of the right pins procmgr's heap for
    // views it never commits; an abort or a commit that does not give its
    // open back.
    #[test]
    fn an_installer_holds_at_most_installs_open_max_open_installs()
    {
        let mut table = tree();
        let children: Vec<u64> = (0..=u64::from(INSTALLS_OPEN_MAX))
            .map(|i| 0x1000 + i)
            .collect();
        for &child in &children
        {
            add(&mut table, child, ROOT, Some(app()));
        }
        let (last, first) = children.split_last().unwrap();
        for &child in first
        {
            assert_eq!(
                table.install_round(ROOT, child, &open(0, 0, 0)).ok(),
                Some(DroppedCaps::default())
            );
        }
        assert_eq!(
            table.install_round(ROOT, *last, &open(0, 0, 0)).err(),
            Some(LIMIT)
        );
        // Another root's installs are counted apart.
        assert_eq!(
            table.install_round(MID, CHILD, &open(0, 0, 0)).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, children[0], &Round::Abort),
            Ok(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, *last, &open(0, 0, 0)).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, children[0], &open(0, 0, 0)).err(),
            Some(LIMIT)
        );
        assert_eq!(
            table.install_round(ROOT, children[1], &Round::Commit).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, children[0], &open(0, 0, 0)).ok(),
            Some(DroppedCaps::default())
        );
    }

    // Defect caught: an install whose opener ended left open for good, so the
    // child never starts; or taken over while its opener lives.
    #[test]
    fn an_install_whose_opener_ended_is_replaced_by_the_next_open()
    {
        let mut table = tree();
        assert_eq!(
            table.install_round(MID, CHILD, &open(31, 0, 32)).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(
            table.install_round(ROOT, CHILD, &open(41, 0, 0)).err(),
            Some(UNAUTHORIZED)
        );
        let _ = crate::tests::end_and_take(&mut table, MID);
        assert_eq!(table.find_by_badge(CHILD).unwrap().parent, ROOT);
        assert_eq!(
            table.install_round(ROOT, CHILD, &Round::Commit).err(),
            Some(INVALID_ARGUMENT)
        );
        let stale = table.install_round(ROOT, CHILD, &open(41, 0, 0)).unwrap();
        assert_eq!(stale.caps(), [31, 32]);
        assert_eq!(
            table.install_round(ROOT, CHILD, &Round::Commit).ok(),
            Some(DroppedCaps::default())
        );
        assert_eq!(table.take_view(CHILD).unwrap().root(), 41);
    }

    // Defect caught: a parent walk that never ends on a cycle the table
    // should not hold, or that stops at the first parent.
    #[test]
    fn the_walk_reaches_every_ancestor_and_ends_on_a_cycle()
    {
        let mut table = tree();
        assert!(table.covers(MID, CHILD));
        assert!(table.covers(ROOT, CHILD));
        assert!(!table.covers(OTHER, CHILD));
        assert!(table.covers(CHILD, CHILD));
        assert!(!table.covers(CHILD, MID));
        assert!(!table.covers(ROOT, 0x999));
        table.find_mut_by_badge(ROOT).unwrap().parent = CHILD;
        assert!(!table.covers(OTHER, CHILD));
    }
}
