// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/app_view.rs

//! The views of svctest's app children, installed through the
//! `session-launcher` fixture (`ipc::session_launcher_labels`). A child made
//! by `CREATE_FROM_APP` starts only once a view installer has committed its
//! view (`procmgr_errors::VIEW_PENDING`, services/procmgr/docs/ipc-interface.md
//! § Label 50), and a view installer is minted only on the session-creator
//! kind, which the fixture holds: svctest asks it to install each child's
//! view (`session_launcher_labels::INSTALL`) before the child's start.
//!
//! The fixture is staged in the `ci` and `burn-in` sets
//! (`svctest_fixtures::Set`); under a set that stages it not, the checks
//! that start an app child are skipped, each by a line that names it.

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, session_launcher_labels as launcher};
use std::os::seraph::{current_ipc_buf, namespace_lookup_dir, root_dir_cap, startup_info};
use svctest_fixtures::Fixture;

use super::app_read::{App, DIRECTORY_RIGHTS, directory_path};
use super::fixtures;
use crate::bootstrap::Caps;

/// The view an app child is given.
#[derive(Clone, Copy)]
pub(super) enum View<'a>
{
    /// No cap: the child runs with no namespace.
    Empty,
    /// A child that creates apps: svctest's root, the store directory of
    /// the app `App` as its bundle, and a SEND on the fixture as the granted
    /// entry `session_launcher_labels::INSTALLS_NAME`, through which it has
    /// its own children's views installed.
    Creating(&'a App),
}

/// The fixture's `session-launcher.ctl` SEND, when the staged set stages
/// the fixture.
#[derive(Clone, Copy)]
pub(super) struct Views
{
    launcher: Option<u64>,
}

/// An installed view's grant, which [`Views::release`] frees once the
/// child has ended.
#[must_use]
#[derive(Clone, Copy)]
pub(super) struct Installed
{
    slot: Option<u64>,
}

impl Views
{
    /// The fixture's SEND among `caps`, when the staged set stages the
    /// fixture (`phase`, for the messages).
    ///
    /// # Panics
    ///
    /// When the set stages the fixture and svctest holds no SEND on it.
    pub(super) fn of(caps: &Caps, phase: &str) -> Self
    {
        let staged = fixtures::staged(Fixture::SessionLauncher);
        assert!(
            !staged || caps.session_launcher != 0,
            "{phase}: the session launcher is staged, but no session-launcher.ctl seed"
        );
        Self {
            launcher: staged.then_some(caps.session_launcher),
        }
    }

    /// The fixture's SEND, when it is staged.
    pub(super) fn launcher(self) -> Option<u64>
    {
        self.launcher
    }

    /// Log that `phase` skipped the check `what`, which starts an app
    /// child, since the staged set does not stage the fixture.
    pub(super) fn skip(phase: &str, what: &str)
    {
        std::os::seraph::log!(
            "phase={phase} skipped: {what}: {} not staged",
            Fixture::SessionLauncher.recipe()
        );
    }

    /// Have the fixture install `view` for the unstarted child whose
    /// launcher is `handle` (`what`, in `phase`, for the messages), and
    /// require it installed.
    ///
    /// # Panics
    ///
    /// When the fixture is not staged, or refused the install.
    pub(super) fn install(self, handle: u64, view: View<'_>, phase: &str, what: &str) -> Installed
    {
        let reply = self.install_answer(handle, view, phase, what);
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{phase}: the install of {what}'s view replied {:#x}",
            reply.label
        );
        Installed {
            slot: matches!(view, View::Creating(_)).then(|| reply.word(0)),
        }
    }

    /// Send the fixture `INSTALL` of `view` for the child whose launcher is
    /// `handle`; its reply.
    fn install_answer(self, handle: u64, view: View<'_>, phase: &str, what: &str) -> IpcMessage
    {
        let fixture = self
            .launcher
            .unwrap_or_else(|| panic!("{phase}: {what}: the session launcher is not staged"));
        let child = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("{phase}: copying {what}'s launcher failed ({e})"));
        let builder = match view
        {
            View::Empty => IpcMessage::builder(launcher::INSTALL).word(0, 0).cap(child),
            View::Creating(app) =>
            {
                let root = syscall::cap_copy(
                    root_dir_cap(),
                    startup_info().self_cspace,
                    syscall::RIGHTS_EP_SEND,
                )
                .unwrap_or_else(|e| panic!("{phase}: copying the root for {what} failed ({e})"));
                let path = directory_path(app);
                let bundle = namespace_lookup_dir(root_dir_cap(), &path, DIRECTORY_RIGHTS)
                    .unwrap_or_else(|e| panic!("{phase}: look up {path}: {e}"));
                IpcMessage::builder(launcher::INSTALL)
                    .word(
                        0,
                        procmgr_labels::VIEW_ROOT
                            | procmgr_labels::VIEW_BUNDLE
                            | launcher::GRANT_INSTALLS,
                    )
                    .cap(child)
                    .cap(root)
                    .cap(bundle)
            }
        };
        let msg = builder.build();
        // The fixture asks procmgr again itself while procmgr refuses a round
        // `BUSY`, so its answer is final.
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(fixture, &msg, current_ipc_buf()) };
        // A cap the call moved has a stale handle, whose delete fails, and one
        // a failed call left here is freed (docs/ipc-design.md § Message
        // Format).
        for &cap in msg.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        reply.unwrap_or_else(|e| {
            panic!("{phase}: the install of {what}'s view: ipc_call failed ({e})")
        })
    }

    /// Free `installed`'s grant, its child ended (`what`, in `phase`, for
    /// the messages).
    pub(super) fn release(self, installed: Installed, phase: &str, what: &str)
    {
        let (Some(fixture), Some(slot)) = (self.launcher, installed.slot)
        else
        {
            return;
        };
        let msg = IpcMessage::builder(launcher::RELEASE).word(0, slot).build();
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply =
            unsafe { ipc::ipc_call(fixture, &msg, current_ipc_buf()) }.unwrap_or_else(|e| {
                panic!("{phase}: the release of {what}'s grant: ipc_call failed ({e})")
            });
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{phase}: the release of {what}'s grant replied {:#x}",
            reply.label
        );
    }
}
