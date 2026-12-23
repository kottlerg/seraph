// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/shell/path/src/lib.rs

//! The shell's pure logic: lexical path resolution, the path a command runs,
//! the refusal of a `display` entry and the start of one that asks no part of
//! the namespace, read from its app's manifest, what a leader does with a job a
//! launch was refused on, and the text of the lines that show an app's
//! identity with its root's scope and label, all without namespace I/O or IPC,
//! so it is host-reachable, per
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use app_manifest::{Ask, Manifest};
use ipc::procmgr_labels::{TRUST_SCOPE_MACHINE, TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM};
use objsig::app::Presents;

/// The directory a bare command name resolves in: the session's command
/// index (docs/application-model.md § Discovery).
pub const COMMANDS_DIR: &str = "/commands";

/// The directory of the session's apps, each at its identifier.
pub const APPS_DIR: &str = "/apps";

/// The manifest's name in an app's directory (`objsig::app::store::MANIFEST`).
pub const MANIFEST: &str = "manifest";

/// What a leader does with its job after a launch on it was refused
/// ([`job_after_refusal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobAfterRefusal
{
    /// Keep the job for the next launch: the view service installed no view
    /// on it.
    Keep,
    /// Drop the job, which launches nothing more, and report the refusal.
    Drop,
    /// Drop the job and make the launch once more on a new one.
    Retry,
}

/// What refused a leader's launch on a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal
{
    /// The job's badge launches nothing more: the view service refused it
    /// (`JOB_LAUNCHED`, `STALE_JOB`), or revoked it when the job ended.
    SpentJob,
    /// Any other refusal or failure.
    Other,
}

/// Where a leader's job for a launch came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOrigin
{
    /// Kept from an earlier command, which no launch reported to the shell
    /// used.
    Kept,
    /// Made by `JOB_BADGE` for this launch.
    New,
}

/// What a leader does with its `origin` job after a launch on it was
/// refused by `refusal`.
/// Only a spent job is dropped, since a job no launch used holds its place
/// in the session until the session ends, and only a kept one is retried,
/// since a launch the view service did not report to the shell may have used
/// it.
#[must_use]
pub fn job_after_refusal(origin: JobOrigin, refusal: Refusal) -> JobAfterRefusal
{
    match (refusal, origin)
    {
        (Refusal::Other, _) => JobAfterRefusal::Keep,
        (Refusal::SpentJob, JobOrigin::New) => JobAfterRefusal::Drop,
        (Refusal::SpentJob, JobOrigin::Kept) => JobAfterRefusal::Retry,
    }
}

/// The absolute path the external command `cmd` runs, typed with the
/// working directory `cwd`.
///
/// A command holding a `/` is a path, resolved against `cwd` as every path
/// argument is ([`resolve_path`]); a bare name is the command of that name
/// under [`COMMANDS_DIR`]. Whether it may run is the view service's and
/// procmgr's to decide.
#[must_use]
pub fn command_path(cwd: &str, cmd: &str) -> String
{
    if cmd.contains('/')
    {
        resolve_path(cwd, cmd)
    }
    else
    {
        format!("{COMMANDS_DIR}/{cmd}")
    }
}

/// The command name of `path`, an absolute path from [`command_path`],
/// when it names a command of [`COMMANDS_DIR`]: its one component below it.
#[must_use]
pub fn command_name(path: &str) -> Option<&str>
{
    let name = path.strip_prefix(COMMANDS_DIR)?.strip_prefix('/')?;
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

/// The app and the path within it of `path`, an absolute path from
/// [`command_path`], when it names a file of an app of [`APPS_DIR`]:
/// `/apps/<identifier>/<exec>` as (`identifier`, `exec`), neither empty.
#[must_use]
pub fn app_path(path: &str) -> Option<(&str, &str)>
{
    let rest = path.strip_prefix(APPS_DIR)?.strip_prefix('/')?;
    let (identifier, exec) = rest.split_once('/')?;
    (!identifier.is_empty() && !exec.is_empty()).then_some((identifier, exec))
}

/// The path of the manifest of the app `identifier`.
#[must_use]
pub fn manifest_path(identifier: &str) -> String
{
    format!("{APPS_DIR}/{identifier}/{MANIFEST}")
}

/// The name of the entry whose executable is `exec` in the app whose
/// manifest is `manifest`, when that entry presents `display`: an entry
/// that meets a person on a display, which a terminal shell does not start.
/// `None` when no entry runs `exec`, that entry presents `terminal` or
/// `none`, or the manifest does not decode, which leaves the launch to the
/// view service, which refuses what it does not admit.
#[must_use]
pub fn display_entry<'a>(manifest: &'a [u8], exec: &str) -> Option<&'a [u8]>
{
    let decoded = Manifest::decode(manifest).ok()?;
    let entry = decoded
        .entries()
        .find(|entry| entry.exec == exec.as_bytes())?;
    (entry.presents == Presents::Display).then_some(entry.name)
}

/// Whether the entry `entry` of the app whose manifest is `manifest` asks no
/// part of the namespace. Its view then holds its own app, its declarations
/// and its job's `/scratch` alone (docs/application-model.md § Base
/// environment), so the shell starts it at `/`, which every view holds:
/// started in the shell's working directory it would be refused wherever that
/// is not one of those. `false` for a manifest that does not decode or names
/// no such entry, which leaves the launch to the view service.
#[must_use]
pub fn asks_no_namespace(manifest: &[u8], entry: &[u8]) -> bool
{
    Manifest::decode(manifest)
        .ok()
        .and_then(|decoded| decoded.entry(entry))
        .is_some_and(|entry| {
            entry
                .asks()
                .all(|ask| matches!(ask, Ask::Pty | Ask::Capability(_)))
        })
}

/// The name of the trust scope `scope`, one bit of procmgr's
/// `TRUST_SCOPES` or `0` for none.
#[must_use]
pub const fn scope_name(scope: u64) -> &'static str
{
    match scope
    {
        TRUST_SCOPE_SYSTEM => "system",
        TRUST_SCOPE_MACHINE => "machine",
        TRUST_SCOPE_OWNER => "owner",
        _ => "untrusted",
    }
}

/// Whether the launch of an app under a root of `scope` shows its identity
/// first: every root not of the system scope, whose apps the image did not
/// bring.
#[must_use]
pub const fn shows_identity(scope: u64) -> bool
{
    scope != TRUST_SCOPE_SYSTEM
}

/// `bytes` written for a terminal: printable ASCII as it is, and a
/// backslash, a double quote and every other character as a `\u{..}`
/// escape, as the bootloader writes a root's label (docs/signing.md § Showing
/// scope). A label is signer-chosen text, and a control character or an
/// escape sequence in it could rewrite what the terminal shows.
#[must_use]
pub fn escaped(bytes: &[u8]) -> String
{
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes).chars()
    {
        if (' '..='~').contains(&c) && c != '\\' && c != '"'
        {
            out.push(c);
        }
        else
        {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    out
}

/// An app's identity as the shell shows it: its identifier and entry, with
/// its root's scope and label (docs/signing.md § Showing scope), the label
/// in procmgr's words, never the app's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity<'a>
{
    /// The app's identifier.
    pub identifier: &'a [u8],
    /// The entry's name.
    pub entry: &'a [u8],
    /// The root's scope, a bit of procmgr's `TRUST_SCOPES`, `0` for none.
    pub scope: u64,
    /// The root's label.
    pub label: &'a [u8],
}

impl Identity<'_>
{
    /// The identity as text: `<identifier> <entry>, <scope> root "<label>"`,
    /// each part [`escaped`].
    #[must_use]
    pub fn text(&self) -> String
    {
        format!(
            "{} {}, {} root \"{}\"",
            escaped(self.identifier),
            escaped(self.entry),
            scope_name(self.scope),
            escaped(self.label)
        )
    }
}

/// The line the built-in `commands` writes for the command `name`:
/// `<name>: ` then its app's identity ([`Identity::text`]).
#[must_use]
pub fn listing_line(name: &[u8], identity: &Identity<'_>) -> String
{
    format!("{}: {}", escaped(name), identity.text())
}

/// The line the shell writes before it launches `identity`, an app of a
/// root that is not of the system scope ([`shows_identity`]).
#[must_use]
pub fn identity_line(identity: &Identity<'_>) -> String
{
    format!("shell: running {}", identity.text())
}

/// Resolve `arg` against `cwd` into a normalized absolute path.
///
/// Handles `.`/`..` and cwd-relative inputs lexically (no namespace I/O), so the
/// result is always absolute and free of `.`/`..` — which the namespace walk
/// requires. `..` at the root is a no-op.
#[must_use]
pub fn resolve_path(cwd: &str, arg: &str) -> String
{
    let combined = if arg.starts_with('/')
    {
        arg.to_string()
    }
    else
    {
        format!("{cwd}/{arg}")
    };
    let mut stack: Vec<&str> = Vec::new();
    for component in combined.split('/')
    {
        match component
        {
            "" | "." =>
            {}
            ".." =>
            {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from("/");
    for (i, part) in stack.iter().enumerate()
    {
        if i > 0
        {
            out.push('/');
        }
        out.push_str(part);
    }
    out
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defects caught: the shell dropping its kept job, and retrying, on any
    // refusal std reports as `ErrorKind::Other`, so each failed install
    // leaks a job no launch used until `JOB_BADGE` answers `LIMIT`; and the
    // shell keeping a kept job whose badge was revoked, as when a spawn
    // failed after its view was installed and its job ended, so every later
    // launch fails (std reports the revoked badge as a spent one).
    #[test]
    fn only_a_spent_job_is_dropped_and_only_a_kept_one_retried()
    {
        assert_eq!(
            job_after_refusal(JobOrigin::New, Refusal::Other),
            JobAfterRefusal::Keep
        );
        assert_eq!(
            job_after_refusal(JobOrigin::Kept, Refusal::Other),
            JobAfterRefusal::Keep
        );
        assert_eq!(
            job_after_refusal(JobOrigin::New, Refusal::SpentJob),
            JobAfterRefusal::Drop
        );
        assert_eq!(
            job_after_refusal(JobOrigin::Kept, Refusal::SpentJob),
            JobAfterRefusal::Retry
        );
    }

    #[test]
    fn absolute_input_is_normalized_from_root()
    {
        assert_eq!(resolve_path("/home", "/usr/bin"), "/usr/bin");
    }

    #[test]
    fn relative_input_joins_cwd()
    {
        assert_eq!(resolve_path("/home/user", "docs"), "/home/user/docs");
    }

    #[test]
    fn dot_components_are_dropped()
    {
        assert_eq!(resolve_path("/home", "./a/./b"), "/home/a/b");
    }

    #[test]
    fn dotdot_pops_a_component()
    {
        assert_eq!(resolve_path("/home/user", "../sibling"), "/home/sibling");
    }

    #[test]
    fn dotdot_at_root_is_a_noop()
    {
        assert_eq!(resolve_path("/", "../.."), "/");
    }

    #[test]
    fn root_and_dot_resolve_to_root()
    {
        assert_eq!(resolve_path("/home", "/"), "/");
        assert_eq!(resolve_path("/", "."), "/");
    }

    #[test]
    fn repeated_slashes_collapse()
    {
        assert_eq!(resolve_path("/home", "a//b"), "/home/a/b");
    }

    // Defect caught: a bare name resolving anywhere but the session's command
    // index, so the shell would run a file by its install path.
    #[test]
    fn a_bare_command_runs_from_the_command_index()
    {
        assert_eq!(command_path("/files", "hello"), "/commands/hello");
        assert_eq!(
            command_path("/", "seraph.hello:hello"),
            "/commands/seraph.hello:hello"
        );
    }

    #[test]
    fn a_command_with_a_slash_is_a_path_from_the_working_directory()
    {
        assert_eq!(
            command_path("/data", "/system/tests/fixtures/programs/stdiotest"),
            "/system/tests/fixtures/programs/stdiotest"
        );
        assert_eq!(command_path("/programs", "./hello"), "/programs/hello");
        assert_eq!(
            command_path("/system/tests/fixtures", "../programs/hello"),
            "/system/tests/programs/hello"
        );
        assert_eq!(
            command_path("/apps", "seraph.hello/bin/hello"),
            "/apps/seraph.hello/bin/hello"
        );
    }

    // Defect caught: a command's name or an app's file read from a path that
    // names neither, or missed in one that does.
    #[test]
    fn commands_and_app_files_are_named_and_nothing_else()
    {
        assert_eq!(command_name("/commands/ls"), Some("ls"));
        assert_eq!(command_name("/commands"), None);
        assert_eq!(command_name("/commands/"), None);
        assert_eq!(command_name("/commands/a/b"), None);
        assert_eq!(command_name("/commandsx/ls"), None);
        assert_eq!(
            app_path("/apps/seraph.commands/bin/ls"),
            Some(("seraph.commands", "bin/ls"))
        );
        assert_eq!(app_path("/apps/seraph.commands"), None);
        assert_eq!(app_path("/apps/seraph.commands/"), None);
        assert_eq!(app_path("/appsx/a/b"), None);
        assert_eq!(app_path("/apps"), None);
        assert_eq!(app_path("/files/apps/a/b"), None);
        assert_eq!(manifest_path("seraph.hello"), "/apps/seraph.hello/manifest");
    }

    /// A manifest of a `terminal` entry `term` running `bin/term` and a
    /// `display` entry `view` running `bin/view`.
    const MANIFEST_TEXT: &[u8] = b"entry = term\nexec = bin/term\npresents = terminal\n\
                                    entry = view\nexec = bin/view\npresents = display\n";

    // Defect caught: the shell starting a `display` entry, or refusing a
    // `terminal` one, or a file no entry runs, which is the view service's
    // to refuse.
    #[test]
    fn only_a_display_entry_is_refused()
    {
        assert_eq!(display_entry(MANIFEST_TEXT, "bin/view"), Some(&b"view"[..]));
        assert_eq!(display_entry(MANIFEST_TEXT, "bin/term"), None);
        assert_eq!(display_entry(MANIFEST_TEXT, "bin/other"), None);
        assert_eq!(display_entry(b"entry = \n", "bin/view"), None);
    }

    // Defect caught: an entry that asks nothing started in a directory its view
    // does not hold, which refuses the launch, or one that asks a part of the
    // namespace, or that the manifest does not describe, moved out of the
    // working directory.
    #[test]
    fn only_an_entry_that_asks_no_namespace_starts_at_the_root()
    {
        let asks = |asks: &str| {
            let text = format!("entry = e\nexec = bin/e\npresents = none\n{asks}");
            asks_no_namespace(text.as_bytes(), b"e")
        };
        assert!(asks(""));
        assert!(asks("asks = logd.read\n"));
        assert!(asks("asks = pty\n"));
        for part in [
            "designated",
            "files",
            "namespace",
            "namespace:read",
            "home",
            "commands",
            "temp",
            "runtime",
            "volume:v",
            "space:s",
        ]
        {
            assert!(!asks(&format!("asks = {part}\n")), "{part}");
        }
        assert!(!asks("asks = nothing-known\n"));
        assert!(!asks_no_namespace(MANIFEST_TEXT, b"other"));
    }

    // Defect caught: a label shown with a control character, an escape
    // sequence or a quote that could forge the rest of the line.
    #[test]
    fn a_label_is_shown_escaped()
    {
        assert_eq!(escaped(b"Seraph dev root"), "Seraph dev root");
        assert_eq!(escaped(b"a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(escaped(b"q\"\\\n"), "q\\u{22}\\u{5c}\\u{a}");
        assert_eq!(escaped("\u{e9}".as_bytes()), "\\u{e9}");
        assert_eq!(escaped(&[0xff]), "\\u{fffd}");
    }

    // Defect caught: an identity shown without its root's scope or label, or
    // a launch of a system app announced, or one of another scope not.
    #[test]
    fn an_identity_shows_its_root()
    {
        let identity = Identity {
            identifier: b"seraph.hello",
            entry: b"hello",
            scope: TRUST_SCOPE_SYSTEM,
            label: b"Seraph",
        };
        assert_eq!(
            listing_line(b"hello", &identity),
            "hello: seraph.hello hello, system root \"Seraph\""
        );
        let machine = Identity {
            scope: TRUST_SCOPE_MACHINE,
            label: b"lab\n",
            ..identity
        };
        assert_eq!(
            identity_line(&machine),
            "shell: running seraph.hello hello, machine root \"lab\\u{a}\""
        );
        assert!(!shows_identity(TRUST_SCOPE_SYSTEM));
        assert!(shows_identity(TRUST_SCOPE_MACHINE));
        assert!(shows_identity(TRUST_SCOPE_OWNER));
        assert!(shows_identity(0));
        assert_eq!(scope_name(0), "untrusted");
        assert_eq!(scope_name(TRUST_SCOPE_OWNER), "owner");
    }
}
