// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/argv-env/src/app.rs

//! The pure rules an app's process applies when it spawns and when its runtime
//! starts (runtime/ruststd/README.md § Spawning, § Compatibility variables):
//! where a spawned path lies ([`classify`], [`on_job_badge`]) and the runner a leader's file is run
//! by ([`RUNNER_IDENTIFIER`]), the name of a working directory
//! under `/self` in the session namespace ([`write_canonical_cwd`]), the
//! compatibility variables a view's holdings give ([`fixed_value`],
//! [`write_build_path`]), which of them a spawn across an app boundary drops
//! ([`dropped_across_apps`]), and the directories a bare name is searched in
//! ([`path_dirs`]). The std overlay does the lookups and the calls; these
//! functions only read strings, so they are host-tested here.

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::fmt;

/// Where a spawned path lies, which decides how it is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnPath<'a>
{
    /// A program of the spawner's own app, by its seal path:
    /// `/apps/<own id>/<path>` or its alias `/self/bundle/<path>`.
    OwnProgram(&'a str),
    /// A name of `/commands`.
    Command(&'a str),
    /// The entry of another app that runs the executable at `exec`, its seal
    /// path: `/apps/<identifier>/<exec>`.
    AppEntry
    {
        /// The app's identifier.
        identifier: &'a str,
        /// The executable's seal path in the app.
        exec: &'a str,
    },
    /// Any other path, a file the spawner walks to.
    File,
    /// A file on a job badge a leader made ([`on_job_badge`]): the image's
    /// runner entry, the executable [`RUNNER_EXEC`] of the app
    /// [`RUNNER_IDENTIFIER`], launched into the job, which creates the file's
    /// agent, since a leader creates none (docs/signing.md § Code with no
    /// signer).
    Runner,
}

/// The identifier of the app whose entry runs a file a leader names on a job
/// badge ([`SpawnPath::Runner`]).
pub const RUNNER_IDENTIFIER: &str = "seraph.run";

/// The runner entry's executable, its seal path in [`RUNNER_IDENTIFIER`].
pub const RUNNER_EXEC: &str = "bin/run";

/// The runner entry's executable in the session namespace, the first
/// argument of its argv, before the file's path and the file's arguments.
pub const RUNNER_PATH: &str = "/apps/seraph.run/bin/run";

/// Where `path` lies for a spawner whose own app is `own` (`None` outside
/// an app's process, where `/self/bundle` names nothing and every
/// `/apps/<identifier>` is another app's). Only an absolute path whose
/// components after the prefix are each non-empty and neither `.` nor `..`
/// lies in an app's tree or `/commands`; any other is [`SpawnPath::File`],
/// which the spawner's walk then answers.
#[must_use]
pub fn classify<'a>(path: &'a str, own: Option<&str>) -> SpawnPath<'a>
{
    let Some(rest) = path.strip_prefix('/')
    else
    {
        return SpawnPath::File;
    };
    let (first, tail) = split_first(rest);
    match (first, tail)
    {
        ("self", Some(tail)) => match (split_first(tail), own)
        {
            (("bundle", Some(program)), Some(_)) if canonical(program) =>
            {
                SpawnPath::OwnProgram(program)
            }
            _ => SpawnPath::File,
        },
        ("apps", Some(tail)) => match split_first(tail)
        {
            (identifier, Some(exec)) if component(identifier) && canonical(exec) =>
            {
                if own == Some(identifier)
                {
                    SpawnPath::OwnProgram(exec)
                }
                else
                {
                    SpawnPath::AppEntry { identifier, exec }
                }
            }
            _ => SpawnPath::File,
        },
        ("commands", Some(name)) if component(name) => SpawnPath::Command(name),
        _ => SpawnPath::File,
    }
}

/// Where `kind`, a path [`classify`] placed for a spawner whose own app is
/// `own`, lies when the spawn names a job badge its leader made: a program
/// of the spawner's own app is the entry of that app that runs it
/// ([`SpawnPath::AppEntry`]), since a leader runs a program of its own app
/// as a job, which gets a launch view, and never as a same-app child under
/// its own view; a file is the runner's ([`SpawnPath::Runner`]), since a
/// job launches an entry and a leader creates no agent; every other kind is
/// unchanged.
#[must_use]
pub fn on_job_badge<'a>(kind: SpawnPath<'a>, own: Option<&'a str>) -> SpawnPath<'a>
{
    match (kind, own)
    {
        (SpawnPath::OwnProgram(exec), Some(identifier)) => SpawnPath::AppEntry { identifier, exec },
        (SpawnPath::File, _) => SpawnPath::Runner,
        (other, _) => other,
    }
}

/// `s` split at its first `/`: the part before it, and the part after it
/// when there is one.
fn split_first(s: &str) -> (&str, Option<&str>)
{
    match s.split_once('/')
    {
        Some((first, rest)) => (first, Some(rest)),
        None => (s, None),
    }
}

/// Whether `name` is one path component: non-empty, holding no `/`, and
/// neither `.` nor `..`.
fn component(name: &str) -> bool
{
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

/// Whether `path` is a relative path of components [`component`] accepts.
fn canonical(path: &str) -> bool
{
    path.split('/').all(component)
}

/// The aliases under `/self` a working directory may lie in, each naming a
/// node of the session namespace under the process's own identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelfAlias
{
    /// `/self/bundle`: `/apps/<own id>`.
    Bundle,
    /// `/self/settings`: `/settings/<own id>`.
    Settings,
    /// `/self/state`: `/containers/<own id>/state`.
    State,
    /// `/self/cache`: `/containers/<own id>/cache`.
    Cache,
}

impl SelfAlias
{
    /// The alias's session name around the own identifier: the part before
    /// it and the part after it.
    const fn parts(self) -> (&'static str, &'static str)
    {
        match self
        {
            Self::Bundle => ("/apps/", ""),
            Self::Settings => ("/settings/", ""),
            Self::State => ("/containers/", "/state"),
            Self::Cache => ("/containers/", "/cache"),
        }
    }

    /// The alias `path` lies in, and the rest of `path` after the alias's
    /// `/` when it goes on past it; `None` when it lies in none.
    fn of(path: &str) -> Option<(Self, Option<&str>)>
    {
        let rest = path.strip_prefix("/self/")?;
        let (name, tail) = match rest.split_once('/')
        {
            Some((name, tail)) => (name, Some(tail)),
            None => (rest, None),
        };
        let alias = match name
        {
            "bundle" => Self::Bundle,
            "settings" => Self::Settings,
            "state" => Self::State,
            "cache" => Self::Cache,
            _ => return None,
        };
        Some((alias, tail))
    }
}

/// Write the name of the working directory `cwd` in the session namespace
/// to `out`: a path under an alias of `/self` (`/self/bundle`,
/// `/self/settings`, `/self/state`, `/self/cache`) under its session name
/// for the own identifier `own`, since the view service refuses a working
/// directory under `/self`; any other path, or any path with no `own`,
/// unchanged, for the view service to answer.
///
/// # Errors
///
/// The error of `out`.
pub fn write_canonical_cwd<W: fmt::Write>(out: &mut W, cwd: &str, own: Option<&str>)
-> fmt::Result
{
    match (SelfAlias::of(cwd), own)
    {
        (Some((alias, rest)), Some(own)) =>
        {
            let (before, after) = alias.parts();
            out.write_str(before)?;
            out.write_str(own)?;
            out.write_str(after)?;
            match rest
            {
                Some(rest) =>
                {
                    out.write_str("/")?;
                    out.write_str(rest)
                }
                None => Ok(()),
            }
        }
        _ => out.write_str(cwd),
    }
}

/// What an app's process's view holds, of the nodes the compatibility
/// variables are computed from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one node's presence in the view, read independently"
)]
pub struct Holdings
{
    /// `/files` (granted by `files` or `namespace`).
    pub files: bool,
    /// `/runtime` (granted by `runtime` or `namespace`).
    pub runtime: bool,
    /// `/settings/common` (granted by `home` or `namespace`).
    pub settings_common: bool,
    /// `/self/settings` (the manifest declares `settings`).
    pub settings: bool,
    /// `/self/state` (the entry has a container).
    pub container: bool,
}

/// The compatibility variables with a fixed value, in the order
/// docs/filesystem-layout.md § Compatibility mapping states them.
pub const FIXED_VARS: [&str; 7] = [
    "PATH",
    "TMPDIR",
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
];

/// The value of the fixed compatibility variable `key` ([`FIXED_VARS`]) in a
/// process whose view holds `held`; `None` when the variable is unset there
/// (`XDG_RUNTIME_DIR` without `/runtime`) or `key` is no such variable.
#[must_use]
pub fn fixed_value(key: &str, held: &Holdings) -> Option<&'static str>
{
    let own_or_scratch = |own: &'static str| if held.container { own } else { "/scratch" };
    match key
    {
        "PATH" => Some("/commands"),
        "TMPDIR" => Some("/scratch"),
        "HOME" if held.files => Some("/files"),
        "XDG_RUNTIME_DIR" => held.runtime.then_some("/runtime"),
        "XDG_CONFIG_HOME" if held.settings_common => Some("/settings/common"),
        "XDG_CONFIG_HOME" if held.settings => Some("/self/settings"),
        "XDG_CONFIG_HOME" if held.container => Some("/self/state/config"),
        "XDG_CONFIG_HOME" => Some("/scratch/config"),
        "HOME" | "XDG_DATA_HOME" => Some(own_or_scratch("/self/state")),
        "XDG_CACHE_HOME" => Some(own_or_scratch("/self/cache")),
        _ => None,
    }
}

/// The build-path compatibility variables, each with the subpath of an
/// `/apps/<identifier>` tree it names (docs/filesystem-layout.md
/// § Compatibility mapping).
pub const BUILD_PATH_VARS: [(&str, &str); 4] = [
    ("PKG_CONFIG_PATH", "/lib/pkgconfig"),
    ("CMAKE_PREFIX_PATH", ""),
    ("CPATH", "/include"),
    ("LIBRARY_PATH", "/lib"),
];

/// Write the value of a build-path variable of subpath `subpath`
/// ([`BUILD_PATH_VARS`]) to `out`: `/apps/<identifier><subpath>` for each of
/// `identifiers`, in their order, separated by `:`. The caller passes the
/// identifiers of the trees the view holds other than its own, and sets no
/// variable when there is none.
///
/// # Errors
///
/// The error of `out`.
pub fn write_build_path<'a, W: fmt::Write>(
    out: &mut W,
    subpath: &str,
    identifiers: impl IntoIterator<Item = &'a str>,
) -> fmt::Result
{
    for (k, identifier) in identifiers.into_iter().enumerate()
    {
        if k > 0
        {
            out.write_str(":")?;
        }
        out.write_str("/apps/")?;
        out.write_str(identifier)?;
        out.write_str(subpath)?;
    }
    Ok(())
}

/// Whether a spawn across an app boundary drops an inherited environment
/// entry from the child's environment: the spawner's view gives the
/// variable (`view_value`, the value it gives) and the entry still holds that
/// value (`child_value`), whether the runtime set it or a same-app parent
/// passed it. The child then computes its own from its own view. A value the
/// program changed is the program's and passes; the caller asks only of
/// entries the `Command` did not set, which pass as set.
#[must_use]
pub fn dropped_across_apps(view_value: Option<&[u8]>, child_value: Option<&[u8]>) -> bool
{
    view_value.is_some() && child_value == view_value
}

/// The directories a bare program name is searched in, from a `PATH` value:
/// its `:`-separated absolute entries, in order, a relative or empty one
/// skipped, since no directory of a seraph process is named relative to
/// another.
pub fn path_dirs(path: &str) -> impl Iterator<Item = &str>
{
    path.split(':').filter(|dir| dir.starts_with('/'))
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::string::String;
    use std::vec::Vec;

    use super::*;

    // Defect guarded: a spawn that creates a path of the own tree as another
    // app's entry, or as a file, so the own program runs under a launch view
    // or not at all; or that takes a malformed path into an app's tree.
    #[test]
    fn a_path_is_classified_by_where_it_lies()
    {
        let own = Some("org.example.own");
        assert_eq!(
            classify("/apps/org.example.own/bin/tool", own),
            SpawnPath::OwnProgram("bin/tool")
        );
        assert_eq!(
            classify("/self/bundle/bin/tool", own),
            SpawnPath::OwnProgram("bin/tool")
        );
        assert_eq!(
            classify("/apps/org.example.other/bin/tool", own),
            SpawnPath::AppEntry {
                identifier: "org.example.other",
                exec: "bin/tool"
            }
        );
        assert_eq!(classify("/commands/ls", own), SpawnPath::Command("ls"));
        assert_eq!(classify("/system/tests/tool", own), SpawnPath::File);
        // Outside an app, no tree is the own one and /self names nothing.
        assert_eq!(
            classify("/apps/org.example.own/bin/tool", None),
            SpawnPath::AppEntry {
                identifier: "org.example.own",
                exec: "bin/tool"
            }
        );
        assert_eq!(classify("/self/bundle/bin/tool", None), SpawnPath::File);
    }

    // Defect guarded: a leader's spawn on a job badge it made that takes a
    // program of its own app as a same-app child, which its badge refuses
    // (`NOT_INHERITABLE`), so the leader could not run its own app as a job;
    // a file on the badge not taken to the runner, which a job launches in
    // the leader's place; or that moves any other kind.
    #[test]
    fn on_a_job_badge_an_own_program_is_launched_as_an_entry()
    {
        let own = Some("org.example.own");
        for path in ["/apps/org.example.own/bin/tool", "/self/bundle/bin/tool"]
        {
            assert_eq!(
                on_job_badge(classify(path, own), own),
                SpawnPath::AppEntry {
                    identifier: "org.example.own",
                    exec: "bin/tool"
                },
                "{path}"
            );
        }
        for kind in [
            SpawnPath::Command("ls"),
            SpawnPath::AppEntry {
                identifier: "org.example.other",
                exec: "bin/tool",
            },
            SpawnPath::Runner,
        ]
        {
            assert_eq!(on_job_badge(kind, own), kind);
            assert_eq!(on_job_badge(kind, None), kind);
        }
        for path in ["/files/a.out", "a.out", "/apps/org.example.own/../a.out"]
        {
            assert_eq!(
                on_job_badge(classify(path, own), own),
                SpawnPath::Runner,
                "{path}"
            );
            assert_eq!(
                on_job_badge(classify(path, None), None),
                SpawnPath::Runner,
                "{path}"
            );
        }
    }

    // Defect guarded: a runner path that names another tree or executable than
    // the runner entry's, so the runner's argv names a program its launch does
    // not run.
    #[test]
    fn the_runner_path_is_the_runner_entrys_executable()
    {
        assert_eq!(
            classify(RUNNER_PATH, None),
            SpawnPath::AppEntry {
                identifier: RUNNER_IDENTIFIER,
                exec: RUNNER_EXEC
            }
        );
    }

    // Defect guarded: a malformed path taken into a tree or /commands, where
    // it would be sent as a seal path or a command name instead of being
    // refused by the walk.
    #[test]
    fn a_malformed_path_is_a_file()
    {
        let own = Some("own");
        for path in [
            "relative/path",
            "/apps",
            "/apps/",
            "/apps/own",
            "/apps/own/",
            "/apps//bin",
            "/apps/../bin",
            "/apps/other/a//b",
            "/apps/other/./b",
            "/apps/other/a/..",
            "/self",
            "/self/bundle",
            "/self/bundle/",
            "/self/state/tool",
            "/commands",
            "/commands/",
            "/commands/a/b",
            "/commands/..",
        ]
        {
            assert_eq!(classify(path, own), SpawnPath::File, "{path}");
        }
    }

    fn canonical_of(cwd: &str, own: Option<&str>) -> String
    {
        let mut out = String::new();
        write_canonical_cwd(&mut out, cwd, own).unwrap();
        out
    }

    // Defect guarded: a working directory under /self sent as it is, which
    // the view service refuses, or one aliased to the wrong session node.
    #[test]
    fn a_working_directory_under_self_takes_its_session_name()
    {
        let own = Some("org.example.own");
        assert_eq!(canonical_of("/self/bundle", own), "/apps/org.example.own");
        assert_eq!(
            canonical_of("/self/bundle/share/doc", own),
            "/apps/org.example.own/share/doc"
        );
        assert_eq!(
            canonical_of("/self/settings", own),
            "/settings/org.example.own"
        );
        assert_eq!(
            canonical_of("/self/state/db", own),
            "/containers/org.example.own/state/db"
        );
        assert_eq!(
            canonical_of("/self/cache", own),
            "/containers/org.example.own/cache"
        );
        for unchanged in [
            "/files/work",
            "/self/bundler",
            "/self/other",
            "/selfish",
            "/scratch",
        ]
        {
            assert_eq!(canonical_of(unchanged, own), unchanged);
        }
        assert_eq!(canonical_of("/self/bundle", None), "/self/bundle");
    }

    // Defect guarded: a compatibility variable given a value the mapping does
    // not state for the holdings, or set where it states none.
    #[test]
    fn every_fixed_variable_takes_the_mapped_value()
    {
        let none = Holdings::default();
        let all = Holdings {
            files: true,
            runtime: true,
            settings_common: true,
            settings: true,
            container: true,
        };
        let container = Holdings {
            container: true,
            ..none
        };
        let settings = Holdings {
            settings: true,
            container: true,
            ..none
        };
        assert_eq!(fixed_value("PATH", &none), Some("/commands"));
        assert_eq!(fixed_value("TMPDIR", &none), Some("/scratch"));
        assert_eq!(fixed_value("HOME", &all), Some("/files"));
        assert_eq!(fixed_value("HOME", &container), Some("/self/state"));
        assert_eq!(fixed_value("HOME", &none), Some("/scratch"));
        assert_eq!(fixed_value("XDG_RUNTIME_DIR", &all), Some("/runtime"));
        assert_eq!(fixed_value("XDG_RUNTIME_DIR", &none), None);
        assert_eq!(
            fixed_value("XDG_CONFIG_HOME", &all),
            Some("/settings/common")
        );
        assert_eq!(
            fixed_value("XDG_CONFIG_HOME", &settings),
            Some("/self/settings")
        );
        assert_eq!(
            fixed_value("XDG_CONFIG_HOME", &container),
            Some("/self/state/config")
        );
        assert_eq!(
            fixed_value("XDG_CONFIG_HOME", &none),
            Some("/scratch/config")
        );
        assert_eq!(
            fixed_value("XDG_DATA_HOME", &container),
            Some("/self/state")
        );
        assert_eq!(fixed_value("XDG_DATA_HOME", &none), Some("/scratch"));
        assert_eq!(
            fixed_value("XDG_CACHE_HOME", &container),
            Some("/self/cache")
        );
        assert_eq!(fixed_value("XDG_CACHE_HOME", &none), Some("/scratch"));
        assert_eq!(fixed_value("PKG_CONFIG_PATH", &all), None);
        for key in FIXED_VARS
        {
            assert!(
                key == "XDG_RUNTIME_DIR" || fixed_value(key, &none).is_some(),
                "{key}"
            );
        }
    }

    // Defect guarded: a build-path variable naming the wrong subpath, or
    // joined so a reader splits it into other entries.
    #[test]
    fn a_build_path_names_each_tree_at_its_subpath()
    {
        let values: Vec<String> = BUILD_PATH_VARS
            .iter()
            .map(|(_, subpath)| {
                let mut out = String::new();
                write_build_path(&mut out, subpath, ["a.one", "b.two"]).unwrap();
                out
            })
            .collect();
        assert_eq!(
            values,
            [
                "/apps/a.one/lib/pkgconfig:/apps/b.two/lib/pkgconfig",
                "/apps/a.one:/apps/b.two",
                "/apps/a.one/include:/apps/b.two/include",
                "/apps/a.one/lib:/apps/b.two/lib",
            ]
        );
        let mut none = String::new();
        write_build_path(&mut none, "/lib", []).unwrap();
        assert_eq!(none, "");
    }

    // Defect guarded: a computed value carried into another app's child,
    // which would then hold its parent's HOME, or a value the program set
    // dropped from it.
    #[test]
    fn only_an_unchanged_runtime_value_is_dropped()
    {
        assert!(dropped_across_apps(Some(b"/files"), Some(b"/files")));
        assert!(!dropped_across_apps(Some(b"/files"), Some(b"/elsewhere")));
        assert!(!dropped_across_apps(None, Some(b"/files")));
        assert!(!dropped_across_apps(Some(b"/files"), None));
    }

    // Defect guarded: a bare name searched in a relative or empty PATH
    // entry, which would resolve against nothing.
    #[test]
    fn a_path_value_yields_its_absolute_entries_in_order()
    {
        let dirs: Vec<&str> = path_dirs("/commands::rel:/system/bin/").collect();
        assert_eq!(dirs, ["/commands", "/system/bin/"]);
        assert_eq!(path_dirs("").count(), 0);
    }
}
