// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/base.rs

//! The base apps: the system's own programs packed as apps of the image set
//! (docs/application-model.md § Today): the shell, `log`, `hello`, and the
//! command batch `seraph.commands`, one entry per command. Each entry's
//! executable is the body of the program the build installs under
//! `programs/`, which the sign leaves unsigned, and its manifest asks the narrowest part of the session
//! namespace its program reads (§ Asks and declarations there): a reader of
//! the files its operands name asks `namespace:read`, a writer `namespace`,
//! and a program that reads no file nothing. The image grants under
//! `/system/config/grants/` give the asks the default rules leave to consent.
//!
//! Every entry presents `terminal` and admits `any` caller: a leader's job
//! and a job's own process both start them. The image key's chain holds no
//! identifier prefix, so every identifier here lies under it.

use std::fs;
use std::path::Path;

use objsig::Role;
use objsig::app::{Callers, Presents};

use super::manifest::{self, ManifestEntry, Requests};
use super::{AppSpec, EntrySpec, FileSpec};
use crate::error::{Context, Result};
use crate::signing;

/// The directory the base programs install in, relative to the sysroot.
pub const PROGRAMS: &str = "programs";

/// An entry of a base app: its name, the installed program it runs, and its
/// `asks`.
#[derive(Clone, Copy, Debug)]
pub struct BaseEntry
{
    /// The entry's name, its command name in `/commands`.
    pub name: &'static str,
    /// The program's install name under [`PROGRAMS`], its executable's
    /// name under `bin/` too.
    pub program: &'static str,
    /// The manifest's `asks`, if any.
    pub asks: Option<&'static str>,
}

/// A base app: its identifier and its entries.
#[derive(Clone, Copy, Debug)]
pub struct BaseApp
{
    /// The identifier.
    pub identifier: &'static str,
    /// The entries, ascending by name.
    pub entries: &'static [BaseEntry],
}

/// An entry of `program` under its own name asking `asks`.
const fn entry(program: &'static str, asks: Option<&'static str>) -> BaseEntry
{
    BaseEntry {
        name: program,
        program,
        asks,
    }
}

/// Reads the files its operands name.
const READS: Option<&str> = Some("namespace:read");

/// Writes the files its operands name.
const WRITES: Option<&str> = Some("namespace");

/// The base apps.
pub const BASE_APPS: [BaseApp; 4] = [
    BaseApp {
        identifier: "seraph.commands",
        entries: &[
            entry("cat", READS),
            entry("cp", WRITES),
            entry("date", None),
            entry("echo", None),
            entry("fb-charset", None),
            entry("free", None),
            entry("grep", READS),
            entry("head", READS),
            entry("ls", READS),
            entry("mkdir", WRITES),
            entry("mv", WRITES),
            entry("nproc", None),
            entry("pwd", READS),
            entry("rm", WRITES),
            entry("stat", READS),
            entry("tail", READS),
            entry("touch", WRITES),
            entry("uptime", None),
            entry("wc", READS),
        ],
    },
    BaseApp {
        identifier: "seraph.hello",
        entries: &[entry("hello", None)],
    },
    BaseApp {
        identifier: "seraph.log",
        entries: &[entry("log", Some("logd.control logd.query"))],
    },
    BaseApp {
        identifier: "seraph.shell",
        entries: &[entry("shell", WRITES)],
    },
];

/// The apps of [`BASE_APPS`] whose every program the sysroot at `sysroot`
/// installs, each as the packer takes it: an entry per program, its
/// executable `bin/<program>` the body of the installed program, which the sign leaves unsigned,
/// and its manifest. An app a build of some components alone does not
/// install every program of is left out.
///
/// # Errors
///
/// When an installed program cannot be read.
pub fn specs(sysroot: &Path) -> Result<Vec<AppSpec>>
{
    let mut specs = Vec::new();
    for app in BASE_APPS
    {
        let installed = |base: &BaseEntry| sysroot.join(PROGRAMS).join(base.program);
        if !app.entries.iter().all(|base| installed(base).is_file())
        {
            continue;
        }
        let mut entries = Vec::with_capacity(app.entries.len());
        let mut files = Vec::with_capacity(app.entries.len().saturating_add(1));
        for base in app.entries
        {
            let path = installed(base);
            let object = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let body =
                signing::body_of(&object).with_context(|| format!("reading {}", path.display()))?;
            let exec = format!("bin/{}", base.program);
            files.push(FileSpec {
                path: exec.clone(),
                role: Role::Program,
                bytes: body.to_vec(),
            });
            entries.push(ManifestEntry {
                entry: EntrySpec {
                    name: base.name.to_owned(),
                    exec,
                    presents: Presents::Terminal,
                    callers: Callers::Any,
                    hidden: false,
                    interpreter: false,
                    runs_unsealed: false,
                    interpreted: None,
                },
                requests: Requests {
                    asks: base.asks,
                    ..Requests::NONE
                },
            });
        }
        files.push(FileSpec {
            path: objsig::app::store::MANIFEST.to_owned(),
            role: Role::Data,
            bytes: manifest::text(&[], &entries),
        });
        specs.push(AppSpec {
            identifier: app.identifier.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            library: false,
            groups: Vec::new(),
            entries: entries.into_iter().map(|entry| entry.entry).collect(),
            files,
        });
    }
    Ok(specs)
}
