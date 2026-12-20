// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/env/seraph.rs

//! Backing for `std::env::{var, vars, set_var, remove_var}` on seraph.
//!
//! Storage model: a process-global `Mutex<BTreeMap<OsString, OsString>>` lazily
//! initialised on first access. The seed source is `StartupInfo::env_blob` (a
//! concatenation of NUL-terminated UTF-8 `KEY=VALUE` strings the spawner
//! delivers in the read-only argv/env region after the `ProcessInfo` page;
//! format defined by the env
//! section comment above `ProcessInfo::env_offset` in
//! `abi/process-abi/src/lib.rs`), after which `set_var` / `remove_var` mutate
//! the map in place.
//!
//! `BTreeMap` rather than `HashMap`: the set is small (dozens of entries at
//! most) and lookup is rare, so an ordered tree needs no per-process hash keys
//! and gives `vars()` a deterministic order.
//!
//! In a process that runs in a job's view, the first access then sets each
//! compatibility variable the blob left absent, from what that view holds
//! (runtime/ruststd/README.md § Compatibility variables), and keeps the
//! values the view gives ([`compatibility_values`]), which a spawn across an
//! app boundary drops while the environment still holds them.

use crate::collections::{BTreeMap, BTreeSet};
use crate::ffi::{OsStr, OsString};
use crate::io;
use crate::os::seraph::try_startup_info;
use crate::path::{Path, PathBuf};
use crate::sync::{Mutex, MutexGuard, OnceLock};

/// The process environment, and the keys the program set or removed while
/// the compatibility values were not yet known, which their arrival leaves
/// as the program left them.
struct State {
    map: BTreeMap<OsString, OsString>,
    touched: BTreeSet<OsString>,
}

// restore: none
static ENV: OnceLock<Mutex<State>> = OnceLock::new();

/// The compatibility values this process's view gives, once an access has
/// learned them: set under `ENV`'s lock by the access that set them in the
/// environment.
// restore: none
static VIEW_VALUES: OnceLock<Vec<(OsString, OsString)>> = OnceLock::new();

/// The environment, locked, with the compatibility values set in it once
/// they can be learned ([`settle`]).
fn lock() -> MutexGuard<'static, State> {
    let state = ENV.get_or_init(|| {
        let mut map = BTreeMap::new();
        if let Some(info) = try_startup_info() {
            seed_from_blob(&mut map, info.env_blob, info.env_count);
        }
        Mutex::new(State { map, touched: BTreeSet::new() })
    });
    let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
    // An access that cannot learn them yet leaves the next to ask again.
    let _ = settle(&mut guard);
    guard
}

/// The compatibility values this process's view gives, learned by the
/// first access that can: each is set in the environment unless the
/// spawner passed it or the program set or removed it before.
///
/// # Errors
///
/// The error of a call that learns them (the thread's call deadline passed,
/// a server failed); the next access asks again.
fn settle(state: &mut State) -> io::Result<&'static [(OsString, OsString)]> {
    if let Some(values) = VIEW_VALUES.get() {
        return Ok(values);
    }
    let values = view_values()?;
    for (key, value) in &values {
        if !state.touched.contains(key) && !state.map.contains_key(key) {
            state.map.insert(key.clone(), value.clone());
        }
    }
    state.touched = BTreeSet::new();
    Ok(VIEW_VALUES.get_or_init(|| values))
}

/// The compatibility values this process's view gives, each with its value:
/// those of the compatibility mapping, in a process that runs in a job's
/// view; none in any other. A spawn across an app boundary drops each the
/// child's environment still holds at that value.
///
/// # Errors
///
/// As [`settle`], while they cannot be learned.
pub(crate) fn compatibility_values() -> io::Result<&'static [(OsString, OsString)]> {
    let mut guard = lock();
    settle(&mut guard)
}

/// The compatibility values of this process's view (`argv_env::app`): in a
/// process that holds the job badge (`viewd.job`), which runs in the view
/// a job's launch gave the app whose entry made it, the one kind of view the
/// mapping describes; none in any other, a session's leader and a service
/// among them. A node a walk answers not found is not held.
///
/// # Errors
///
/// The error of the identity query, of a walk that answers otherwise, or of
/// the listing of `/apps`.
fn view_values() -> io::Result<Vec<(OsString, OsString)>> {
    let mut values = Vec::new();
    if crate::os::seraph::bootstrap_cap(::ipc::viewd_labels::JOB_NAME).is_none() {
        return Ok(values);
    }
    let Some(own) = crate::os::seraph::own_app()? else {
        return Ok(values);
    };
    let root = crate::os::seraph::root_dir_cap();
    if root == 0 {
        return Ok(values);
    }
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seraph: the compatibility values need a thread with an IPC buffer",
        ));
    }
    let held = |path: &str| match crate::sys::fs::walk_path_to_dir(root, path, ipc_buf) {
        Ok(walked) => {
            let _ = syscall::cap_delete(walked.dir_cap);
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    };
    let holdings = argv_env::app::Holdings {
        files: held("/files")?,
        runtime: held("/runtime")?,
        settings_common: held("/settings/common")?,
        settings: held("/self/settings")?,
        container: held("/self/state")?,
    };
    for key in argv_env::app::FIXED_VARS {
        if let Some(value) = argv_env::app::fixed_value(key, &holdings) {
            values.push((OsString::from(key), OsString::from(value)));
        }
    }
    let mut trees: Vec<String> = Vec::new();
    match crate::fs::read_dir("/apps") {
        Ok(entries) => {
            for entry in entries {
                if let Ok(identifier) = entry?.file_name().into_string()
                    && identifier != own
                {
                    trees.push(identifier);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if !trees.is_empty() {
        for (key, subpath) in argv_env::app::BUILD_PATH_VARS {
            let mut value = String::new();
            if argv_env::app::write_build_path(&mut value, subpath, trees.iter().map(String::as_str))
                .is_ok()
            {
                values.push((OsString::from(key), OsString::from(value)));
            }
        }
    }
    Ok(values)
}

/// Parse the spawner-written blob (concatenation of NUL-terminated
/// `KEY=VALUE` UTF-8 strings) into the process-global map. Entries without
/// a `=` are skipped — there's no sane interpretation. Invalid UTF-8 is
/// surfaced via `String::from_utf8_lossy` on the way through.
fn seed_from_blob(map: &mut BTreeMap<OsString, OsString>, blob: &[u8], count: usize) {
    let mut cursor = 0;
    let mut left = count;
    while left > 0 {
        let Some((entry, next)) = argv_env::next_field(blob, cursor) else {
            break;
        };
        if let Some((k, v)) = argv_env::split_key_value(entry) {
            let key = OsString::from(String::from_utf8_lossy(k).into_owned());
            let val = OsString::from(String::from_utf8_lossy(v).into_owned());
            map.insert(key, val);
        }
        cursor = next;
        left -= 1;
    }
}

pub struct Env {
    items: crate::vec::IntoIter<(OsString, OsString)>,
}

impl crate::fmt::Debug for Env {
    fn fmt(&self, f: &mut crate::fmt::Formatter<'_>) -> crate::fmt::Result {
        f.debug_struct("Env").finish_non_exhaustive()
    }
}

impl Iterator for Env {
    type Item = (OsString, OsString);
    fn next(&mut self) -> Option<(OsString, OsString)> {
        self.items.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.items.size_hint()
    }
}

pub fn env() -> Env {
    let guard = lock();
    let snapshot: Vec<(OsString, OsString)> =
        guard.map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Env { items: snapshot.into_iter() }
}

pub fn getenv(key: &OsStr) -> Option<OsString> {
    lock().map.get(key).cloned()
}

/// Set `key` to `val` in the process environment.
///
/// # Safety
/// None beyond `std::env::set_var`'s own contract: the map is behind a mutex,
/// so a call from any thread, concurrent with any other environment access,
/// is sound. The function is `unsafe` because the `sys::env` interface every
/// platform implements declares it so.
pub unsafe fn setenv(key: &OsStr, val: &OsStr) -> io::Result<()> {
    let mut guard = lock();
    if VIEW_VALUES.get().is_none() {
        guard.touched.insert(key.to_os_string());
    }
    guard.map.insert(key.to_os_string(), val.to_os_string());
    Ok(())
}

/// Remove `key` from the process environment.
///
/// # Safety
/// As [`setenv`]: none beyond `std::env::remove_var`'s own contract, since
/// the map is behind a mutex.
pub unsafe fn unsetenv(key: &OsStr) -> io::Result<()> {
    let mut guard = lock();
    if VIEW_VALUES.get().is_none() {
        guard.touched.insert(key.to_os_string());
    }
    guard.map.remove(key);
    Ok(())
}

// Cwd surface backing `std::env::current_dir` / `std::env::set_current_dir`
// on seraph. Wired up by the `apply_paths_overlay` patch to
// `library/std/src/sys/paths/mod.rs`, whose `target_os = "seraph"` cfg arm
// takes `getcwd` and `chdir` from here instead of from upstream's
// `unsupported` paths module.
//
// `chdir` is a thin shim over `crate::os::seraph::set_current_dir`,
// which performs the namespace walk from `root_dir_cap()` and stores
// both the cap and the path string in lockstep. `getcwd` reads the
// recorded path string back.
//
// Relative-path inputs (`"../foo"`, `"./bar"`) are NOT supported here:
// the namespace protocol forbids `..`/`.` as name components
// (`shared/namespace-protocol/src/name.rs` `NameError::DotOrDotDot`),
// and seraph has no client-side lexical resolver yet. Tracked
// separately; do not paper over with a pseudo-resolver.

pub fn getcwd() -> io::Result<PathBuf> {
    crate::os::seraph::current_dir_path().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "seraph: current_dir() called before set_current_dir() — \
             the startup cap does not carry a path string",
        )
    })
}

/// The path of the executable this process runs, in its view: the tree of
/// the app whose seal lists it and its seal path there,
/// `/apps/<identifier>/<path>` (`ProcessInfo::exec_name`), the interpreter's
/// for an interpreted entry; in an agent, the path its creator walked to the
/// file it was created from (`ProcessInfo::agent_exec`). `Unsupported` in
/// any other process, whose creator named no executable.
pub fn current_exe() -> io::Result<PathBuf> {
    let unknown = || {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "seraph: current_exe is known only in a process an app's entry made or an agent",
        )
    };
    let info = crate::os::seraph::process_info().ok_or_else(unknown)?;
    if let Some(path) = info.agent_exec() {
        return str::from_utf8(path).map(PathBuf::from).map_err(|_| unknown());
    }
    let (identifier, path) = info.exec_name().ok_or_else(unknown)?;
    let (Ok(identifier), Ok(path)) = (str::from_utf8(identifier), str::from_utf8(path)) else {
        return Err(unknown());
    };
    Ok(PathBuf::from(format!("/apps/{identifier}/{path}")))
}

pub fn chdir(p: &Path) -> io::Result<()> {
    let s = p.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "seraph: set_current_dir requires a UTF-8 path",
        )
    })?;
    crate::os::seraph::set_current_dir(s)
}
