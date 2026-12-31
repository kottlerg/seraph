// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/process/seraph.rs

//! `std::process::Command` for Seraph: spawns the target binary via
//! `CREATE_FROM_FILE` to procmgr, or as the spawner's agent via
//! `CREATE_UNSEALED`, or an app's entry or program via `CREATE_FROM_APP` given
//! its view by the job badge, by where its path lies
//! (runtime/ruststd/README.md § Spawning), optionally installs shmem-backed
//! stdio pipes via `CONFIGURE_PIPE`, hands procmgr a death relay on a per-child
//! `EventQueue`, starts the child, and surfaces `Child::wait` /
//! `Child::kill` on top of the resulting caps.
//!
//! Wire-up:
//!   * Create: ipc_call(procmgr_endpoint, CREATE_FROM_FILE, ...).
//!             Reply caps: [process_handle, thread_for_caller]. For a path of
//!             an app or `/commands`: RESOLVE on `viewd.job`, or on the job
//!             badge `CommandExt::job_badge` names (none for an own
//!             program), then CREATE_FROM_APP; reply caps:
//!             [launcher_handle], which stands for the process handle.
//!   * View (an app's child): INHERIT_VIEW (an own program) or LAUNCH_VIEW
//!             with LAUNCH_ASKS on that badge, naming the working
//!             directory, in place of CONFIGURE_NAMESPACE.
//!   * Pipe (per piped direction): allocate (memory, data_sig, space_sig)
//!             via Pipe::create_for_child; ipc_call(process_handle,
//!             CONFIGURE_PIPE, data=[direction, ring_capacity],
//!             caps=[memory_handoff, data_sig_handoff, space_sig_handoff]).
//!             Parent retains its own Pipe end (the originals).
//!   * Start: ipc_call(process_handle, START_PROCESS, data=[number,
//!             parent_number]): the child's number and the spawner's.
//!   * Bootstrap (only with `CommandExt::bootstrap_caps` or
//!             `CommandExt::descriptor`): the create request carries a badged
//!             SEND on a spawn-own endpoint after the target's caps, the
//!             child's creator endpoint, flagged `CREATE_CREATOR_NAMED` for
//!             descriptors; after the start, spawn serves the child's
//!             `ipc::bootstrap` rounds on it, positional or named `fd.<n>`,
//!             then deletes it.
//!   * Wait: syscall::event_recv(event_queue_cap) — blocks until procmgr
//!           posts the child's end to the death relay, once, after its
//!           teardown of the child: the one exit reason procmgr gives the
//!           process, which `QUERY_PROCESS` and logd read too, encoded as
//!           docs/process-lifecycle.md § Exit reason defines. Nothing binds
//!           the child's main thread: its own end is not always the
//!           process's.
//!   * Kill: ipc_call(process_handle, DESTROY_PROCESS, 0, &[]) — procmgr
//!           revokes + deletes the child's kernel objects, with every
//!           process the child started, and posts the child's end to the
//!           death relay once: `EXIT_KILLED`, or the child's own exit reason
//!           when it had already died. A failed teardown is returned as the
//!           error.
//!
//! Stdio:
//!   * `Stdio::Inherit` (default) / `Stdio::Null` — no pipe installed
//!     for that direction. Child reads return EOF; child writes silent-
//!     drop. Same shape as a Unix daemon with no stderr.
//!   * `Stdio::MakePipe` — allocates a shmem SPSC ring + 2 notification caps,
//!     calls CONFIGURE_PIPE, and retains the parent-side Pipe end as
//!     `ChildStdin` / `ChildStdout` / `ChildStderr`.
//!
//! Identity:
//!   * `Process::id()` returns the number the spawner gave the child at its
//!     start, from 1, never given twice in the spawner's life, which the
//!     child's `process::id` reads; a name the spawner keeps for its child,
//!     which grants nothing. `std::os::seraph::process::ChildExt::process_handle`
//!     returns the capability that acts on the child.
//!
//! Argv/env:
//!   * `Command::arg(...)` accumulates into `self.args`; `Command::env_mut()`
//!     tracks into `CommandEnv`. Both are packed at `spawn` time into a
//!     Memory cap the spawner funds
//!     (`std::os::seraph::process::ArgvEnvCap`), which
//!     `CREATE_FROM_FILE` transfers with `CREATE_ARGV_ENV` set, and end up
//!     in the child's argv/env region after its `ProcessInfo` page, surfaced
//!     via `std::env::{args, vars}` on the child side. `spawn` returns
//!     `ArgumentListTooLong` only when the blobs together exceed
//!     `process_abi::ARGV_ENV_MAX_BYTES` or memmgr refuses the spawner the
//!     run they fill.

use crate::ffi::{OsStr, OsString};
pub use crate::ffi::OsString as EnvKey;
use crate::fmt;
use crate::io;
use crate::num::NonZero;
use crate::path::Path;
use crate::process::StdioPipes;
use crate::sync::Arc;
use crate::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::sys::fs::File;
use crate::thread::JoinHandle;
use super::CommandEnvs;
use super::env::{CommandEnv, CommandResolvedEnvs};

use crate::os::seraph::{
    BusyWait, call_failed, deadline_call, destroy_process_call, procmgr_busy_call,
};
use ipc::{procmgr_errors, procmgr_labels, viewd_errors, viewd_labels};

/// Sentinel `event_post` payload used by `Process::Drop` to unblock the
/// bridge thread cleanly when the spawner discards the child without
/// waiting. A real death entry carries the exit reason in its payload word,
/// an `EXIT_*`-range value far below `u64::MAX`, so the sentinel is
/// unambiguous.
const BRIDGE_SENTINEL_DROP: u64 = u64::MAX;

use syscall::{EXIT_FAULT_BASE, EXIT_KILLED};
use syscall_abi::SyscallError;

// ── Stdio ───────────────────────────────────────────────────────────────────

pub enum Stdio {
    Inherit,
    Null,
    MakePipe,
    ParentStdout,
    ParentStderr,
    /// Constructed by the upstream `std::process::Stdio: From<fs::File>`
    /// impl. `spawn` rejects it with `ErrorKind::Unsupported`; there is no
    /// cap-native wire for handing a file off as a child's stdio yet.
    InheritFile(File),
}

impl From<crate::sys::pipe::Pipe> for Stdio {
    fn from(pipe: crate::sys::pipe::Pipe) -> Stdio {
        pipe.diverge()
    }
}

impl From<crate::boxed::Box<crate::sys::pipe::Pipe>> for Stdio {
    fn from(pipe: crate::boxed::Box<crate::sys::pipe::Pipe>) -> Stdio {
        (*pipe).diverge()
    }
}

impl From<io::Stdout> for Stdio {
    fn from(_: io::Stdout) -> Stdio {
        Stdio::ParentStdout
    }
}

impl From<io::Stderr> for Stdio {
    fn from(_: io::Stderr) -> Stdio {
        Stdio::ParentStderr
    }
}

impl From<File> for Stdio {
    fn from(file: File) -> Stdio {
        Stdio::InheritFile(file)
    }
}

// ── Command ─────────────────────────────────────────────────────────────────

pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    env: CommandEnv,
    cwd: Option<OsString>,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
    /// Per-spawn override for the child's `ProcessInfo.system_root_cap`.
    /// None means "use the parent-inherit default" — `Command::spawn`
    /// `cap_copy`s the spawner's own `root_dir_cap()` and delivers
    /// that. An override is delivered to procmgr via
    /// `CONFIGURE_NAMESPACE` between `CREATE_FROM_FILE` and
    /// `START_PROCESS`; the wire transfers ownership, so the spawn that
    /// sends it takes it out of the `Command`, whatever the call's outcome.
    /// A spawn that fails before that leaves it for the next, so a retry
    /// never gives the child the default in its place.
    namespace_cap: CapOverride,
    /// Per-spawn override for the child's `ProcessInfo.current_dir_cap`.
    /// None defers to the cwd source chain (`self.cwd` path walk,
    /// then `current_dir_cap()` parent inherit, then zero). Same
    /// ownership contract as `namespace_cap`.
    cwd_dir_cap: CapOverride,
    /// When set, spawn ORs `procmgr_labels::CREATE_PINNED` into the
    /// `CREATE_FROM_FILE` label so procmgr leaves the child eager-mapped with
    /// no system pager. Set via `CommandExt::pinned`. Defaults to off — the
    /// child is demand-paged by the system default.
    pinned: bool,
    /// When set, spawn ORs `procmgr_labels::CREATE_PRIVATE_IMAGE` into the
    /// `CREATE_FROM_FILE` label so procmgr loads the child's image private
    /// instead of attaching its text and read-only data shared with the
    /// binary's other instances. Set via `CommandExt::private_image`. Defaults
    /// to off.
    private_image: bool,
    /// `CREATE_PRIORITY` label field for the next spawn. `0` (default) =
    /// procmgr's policy default, clamped to the child's band. Set via
    /// `CommandExt::priority`.
    priority: u8,
    /// `CREATE_BAND_MAX` label field for the next spawn. `0` (default) =
    /// the child inherits a copy of the spawner's band. Set via
    /// `CommandExt::sched_max`.
    sched_max: u8,
    /// The memmgr object handle of the checkpoint the next spawn restores
    /// (`CREATE_RESTORE`), borrowed: the spawn sends a copy. Zero (the
    /// default) creates the child from its binary. Set via
    /// `CommandExt::restore`; the next spawn takes it, whatever its
    /// outcome, so a later one creates from the binary unless it is set
    /// again.
    restore: u64,
    /// Caps the child takes over the bootstrap protocol, positional, `0`
    /// for an absent slot. Set via `CommandExt::bootstrap_caps`; empty (the
    /// default) gives the child no creator endpoint.
    bootstrap: BootstrapCaps,
    /// Descriptors the child finds beyond its stdio streams, each under
    /// `fd.<number>` among its named caps. Set via `CommandExt::descriptor`;
    /// empty (the default) passes none.
    descriptors: Descriptors,
    /// The job badge an app's entry or a command is resolved and launched
    /// on, borrowed: the caller keeps it. Zero (the default) takes the
    /// process's own `viewd.job`. Set via `CommandExt::job_badge`.
    job: u64,
}

impl Command {
    pub fn new(program: &OsStr) -> Command {
        Command {
            program: program.to_owned(),
            args: vec![program.to_owned()],
            env: Default::default(),
            cwd: None,
            stdin: None,
            stdout: None,
            stderr: None,
            namespace_cap: CapOverride::none(),
            cwd_dir_cap: CapOverride::none(),
            pinned: false,
            private_image: false,
            restore: 0,
            priority: 0,
            sched_max: 0,
            bootstrap: BootstrapCaps::new(Vec::new()),
            descriptors: Descriptors::new(),
            job: 0,
        }
    }

    /// Install a per-spawn override for the child's
    /// `ProcessInfo.system_root_cap`. Called by the seraph-specific
    /// `CommandExt::namespace_cap` trait method; transfers ownership of
    /// the cap to this `Command` ([`CapOverride`]).
    pub fn set_namespace_cap(&mut self, cap: u64) {
        self.namespace_cap.set(cap);
    }

    /// Install a per-spawn override for the child's
    /// `ProcessInfo.current_dir_cap`. Called by `CommandExt::cwd_dir_cap`.
    pub fn set_cwd_dir_cap(&mut self, cap: u64) {
        self.cwd_dir_cap.set(cap);
    }

    /// Restore the checkpoint `object` names on the next spawn, or create
    /// the child from its binary for `0`. Called by `CommandExt::restore`.
    pub fn set_restore(&mut self, object: u64) {
        self.restore = object;
    }

    /// Request a private-image child. Called by `CommandExt::private_image`.
    pub fn set_private_image(&mut self, on: bool) {
        self.private_image = on;
    }

    /// Request a pinned (eager-mapped, no pager) child. Called by
    /// `CommandExt::pinned`.
    pub fn set_pinned(&mut self, on: bool) {
        self.pinned = on;
    }

    /// Request the child's creation priority level. Called by
    /// `CommandExt::priority`; `0` reverts to procmgr's default.
    pub fn set_priority(&mut self, level: u8) {
        self.priority = level;
    }

    /// Request the child's `SchedControl` band ceiling. Called by
    /// `CommandExt::sched_max`; `0` reverts to a copy of the spawner's band.
    pub fn set_sched_max(&mut self, level: u8) {
        self.sched_max = level;
    }

    /// Hand the child `slots` over the bootstrap protocol. Called by
    /// `CommandExt::bootstrap_caps`; the caps of an earlier call are deleted.
    pub fn set_bootstrap_caps(&mut self, slots: &[u64]) {
        self.bootstrap = BootstrapCaps::new(slots.to_vec());
    }

    /// Pass the child `cap` as its descriptor `number`, or pass none under
    /// it for `0`. Called by `CommandExt::descriptor`; the cap an earlier
    /// call passed under `number` is deleted.
    pub fn set_descriptor(&mut self, number: u32, cap: u64) {
        self.descriptors.set(number, cap);
    }

    /// Resolve and launch an app's entry or a command on the job badge
    /// `badge`, which stays the caller's, or on the process's own
    /// `viewd.job` for `0`. Called by `CommandExt::job_badge`.
    pub fn set_job_badge(&mut self, badge: u64) {
        self.job = badge;
    }

    pub fn arg(&mut self, arg: &OsStr) {
        self.args.push(arg.to_owned());
    }

    pub fn env_mut(&mut self) -> &mut CommandEnv {
        &mut self.env
    }

    pub fn cwd(&mut self, dir: &OsStr) {
        self.cwd = Some(dir.to_owned());
    }

    pub fn stdin(&mut self, stdin: Stdio) {
        self.stdin = Some(stdin);
    }

    pub fn stdout(&mut self, stdout: Stdio) {
        self.stdout = Some(stdout);
    }

    pub fn stderr(&mut self, stderr: Stdio) {
        self.stderr = Some(stderr);
    }

    pub fn get_program(&self) -> &OsStr {
        &self.program
    }

    pub fn get_args(&self) -> CommandArgs<'_> {
        let mut iter = self.args.iter();
        iter.next();
        CommandArgs { iter }
    }

    pub fn get_envs(&self) -> CommandEnvs<'_> {
        self.env.iter()
    }

    pub fn get_env_clear(&self) -> bool {
        self.env.does_clear()
    }

    pub fn get_resolved_envs(&self) -> CommandResolvedEnvs {
        CommandResolvedEnvs::new(self.env.capture())
    }

    /// The child's environment: `CommandEnv::capture`, with its `PWD` entry
    /// (`argv_env::WORKING_DIR_KEY`) naming `working_dir`, the path of the
    /// child's working directory, from which the child's `_start` records
    /// the path `std::env::current_dir` reports. The entry is removed when
    /// std does not know that path, so an inherited one never names another
    /// directory. A `PWD` the caller set or removed itself is left as the
    /// caller left it. For a child launched `across_apps`, each
    /// compatibility variable that still holds the value the spawner's view
    /// gives is dropped, whether std set it or a same-app parent passed it,
    /// unless the caller set it on the `Command`, so the child computes its
    /// own from its own view (runtime/ruststd/README.md § Compatibility
    /// variables).
    ///
    /// # Errors
    ///
    /// For a child launched `across_apps`, the error that leaves the
    /// spawner's compatibility values unknown
    /// (`sys::env::compatibility_values`).
    fn child_env(
        &self,
        working_dir: Option<OsString>,
        across_apps: bool,
    ) -> io::Result<crate::collections::BTreeMap<EnvKey, OsString>> {
        let mut env = self.env.capture();
        if across_apps {
            for (key, value) in crate::sys::env::compatibility_values()? {
                let set_by_command = self.env.iter().any(|(k, _)| k == key.as_os_str());
                if !set_by_command
                    && argv_env::app::dropped_across_apps(
                        Some(value.as_encoded_bytes()),
                        env.get(key).map(|v| v.as_encoded_bytes()),
                    )
                {
                    env.remove(key);
                }
            }
        }
        let key = OsStr::new("PWD");
        if self.env.iter().any(|(k, _)| k == key) {
            return Ok(env);
        }
        match working_dir {
            Some(path) => {
                env.insert(key.to_owned(), path);
            }
            None => {
                env.remove(key);
            }
        }
        Ok(env)
    }

    /// The absolute path of the directory the child's cwd cap will address,
    /// following the cwd cap's source chain in `spawn`: the `Command::cwd`
    /// path, which `spawn` walks from the spawner's root, or `inherited`, the
    /// path taken with the copy of the spawner's cwd cap the child inherits
    /// (`InheritedCwd`), so the two name one directory. None when
    /// std does not know it: a `cwd_dir_cap` override, a `namespace_cap`
    /// override (the child's root is not the one the path is read from), a
    /// relative or non-UTF-8 path, or no cwd cap or recorded path to inherit.
    fn child_working_dir(&self, inherited: Option<&Path>) -> Option<OsString> {
        if self.cwd_dir_cap.is_set() || self.namespace_cap.is_set() {
            return None;
        }
        let path = match self.cwd.as_ref() {
            Some(dir) => dir.clone(),
            None => inherited?.as_os_str().to_owned(),
        };
        argv_env::working_dir(path.as_encoded_bytes())?;
        Some(path)
    }

    /// Hand a file's child, whose process handle is `process_handle`, its
    /// namespace caps through `CONFIGURE_NAMESPACE`, so they appear in
    /// `ProcessInfo.system_root_cap` and `ProcessInfo.current_dir_cap` at
    /// `_start`. `inherited` is the spawner's cwd cap copied for the child,
    /// when it inherits it.
    ///
    /// Root cap source priority:
    ///   1. Explicit override via `CommandExt::namespace_cap`.
    ///   2. Parent-inherit default: `cap_copy` of `root_dir_cap()` into
    ///      `cspace`.
    ///
    /// An inherited cap keeps the endpoint rights of the spawner's, with
    /// `RIGHTS_EP_GRANT` when that carries it: a create in an anchor moves
    /// the child's session cap through it (runtime/ruststd/README.md
    /// § Filesystem sessions). The kernel's copy intersects the mask with
    /// the source's rights, so vfsd's `SEND`-only system root stays so.
    ///
    /// Cwd cap source priority:
    ///   1. Explicit override via `CommandExt::cwd_dir_cap`.
    ///   2. Walk parent's root to `self.cwd` (path-based override).
    ///   3. Parent-inherit default: `inherited`.
    ///   4. Zero (child has no cwd cap).
    ///
    /// procmgr consumes both caps on the IPC regardless of reply label, and
    /// every cap this takes is gone on return, whatever the outcome.
    fn configure_namespace(
        &mut self,
        cspace: u64,
        inherited: Option<InheritedCwd>,
        process_handle: u64,
        ipc_ptr: *mut u64,
    ) -> io::Result<()> {
        let parent_root = crate::os::seraph::root_dir_cap();
        let ns_cap_to_send: u64 = if self.namespace_cap.is_set() {
            self.namespace_cap.take()
        } else {
            match syscall::cap_copy(parent_root, cspace, syscall::RIGHTS_EP_SEND_GRANT) {
                Ok(slot) => slot,
                Err(_) => 0,
            }
        };
        let cwd_resolution: io::Result<u64> = if self.cwd_dir_cap.is_set() {
            Ok(self.cwd_dir_cap.take())
        } else if let Some(cwd_os) = self.cwd.as_ref() {
            match cwd_os.to_str() {
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Command::cwd: path must be UTF-8",
                )),
                Some(cwd_str) => crate::sys::fs::walk_path_to_dir(parent_root, cwd_str, ipc_ptr)
                    .map(|walked| walked.dir_cap)
                    .map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            crate::format!("Command::cwd: walk failed: {e}"),
                        )
                    }),
            }
        } else {
            Ok(inherited.map_or(0, InheritedCwd::into_cap))
        };
        let cwd_cap_to_send: u64 = match cwd_resolution {
            Ok(c) => c,
            Err(e) => {
                if ns_cap_to_send != 0 {
                    let _ = syscall::cap_delete(ns_cap_to_send);
                }
                return Err(e);
            }
        };
        if ns_cap_to_send == 0 {
            // Cwd without a root is rejected by procmgr (root is the
            // mandatory cap). Drop the orphan slot and skip the IPC.
            if cwd_cap_to_send != 0 {
                let _ = syscall::cap_delete(cwd_cap_to_send);
            }
            return Ok(());
        }
        let mut ns_builder =
            ipc::IpcMessage::builder(procmgr_labels::CONFIGURE_NAMESPACE).cap(ns_cap_to_send);
        if cwd_cap_to_send != 0 {
            ns_builder = ns_builder.cap(cwd_cap_to_send);
        }
        let ns_msg = ns_builder.build();
        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        let ns_reply = unsafe { deadline_call(process_handle, &ns_msg, ipc_ptr) };
        // The caps were transferred by ipc_call regardless of the
        // reply label; clear our slot indices unconditionally.
        let _ = syscall::cap_delete(ns_cap_to_send);
        if cwd_cap_to_send != 0 {
            let _ = syscall::cap_delete(cwd_cap_to_send);
        }
        match ns_reply {
            Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok(()),
            Ok(reply) => Err(map_procmgr_error(reply.label)),
            Err(e) => Err(call_failed(e, "CONFIGURE_NAMESPACE syscall failed")),
        }
    }

    /// The target of the program `program` for a spawner whose own app is
    /// `own` ([`Target::of`]), on the `Command`'s job badge when it names
    /// one: a path as it is, and a bare name, one holding no `/`, searched in
    /// the directories of `PATH` in order (`argv_env::app::path_dirs`), the
    /// `Command`'s own `PATH` when it sets one, else the spawner's. A
    /// directory that does not hold the name is passed over, and so is one
    /// outside the apps and `/commands` when the `Command` names a job badge,
    /// on which a file is the runner's to walk, so std cannot tell whether
    /// the directory holds it; any other error ends the search.
    fn target(&self, program: &str, own: Option<&str>, ipc_ptr: *mut u64) -> io::Result<Target> {
        let job = (self.job != 0).then_some(self.job);
        if program.contains('/') {
            return Target::of(program, own, job, ipc_ptr);
        }
        let key = OsStr::new("PATH");
        let search = match self.env.iter().find(|(k, _)| *k == key) {
            Some((_, value)) => value.map(OsStr::to_os_string),
            None if self.env.does_clear() => None,
            None => crate::env::var_os(key),
        };
        let search = search.and_then(|value| value.into_string().ok()).unwrap_or_default();
        for dir in argv_env::app::path_dirs(&search) {
            let candidate = crate::format!("{}/{program}", dir.trim_end_matches('/'));
            if job.is_some()
                && argv_env::app::classify(&candidate, own) == argv_env::app::SpawnPath::File
            {
                continue;
            }
            match Target::of(&candidate, own, job, ipc_ptr) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                found => return found,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Command::spawn: no directory of PATH holds the program",
        ))
    }

    /// The working directory a created app's child is given, by its path in
    /// the session namespace: the `Command::cwd` path, else the spawner's
    /// recorded one when it is absolute, each under `/self` named by its
    /// session name for `own`, the app whose `/self` the spawner's view
    /// holds (`os::seraph::own_app`,
    /// `argv_env::app::write_canonical_cwd`). The view service walks it in
    /// the child's view and refuses a path it does not hold; std never
    /// substitutes another. `None` when std knows no path: the child gets no
    /// working directory.
    fn app_working_dir(&self, own: Option<&str>) -> io::Result<Option<String>> {
        let path = match self.cwd.as_ref() {
            Some(dir) => dir.to_str().map(String::from).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Command::cwd: path must be UTF-8")
            })?,
            None => match crate::os::seraph::current_dir_path()
                .and_then(|path| path.into_os_string().into_string().ok())
                .filter(|path| argv_env::working_dir(path.as_bytes()).is_some())
            {
                Some(path) => path,
                None => return Ok(None),
            },
        };
        let mut canonical = String::new();
        argv_env::app::write_canonical_cwd(&mut canonical, &path, own)
            .map_err(|_| io::Error::other("Command::spawn: naming the working directory failed"))?;
        Ok(Some(canonical))
    }

    pub fn get_current_dir(&self) -> Option<&Path> {
        self.cwd.as_ref().map(|cs| Path::new(cs))
    }

    /// Create and start the child, its streams the `Command`'s, or
    /// `default` for each it sets none. A caller that hands the child no input
    /// passes `needs_stdin` false, and a stdin the `Command` leaves unset is
    /// then empty rather than `default`.
    pub fn spawn(
        &mut self,
        default: Stdio,
        needs_stdin: bool,
    ) -> io::Result<(Process, StdioPipes)> {
        let default_stdin = if needs_stdin { &default } else { &Stdio::Null };
        let effective_stdin = self.stdin.as_ref().unwrap_or(default_stdin);
        let effective_stdout = self.stdout.as_ref().unwrap_or(&default);
        let effective_stderr = self.stderr.as_ref().unwrap_or(&default);
        let want_stdin_pipe = matches!(effective_stdin, Stdio::MakePipe);
        let want_stdout_pipe = matches!(effective_stdout, Stdio::MakePipe);
        let want_stderr_pipe = matches!(effective_stderr, Stdio::MakePipe);

        let info = crate::os::seraph::try_startup_info().ok_or_else(|| {
            io::Error::other("std::process on seraph: startup info not installed")
        })?;
        let procmgr_ep = info.procmgr_endpoint;
        if procmgr_ep == 0 {
            return Err(io::Error::other(
                "std::process on seraph: spawning process has no procmgr endpoint",
            ));
        }

        if matches!(effective_stdin, Stdio::InheritFile(_))
            || matches!(effective_stdout, Stdio::InheritFile(_))
            || matches!(effective_stderr, Stdio::InheritFile(_))
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Stdio::from(File) is not supported on seraph",
            ));
        }

        // Reject scheduling values that do not fit the 5-bit wire fields
        // before anything is acquired: `create_sched_bits` masks to the
        // field width, so an oversize value would otherwise wrap silently
        // (e.g. 32 -> 0 = "unspecified") instead of being rejected.
        // In-range-but-invalid levels (e.g. above the spawner's band) are
        // procmgr's call and come back as InvalidInput from the reply.
        let sched_field_max = ipc::procmgr_labels::CREATE_SCHED_FIELD_MASK as u8;
        if self.priority > sched_field_max || self.sched_max > sched_field_max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Command priority/sched_max exceeds the create-label field range",
            ));
        }

        // The bootstrap caps leave the `Command` here, so every return below
        // deletes those no round moved to the child, as the guard's drop does.
        let mut bootstrap = core::mem::replace(&mut self.bootstrap, BootstrapCaps::new(Vec::new()));
        // So do the descriptors.
        let mut descriptors = core::mem::replace(&mut self.descriptors, Descriptors::new());
        // So does the restore: one spawn restores the checkpoint, and the
        // borrowed handle is not used again past it.
        let restore = core::mem::take(&mut self.restore);

        let path_bytes = self.program.as_encoded_bytes();
        if path_bytes.is_empty() {
            return Err(io::Error::from(io::ErrorKind::InvalidFilename));
        }
        let path_str = self.program.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Command program path must be UTF-8")
        })?;

        // The calling thread's registered IPC buffer: `_start` installs the
        // main thread's, and `thread_entry` each spawned thread's.
        let ipc_ptr = crate::os::seraph::current_ipc_buf();
        if ipc_ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Command::spawn: calling thread has no registered IPC buffer",
            ));
        }

        // Where the program's path lies decides what the child is created
        // from (runtime/ruststd/README.md § Spawning): a file walked from the
        // spawner's root, created by `CREATE_UNSEALED` as the agent of a
        // spawner with a recorded identity and given its view by the job
        // badge, or by `CREATE_FROM_FILE`; or an app's entry or program,
        // created by `CREATE_FROM_APP` and given its view by the job badge;
        // a file on a named badge is run by the runner entry. A bare name is
        // searched in `PATH`. The target holds the caps the create sends,
        // which its drop deletes on any return before.
        // What the path is depends on the spawner's own app: a program of it, a
        // file run as its agent or a file. An app the process cannot learn
        // (procmgr does not answer) fails the spawn, since the child would be
        // created as another kind.
        let own = crate::os::seraph::own_app()?;
        let mut target = self.target(path_str, own, ipc_ptr)?;
        let view = target.view();
        if view.is_some()
            && (self.namespace_cap.is_set()
                || self.cwd_dir_cap.is_set()
                || !bootstrap.0.is_empty()
                || restore != 0
                || self.pinned)
        {
            // A launcher installs no namespace and a created app is neither
            // pinned nor restored; its children take caps from their view.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Command::spawn: an app's child takes no namespace, cwd cap, bootstrap caps, \
                 pin or restore",
            ));
        }
        descriptors.check(&target, !bootstrap.0.is_empty(), restore != 0)?;
        let app_cwd = match view {
            Some(_) => self.app_working_dir(own)?,
            None => None,
        };

        // Pack argv (NUL-terminated UTF-8 concatenation of self.args, after
        // the runner's own path and the file's for the runner entry). The
        // process ABI defines the blob as UTF-8 strings, so a non-UTF-8
        // argument is refused rather than passed through.
        let argv: Vec<&OsStr> = match target.runs() {
            Some(file) => [OsStr::new(argv_env::app::RUNNER_PATH), OsStr::new(file)]
                .into_iter()
                .chain(self.args.iter().skip(1).map(OsString::as_os_str))
                .collect(),
            None => self.args.iter().map(OsString::as_os_str).collect(),
        };
        let mut args_blob: Vec<u8> = Vec::new();
        for arg in &argv {
            let bytes = arg
                .to_str()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "argv entry is not UTF-8")
                })?
                .as_bytes();
            if bytes.iter().any(|&b| b == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "argv contains embedded NUL",
                ));
            }
            args_blob.extend_from_slice(bytes);
            args_blob.push(0);
        }
        let args_count = argv.len() as u64;

        // The spawner's cwd cap, copied with its path in one snapshot when the
        // child inherits it, so a concurrent `set_current_dir` cannot give the
        // child one directory's cap and another's `PWD`. A created app's child
        // is given its working directory by path instead.
        let mut inherited_cwd = (view.is_none() && !self.cwd_dir_cap.is_set() && self.cwd.is_none())
            .then(|| InheritedCwd::take(info.self_cspace));
        let working_dir = match view {
            Some(_) => app_cwd.clone().map(OsString::from),
            None => {
                self.child_working_dir(inherited_cwd.as_ref().and_then(|c| c.path.as_deref()))
            }
        };

        // Pack env (NUL-terminated KEY=VALUE concatenation of CommandEnv.capture(),
        // with the child's `PWD` entry, `Command::child_env`), UTF-8 like argv.
        let mut env_blob: Vec<u8> = Vec::new();
        let mut env_count: u64 = 0;
        for (key, val) in self.child_env(working_dir, target.launches())? {
            let (Some(key_str), Some(val_str)) = (key.to_str(), val.to_str()) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "env entry is not UTF-8",
                ));
            };
            let key_bytes = key_str.as_bytes();
            let val_bytes = val_str.as_bytes();
            if key_bytes.iter().any(|&b| b == 0 || b == b'=')
                || val_bytes.iter().any(|&b| b == 0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "env contains embedded NUL or '=' in key",
                ));
            }
            env_blob.extend_from_slice(key_bytes);
            env_blob.push(b'=');
            env_blob.extend_from_slice(val_bytes);
            env_blob.push(0);
            env_count += 1;
        }

        // Fund the argv/env cap before any cap is minted: a spawner that
        // cannot fund it gets `ArgumentListTooLong` with nothing to unwind
        // but the target. `ArgvEnvCap::settle` after the create call
        // returns its run to memmgr (procmgr has copied the blobs by then),
        // or withholds it on `ARGV_ENV_STILL_MAPPED`.
        // A restore carries no argv or env: the child takes the checkpoint's.
        let argv_env = if restore == 0 {
            crate::os::seraph::process::ArgvEnvCap::new(
                &args_blob, args_count, &env_blob, env_count,
            )?
        } else {
            None
        };

        // The child's number, and this process's own, which the start gives
        // the child; a spawner whose numbers are spent spawns no more.
        let number = take_number()?;
        let parent_number = crate::os::seraph::process_info().map_or(0, |info| info.number);

        // Create the per-child death `EventQueue` BEFORE issuing the create
        // so a POST-only copy can ride along as the
        // death-relay cap. procmgr holds the relay from the create on, before
        // the child can run, and posts the child's end to it once, after its
        // teardown, whoever ends it: the one exit reason it gives the process
        // (a terminal fault or exit of *any* of the child's threads, the main
        // thread's end, or the reason a destroy tore it down with), and
        // `wait()` returns. Two covers each post that targets the queue:
        // procmgr's, and the bridge's drop sentinel. Nothing binds the queue
        // as a death observer, so it takes no observer node.
        const DEATH_EQ_CAPACITY: u32 = 2;
        let bytes = syscall_abi::event_queue_retype_bytes(u64::from(DEATH_EQ_CAPACITY), 0);
        let death_eq = crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
            syscall::event_queue_create(slab, DEATH_EQ_CAPACITY).ok()
        })
        .ok_or_else(|| io::Error::other("event_queue_create for child failed"))?;

        // Derive a POST-only copy of the death queue to hand to procmgr.
        // `ipc_call` MOVES it into procmgr's CSpace, so the spawner keeps
        // `RECV` on `death_eq` for its own drain/bridge.
        let death_relay = match syscall::cap_derive(death_eq, syscall::RIGHTS_EQ_POST) {
            Ok(slot) => slot,
            Err(_) => {
                let _ = syscall::cap_delete(death_eq);
                return Err(io::Error::other("cap_derive death-relay POST failed"));
            }
        };

        // The creator endpoint of a child given bootstrap caps or descriptors:
        // its badged SEND rides after the target's caps, and procmgr installs
        // a copy as the child's `creator_endpoint_cap`, serving named rounds
        // for descriptors (`CREATE_CREATOR_NAMED`). A child given neither gets
        // no creator endpoint. Dropped at the end of `spawn`, which deletes
        // the endpoint once its rounds are served.
        let creator = if bootstrap.0.is_empty() && descriptors.is_empty() {
            None
        } else {
            match CreatorEndpoint::new() {
                Some(creator) => Some(creator),
                None => {
                    let _ = syscall::cap_delete(death_relay);
                    let _ = syscall::cap_delete(death_eq);
                    return Err(io::Error::other("creator endpoint for child failed"));
                }
            }
        };

        // The copy of the checkpoint's object handle a restore sends, which
        // procmgr owns from the call on.
        let restore_copy = match restore {
            0 => 0,
            object => match syscall::cap_derive(object, syscall::RIGHTS_EP_SEND) {
                Ok(copy) => copy,
                Err(_) => {
                    let _ = syscall::cap_delete(death_relay);
                    let _ = syscall::cap_delete(death_eq);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Command::spawn: the restore's object handle cannot be copied",
                    ));
                }
            },
        };

        // Caps: the target's (the file's cap, or the app's directory and an
        // interpreted entry's interpreter's), then the creator endpoint, present
        // only for a child given bootstrap caps or descriptors; then the
        // argv/env cap (flagged
        // by `CREATE_ARGV_ENV`) or a restore's object handle (flagged by
        // `CREATE_RESTORE`), and the death relay (flagged by
        // `CREATE_DEATH_RELAY`), last.
        let flags = if self.pinned { procmgr_labels::CREATE_PINNED } else { 0 }
            | if self.private_image { procmgr_labels::CREATE_PRIVATE_IMAGE } else { 0 }
            | if descriptors.is_empty() { 0 } else { procmgr_labels::CREATE_CREATOR_NAMED }
            | procmgr_labels::CREATE_DEATH_RELAY
            | procmgr_labels::create_sched_bits(self.priority, self.sched_max);
        let (mut msg, create_what) = match target.request(
            flags,
            argv_env.as_ref(),
            restore_copy,
            creator.as_ref().map(|creator| creator.send),
            death_relay,
        ) {
            Ok(request) => request,
            Err(e) => {
                let _ = syscall::cap_delete(restore_copy);
                let _ = syscall::cap_delete(death_relay);
                let _ = syscall::cap_delete(death_eq);
                return Err(e);
            }
        };

        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        // The target's caps, the argv/env cap and death_relay ownership
        // transfer to procmgr via the IPC; procmgr cap_deletes the target's
        // caps and the argv/env cap once it has read them, and keeps the relay
        // for the child's life. A refusal `BUSY` returns them, and the call
        // sends them again (`procmgr_busy_call`).
        let reply = unsafe { procmgr_busy_call(procmgr_ep, &mut msg, ipc_ptr) };
        // procmgr holds no copy of the argv/env cap now; the run goes back
        // to memmgr unless procmgr may still map its pages.
        if let Some(argv_env) = argv_env {
            argv_env.settle(reply.as_ref().map_or(0, |r| r.label));
        }
        // The call may have failed before procmgr received the caps of its
        // last attempt (the call deadline passed, or the call timed out
        // queued), when they are still here; a handle that moved is stale
        // and its delete fails harmlessly.
        for &cap in msg.caps() {
            let _ = syscall::cap_delete(cap);
        }
        let reply = reply.map_err(|e| {
            let _ = syscall::cap_delete(death_eq);
            call_failed(e, create_what)
        })?;
        if reply.label != procmgr_errors::SUCCESS {
            let _ = syscall::cap_delete(death_eq);
            return Err(map_procmgr_error(reply.label));
        }

        // A file's child comes with its process handle and a thread cap; an
        // app's or an agent's with its launcher handle alone, which starts,
        // queries, pipes and destroys it (services/procmgr/docs/ipc-interface.md
        // § Label 39), and no thread cap.
        let reply_caps = reply.caps();
        let (process_handle, thread_cap) = match (view, reply_caps) {
            (None, &[handle, thread, ..]) => (handle, thread),
            (Some(_), &[handle, ..]) => (handle, 0),
            _ => {
                let _ = syscall::cap_delete(death_eq);
                for &cap in reply_caps {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(io::Error::other(crate::format!(
                    "{create_what}: the reply lacks the child's handle or thread cap"
                )));
            }
        };

        // The death queue is not bound to the child's main thread: that
        // thread's own end is not the process's when another thread ended the
        // process first (docs/process-lifecycle.md § Exit reason), and the
        // kernel would post it ahead of procmgr's relay post. The relay alone
        // carries the reason procmgr gives the process.
        //
        // The parent keeps `thread_cap`, a derivation of procmgr's `child_thread`
        // that procmgr IPC-moved here, for `ChildExt::main_thread_cap` (a
        // debugger reaches the child's registers and memory through it,
        // docs/fault-handling.md § Debugging). procmgr's reap-time
        // `cap_revoke(child_thread)` reaches this copy through the derivation
        // edge, which keeps it load-bearing for the thread-before-aspace
        // teardown order; were the revoke to free this slot and a later spawn
        // reuse the index, `Process::drop`'s `cap_delete(self.thread_cap)` would
        // replay a stale handle, which per-slot generation handles (#349)
        // reject with `InvalidCapability` instead of deleting the new occupant.

        // For each piped direction, allocate a parent-side `Pipe` end
        // (memory cap + 2 notification caps) and install the corresponding triple
        // into the child's CSpace via `CONFIGURE_PIPE`. Per-direction
        // calls are independent — we issue 0–3 IPC rounds depending on
        // which directions the caller piped. Errors tear the partial
        // child down before returning.
        let pipes_result = (|| -> io::Result<(
            Option<ChildPipe>,
            Option<ChildPipe>,
            Option<ChildPipe>,
        )> {
            let stdin = if want_stdin_pipe {
                Some(install_pipe(
                    process_handle,
                    ipc_ptr,
                    procmgr_labels::PIPE_DIR_STDIN,
                    crate::sys::pipe::seraph::Role::Writer,
                )?)
            } else {
                None
            };
            let stdout = if want_stdout_pipe {
                Some(install_pipe(
                    process_handle,
                    ipc_ptr,
                    procmgr_labels::PIPE_DIR_STDOUT,
                    crate::sys::pipe::seraph::Role::Reader,
                )?)
            } else {
                None
            };
            let stderr = if want_stderr_pipe {
                Some(install_pipe(
                    process_handle,
                    ipc_ptr,
                    procmgr_labels::PIPE_DIR_STDERR,
                    crate::sys::pipe::seraph::Role::Reader,
                )?)
            } else {
                None
            };
            Ok((stdin, stdout, stderr))
        })();
        let (mut child_stdin_pipe, mut child_stdout_pipe, mut child_stderr_pipe) =
            match pipes_result {
                Ok(triple) => triple,
                Err(e) => {
                    // Pipes built before the error already ran Drop (closer
                    // protocol + unmap + cap_delete). Tear down the child.
                    let _ = syscall::cap_delete(death_eq);
                    let _ = syscall::cap_delete(thread_cap);
                    destroy_child(process_handle);
                    let _ = syscall::cap_delete(process_handle);
                    return Err(e);
                }
            };

        // Spawn the death-bridge thread only when at least one stdio
        // direction is piped — non-piped spawns use `event_recv` on
        // `death_eq` directly and skip the per-spawn thread entirely.
        // Built BEFORE `START_PROCESS` so a child that faults
        // immediately still has the bridge in place to wake the
        // parent-side pipe waits.
        let any_pipe = child_stdin_pipe.is_some()
            || child_stdout_pipe.is_some()
            || child_stderr_pipe.is_some();
        let bridge = if any_pipe {
            let bridge_setup = (|| -> io::Result<Bridge> {
                let bytes = syscall_abi::NOTIFICATION_RETYPE_BYTES;
                let completion_notification =
                    crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
                        syscall::cap_create_notification(slab).ok()
                    })
                    .ok_or_else(|| {
                        io::Error::other("cap_create_notification for completion failed")
                    })?;
                let exit_reason = Arc::new(AtomicU64::new(0));
                let peer_dead = Arc::new(AtomicBool::new(false));

                let mut pipe_notifications: [Option<PipeBridgeNotifications>; 3] = [None, None, None];
                for (slot, pipe) in pipe_notifications.iter_mut().zip([
                    child_stdin_pipe.as_mut(),
                    child_stdout_pipe.as_mut(),
                    child_stderr_pipe.as_mut(),
                ]) {
                    if let Some(p) = pipe {
                        p.set_peer_dead(peer_dead.clone());
                        *slot = Some(PipeBridgeNotifications {
                            data_notification: p.data_notification_cap(),
                            space_notification: p.space_notification_cap(),
                            ring_release: p.arm_ring_release(),
                        });
                    }
                }

                let handles = BridgeHandles {
                    death_eq,
                    completion_notification,
                    pipe_notifications,
                    exit_reason: exit_reason.clone(),
                    peer_dead: peer_dead.clone(),
                };
                let handle = crate::os::seraph::thread::runtime_spawn(
                    "seraph-deathbridge",
                    move |started| bridge_main(handles, started),
                )
                .map_err(|e| io::Error::other(crate::format!(
                        "spawn death-bridge thread failed: {e}"
                    )))?;
                Ok(Bridge {
                    completion_notification,
                    handle: Some(handle),
                    exit_reason,
                    peer_dead,
                })
            })();
            match bridge_setup {
                Ok(b) => Some(b),
                Err(e) => {
                    // No bridge thread exists (its spawn is the last
                    // fallible step), but the releases may already be
                    // armed; mark the peer dead so the pipe drops below
                    // return the ring grants. Safe in any state: before
                    // arming the mark is a no-op and Drop releases via
                    // the no-peer path.
                    mark_spawn_failure_pipes(
                        child_stdin_pipe.as_deref(),
                        child_stdout_pipe.as_deref(),
                        child_stderr_pipe.as_deref(),
                    );
                    let _ = syscall::cap_delete(death_eq);
                    let _ = syscall::cap_delete(thread_cap);
                    destroy_child(process_handle);
                    let _ = syscall::cap_delete(process_handle);
                    return Err(e);
                }
            }
        } else {
            None
        };

        // Give the child its namespace before start, so it is in place at
        // `_start`: a file's child takes the spawner's through
        // `CONFIGURE_NAMESPACE` (`Command::configure_namespace`), an app's
        // its view through the job badge (`install_view`).
        let configured = match view {
            None => self.configure_namespace(
                info.self_cspace,
                inherited_cwd.take(),
                process_handle,
                ipc_ptr,
            ),
            Some(view) => install_view(view, process_handle, app_cwd.as_deref(), ipc_ptr),
        };
        if let Err(e) = configured {
            if let Some(b) = bridge {
                let _ = syscall::event_post(death_eq, BRIDGE_SENTINEL_DROP);
                if let Some(h) = b.handle {
                    let _ = h.join();
                }
                let _ = syscall::cap_delete(b.completion_notification);
            }
            mark_spawn_failure_pipes(
                child_stdin_pipe.as_deref(),
                child_stdout_pipe.as_deref(),
                child_stderr_pipe.as_deref(),
            );
            let _ = syscall::cap_delete(death_eq);
            let _ = syscall::cap_delete(thread_cap);
            destroy_child(process_handle);
            let _ = syscall::cap_delete(process_handle);
            return Err(e);
        }

        // Kick the child off, giving it its number and this process's.
        let start_msg = ipc::IpcMessage::builder(procmgr_labels::START_PROCESS)
            .word(0, u64::from(number))
            .word(1, u64::from(parent_number))
            .build();
        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        let start_result = unsafe { deadline_call(process_handle, &start_msg, ipc_ptr) };
        let start_error = match &start_result {
            Ok(reply) if reply.label == procmgr_errors::SUCCESS => None,
            Ok(reply) => Some(map_procmgr_error(reply.label)),
            Err(e) => Some(call_failed(*e, "START_PROCESS syscall failed")),
        };
        // A started child given bootstrap caps or descriptors takes them
        // before `spawn` returns; a child that dies first, or a call deadline
        // that passes first, fails the spawn as a failed start does.
        let death = || child_death(thread_cap, death_eq, bridge.as_ref());
        let start_error = match (start_error, &creator) {
            (None, Some(creator)) if descriptors.is_empty() => {
                serve_bootstrap(creator.endpoint, ipc_ptr, &mut bootstrap, death).err()
            }
            (None, Some(creator)) => {
                serve_descriptors(creator.endpoint, ipc_ptr, &mut descriptors, death).err()
            }
            (start_error, _) => start_error,
        };
        if let Some(e) = start_error {
            // If a bridge is running, wake it with the sentinel so it
            // joins cleanly before we delete the caps it holds.
            if let Some(b) = bridge {
                let _ = syscall::event_post(death_eq, BRIDGE_SENTINEL_DROP);
                if let Some(h) = b.handle {
                    let _ = h.join();
                }
                let _ = syscall::cap_delete(b.completion_notification);
            }
            // An interrupted or timed-out START_PROCESS, or a failed bootstrap
            // round, may leave the child started, so the rings count as never
            // used only once the teardown has returned; otherwise their grants
            // stay accounted to this process until it exits.
            if destroy_child(process_handle) {
                mark_spawn_failure_pipes(
                    child_stdin_pipe.as_deref(),
                    child_stdout_pipe.as_deref(),
                    child_stderr_pipe.as_deref(),
                );
            }
            let _ = syscall::cap_delete(death_eq);
            let _ = syscall::cap_delete(thread_cap);
            let _ = syscall::cap_delete(process_handle);
            return Err(e);
        }

        Ok((
            Process {
                process_handle,
                number,
                thread_cap,
                death_eq,
                bridge,
                exit_status: None,
                _held: crate::os::seraph::checkpoint::Held::new(),
            },
            StdioPipes {
                stdin: child_stdin_pipe,
                stdout: child_stdout_pipe,
                stderr: child_stderr_pipe,
            },
        ))
    }
}

/// The badge of the SEND a child given bootstrap caps holds on its creator
/// endpoint: a non-zero client badge (`ipc::badge::Kind::CLIENT`, whose kind
/// bits are 0), the only kind the serve's request gate admits
/// (`ipc::bootstrap::TABLE`). The endpoint is the one spawn's own, so any such
/// badge names the child, and the serve refuses a request without it.
const BOOTSTRAP_BADGE: u64 = 1;

/// The copy of the spawner's cwd cap a child inherits, with the path the
/// spawner recorded for it, both from one snapshot
/// (`crate::os::seraph::current_dir_copy`). Dropped unsent, it deletes the
/// copy, so every early return of `spawn` releases it.
struct InheritedCwd {
    cap: u64,
    path: Option<crate::path::PathBuf>,
}

impl InheritedCwd {
    fn take(cspace: u64) -> Self {
        let (cap, path) = crate::os::seraph::current_dir_copy(cspace, syscall::RIGHTS_EP_SEND_GRANT);
        Self { cap, path }
    }

    /// The copy, now the caller's to send or delete; 0 with no cwd cap.
    fn into_cap(mut self) -> u64 {
        core::mem::take(&mut self.cap)
    }
}

impl Drop for InheritedCwd {
    fn drop(&mut self) {
        if self.cap != 0 {
            let _ = syscall::cap_delete(self.cap);
        }
    }
}

/// A cap a `Command` gives its child in place of a default
/// (`CommandExt::namespace_cap`, `CommandExt::cwd_dir_cap`), which it owns
/// until a spawn sends it ([`CapOverride::take`]): one replaced, reverted or
/// still held when the `Command` drops is deleted. While it holds one it is
/// counted for a quiesce point to refuse (docs/checkpoint-restore.md
/// § Quiesce point).
struct CapOverride(u64, Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>);

impl CapOverride {
    fn none() -> Self {
        CapOverride(0, None)
    }

    /// Hold `cap`, deleting the one held before; `0` holds none.
    fn set(&mut self, cap: u64) {
        if cap == self.0 {
            return;
        }
        *self =
            CapOverride(cap, (cap != 0).then(crate::os::seraph::checkpoint::Held::new));
    }

    fn is_set(&self) -> bool {
        self.0 != 0
    }

    /// The cap, now the caller's, or `0`; the override holds none after.
    fn take(&mut self) -> u64 {
        self.1 = None;
        core::mem::take(&mut self.0)
    }
}

impl Drop for CapOverride {
    fn drop(&mut self) {
        if self.0 != 0 {
            let _ = syscall::cap_delete(self.0);
        }
    }
}

/// Caps a `Command` hands its child over the bootstrap protocol
/// (`CommandExt::bootstrap_caps`), positional, `0` for an absent slot or
/// one a round has moved to the child. Dropping it deletes every cap still
/// held, so caps no round delivered, through a failed spawn or a `Command`
/// dropped unspawned, are released. A value that holds a cap is counted for a
/// quiesce point to refuse (docs/checkpoint-restore.md § Quiesce point).
struct BootstrapCaps(Vec<u64>, Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>);

impl BootstrapCaps {
    fn new(slots: Vec<u64>) -> Self {
        let held = slots.iter().any(|&cap| cap != 0).then(crate::os::seraph::checkpoint::Held::new);
        BootstrapCaps(slots, held)
    }
}

impl Drop for BootstrapCaps {
    fn drop(&mut self) {
        for &cap in self.0.iter().filter(|&&cap| cap != 0) {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// Descriptors a `Command` passes its child beyond its stdio streams
/// (`CommandExt::descriptor`): each number with the cap the child finds
/// under `fd.<number>` among its named caps, `0` once a round has moved it
/// to the child. Dropping it deletes every cap still held, as
/// [`BootstrapCaps`] does, and a value that holds one is counted for a
/// quiesce point to refuse.
struct Descriptors(Vec<(u32, u64)>, Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>);

impl Descriptors {
    fn new() -> Self {
        Descriptors(Vec::new(), None)
    }

    /// Pass `cap` under `number`, deleting the cap passed under it before;
    /// `0` passes none under it.
    fn set(&mut self, number: u32, cap: u64) {
        if let Some(at) = self.0.iter().position(|&(n, _)| n == number) {
            let (_, old) = self.0.remove(at);
            let _ = syscall::cap_delete(old);
        }
        if cap != 0 {
            self.0.push((number, cap));
        }
        let held = !self.0.is_empty();
        if held != self.1.is_some() {
            self.1 = held.then(crate::os::seraph::checkpoint::Held::new);
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the spawn of `target` may pass these descriptors, with
    /// bootstrap caps when `bootstrap` and as a restore when `restore`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a descriptor below 3, the stdio streams' numbers;
    /// more than the child's named caps hold
    /// (`os::seraph::BOOTSTRAP_NAMES_MAX`); bootstrap caps beside them, since
    /// one creator endpoint serves one protocol; a restore, whose child
    /// resumes past the startup that takes them; and another app's entry or
    /// a command, whose view is built from what its job holds, never from
    /// its spawner's (docs/application-model.md § Principles).
    fn check(&self, target: &Target, bootstrap: bool, restore: bool) -> io::Result<()> {
        let refused = |why| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        if self.is_empty() {
            Ok(())
        } else if self.0.iter().any(|&(number, _)| number < 3) {
            refused("Command::spawn: descriptors 0 to 2 are the stdio streams")
        } else if self.0.len() > crate::os::seraph::BOOTSTRAP_NAMES_MAX {
            refused("Command::spawn: more descriptors than a child's named caps hold")
        } else if bootstrap {
            refused("Command::spawn: a child takes bootstrap caps or descriptors, not both")
        } else if restore {
            refused("Command::spawn: a restored child takes no descriptor")
        } else if target.launches() {
            refused("Command::spawn: another app's entry or a command takes no descriptor")
        } else {
            Ok(())
        }
    }
}

impl Drop for Descriptors {
    fn drop(&mut self) {
        for &(_, cap) in self.0.iter().filter(|&&(_, cap)| cap != 0) {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// The numbers this process has given the children it spawned
/// (`START_PROCESS`, `ProcessInfo::number`); the next spawn's number is
/// one more, so no number is given twice in the process's life.
// restore: none
static NUMBERS_GIVEN: AtomicU32 = AtomicU32::new(0);

/// The number of the next child this process spawns, from 1.
///
/// # Errors
///
/// `QuotaExceeded` once `u32::MAX` numbers are given, upstream's
/// `Child::id` width (docs/limits.md).
fn take_number() -> io::Result<u32> {
    NUMBERS_GIVEN
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |given| given.checked_add(1))
        .map(|given| given + 1)
        .map_err(|_| {
            io::Error::new(io::ErrorKind::QuotaExceeded, "Command::spawn: this process's child numbers are spent")
        })
}

/// The exit reason of the spawned child once it has died, else `None`: read
/// on its main thread's cap `thread_cap` for a file's child, and for an
/// app's child, whose creator holds no thread cap, from its death relay: the
/// flag `bridge` sets for a piped child, else a post taken from
/// `death_eq` without waiting. A post so taken is the spawn's: a child that
/// dies before its rounds fails the spawn, which deletes the queue.
fn child_death(thread_cap: u64, death_eq: u64, bridge: Option<&Bridge>) -> Option<u64> {
    if thread_cap != 0 {
        return ipc::bootstrap::thread_cap_death(thread_cap);
    }
    match bridge {
        Some(b) => b.peer_dead.load(Ordering::Acquire).then(|| b.exit_reason.load(Ordering::Acquire)),
        None => syscall::event_try_recv(death_eq).ok(),
    }
}

/// The creator endpoint of one spawn whose child takes bootstrap caps: the
/// endpoint the spawner receives the child's requests on, and the badged
/// SEND `CREATE_FROM_FILE` moves to procmgr. Dropping it deletes both; the
/// SEND's handle is stale once the create request moved it, and its delete
/// fails harmlessly. Once the endpoint is deleted, the child's copy of the
/// SEND reaches no receiver.
struct CreatorEndpoint {
    endpoint: u64,
    send: u64,
}

impl CreatorEndpoint {
    fn new() -> Option<CreatorEndpoint> {
        let endpoint = crate::sys::alloc::seraph::create_endpoint()?;
        match syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, BOOTSTRAP_BADGE) {
            Ok(send) => Some(CreatorEndpoint { endpoint, send }),
            Err(_) => {
                let _ = syscall::cap_delete(endpoint);
                None
            }
        }
    }
}

impl Drop for CreatorEndpoint {
    fn drop(&mut self) {
        let _ = syscall::cap_delete(self.send);
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// Serve a started child's bootstrap rounds on `endpoint`: `bootstrap`'s
/// slots split by `ipc::bootstrap::slot_rounds`, one round per request
/// (`ceil(slots / MSG_CAP_SLOTS_MAX)` rounds), the last marked done. Each
/// round moves its caps to the child, whose slots are then cleared. Each
/// round is waited for as [`serve_round`] says, `death` reading whether the
/// child has died ([`child_death`]).
///
/// # Errors
/// As [`serve_round`]'s. The caps of the rounds not delivered stay in
/// `bootstrap`, whose drop deletes them.
fn serve_bootstrap(
    endpoint: u64,
    ipc_ptr: *mut u64,
    bootstrap: &mut BootstrapCaps,
    mut death: impl FnMut() -> Option<u64>,
) -> io::Result<()> {
    let rounds: Vec<_> = ipc::bootstrap::slot_rounds(&bootstrap.0).collect();
    let count = rounds.len();
    for (k, packed) in rounds.iter().enumerate() {
        serve_round(endpoint, ipc_ptr, k + 1 == count, packed.caps(), &[packed.presence()], &mut death)?;
        let window = k * syscall_abi::MSG_CAP_SLOTS_MAX;
        for slot in bootstrap.0.iter_mut().skip(window).take(syscall_abi::MSG_CAP_SLOTS_MAX) {
            *slot = 0;
        }
    }
    Ok(())
}

/// Serve a started child's named rounds on `endpoint`: `descriptors`, each
/// under `fd.<number>`, packed by `ipc::bootstrap::pack_named` in windows
/// of `MSG_CAP_SLOTS_MAX`, the last marked done, which the child's `_start`
/// takes into its named caps. Each round moves its caps to the child, whose
/// entries are then cleared, and is waited for as [`serve_round`] says.
///
/// # Errors
/// As [`serve_round`]'s. The caps of the rounds not delivered stay in
/// `descriptors`, whose drop deletes them.
fn serve_descriptors(
    endpoint: u64,
    ipc_ptr: *mut u64,
    descriptors: &mut Descriptors,
    mut death: impl FnMut() -> Option<u64>,
) -> io::Result<()> {
    let per_round = syscall_abi::MSG_CAP_SLOTS_MAX;
    let count = descriptors.0.len().div_ceil(per_round);
    for k in 0..count {
        let window = descriptors.0.iter_mut().skip(k * per_round).take(per_round);
        let (names, caps): (Vec<String>, Vec<u64>) =
            window.map(|&mut (number, cap)| (format!("fd.{number}"), cap)).unzip();
        let names: Vec<&[u8]> = names.iter().map(String::as_bytes).collect();
        let round = ipc::bootstrap::pack_named(&names, &caps)
            .ok_or_else(|| io::Error::other("Command::spawn: a descriptor round does not pack"))?;
        serve_round(endpoint, ipc_ptr, k + 1 == count, round.caps(), round.data(), &mut death)?;
        for entry in descriptors.0.iter_mut().skip(k * per_round).take(per_round) {
            entry.1 = 0;
        }
    }
    Ok(())
}

/// Serve one round, `caps` and `data`, the last when `done`, to the child
/// whose request arrives on `endpoint` badged [`BOOTSTRAP_BADGE`].
///
/// The calling thread waits for the request in `WATCH_POLL_MS` receives,
/// and at each one that expires reads whether the child has died
/// (`death`) and whether the thread's call deadline (`with_call_deadline`)
/// has passed, so a request is waited for until the child asks, dies, or
/// the deadline passes, the last one poll late at most. With no deadline
/// set, a live child that never asks holds the spawner as `Child::wait`
/// would.
///
/// # Errors
/// `TimedOut` when the deadline passed first, `Other` when the child died
/// or the round failed.
fn serve_round(
    endpoint: u64,
    ipc_ptr: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
    death: &mut impl FnMut() -> Option<u64>,
) -> io::Result<()> {
    use ipc::bootstrap::{ServeFailure, WATCH_POLL_MS, serve_round_watched};
    let mut deadline_passed = false;
    // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
    let served = unsafe {
        serve_round_watched(endpoint, BOOTSTRAP_BADGE, ipc_ptr, done, caps, data, WATCH_POLL_MS, || {
            death().or_else(|| {
                let passed = crate::os::seraph::call_time_left() == Some(crate::time::Duration::ZERO);
                deadline_passed |= passed;
                passed.then_some(0)
            })
        })
    };
    match served {
        Ok(()) => Ok(()),
        Err(_) if deadline_passed => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Command::spawn: call deadline passed before the child took its caps",
        )),
        Err(ServeFailure::ChildDied(_)) => {
            Err(io::Error::other("Command::spawn: child died before taking its caps"))
        }
        Err(ServeFailure::Refused) => Err(io::Error::other("Command::spawn: bootstrap round failed")),
    }
}

/// Mark every parent-side pipe end's ring grant releasable on a
/// spawn-failure path. The caller guarantees that the child never ran or
/// that its `DESTROY_PROCESS` has returned, so no child thread can touch
/// the rings. The releases were already armed for a bridge that exits
/// via the drop sentinel without reporting a death; without this call
/// the grants would strand in memmgr until the spawner exits.
fn mark_spawn_failure_pipes(
    stdin: Option<&crate::sys::pipe::seraph::Pipe>,
    stdout: Option<&crate::sys::pipe::seraph::Pipe>,
    stderr: Option<&crate::sys::pipe::seraph::Pipe>,
) {
    for p in [stdin, stdout, stderr].into_iter().flatten() {
        p.mark_peer_never_ran();
    }
}

/// Allocate a parent-side `Pipe` end for one direction and install the
/// matching cap triple into the child's CSpace via `CONFIGURE_PIPE`.
/// Returns the parent-side end on success; the parent retains its
/// originals (the IPC transfers `cap_derive`'d handoff slots), so the
/// returned `Pipe` is valid for read/write through its full lifetime.
fn install_pipe(
    process_handle: u64,
    ipc_ptr: *mut u64,
    direction: u64,
    parent_role: crate::sys::pipe::seraph::Role,
) -> io::Result<ChildPipe> {
    use crate::sys::pipe::seraph::{Pipe, RING_CAPACITY};
    let (parent, caps) = Pipe::create_for_child(parent_role)?;
    // Pin to heap before any further moves; see `ChildPipe` alias.
    let parent = crate::boxed::Box::new(parent);
    let cap_msg = ipc::IpcMessage::builder(procmgr_labels::CONFIGURE_PIPE)
        .word(0, direction)
        .word(1, u64::from(RING_CAPACITY))
        .cap(caps.memory)
        .cap(caps.data_notification)
        .cap(caps.space_notification)
        .build();
    // SAFETY: `ipc_ptr` is the calling thread's registered IPC buffer.
    let reply = unsafe { deadline_call(process_handle, &cap_msg, ipc_ptr) }.map_err(|e| {
        // A call that failed before procmgr received it leaves the handoff
        // caps here; a handle that moved is stale and its delete fails
        // harmlessly.
        for cap in [caps.memory, caps.data_notification, caps.space_notification] {
            let _ = syscall::cap_delete(cap);
        }
        call_failed(e, "CONFIGURE_PIPE syscall failed")
    })?;
    if reply.label != procmgr_errors::SUCCESS {
        return Err(map_procmgr_error(reply.label));
    }
    Ok(parent)
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            let mut debug_command = f.debug_struct("Command");
            debug_command
                .field("program", &self.program)
                .field("args", &self.args);
            if !self.env.is_unchanged() {
                debug_command.field("env", &self.env);
            }
            if self.cwd.is_some() {
                debug_command.field("cwd", &self.cwd);
            }
            if self.stdin.is_some() {
                debug_command.field("stdin", &self.stdin);
            }
            if self.stdout.is_some() {
                debug_command.field("stdout", &self.stdout);
            }
            if self.stderr.is_some() {
                debug_command.field("stderr", &self.stderr);
            }
            debug_command.finish()
        } else {
            if self.program != self.args[0] {
                write!(f, "[{:?}] ", self.program)?;
            }
            write!(f, "{:?}", self.args[0])?;
            for arg in &self.args[1..] {
                write!(f, " {:?}", arg)?;
            }
            Ok(())
        }
    }
}

impl fmt::Debug for Stdio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stdio::Inherit => f.write_str("Inherit"),
            Stdio::Null => f.write_str("Null"),
            Stdio::MakePipe => f.write_str("MakePipe"),
            Stdio::ParentStdout => f.write_str("ParentStdout"),
            Stdio::ParentStderr => f.write_str("ParentStderr"),
            Stdio::InheritFile(_) => f.write_str("InheritFile(_)"),
        }
    }
}

// ── Process ─────────────────────────────────────────────────────────────────

/// Per-spawn state used only when stdio is piped. Non-piped spawns
/// skip the bridge thread entirely and use `event_recv(death_eq)`
/// directly — no notification cap, no Arcs, no extra thread.
struct Bridge {
    /// Bridge → `wait` rendezvous. Bridge `notification_send`s once after
    /// publishing `exit_reason`; `wait` `notification_wait`s.
    completion_notification: u64,
    /// Bridge thread handle. Taken by `wait` (after completion fires), by
    /// `try_wait` (after seeing `peer_dead`), or by `Drop` (after sentinel
    /// post).
    handle: Option<JoinHandle<()>>,
    /// Exit reason published by the bridge before raising
    /// `completion_notification`. Read by `wait` after the wake and by
    /// `try_wait` after seeing `peer_dead`.
    exit_reason: Arc<AtomicU64>,
    /// Set by the bridge (Release) after publishing `exit_reason`; polled by
    /// `try_wait`, which must not block.
    peer_dead: Arc<AtomicBool>,
}

pub struct Process {
    process_handle: u64,
    /// The number this process gave the child at its start
    /// (`ProcessInfo::number`).
    number: u32,
    thread_cap: u64,
    /// Per-child death queue, bound to no thread: its POST copy is the
    /// death relay procmgr posts the process's one exit reason to, and the
    /// bridge's drop sentinel is its only other poster. Owned by `Process`
    /// regardless of stdio mode. With `bridge` present the bridge thread
    /// consumes the EQ; otherwise `wait` does so directly.
    death_eq: u64,
    /// Per-spawn bridge state — only allocated for piped spawns. The
    /// bridge translates a child death into the parent-side `peer_dead`
    /// atomic + pipe-notification wakes that unblock any blocked
    /// `Pipe::read` / `write`. Non-piped spawns leave this `None` and
    /// `wait` reads `death_eq` directly, saving an entire userspace
    /// thread per spawn.
    bridge: Option<Bridge>,
    exit_status: Option<ExitStatus>,
    /// The child among the held ones (`os::seraph::checkpoint::CHILD`).
    _held: crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CHILD }>,
}

impl Process {
    pub fn id(&self) -> u32 {
        // The number this process gave the child, which the child's
        // `process::id` reads (runtime/ruststd/README.md § Process numbers).
        self.number
    }

    /// The full process-handle cap (`std::os::seraph::process::ChildExt`).
    pub fn process_handle(&self) -> u64 {
        self.process_handle
    }

    /// The child's main-thread cap (`std::os::seraph::process::ChildExt`).
    pub fn main_thread_cap(&self) -> u64 {
        self.thread_cap
    }

    pub fn kill(&mut self) -> io::Result<()> {
        // procmgr's teardown posts the child's end to the relay once, which
        // the bridge (or `wait` directly, for non-piped spawns) reads:
        // `EXIT_KILLED` for a child this destroy stopped, outside the fault
        // range so callers can tell a kill from a hardware fault, or the
        // child's own reason when it had ended first. A destroy that finds
        // the child already taken by procmgr's reap of its death leaves the
        // post to that reap. Nothing is posted here: a second source could
        // reach the queue ahead of procmgr's post and give `wait` a reason
        // `QUERY_PROCESS` does not.
        kill_child(self.process_handle)
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(cached) = self.exit_status {
            return Ok(cached);
        }
        let reason = if let Some(b) = self.bridge.as_mut() {
            // Bridge raises `completion_notification` exactly once after
            // publishing `exit_reason`. An untimed wait always returns
            // non-zero bits; the zero-bit retry is defensive. `Interrupted`
            // (this thread was stopped and restarted, or interrupted by an
            // upcall) waits again.
            loop {
                match syscall::notification_wait(b.completion_notification) {
                    Ok(0) => {}
                    Ok(_) => break,
                    Err(e) if e == SyscallError::Interrupted as i64 => {}
                    Err(_) => {
                        return Err(io::Error::other(
                            "notification_wait on completion_notification failed",
                        ));
                    }
                }
            }
            if let Some(h) = b.handle.take() {
                let _ = h.join();
            }
            b.exit_reason.load(Ordering::Acquire)
        } else {
            // Non-piped: `wait` consumes procmgr's relay post on
            // `death_eq` directly. No bridge thread allocated. `Interrupted`
            // (this thread was stopped and restarted or interrupted by an
            // upcall, or `death_eq` was destroyed under the wait) waits again;
            // a destroyed queue then fails the next receive.
            loop {
                match syscall::event_recv(self.death_eq) {
                    Ok(reason) => break reason,
                    Err(e) if e == SyscallError::Interrupted as i64 => {}
                    Err(_) => {
                        return Err(io::Error::other("event_recv on child death queue failed"));
                    }
                }
            }
        };
        let status = ExitStatus(reason);
        self.exit_status = Some(status);
        Ok(status)
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(cached) = self.exit_status {
            return Ok(Some(cached));
        }
        let reason = if let Some(b) = self.bridge.as_mut() {
            // A blocking wait would stall here (a 0 timeout waits forever),
            // so poll the death flag the bridge sets after `exit_reason`.
            if !b.peer_dead.load(Ordering::Acquire) {
                return Ok(None);
            }
            // The bridge's remaining work (pipe kicks, ring releases,
            // the completion send) is bounded; join it before reporting.
            if let Some(h) = b.handle.take() {
                let _ = h.join();
            }
            b.exit_reason.load(Ordering::Acquire)
        } else {
            // Non-piped: `event_try_recv` returns `WouldBlock` (-6) if
            // procmgr hasn't posted yet.
            match syscall::event_try_recv(self.death_eq) {
                Ok(r) => r,
                Err(-6) => return Ok(None),
                Err(_) => {
                    return Err(io::Error::other(
                        "event_try_recv on child death queue failed",
                    ));
                }
            }
        };
        let status = ExitStatus(reason);
        self.exit_status = Some(status);
        Ok(Some(status))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.exit_status.is_none() {
            // Caller dropped Child without waiting. If the bridge is
            // running, wake it with the sentinel and join before
            // freeing caps it holds. Then tear the child down.
            if let Some(b) = self.bridge.as_mut() {
                let _ = syscall::event_post(self.death_eq, BRIDGE_SENTINEL_DROP);
                if let Some(h) = b.handle.take() {
                    let _ = h.join();
                }
            }
            destroy_child(self.process_handle);
        }
        if let Some(b) = self.bridge.as_ref() {
            let _ = syscall::cap_delete(b.completion_notification);
        }
        let _ = syscall::cap_delete(self.death_eq);
        let _ = syscall::cap_delete(self.thread_cap);
        let _ = syscall::cap_delete(self.process_handle);
    }
}

// ── Death bridge ───────────────────────────────────────────────────────────
//
// One thread per piped spawn; non-piped spawns have no bridge, and `wait`
// consumes `death_eq` directly. Receives procmgr's relay post of the
// child's end on `death_eq` and translates it into:
//   * `peer_dead.store(true)` — fired on every child death, clean exit
//     included. Every parent-side `Pipe` checks this atom before each
//     ring drain; a reader reports EOF only when a drain performed after
//     observing the flag comes back empty, and a writer reports
//     `BrokenPipe`. This covers the abnormal-exit case where the child
//     never ran `Pipe::Drop` to mark the ring header `closed`.
//   * `notification_send` on each piped direction's data and space notifications,
//     so any reader/writer currently parked in `notification_wait` wakes
//     and re-checks the flag.
//   * `RingRelease::on_peer_death` per piped direction — returns the
//     direction's ring-page grant to memmgr when the parent end is already
//     dropped; otherwise the parent's later `Pipe::Drop` sends the release,
//     unless its ring unmap fails, which keeps the grant until exit.
//     Exactly-once by the shared state machine. procmgr posts to the relay
//     only after its teardown revoked the child's address space
//     (docs/process-lifecycle.md § Process Death), so no child thread can
//     touch a ring by then.
//   * `exit_reason.store(reason)` + `notification_send(completion_notification)`
//     — the rendezvous point `Process::wait` blocks on.
//
// Bridge does NOT touch the ring memory: the parent's `Pipe::Drop`
// can run before, during, or after the bridge fires without aliasing
// concerns. The atomics live on heap-allocated `Arc`s independent of
// any page mapping.
//
// The bridge also recognises `BRIDGE_SENTINEL_DROP` posted by
// `Process::Drop` and exits without firing any wakes — the spawner
// is discarding the child anyway. A discarded child's ring grants are
// never released by the bridge (the child may still be running and
// writing); they stay accounted to the spawner until it exits, the
// same bound that applied to every pipe before grants were returned
// at all.

struct PipeBridgeNotifications {
    data_notification: u64,
    space_notification: u64,
    /// Shared ring-grant release state for this direction's parent end;
    /// the bridge reports the child's death and sends the release when
    /// the parent end is already dropped.
    ring_release: Option<Arc<crate::sys::pipe::seraph::RingRelease>>,
}

struct BridgeHandles {
    death_eq: u64,
    completion_notification: u64,
    pipe_notifications: [Option<PipeBridgeNotifications>; 3],
    exit_reason: Arc<AtomicU64>,
    peer_dead: Arc<AtomicBool>,
}

fn bridge_main(h: BridgeHandles, started: crate::os::seraph::thread::StartSignal) {
    started.send();
    let payload = loop {
        match syscall::event_recv(h.death_eq) {
            Ok(p) => break p,
            // A stop and restart of this thread, an upcall to it, or
            // `death_eq` destroyed under the wait; a destroyed queue fails
            // the next receive.
            Err(e) if e == SyscallError::Interrupted as i64 => {}
            // `death_eq` invalid — nothing to do, exit without firing any
            // wakes.
            Err(_) => return,
        }
    };
    if payload == BRIDGE_SENTINEL_DROP {
        // Spawner is dropping the Process; do not fire any wakes.
        return;
    }
    // The death entry's payload word is the whole exit reason.
    h.exit_reason.store(payload, Ordering::Release);
    h.peer_dead.store(true, Ordering::Release);
    for sig in h.pipe_notifications.iter().flatten() {
        // Any non-zero bits — the wake is just a kick; the reader /
        // writer re-checks `peer_dead` on its next loop turn.
        let _ = syscall::notification_send(sig.data_notification, 1);
        let _ = syscall::notification_send(sig.space_notification, 1);
    }
    // procmgr posted the end after its teardown revoked the child's address
    // space, so no child thread can touch a ring any more: report the
    // child's death to each direction's ring-grant release state, and send
    // the release for ends the parent already dropped. Kicks first: waking
    // blocked readers/writers must not wait on the memmgr round-trips here.
    for sig in h.pipe_notifications.iter().flatten() {
        if let Some(rr) = &sig.ring_release {
            if rr.on_peer_death() {
                crate::sys::alloc::seraph::slab_release_fresh(rr.region_id());
            }
        }
    }
    // Raise the rendezvous notification last so a `wait` that wakes
    // observes `exit_reason` already published.
    let _ = syscall::notification_send(h.completion_notification, 1);
}

/// `Child::kill`'s `DESTROY_PROCESS` on `process_handle`, under the thread's
/// call deadline (`deadline_call`), retrying a call that a stop and restart of
/// this thread interrupted: `TimedOut` when the deadline passed first, and
/// the child may then still run.
fn kill_child(process_handle: u64) -> io::Result<()> {
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(io::Error::other("Child::kill: IPC buffer not registered"));
    }
    let msg = ipc::IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    loop {
        // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer.
        match unsafe { deadline_call(process_handle, &msg, ipc_buf) } {
            Ok(_) => return Ok(()),
            Err(e) if e == SyscallError::Interrupted as i64 => {}
            Err(e) => return Err(call_failed(e, "Child::kill: DESTROY_PROCESS failed")),
        }
    }
}

/// Send `DESTROY_PROCESS` on `process_handle`, outside the thread's call
/// deadline (`destroy_process_call`): the teardown of a child a spawn could
/// not finish, or of one its `Child` was dropped without a wait, which
/// nothing else releases. Retries a call that a stop and restart of this
/// thread interrupted, and reports whether procmgr replied.
fn destroy_child(process_handle: u64) -> bool {
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null() {
        return false;
    }
    loop {
        // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer.
        match unsafe { destroy_process_call(process_handle, ipc_buf) } {
            Ok(_) => return true,
            Err(e) if e == SyscallError::Interrupted as i64 => {}
            Err(_) => return false,
        }
    }
}

// ── ExitStatus / ExitCode ───────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ExitStatus(u64);

impl ExitStatus {
    /// The status of a process whose end is the exit reason `reason`
    /// (docs/process-lifecycle.md § Exit reason), as a death relay delivers
    /// it: `std::os::seraph::process::SessionStdio::wait` reads one.
    pub fn from_reason(reason: u64) -> Self {
        Self(reason)
    }

    pub fn exit_ok(&self) -> Result<(), ExitStatusError> {
        if self.0 == 0 {
            Ok(())
        } else {
            Err(ExitStatusError(*self))
        }
    }

    pub fn code(&self) -> Option<i32> {
        // exit_reason is encoded as docs/process-lifecycle.md § Exit reason
        // defines: a voluntary code below `EXIT_FAULT_BASE`, a fault from
        // `EXIT_FAULT_BASE` up to `EXIT_KILLED`, or `EXIT_KILLED`. A voluntary
        // code is the reason value itself, so widening to i32 yields it
        // directly; callers distinguish "clean" via `.exit_ok()` and the other
        // classes by those ranges (see `Display`).
        Some(self.0 as i32)
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == EXIT_KILLED {
            write!(f, "killed")
        } else if self.0 >= EXIT_FAULT_BASE {
            write!(f, "fault exit: 0x{:x}", self.0)
        } else {
            write!(f, "exit status: {}", self.0)
        }
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitStatusError(ExitStatus);

impl From<ExitStatusError> for ExitStatus {
    fn from(e: ExitStatusError) -> ExitStatus {
        e.0
    }
}

impl ExitStatusError {
    pub fn code(self) -> Option<NonZero<i32>> {
        NonZero::new(self.0.0 as i32)
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitCode(u8);

impl ExitCode {
    pub const SUCCESS: ExitCode = ExitCode(0);
    pub const FAILURE: ExitCode = ExitCode(1);

    pub fn as_i32(&self) -> i32 {
        self.0 as i32
    }
}

impl From<u8> for ExitCode {
    fn from(code: u8) -> Self {
        Self(code)
    }
}

// ── CommandArgs ─────────────────────────────────────────────────────────────

pub struct CommandArgs<'a> {
    iter: crate::slice::Iter<'a, OsString>,
}

impl<'a> Iterator for CommandArgs<'a> {
    type Item = &'a OsStr;
    fn next(&mut self) -> Option<&'a OsStr> {
        self.iter.next().map(|os| &**os)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.iter.size_hint()
    }
}

impl<'a> ExactSizeIterator for CommandArgs<'a> {
    fn len(&self) -> usize {
        self.iter.len()
    }
    fn is_empty(&self) -> bool {
        self.iter.is_empty()
    }
}

impl<'a> fmt::Debug for CommandArgs<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter.clone()).finish()
    }
}

// ── ChildPipe ───────────────────────────────────────────────────────────────

// Heap-allocated so the `Pipe` itself never relocates after
// construction. `ChildPipe` is moved repeatedly through `StdioPipes`,
// `Child`, and into caller stacks; copying just the `Box` pointer
// (single 8-byte atomic store) keeps the `Pipe` field block stable so
// concurrent observers of a partial cross-CPU memcpy of those bytes
// cannot see a half-populated layout.
pub type ChildPipe = crate::boxed::Box<crate::sys::pipe::Pipe>;

/// Drain `out` and `err` to their respective vectors, taking bytes from
/// whichever has them (`Pipe::read_both`), so a child may write its two
/// streams in any order and at any length.
pub fn read_output(
    out: ChildPipe,
    stdout: &mut Vec<u8>,
    err: ChildPipe,
    stderr: &mut Vec<u8>,
) -> io::Result<()> {
    crate::sys::pipe::seraph::Pipe::read_both([(&out, stdout), (&err, stderr)])
}

/// Spawn `cmd` with stdout and stderr piped, drain both to vectors,
/// wait for the child to exit, return the status and captured output.
/// The child's stdin is empty: none unless the `Command` sets one, and a
/// piped one is closed before the drain, since nothing writes to it.
/// Callers that need to feed stdin should use `Command::spawn` directly.
pub fn output(cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (mut process, pipes) = cmd.spawn(Stdio::MakePipe, false)?;
    drop(pipes.stdin);
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    match (pipes.stdout, pipes.stderr) {
        (Some(out), Some(err)) => {
            read_output(out, &mut stdout_bytes, err, &mut stderr_bytes)?;
        }
        (Some(out), None) => {
            out.read_to_end(&mut stdout_bytes)?;
        }
        (None, Some(err)) => {
            err.read_to_end(&mut stderr_bytes)?;
        }
        (None, None) => {}
    }
    let status = process.wait()?;
    Ok((status, stdout_bytes, stderr_bytes))
}

pub fn getpid() -> u32 {
    // The number this process's spawner gave it, read from its `ProcessInfo`
    // at each call, so a restored process reports its restoring spawner's;
    // zero when its creator numbered none (runtime/ruststd/README.md
    // § Process numbers).
    crate::os::seraph::process_info().map_or(0, |info| info.number)
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// The name a binary walked to from the spawner's root by `path` is signed
/// under: its path from that root, `/` before each component the walk
/// takes (`crate::sys::fs`'s walk drops empty components and refuses `.`
/// and `..`), the canonical form xtask signs install paths in
/// (docs/signing.md § Signed Attributes). The caller's letter case is kept:
/// the name is compared case-exactly, so only the install path's own
/// spelling verifies.
fn signed_name(path: &str) -> Vec<u8> {
    let mut name = Vec::with_capacity(path.len().saturating_add(1));
    for component in path.as_bytes().split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        name.push(b'/');
        name.extend_from_slice(component);
    }
    name
}

fn map_procmgr_error(code: u64) -> io::Error {
    match code {
        procmgr_errors::INVALID_ELF => io::Error::new(io::ErrorKind::InvalidData, "INVALID_ELF"),
        procmgr_errors::OUT_OF_MEMORY => {
            io::Error::new(io::ErrorKind::OutOfMemory, "OUT_OF_MEMORY")
        }
        procmgr_errors::LIMIT => io::Error::new(io::ErrorKind::QuotaExceeded, "LIMIT"),
        procmgr_errors::INVALID_BADGE => {
            io::Error::new(io::ErrorKind::InvalidInput, "INVALID_BADGE")
        }
        procmgr_errors::ALREADY_STARTED => {
            io::Error::new(io::ErrorKind::AlreadyExists, "ALREADY_STARTED")
        }
        procmgr_errors::INVALID_ARGUMENT => {
            io::Error::new(io::ErrorKind::InvalidInput, "INVALID_ARGUMENT")
        }
        procmgr_errors::FILE_NOT_FOUND => {
            io::Error::new(io::ErrorKind::NotFound, "FILE_NOT_FOUND")
        }
        procmgr_errors::IO_ERROR => io::Error::other("IO_ERROR"),
        procmgr_errors::MAP_FAILED => io::Error::other("MAP_FAILED"),
        procmgr_errors::INSUFFICIENT_RIGHTS => {
            io::Error::new(io::ErrorKind::PermissionDenied, "INSUFFICIENT_RIGHTS")
        }
        procmgr_errors::SIGNATURE_REFUSED => {
            io::Error::new(io::ErrorKind::PermissionDenied, "SIGNATURE_REFUSED")
        }
        procmgr_errors::ARGV_ENV_STILL_MAPPED => {
            io::Error::new(io::ErrorKind::OutOfMemory, "ARGV_ENV_STILL_MAPPED")
        }
        procmgr_errors::NOT_RESTORABLE => {
            io::Error::new(io::ErrorKind::Unsupported, "NOT_RESTORABLE")
        }
        procmgr_errors::RELEASE_NOT_SERVED => {
            io::Error::new(io::ErrorKind::Unsupported, "RELEASE_NOT_SERVED")
        }
        procmgr_errors::UNAUTHORIZED => {
            io::Error::new(io::ErrorKind::PermissionDenied, "UNAUTHORIZED")
        }
        procmgr_errors::NOT_IN_SEAL => io::Error::new(io::ErrorKind::NotFound, "NOT_IN_SEAL"),
        procmgr_errors::SEAL_MISMATCH => {
            io::Error::new(io::ErrorKind::InvalidData, "SEAL_MISMATCH")
        }
        procmgr_errors::FILE_MISMATCH => {
            io::Error::new(io::ErrorKind::InvalidData, "FILE_MISMATCH")
        }
        procmgr_errors::INTERPRETER_REFUSED => {
            io::Error::new(io::ErrorKind::InvalidData, "INTERPRETER_REFUSED")
        }
        ipc::gate::REQUEST_REFUSED => {
            io::Error::new(io::ErrorKind::PermissionDenied, "REQUEST_REFUSED")
        }
        other => io::Error::other(format!("procmgr error {other}")),
    }
}

/// What a spawn creates its child from, by where the program's path lies
/// (`argv_env::app::classify`; runtime/ruststd/README.md § Spawning), with
/// the capabilities the create request sends, which its drop deletes while
/// they are still here.
struct Target {
    from: Source,
    /// The file's cap, or the app's directory: the create's cap[0].
    first: u64,
    /// The interpreter's directory of an interpreted entry, else zero.
    interpreter: u64,
}

/// Where a [`Target`] lies.
enum Source {
    /// A file walked from the spawner's root, of `size` bytes, signed under
    /// `name`: `CREATE_FROM_FILE`, the child given the spawner's namespace.
    File { size: u64, name: Vec<u8> },
    /// A program of the spawner's own app at the seal path `path`:
    /// `CREATE_FROM_APP` with `CREATE_APP_OWN_PROGRAM`, the child given the
    /// spawner's view through `job` (`INHERIT_VIEW`).
    Own { path: String, job: u64 },
    /// An entry the job badge `job` resolved, whose app block `answer`
    /// holds (`viewd_labels::ResolveAnswer`): `CREATE_FROM_APP`, the child
    /// launched into the job (`LAUNCH_VIEW` with `LAUNCH_ASKS`). For the
    /// runner entry, `runs` is the path of the file it runs, which its argv
    /// names after the runner's own path (`argv_env::app::RUNNER_PATH`).
    Entry { answer: ipc::IpcMessage, job: u64, runs: Option<String> },
    /// A file walked from the spawner's root, of `size` bytes, which a
    /// spawner with a recorded identity runs as its agent: `CREATE_UNSEALED`
    /// naming `path`, the path walked, which the agent reads as its
    /// executable, the child given the spawner's view through `job`
    /// (`INHERIT_VIEW`).
    Agent { size: u64, path: Vec<u8>, job: u64 },
}

/// How a created app's child takes its view: on the job badge `job`, which
/// the runtime's table keeps, by `INHERIT_VIEW` when `inherit`, else by a
/// launch.
#[derive(Clone, Copy)]
struct AppView {
    job: u64,
    inherit: bool,
}

impl Target {
    /// The target of the program at `path` for a spawner whose own app is
    /// `own`: for a path outside `/apps`, `/self/bundle` and `/commands`,
    /// a file walked from the spawner's root, which a spawner with a recorded
    /// identity (an app's process or an agent) runs as its agent and any
    /// other process creates from the file; otherwise an app's, resolved
    /// through the job badge `job` the `Command` names, or else the one the
    /// spawner's table holds as `viewd.job`. On a named badge a program of
    /// the spawner's own app is launched as an entry, and a file by the
    /// runner entry (`argv_env::app::on_job_badge`): a leader runs its own
    /// app as a job, its badge installs no same-app child, and a leader
    /// creates no agent.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a path of an app or `/commands`, or a file run as
    /// an agent, in a process that holds no `viewd.job` and names no badge
    /// (a session's leader, a service), or an own program in one that holds
    /// no bundle; the walk's error for a file; the view service's, mapped,
    /// for a resolve it refuses.
    fn of(path: &str, own: Option<&str>, job: Option<u64>, ipc_ptr: *mut u64) -> io::Result<Target> {
        use argv_env::app::SpawnPath;
        let kind = argv_env::app::classify(path, own);
        let kind = if job.is_some() { argv_env::app::on_job_badge(kind, own) } else { kind };
        if kind == SpawnPath::File {
            // An agent's view is its creator's, installed through the
            // creator's own `viewd.job`, so the badge is looked up before the
            // walk, and a process without one creates nothing.
            let agent_job = if own.is_some() {
                Some(crate::os::seraph::bootstrap_cap(viewd_labels::JOB_NAME).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Command::spawn: a file is run as an agent through a viewd.job this process does not hold",
                    )
                })?)
            } else {
                None
            };
            let root = crate::os::seraph::root_dir_cap();
            if root == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Command::spawn: no root_dir_cap configured (cannot resolve binary path)",
                ));
            }
            let walked = crate::sys::fs::walk_path_to_file(root, path, ipc_ptr).map_err(|e| {
                io::Error::new(e.kind(), crate::format!("Command::spawn: binary lookup failed: {e}"))
            })?;
            let from = match agent_job {
                Some(job) => Source::Agent { size: walked.size, path: path.as_bytes().to_vec(), job },
                None => Source::File { size: walked.size, name: signed_name(path) },
            };
            return Ok(Target { from, first: walked.file_cap, interpreter: 0 });
        }
        let job = job.or_else(|| crate::os::seraph::bootstrap_cap(viewd_labels::JOB_NAME)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Command::spawn: an app or a command is spawned through a viewd.job this process does not hold",
            )
        })?;
        let request = match kind {
            SpawnPath::OwnProgram(program) => {
                let bundle =
                    crate::os::seraph::process_info().map_or(0, |info| info.bundle_cap);
                if bundle == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Command::spawn: an own program is spawned from a bundle this process does not hold",
                    ));
                }
                let copy = syscall::cap_derive(bundle, syscall::RIGHTS_EP_SEND_GRANT).map_err(|_| {
                    io::Error::new(io::ErrorKind::OutOfMemory, "Command::spawn: copying the bundle failed")
                })?;
                return Ok(Target {
                    from: Source::Own { path: program.to_owned(), job },
                    first: copy,
                    interpreter: 0,
                });
            }
            SpawnPath::Command(name) => viewd_labels::resolve_message(name.as_bytes()),
            SpawnPath::AppEntry { identifier, exec } => {
                viewd_labels::resolve_exec_message(identifier.as_bytes(), exec.as_bytes())
            }
            SpawnPath::Runner => viewd_labels::resolve_exec_message(
                argv_env::app::RUNNER_IDENTIFIER.as_bytes(),
                argv_env::app::RUNNER_EXEC.as_bytes(),
            ),
            SpawnPath::File => None,
        };
        let runs = (kind == SpawnPath::Runner).then(|| path.to_owned());
        let request = request.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidFilename, "Command::spawn: name too long to resolve")
        })?;
        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        let answer = unsafe { deadline_call(job, &request, ipc_ptr) }
            .map_err(|e| job_call_failed(job, e, "RESOLVE on viewd.job failed"))?;
        let resolved = viewd_labels::ResolveAnswer::from_reply(&answer).map(|a| a.interpreted);
        let caps: Vec<u64> = answer.caps().to_vec();
        match (answer.label, resolved) {
            // `from_reply` read one cap, or two for an interpreted entry.
            (viewd_errors::SUCCESS, Some(interpreted)) => Ok(Target {
                first: caps.first().copied().unwrap_or(0),
                interpreter: if interpreted { caps.get(1).copied().unwrap_or(0) } else { 0 },
                from: Source::Entry { answer, job, runs },
            }),
            (label, _) => {
                for cap in caps {
                    let _ = syscall::cap_delete(cap);
                }
                Err(if label == viewd_errors::SUCCESS {
                    io::Error::other("Command::spawn: the view service's resolve answer does not decode")
                } else {
                    map_viewd_error(label)
                })
            }
        }
    }

    /// How the child takes its view: `None` for a file's, which takes the
    /// spawner's namespace.
    fn view(&self) -> Option<AppView> {
        match self.from {
            Source::File { .. } => None,
            Source::Own { job, .. } | Source::Agent { job, .. } => {
                Some(AppView { job, inherit: true })
            }
            Source::Entry { job, .. } => Some(AppView { job, inherit: false }),
        }
    }

    /// The path of the file the runner entry runs, which its argv names
    /// after the runner's own path; `None` for every other target.
    fn runs(&self) -> Option<&str> {
        match &self.from {
            Source::Entry { runs, .. } => runs.as_deref(),
            _ => None,
        }
    }

    /// Whether the child is launched across an app boundary, an entry of an
    /// app or a command, which computes its own compatibility variables.
    fn launches(&self) -> bool {
        matches!(self.from, Source::Entry { .. })
    }

    /// The create request of this target with the label bits `flags` (the
    /// scheduling, image and death-relay bits), the argv/env cap `argv_env`
    /// or a restore's object handle `restore`, the creator endpoint
    /// `creator` and the death relay `relay`, its last cap; the name of
    /// its label for a failed call. The target's own caps move into the
    /// request.
    ///
    /// # Errors
    ///
    /// `InvalidFilename` for a name or a path past the request's bound; the
    /// target keeps its caps, and the caller deletes the others.
    fn request(
        &mut self,
        flags: u64,
        argv_env: Option<&crate::os::seraph::process::ArgvEnvCap>,
        restore: u64,
        creator: Option<u64>,
        relay: u64,
    ) -> io::Result<(ipc::IpcMessage, &'static str)> {
        let too_long = |what| io::Error::new(io::ErrorKind::InvalidFilename, what);
        let with_argv = if argv_env.is_some() { procmgr_labels::CREATE_ARGV_ENV } else { 0 };
        let (builder, what) = match &self.from {
            Source::File { size, name } => {
                let label = procmgr_labels::CREATE_FROM_FILE
                    | flags
                    | with_argv
                    | if restore != 0 { procmgr_labels::CREATE_RESTORE } else { 0 };
                let builder = ipc::IpcMessage::builder(label).word(0, *size).cap(self.first);
                let builder = match creator {
                    Some(creator) => builder.cap(creator),
                    None => builder,
                };
                let builder = match argv_env {
                    Some(memory) => builder
                        .words(procmgr_labels::CREATE_FIRST_WORD, &memory.header_words())
                        .cap(memory.cap()),
                    None if restore != 0 => builder.cap(restore),
                    None => builder,
                };
                // The binary's path, the name procmgr verifies it was signed
                // under, rides in the name block after the header.
                let builder = procmgr_labels::with_create_name(builder, label, name)
                    .ok_or_else(|| too_long("Command::spawn: binary path too long to verify"))?;
                (builder, "CREATE_FROM_FILE syscall failed")
            }
            Source::Agent { size, path, .. } => {
                let label = procmgr_labels::CREATE_UNSEALED | flags | with_argv;
                let builder = ipc::IpcMessage::builder(label).word(0, *size).cap(self.first);
                let builder = match creator {
                    Some(creator) => builder.cap(creator),
                    None => builder,
                };
                let builder = match argv_env {
                    Some(memory) => builder
                        .words(procmgr_labels::CREATE_FIRST_WORD, &memory.header_words())
                        .cap(memory.cap()),
                    None => builder,
                };
                // The path walked rides in the name block after the header,
                // the executable the agent's `ProcessInfo` names.
                let builder = procmgr_labels::with_unsealed_path(builder, label, path)
                    .ok_or_else(|| too_long("Command::spawn: binary path too long for an agent"))?;
                (builder, "CREATE_UNSEALED syscall failed")
            }
            Source::Own { path, .. } => {
                let target = procmgr_labels::AppTarget::OwnProgram { path: path.as_bytes() };
                let label = procmgr_labels::CREATE_FROM_APP
                    | procmgr_labels::CREATE_APP_OWN_PROGRAM
                    | flags
                    | with_argv;
                (
                    app_request(label, &target, self.first, 0, creator, argv_env)
                        .ok_or_else(|| too_long("Command::spawn: program path too long"))?,
                    "CREATE_FROM_APP syscall failed",
                )
            }
            Source::Entry { answer, .. } => {
                let Some(resolved) = viewd_labels::ResolveAnswer::from_reply(answer) else {
                    return Err(io::Error::other("Command::spawn: the resolve answer does not decode"));
                };
                let label = procmgr_labels::CREATE_FROM_APP
                    | if self.interpreter != 0 { procmgr_labels::CREATE_APP_INTERPRETER } else { 0 }
                    | flags
                    | with_argv;
                (
                    app_request(label, &resolved.target(), self.first, self.interpreter, creator, argv_env)
                        .ok_or_else(|| too_long("Command::spawn: app block does not encode"))?,
                    "CREATE_FROM_APP syscall failed",
                )
            }
        };
        // The request owns the target's caps from here on.
        self.first = 0;
        self.interpreter = 0;
        Ok((builder.cap(relay).build(), what))
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        for cap in [self.first, self.interpreter] {
            if cap != 0 {
                let _ = syscall::cap_delete(cap);
            }
        }
    }
}

/// The builder of a `CREATE_FROM_APP` labelled `label` of `target`, from the
/// directory `directory` and, when non-zero, the interpreter's directory
/// `interpreter`, carrying the creator endpoint `creator` and `argv_env`
/// when given; the death relay is appended by the caller. `None` when the
/// app block does not encode.
fn app_request(
    label: u64,
    target: &procmgr_labels::AppTarget<'_>,
    directory: u64,
    interpreter: u64,
    creator: Option<u64>,
    argv_env: Option<&crate::os::seraph::process::ArgvEnvCap>,
) -> Option<ipc::IpcMessageBuilder> {
    let builder = ipc::IpcMessage::builder(label);
    let builder = match argv_env {
        Some(memory) => builder.words(0, &memory.header_words()),
        None => builder,
    };
    let builder = procmgr_labels::with_app_target(builder, label, target)?.cap(directory);
    let builder = if interpreter != 0 { builder.cap(interpreter) } else { builder };
    let builder = match creator {
        Some(creator) => builder.cap(creator),
        None => builder,
    };
    Some(match argv_env {
        Some(memory) => builder.cap(memory.cap()),
        None => builder,
    })
}

/// Give the created app's child whose launcher handle is `handle` its view
/// through `view` (runtime/ruststd/README.md § Spawning): `INHERIT_VIEW` for a
/// program of the spawner's own app, else `LAUNCH_VIEW` naming no path and
/// granting the entry's own asks (`LAUNCH_ASKS`) from the spawner's view; each
/// naming the working directory `cwd` when given. A launch referred to the
/// job's leader waits for the referral's end ([`await_referral`]). A request
/// refused `CWD_BUSY`, its walk to the working directory not admitted while
/// other walks wait on servers, is sent again after a pause for
/// `viewd_labels::BUSY_WAIT_MS` at most, and not once its next pause would
/// reach the thread's call deadline ([`BusyWait`]), so the refusal, not the
/// deadline, ends the spawn. Refused `CWD_HELD`, a sleep holding the disks those
/// walks wait for, it has the whole bound again.
///
/// # Errors
///
/// The view service's refusal, mapped ([`map_viewd_error`]): `NotFound`
/// for a working directory the child's view does not hold, `PermissionDenied`
/// for a launch it does not admit or a referral that ends unanswered,
/// `ResourceBusy` for a walk still not admitted at the wait's end; the
/// call's error.
fn install_view(view: AppView, handle: u64, cwd: Option<&str>, ipc_ptr: *mut u64) -> io::Result<()> {
    let cwd = cwd.map(str::as_bytes);
    let mut busy = BusyWait::new();
    loop {
        let (code, ticket) = view_request(view, handle, cwd, ipc_ptr)?;
        match (code, ticket) {
            (viewd_errors::SUCCESS, _) => return Ok(()),
            (_, Some(ticket)) if !view.inherit => {
                return await_referral(view.job, ticket, ipc_ptr);
            }
            (viewd_errors::CWD_BUSY, _) if busy.pause(false) => {}
            (viewd_errors::CWD_HELD, _) if busy.pause(true) => {}
            (code, _) => return Err(map_viewd_error(code)),
        }
    }
}

/// Send `view`'s request to install a view on the child whose launcher handle
/// is `handle`, naming the working directory `cwd` ([`install_view`]), once:
/// the view service's code and, for a launch referred to the leader, its
/// ticket.
///
/// # Errors
///
/// `OutOfMemory` when the launcher cannot be copied, `InvalidFilename` for a
/// working directory past the request's bound, and the call's error.
fn view_request(
    view: AppView,
    handle: u64,
    cwd: Option<&[u8]>,
    ipc_ptr: *mut u64,
) -> io::Result<(u64, Option<u64>)> {
    let launcher = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND_GRANT).map_err(|_| {
        io::Error::new(io::ErrorKind::OutOfMemory, "Command::spawn: copying the launcher failed")
    })?;
    let request = if view.inherit {
        viewd_labels::inherit_view_message(cwd, launcher)
    } else {
        viewd_labels::Paths::new(&[]).and_then(|paths| {
            viewd_labels::LaunchRequest { paths, cwd, asks: true }.message(launcher)
        })
    };
    let Some(request) = request else {
        let _ = syscall::cap_delete(launcher);
        return Err(io::Error::new(
            io::ErrorKind::InvalidFilename,
            "Command::spawn: working directory path too long",
        ));
    };
    // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
    let answer = unsafe { deadline_call(view.job, &request, ipc_ptr) };
    // The view service deletes the launcher on every path; one a failed call
    // left here is freed.
    let _ = syscall::cap_delete(launcher);
    let reply =
        answer.map_err(|e| job_call_failed(view.job, e, "the view install on viewd.job failed"))?;
    for &cap in reply.caps() {
        let _ = syscall::cap_delete(cap);
    }
    Ok((reply.label, viewd_labels::pending_ticket(&reply)))
}

/// Wait on the job badge `job` for the end of the launch referred to the
/// job's leader under `ticket` (`TICKET`, with a Notification the view
/// service signals when the ticket ends), and read it. Nothing is installed
/// while a referral is pending, and a referral ends refused or timed out
/// (services/viewd/docs/launch.md § Referrals), so the spawn fails.
///
/// # Errors
///
/// `PermissionDenied` for a referral refused or timed out, `TimedOut` for one
/// that has not ended past twice its timeout, and the call's or the view
/// service's other errors.
fn await_referral(job: u64, ticket: u64, ipc_ptr: *mut u64) -> io::Result<()> {
    let notification = crate::sys::alloc::seraph::object_slab_retype(
        syscall_abi::NOTIFICATION_RETYPE_BYTES,
        |slab| syscall::cap_create_notification(slab).ok(),
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "Command::spawn: referral signal"))?;
    let outcome = (|| -> io::Result<()> {
        let signal = syscall::cap_derive(notification, syscall_abi::RIGHTS_NTF_NOTIFY).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "Command::spawn: referral signal")
        })?;
        let ask = |signal: Option<u64>| -> io::Result<u64> {
            let request =
                viewd_labels::ticket_message(viewd_labels::TicketRequest { ticket, signal });
            // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
            let answer = unsafe { deadline_call(job, &request, ipc_ptr) };
            // The view service keeps the signal of a pending ticket and
            // deletes it otherwise; one a failed call left here is freed.
            if let Some(signal) = signal {
                let _ = syscall::cap_delete(signal);
            }
            let reply = answer.map_err(|e| job_call_failed(job, e, "TICKET on viewd.job failed"))?;
            for &cap in reply.caps() {
                let _ = syscall::cap_delete(cap);
            }
            Ok(reply.label)
        };
        let mut code = ask(Some(signal))?;
        if code == viewd_errors::PENDING {
            // An upcall or a stop and restart of this thread interrupts the
            // wait, which goes on for what is left of the bound.
            let bound = viewd_labels::REFERRAL_TIMEOUT_MS.saturating_mul(2);
            let started = crate::time::Instant::now();
            let mut left = bound;
            while left != 0
                && syscall::notification_wait_timeout(notification, left)
                    == Err(SyscallError::Interrupted as i64)
            {
                let waited = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                left = bound.saturating_sub(waited);
            }
            code = ask(None)?;
        }
        Err(match code {
            viewd_errors::PENDING => {
                io::Error::new(io::ErrorKind::TimedOut, "Command::spawn: the referral did not end")
            }
            code => map_viewd_error(code),
        })
    })();
    let _ = syscall::cap_delete(notification);
    outcome
}

/// The `io::Error` of a call on the job badge `job` that failed with `code`,
/// `what` naming it: `StaleNetworkFileHandle` when `job`'s slot holds no
/// capability, a job that ended, whose badges the view service revoked, so
/// the badge launches nothing more, as for [`map_viewd_error`]'s `STALE_JOB`;
/// else as [`call_failed`] reads `code`.
fn job_call_failed(job: u64, code: i64, what: &'static str) -> io::Error {
    if syscall::cap_info(job, syscall::CAP_INFO_TAG_RIGHTS)
        == Err(SyscallError::InvalidCapability as i64)
    {
        io::Error::new(io::ErrorKind::StaleNetworkFileHandle, what)
    } else {
        call_failed(code, what)
    }
}

/// The `io::Error` of the view service's code `code`, for a resolve, a view
/// install or a referral it refused.
fn map_viewd_error(code: u64) -> io::Error {
    use io::ErrorKind as K;
    let (kind, name) = match code {
        viewd_errors::NOT_FOUND => (K::NotFound, "NOT_FOUND"),
        viewd_errors::CWD_ABSENT => (K::NotFound, "CWD_ABSENT"),
        viewd_errors::NOT_ASKED => (K::PermissionDenied, "NOT_ASKED"),
        viewd_errors::NOT_IN_VIEW => (K::PermissionDenied, "NOT_IN_VIEW"),
        viewd_errors::NOT_DECLARED => (K::PermissionDenied, "NOT_DECLARED"),
        viewd_errors::NOT_ADMITTED => (K::PermissionDenied, "NOT_ADMITTED"),
        viewd_errors::LEADER_ONLY => (K::PermissionDenied, "LEADER_ONLY"),
        viewd_errors::NOT_INHERITABLE => (K::PermissionDenied, "NOT_INHERITABLE"),
        viewd_errors::REFERRAL_REFUSED => (K::PermissionDenied, "REFERRAL_REFUSED"),
        viewd_errors::REFERRAL_TIMED_OUT => (K::PermissionDenied, "REFERRAL_TIMED_OUT"),
        viewd_errors::LIMIT => (K::QuotaExceeded, "LIMIT"),
        viewd_errors::REFERRALS_FULL => (K::QuotaExceeded, "REFERRALS_FULL"),
        viewd_errors::CWD_BUSY => (K::ResourceBusy, "CWD_BUSY"),
        // Sent again until the caller's deadline.
        viewd_errors::CWD_HELD => (K::TimedOut, "CWD_HELD"),
        viewd_errors::INVALID_ARGUMENT => (K::InvalidInput, "INVALID_ARGUMENT"),
        viewd_errors::CWD_REFUSED => (K::InvalidInput, "CWD_REFUSED"),
        viewd_errors::EXEC_AMBIGUOUS => (K::InvalidInput, "EXEC_AMBIGUOUS"),
        viewd_errors::MANIFEST_REFUSED => (K::InvalidData, "MANIFEST_REFUSED"),
        viewd_errors::OUT_OF_MEMORY => (K::OutOfMemory, "OUT_OF_MEMORY"),
        // A job badge that launches nothing more: its job ended, or its
        // first process was launched. A leader that keeps an unlaunched job
        // for its next spawn starts a new one on this kind alone, since a job
        // no launch used holds its place in the session until the end.
        viewd_errors::STALE_JOB => (K::StaleNetworkFileHandle, "STALE_JOB"),
        viewd_errors::JOB_LAUNCHED => (K::StaleNetworkFileHandle, "JOB_LAUNCHED"),
        other => return io::Error::other(format!("view service error {other}")),
    };
    io::Error::new(kind, name)
}
