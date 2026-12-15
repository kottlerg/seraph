// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/process/seraph.rs

//! `std::process::Command` for Seraph: spawns the target binary via
//! `CREATE_FROM_FILE` to procmgr, optionally installs shmem-backed stdio
//! pipes via `CONFIGURE_PIPE`, hands procmgr a death relay on a per-child
//! `EventQueue`, starts the child, and surfaces `Child::wait` /
//! `Child::kill` on top of the resulting caps.
//!
//! Wire-up:
//!   * Create: ipc_call(procmgr_endpoint, CREATE_FROM_FILE, ...).
//!             Reply caps: [process_handle, thread_for_caller].
//!   * Pipe (per piped direction): allocate (memory, data_sig, space_sig)
//!             via Pipe::create_for_child; ipc_call(process_handle,
//!             CONFIGURE_PIPE, data=[direction, ring_capacity],
//!             caps=[memory_handoff, data_sig_handoff, space_sig_handoff]).
//!             Parent retains its own Pipe end (the originals).
//!   * Start: ipc_call(process_handle, START_PROCESS, 0, &[]).
//!   * Bootstrap (only with `CommandExt::bootstrap_caps`): the create
//!             request carries a badged SEND on a spawn-own endpoint at
//!             caps[1], the child's creator endpoint; after the start, spawn
//!             serves the child's `ipc::bootstrap` rounds on it, then
//!             deletes it.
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
//!   * `Process::id()` returns the slot index of the process-handle cap in
//!     the caller's CSpace, unique only within that CSpace and only while
//!     the handle is held; `std::os::seraph::process::ChildExt::process_handle`
//!     returns the full handle, generation included. Not a POSIX pid —
//!     processes in Seraph are identified by capability, not pid.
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
use crate::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sys::fs::File;
use crate::thread::JoinHandle;
use super::CommandEnvs;
use super::env::{CommandEnv, CommandResolvedEnvs};

use crate::os::seraph::{call_failed, deadline_call, destroy_process_call, procmgr_busy_call};
use ipc::{procmgr_errors, procmgr_labels};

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
    /// Zero means "use the parent-inherit default" — `Command::spawn`
    /// `cap_copy`s the spawner's own `root_dir_cap()` and delivers
    /// that. Non-zero caps are delivered to procmgr via
    /// `CONFIGURE_NAMESPACE` between `CREATE_FROM_FILE` and
    /// `START_PROCESS`; the wire transfers ownership, so the slot is
    /// consumed by the spawn call (success or wire-level error).
    namespace_cap: u64,
    /// Per-spawn override for the child's `ProcessInfo.current_dir_cap`.
    /// Zero defers to the cwd source chain (`self.cwd` path walk,
    /// then `current_dir_cap()` parent inherit, then zero). Same
    /// ownership contract as `namespace_cap`.
    cwd_dir_cap: u64,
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
    /// Counted while `namespace_cap` or `cwd_dir_cap` holds a cap this
    /// `Command` owns, which a quiesce point refuses
    /// (docs/checkpoint-restore.md § Quiesce point); a spawn ends it once it
    /// has sent both.
    overrides_held: Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>,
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
            namespace_cap: 0,
            cwd_dir_cap: 0,
            pinned: false,
            private_image: false,
            restore: 0,
            priority: 0,
            sched_max: 0,
            bootstrap: BootstrapCaps::new(Vec::new()),
            overrides_held: None,
        }
    }

    /// Install a per-spawn override for the child's
    /// `ProcessInfo.system_root_cap`. Called by the seraph-specific
    /// `CommandExt::namespace_cap` trait method; transfers ownership of
    /// the cap to this `Command` (consumed by the next `spawn`).
    pub fn set_namespace_cap(&mut self, cap: u64) {
        self.namespace_cap = cap;
        self.count_overrides();
    }

    /// Install a per-spawn override for the child's
    /// `ProcessInfo.current_dir_cap`. Called by `CommandExt::cwd_dir_cap`.
    pub fn set_cwd_dir_cap(&mut self, cap: u64) {
        self.cwd_dir_cap = cap;
        self.count_overrides();
    }

    /// Count the cap overrides while either holds a cap (`overrides_held`).
    fn count_overrides(&mut self) {
        let owned = self.namespace_cap != 0 || self.cwd_dir_cap != 0;
        if owned != self.overrides_held.is_some() {
            self.overrides_held = owned.then(crate::os::seraph::checkpoint::Held::new);
        }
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
    /// (`argv_env::WORKING_DIR_KEY`) naming the path of the directory the
    /// child's cwd cap addresses, from which the child's `_start` records
    /// the path `std::env::current_dir` reports. The entry is removed when
    /// std does not know that path, so an inherited one never names another
    /// directory. A `PWD` the caller set or removed itself is left as the
    /// caller left it.
    fn child_env(&self, inherited: Option<&Path>) -> crate::collections::BTreeMap<EnvKey, OsString> {
        let mut env = self.env.capture();
        let key = OsStr::new("PWD");
        if self.env.iter().any(|(k, _)| k == key) {
            return env;
        }
        match self.child_working_dir(inherited) {
            Some(path) => {
                env.insert(key.to_owned(), path);
            }
            None => {
                env.remove(key);
            }
        }
        env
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
        if self.cwd_dir_cap != 0 || self.namespace_cap != 0 {
            return None;
        }
        let path = match self.cwd.as_ref() {
            Some(dir) => dir.clone(),
            None => inherited?.as_os_str().to_owned(),
        };
        argv_env::working_dir(path.as_encoded_bytes())?;
        Some(path)
    }

    pub fn get_current_dir(&self) -> Option<&Path> {
        self.cwd.as_ref().map(|cs| Path::new(cs))
    }

    pub fn spawn(
        &mut self,
        default: Stdio,
        _needs_stdin: bool,
    ) -> io::Result<(Process, StdioPipes)> {
        let effective_stdin = self.stdin.as_ref().unwrap_or(&default);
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

        // Pack argv (NUL-terminated UTF-8 concatenation of self.args). The
        // process ABI defines the blob as UTF-8 strings, so a non-UTF-8
        // argument is refused rather than passed through.
        let mut args_blob: Vec<u8> = Vec::new();
        for arg in &self.args {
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
        let args_count = self.args.len() as u64;

        // The spawner's cwd cap, copied with its path in one snapshot when the
        // child inherits it, so a concurrent `set_current_dir` cannot give the
        // child one directory's cap and another's `PWD`.
        let mut inherited_cwd = (self.cwd_dir_cap == 0 && self.cwd.is_none())
            .then(|| InheritedCwd::take(info.self_cspace));

        // Pack env (NUL-terminated KEY=VALUE concatenation of CommandEnv.capture(),
        // with the child's `PWD` entry, `Command::child_env`), UTF-8 like argv.
        let mut env_blob: Vec<u8> = Vec::new();
        let mut env_count: u64 = 0;
        for (key, val) in self.child_env(inherited_cwd.as_ref().and_then(|c| c.path.as_deref())) {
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

        // The calling thread's registered IPC buffer: `_start` installs the
        // main thread's, and `thread_entry` each spawned thread's.
        let ipc_ptr = crate::os::seraph::current_ipc_buf();
        if ipc_ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Command::spawn: calling thread has no registered IPC buffer",
            ));
        }

        // Fund the argv/env cap before the binary is looked up or any cap is
        // minted: a spawner that cannot fund it gets `ArgumentListTooLong`
        // with nothing to unwind. `ArgvEnvCap::settle` after the create call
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

        // Walk the spawner's namespace cap to the binary node. The
        // resulting badged SEND on the owning fs driver's namespace
        // endpoint is transferred to procmgr in caps[0] of CREATE_FROM_FILE
        // — procmgr never holds a namespace cap.
        let parent_root = crate::os::seraph::root_dir_cap();
        if parent_root == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Command::spawn: no root_dir_cap configured (cannot resolve binary path)",
            ));
        }
        let walked = crate::sys::fs::walk_path_to_file(parent_root, path_str, ipc_ptr)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    crate::format!("Command::spawn: binary lookup failed: {e}"),
                )
            })?;
        let file_cap = walked.file_cap;
        let file_size = walked.size;
        let name = signed_name(path_str);

        // Create the per-child death `EventQueue` BEFORE issuing
        // CREATE_FROM_FILE so a POST-only copy can ride along as the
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
        .ok_or_else(|| {
                // The child does not exist yet; just drop the file cap we
                // would otherwise transfer to procmgr.
                let _ = syscall::cap_delete(file_cap);
                io::Error::other("event_queue_create for child failed")
            })?;

        // Derive a POST-only copy of the death queue to hand to procmgr.
        // `ipc_call` MOVES it into procmgr's CSpace, so the spawner keeps
        // `RECV` on `death_eq` for its own drain/bridge.
        let death_relay = match syscall::cap_derive(death_eq, syscall::RIGHTS_EQ_POST) {
            Ok(slot) => slot,
            Err(_) => {
                let _ = syscall::cap_delete(death_eq);
                let _ = syscall::cap_delete(file_cap);
                return Err(io::Error::other("cap_derive death-relay POST failed"));
            }
        };

        // The creator endpoint of a child given bootstrap caps: its badged
        // SEND rides at cap[1], and procmgr installs a copy as the child's
        // `creator_endpoint_cap`. A child given none gets no creator
        // endpoint, the request carrying no cap[1]. Dropped at the end of
        // `spawn`, which deletes the endpoint once its rounds are served.
        let creator = if bootstrap.0.is_empty() {
            None
        } else {
            match CreatorEndpoint::new() {
                Some(creator) => Some(creator),
                None => {
                    let _ = syscall::cap_delete(death_relay);
                    let _ = syscall::cap_delete(death_eq);
                    let _ = syscall::cap_delete(file_cap);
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
                    let _ = syscall::cap_delete(file_cap);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Command::spawn: the restore's object handle cannot be copied",
                    ));
                }
            },
        };

        // Caps: [file_cap, creator_endpoint?, argv_env? | object?,
        // death_relay]. The creator endpoint is present only for a child
        // given bootstrap caps; the argv/env cap (flagged by
        // `CREATE_ARGV_ENV`) or a restore's object handle (flagged by
        // `CREATE_RESTORE`) and the death relay (flagged by
        // `CREATE_DEATH_RELAY`) are the trailing caps, the relay last.
        let pinned_flag = if self.pinned {
            procmgr_labels::CREATE_PINNED
        } else {
            0
        };
        let private_image_flag = if self.private_image {
            procmgr_labels::CREATE_PRIVATE_IMAGE
        } else {
            0
        };
        let label = procmgr_labels::CREATE_FROM_FILE
            | pinned_flag
            | private_image_flag
            | procmgr_labels::CREATE_DEATH_RELAY
            | procmgr_labels::create_sched_bits(self.priority, self.sched_max)
            | if argv_env.is_some() { procmgr_labels::CREATE_ARGV_ENV } else { 0 }
            | if restore_copy != 0 { procmgr_labels::CREATE_RESTORE } else { 0 };
        let builder = ipc::IpcMessage::builder(label).word(0, file_size).cap(file_cap);
        let builder = match &creator {
            Some(creator) => builder.cap(creator.send),
            None => builder,
        };
        let builder = match &argv_env {
            Some(memory) => builder
                .words(procmgr_labels::CREATE_FIRST_WORD, &memory.header_words())
                .cap(memory.cap()),
            None if restore_copy != 0 => builder.cap(restore_copy),
            None => builder,
        };
        // The binary's path, the name procmgr verifies it was signed under,
        // rides in the name block after the header.
        let Some(builder) = procmgr_labels::with_create_name(builder, label, &name) else {
            let _ = syscall::cap_delete(restore_copy);
            let _ = syscall::cap_delete(death_relay);
            let _ = syscall::cap_delete(death_eq);
            let _ = syscall::cap_delete(file_cap);
            return Err(io::Error::new(
                io::ErrorKind::InvalidFilename,
                "Command::spawn: binary path too long to verify",
            ));
        };
        // Death relay is the trailing cap (peeled off the tail procmgr-side).
        let mut msg = builder.cap(death_relay).build();

        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        // file_cap, the argv/env cap and death_relay ownership transfer to
        // procmgr via the IPC; procmgr cap_deletes the file cap and the
        // argv/env cap before it replies, and keeps the relay for the child's
        // life. A refusal `BUSY` returns them, and the call sends them again
        // (`procmgr_busy_call`).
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
            call_failed(e, "CREATE_FROM_FILE syscall failed")
        })?;
        if reply.label != procmgr_errors::SUCCESS {
            let _ = syscall::cap_delete(death_eq);
            return Err(map_procmgr_error(reply.label));
        }

        let reply_caps = reply.caps();
        if reply_caps.len() < 2 {
            let _ = syscall::cap_delete(death_eq);
            return Err(io::Error::other(
                "CREATE_FROM_FILE reply missing process_handle or thread cap",
            ));
        }
        let process_handle = reply_caps[0];
        let thread_cap = reply_caps[1];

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

        // Hand the child its namespace caps via `CONFIGURE_NAMESPACE`
        // BEFORE start so they appear in `ProcessInfo.system_root_cap`
        // and `ProcessInfo.current_dir_cap` at `_start`.
        //
        // Root cap source priority:
        //   1. Explicit override via `CommandExt::namespace_cap`.
        //   2. Parent-inherit default: `cap_copy` of `root_dir_cap()`.
        //
        // An inherited cap keeps the endpoint rights of the spawner's, with
        // `RIGHTS_EP_GRANT` when that carries it: a create in an anchor moves
        // the child's session cap through it (runtime/ruststd/README.md
        // § Filesystem sessions). The kernel's copy intersects the mask with
        // the source's rights, so vfsd's `SEND`-only system root stays so.
        //
        // Cwd cap source priority:
        //   1. Explicit override via `CommandExt::cwd_dir_cap`.
        //   2. Walk parent's root to `self.cwd` (path-based override).
        //   3. Parent-inherit default: `cap_copy` of `current_dir_cap()`.
        //   4. Zero (child has no cwd cap).
        //
        // procmgr consumes both caps on the IPC regardless of reply label.
        let ns_cap_to_send: u64 = if self.namespace_cap != 0 {
            let cap = self.namespace_cap;
            self.namespace_cap = 0;
            self.count_overrides();
            cap
        } else {
            match syscall::cap_copy(parent_root, info.self_cspace, syscall::RIGHTS_EP_SEND_GRANT) {
                Ok(slot) => slot,
                Err(_) => 0,
            }
        };
        let cwd_resolution: io::Result<u64> = if self.cwd_dir_cap != 0 {
            let cap = self.cwd_dir_cap;
            self.cwd_dir_cap = 0;
            self.count_overrides();
            Ok(cap)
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
            Ok(inherited_cwd.take().map_or(0, InheritedCwd::into_cap))
        };
        let cwd_cap_to_send: u64 = match cwd_resolution {
            Ok(c) => c,
            Err(e) => {
                if ns_cap_to_send != 0 {
                    let _ = syscall::cap_delete(ns_cap_to_send);
                }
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
        };
        if ns_cap_to_send == 0 && cwd_cap_to_send != 0 {
            // Cwd without a root is rejected by procmgr (root is the
            // mandatory cap). Drop the orphan slot and skip the IPC.
            let _ = syscall::cap_delete(cwd_cap_to_send);
        }
        if ns_cap_to_send != 0 {
            let ns_cap = ns_cap_to_send;
            let mut ns_builder = ipc::IpcMessage::builder(procmgr_labels::CONFIGURE_NAMESPACE)
                .cap(ns_cap);
            if cwd_cap_to_send != 0 {
                ns_builder = ns_builder.cap(cwd_cap_to_send);
            }
            let ns_msg = ns_builder.build();
            // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
            let ns_reply = unsafe { deadline_call(process_handle, &ns_msg, ipc_ptr) };
            // The caps were transferred by ipc_call regardless of the
            // reply label; clear our slot indices unconditionally.
            let _ = syscall::cap_delete(ns_cap);
            if cwd_cap_to_send != 0 {
                let _ = syscall::cap_delete(cwd_cap_to_send);
            }
            match ns_reply {
                Ok(reply) if reply.label == procmgr_errors::SUCCESS => {}
                Ok(reply) => {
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
                    return Err(map_procmgr_error(reply.label));
                }
                Err(e) => {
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
                    return Err(call_failed(e, "CONFIGURE_NAMESPACE syscall failed"));
                }
            }
        }

        // Kick the child off.
        let start_msg = ipc::IpcMessage::new(procmgr_labels::START_PROCESS);
        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        let start_result = unsafe { deadline_call(process_handle, &start_msg, ipc_ptr) };
        let start_error = match &start_result {
            Ok(reply) if reply.label == procmgr_errors::SUCCESS => None,
            Ok(reply) => Some(map_procmgr_error(reply.label)),
            Err(e) => Some(call_failed(*e, "START_PROCESS syscall failed")),
        };
        // A started child given bootstrap caps takes them before `spawn`
        // returns; a child that dies first, or a call deadline that passes
        // first, fails the spawn as a failed start does.
        let start_error = match (start_error, &creator) {
            (None, Some(creator)) => {
                serve_bootstrap(creator.endpoint, thread_cap, ipc_ptr, &mut bootstrap).err()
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
/// endpoint: the endpoint is the one spawn's own, so any non-zero badge names
/// the child, and the serve refuses a request without it.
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
/// round moves its caps to the child, whose slots are then cleared.
///
/// The calling thread waits for each request in `WATCH_POLL_MS` receives,
/// and at each one that expires reads whether the child has died, on
/// `thread_cap`, and whether the thread's call deadline
/// (`with_call_deadline`) has passed, so a request is waited for until the
/// child asks, dies, or the deadline passes, the last one poll late at most.
/// With no deadline set, a live child that never asks holds the spawner as
/// `Child::wait` would.
///
/// # Errors
/// `TimedOut` when the deadline passed first, `Other` when the child died
/// or a round failed. The caps of the rounds not delivered stay in
/// `bootstrap`, whose drop deletes them.
fn serve_bootstrap(
    endpoint: u64,
    thread_cap: u64,
    ipc_ptr: *mut u64,
    bootstrap: &mut BootstrapCaps,
) -> io::Result<()> {
    use ipc::bootstrap::{
        ServeFailure, WATCH_POLL_MS, serve_round_watched, slot_rounds, thread_cap_death,
    };
    let rounds: Vec<_> = slot_rounds(&bootstrap.0).collect();
    let count = rounds.len();
    for (k, packed) in rounds.iter().enumerate() {
        let mut deadline_passed = false;
        // SAFETY: `ipc_ptr` is this thread's registered IPC buffer page.
        let served = unsafe {
            serve_round_watched(
                endpoint,
                BOOTSTRAP_BADGE,
                ipc_ptr,
                k + 1 == count,
                packed.caps(),
                &[packed.presence()],
                WATCH_POLL_MS,
                || {
                    thread_cap_death(thread_cap).or_else(|| {
                        let passed = crate::os::seraph::call_time_left()
                            == Some(crate::time::Duration::ZERO);
                        deadline_passed |= passed;
                        passed.then_some(0)
                    })
                },
            )
        };
        match served {
            Ok(()) => {
                let window = k * syscall_abi::MSG_CAP_SLOTS_MAX;
                for slot in bootstrap.0.iter_mut().skip(window).take(syscall_abi::MSG_CAP_SLOTS_MAX)
                {
                    *slot = 0;
                }
            }
            Err(_) if deadline_passed => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Command::spawn: call deadline passed before the child took its bootstrap caps",
                ));
            }
            Err(ServeFailure::ChildDied(_)) => {
                return Err(io::Error::other(
                    "Command::spawn: child died before taking its bootstrap caps",
                ));
            }
            Err(ServeFailure::Refused(_)) => {
                return Err(io::Error::other("Command::spawn: bootstrap round failed"));
            }
        }
    }
    Ok(())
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
        // No POSIX pid on Seraph; the slot index of the process-handle cap
        // identifies the process among this caller's live children, and fits
        // upstream's `u32` `Child::id` width (the handle's generation bits
        // above it do not).
        syscall_abi::cap_handle_index(self.process_handle)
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

/// Drain `out` and `err` to their respective vectors. Sequential v1
/// implementation: stdout first, then stderr. Children that fill the
/// stderr ring before the parent finishes draining stdout can stall —
/// notification-based wakeup unblocks them once the parent moves to stderr.
/// True deadlock is impossible because each ring is bounded and
/// `closed`-flag-aware; pathological children that depend on
/// interleaved drain semantics are not supported.
pub fn read_output(
    out: ChildPipe,
    stdout: &mut Vec<u8>,
    err: ChildPipe,
    stderr: &mut Vec<u8>,
) -> io::Result<()> {
    out.read_to_end(stdout)?;
    err.read_to_end(stderr)?;
    Ok(())
}

/// Spawn `cmd` with stdout and stderr piped, drain both to vectors,
/// wait for the child to exit, return the status and captured output.
/// Stdin defaults to no pipe (silent-drop / immediate EOF on the child
/// side); callers that need to feed stdin should use `Command::spawn`
/// directly.
pub fn output(cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (mut process, pipes) = cmd.spawn(Stdio::MakePipe, false)?;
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
    // Seraph does not have POSIX pids; return a sentinel. Callers needing
    // a unique identity use capability slot indices.
    0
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
        procmgr_errors::UNKNOWN_OPCODE => io::Error::other("UNKNOWN_OPCODE"),
        other => io::Error::other(format!("procmgr error {other}")),
    }
}
