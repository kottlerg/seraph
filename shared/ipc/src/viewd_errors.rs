// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/viewd_errors.rs

//! Error replies from the view service (`viewd_labels`).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// A request the decoder refuses (`viewd_labels::decode_init`,
/// `viewd_labels::decode_resolve`), or an `INIT` set path that is not a
/// set's install path.
pub const INVALID_ARGUMENT: u64 = 1;
/// A second `INIT`: the view is initialised once.
pub const ALREADY_INIT: u64 = 2;
/// A request that needs the view, before `INIT` composed it.
pub const NOT_INIT: u64 = 3;
/// A set `INIT` names cannot be read or does not verify in the
/// configuration role under its install path.
pub const SET_REFUSED: u64 = 4;
/// What the request names is not there: for `RESOLVE_COMMAND` and
/// `RESOLVE_APP`, a command, an app or an entry the view does not hold, an
/// interpreter that is no app of the view under the seal's root, or an absent
/// store directory; for `REFERRALS`, no pending ticket after the one named,
/// which ends the leader's read of the queue, or a refused ticket that is not
/// pending; for `TICKET`, a ticket the badge's job and view do not hold, one
/// already answered among them.
pub const NOT_FOUND: u64 = 5;
/// The app's seal is not the one its set names: its body's SHA-512 is not
/// the row's seal hash.
pub const SEAL_MISMATCH: u64 = 6;
/// The view service could not hold what the request needs.
pub const OUT_OF_MEMORY: u64 = 7;
/// A call the request needs failed or did not answer in time.
pub const IO_ERROR: u64 = 8;
/// A `JOB_BADGE` or `LAUNCH_VIEW` path the caller's view does not hold.
pub const NOT_IN_VIEW: u64 = 9;
/// A `LAUNCH_VIEW` path no ask of the launched entry covers, or only an ask
/// the session's rules withhold.
pub const NOT_ASKED: u64 = 10;
// Code 11 is not used: a code a peer built earlier may read is never given
// another meaning.
/// A `LAUNCH_VIEW` child whose recorded identity no set row of the session
/// maps, or none at all.
pub const NOT_ADMITTED: u64 = 12;
/// A `LAUNCH_VIEW` of an entry whose `callers` is `leader` on a badge
/// without `viewd_labels::JOB_RIGHT_LEADER`.
pub const LEADER_ONLY: u64 = 13;
/// A `LAUNCH_VIEW` child whose manifest cannot be read, does not decode,
/// disagrees with its seal, or has no entry of the child's.
pub const MANIFEST_REFUSED: u64 = 14;
/// A request on a job badge whose job or launch view has ended.
pub const STALE_JOB: u64 = 15;
/// A request past a bound of the view service's (`docs/limits.md`): the named
/// capabilities or spaces of `INIT`'s rounds; the jobs, job trees or job
/// serials of `JOB_BADGE`, or its whole share of places, which ended jobs can
/// leave taken; the job's own places (`PROCESSES_PER_JOB`) or view serials, or
/// the session's groups, of `LAUNCH_VIEW`; the job's own places of
/// `INHERIT_VIEW`; the groups of `ADOPT_LEADER`; and the volumes of
/// `ADD_VOLUME`.
pub const LIMIT: u64 = 16;
/// A `LAUNCH_VIEW` before `ADOPT_LEADER`: the view service holds no
/// installer.
pub const NOT_ADOPTED: u64 = 17;
/// A second `ADOPT_LEADER`.
pub const ALREADY_ADOPTED: u64 = 18;
/// procmgr refused a `LAUNCH_VIEW`'s install or its observer: its code is
/// logged.
pub const INSTALL_REFUSED: u64 = 19;
/// A `LAUNCH_VIEW` on the leader's job badge of a job whose first process
/// it launched already: each job badge starts one job.
pub const JOB_LAUNCHED: u64 = 20;
/// A `LAUNCH_VIEW` naming a path of an app's own storage
/// (`/settings/<identifier>`, `/containers/<identifier>`) that is not the
/// child's own app's, or that its entry does not declare.
pub const NOT_DECLARED: u64 = 21;
/// A `LAUNCH_VIEW` whose working directory the child's view does not hold.
pub const CWD_ABSENT: u64 = 22;
/// A `LAUNCH_VIEW` whose working directory lies under `/self`, which names
/// another tree in each process, or, on the leader's job badge, under
/// `/scratch`, which names the leader's and not the job's.
pub const CWD_REFUSED: u64 = 23;
/// A `LAUNCH_VIEW` whose paths lie beyond the job's ceiling, or are covered
/// only by an ask the rules leave to consent, was referred to the leader:
/// `data[0]` is its ticket, which `TICKET` reads; the child's view is not
/// installed. Also `TICKET`'s answer while the ticket is pending.
pub const PENDING: u64 = 24;
/// A `LAUNCH_VIEW` that would be referred while its job holds
/// `REFERRALS_PER_JOB` tickets (`docs/limits.md`).
pub const REFERRALS_FULL: u64 = 25;
/// `TICKET`: the leader refused the referral.
pub const REFERRAL_REFUSED: u64 = 26;
/// `TICKET`: the referral was not answered within `REFERRAL_TIMEOUT_MS`
/// (`docs/limits.md`).
pub const REFERRAL_TIMED_OUT: u64 = 27;
/// An `ADD_VOLUME` naming a volume the session holds: a name is placed
/// once, for the session's life.
pub const ALREADY_PLACED: u64 = 28;
/// An `INHERIT_VIEW` on the leader's job badge, which names the session
/// view, or of a child procmgr records neither as a program of the badge's
/// view's own app nor as an agent of a process of it.
pub const NOT_INHERITABLE: u64 = 29;
/// A `RESOLVE_APP` with `RESOLVE_BY_EXEC` naming an executable two or more
/// of the app's entries run: the path names no one entry.
pub const EXEC_AMBIGUOUS: u64 = 32;
/// A `LAUNCH_VIEW` or `INHERIT_VIEW` whose walk to a working directory outside
/// the tmpfs trees was not admitted, while other walks of its job or of the
/// session's jobs wait on servers (`docs/limits.md`): nothing was installed,
/// and the request may be sent again, which `viewd_labels::BUSY_WAIT_MS`
/// bounds. The bound on the launches' walks is checked once the request decodes
/// and its badge resolves, before any refusal or referral that needs procmgr or
/// the composition, which a request sent again once a walk ends then meets. Not
/// `LIMIT`, which no repeat of the request passes while the view service holds
/// what it holds.
pub const CWD_BUSY: u64 = 33;
/// As [`CWD_BUSY`], while a system sleep holds the disks that the walks in
/// flight wait for (`docs/power-management.md` § What a client sees): the bound
/// on the request's repeats counts again from this answer.
pub const CWD_HELD: u64 = 34;
