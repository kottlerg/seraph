// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_crash.rs

//! The crash-read capability of a session, a step of the `sessiond_operator`
//! phase (docs/session-supervision.md § Profiles).
//!
//! sessiond hands the view of a session whose profile sets
//! `administration = machine` a read-only root of crashd's core directory,
//! `/data/machine/crash`, as the named capability `crashd.read`, which a
//! launch grants an entry only under a grant that names it. The leader of
//! each session below, the fixtures set's leader app, launches the reader app
//! (`test.seraph.reader`), the leader fixture under a shown entry that asks
//! `crashd.read` and `logd.read`, as a job, and drives it through the lines
//! it forwards. The three profiles differ in their `administration` or their
//! image grants alone (`rootfs/system/config/sessiond/tests/`):
//!
//! - `administrator` sets `administration = machine` and its grants name
//!   `crashd.read`: the job reads the ELF magic of a core through it.
//! - `administrator-ungranted` sets it too, and its grants name `logd.read`
//!   alone: the job holds `logd.read`, so the grants were taken, and no
//!   `crashd.read`.
//! - `unadministered` sets no `administration`, and its grants name both:
//!   the job holds `logd.read` and no `crashd.read`, which its view does not
//!   hold, and finds `/data/machine/crash` absent from its view.
//!
//! The `crashd_faults` phase runs before `sessiond_operator` in the phase
//! order and leaves crashme's cores in the directory.

use svctest_fixtures::apps::{READER_APP, READER_EXEC};

use super::sessiond::{PROMPT, Session};

/// The directory the crash service writes cores to.
const CORE_DIR: &str = "/data/machine/crash";

/// The suffix of a complete core's name.
const CORE_SUFFIX: &str = ".core";

/// The name the crash-read capability arrives under.
const CRASH_READ: &str = "crashd.read";

/// The name of the session's read capability, which every session's view
/// holds and the grants of `administrator-ungranted` and `unadministered`
/// name.
const LOG_READ: &str = "logd.read";

/// The first four bytes of an ELF file, in the lower-case hex `peek` prints.
const ELF_MAGIC: &str = "7f454c46";

/// Open each of the three sessions, launch the reader in it and check what
/// the reader holds and reads of the core directory; fails `phase`
/// otherwise.
pub(super) fn crash_read(operator: u64, phase: &str)
{
    let core = any_core(phase);

    let mut session = reader(operator, b"administrator", phase);
    session.send(&format!("peek {CRASH_READ} {core}"), phase);
    let peeked = session.line_after(&format!("peek {CRASH_READ} {core}: "), phase);
    assert!(
        peeked.starts_with(ELF_MAGIC),
        "{phase}: administrator's reader read {peeked:?} of {core} through {CRASH_READ}"
    );
    end_reader(session, phase);

    for profile in ["administrator-ungranted", "unadministered"]
    {
        let mut session = reader(operator, profile.as_bytes(), phase);
        session.send(&format!("caps {CRASH_READ} {LOG_READ}"), phase);
        let caps = session.line_after(&format!("{CRASH_READ}="), phase);
        assert!(
            caps.starts_with(&format!("missing {LOG_READ}=endpoint ")),
            "{phase}: {profile}'s reader's caps: {CRASH_READ}={caps}"
        );
        session.send(&format!("peek {CRASH_READ} {core}"), phase);
        session.expect(&format!("peek {CRASH_READ} {core}: missing"), phase);
        session.send(&format!("look {CORE_DIR}"), phase);
        session.expect(&format!("look {CORE_DIR}: NotFound"), phase);
        end_reader(session, phase);
    }
}

/// A session of `profile` whose leader has launched the reader app as a job
/// and the reader's prompt seen.
fn reader(operator: u64, profile: &[u8], phase: &str) -> Session
{
    let mut session = Session::open_profile(operator, profile, phase);
    session.expect(PROMPT, phase);
    session.send(&format!("/apps/{READER_APP}/{READER_EXEC}"), phase);
    session.expect(PROMPT, phase);
    session
}

/// See the reader's prompt after its last line, end it, see its leader's
/// prompt again, and close the session: an `exit` sent before the reader's
/// prompt could reach its leader while the job still runs and go to the job.
fn end_reader(mut session: Session, phase: &str)
{
    session.expect(PROMPT, phase);
    session.send("exit", phase);
    session.expect(PROMPT, phase);
    session.close(phase);
}

/// The name of a complete core in [`CORE_DIR`]; fails `phase` when there is
/// none.
fn any_core(phase: &str) -> String
{
    std::fs::read_dir(CORE_DIR)
        .unwrap_or_else(|e| panic!("{phase}: read {CORE_DIR}: {e}"))
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|name| name.ends_with(CORE_SUFFIX))
        .unwrap_or_else(|| panic!("{phase}: no core in {CORE_DIR}"))
}
