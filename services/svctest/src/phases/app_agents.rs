// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/app_agents.rs

//! procmgr's create of an agent (`procmgr_labels::CREATE_UNSEALED`,
//! services/procmgr/docs/ipc-interface.md § Label 62), a step of the
//! `procmgr_app_create` phase (`super::app_create`).
//!
//! The `job-leader` session's profile sets `unsealed = yes`, so sessiond
//! marks the leader's tree unsealed (`CONFIGURE_TREE`'s `TREE_UNSEALED`).
//! The step starts a second host (`super::job_leader::Host`) from the
//! fixtures set's agents app, whose entry carries `runs-unsealed`, and relays
//! through it a `CREATE_UNSEALED` of program-modes, a file no app's seal
//! lists, walked from svctest's own namespace. procmgr records the child as
//! an agent of the host's app. The view service refuses the host's launch
//! of it (`LAUNCH_VIEW`, `NOT_ADMITTED`), since the record names the host's
//! entry, and the identity app's host's install of its view on it
//! (`INHERIT_VIEW`, `NOT_INHERITABLE`), a view of another app, and installs
//! the host's own launch view on it;
//! the agent checks its own identity and the path its `ProcessInfo` names
//! (services/fixtures/program-modes/README.md § app). The same create is
//! refused from a creator the rule does not admit: svctest, which has no
//! identity in an unmarked tree, the identity app's host, whose entry does
//! not carry `runs-unsealed`, the job leader, a job root whose entry
//! carries it; of a copy of the file with a segment too large in memory;
//! on a launcher handle, by procmgr's request gate; and from a
//! host of the agents app in a session of the `job-leader-sealed` profile,
//! whose tree its profile leaves unmarked (`unmarked_tree`).
//! procmgr's table tests show the rule's other cases
//! (`process_table::ProcessTable::agent_identity`).

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::Set;
use process_table::image_load::IMAGE_PAGES_MAX;
use std::os::seraph::process::ArgvEnvCap;
use std::os::seraph::{current_ipc_buf, namespace_lookup_file, root_dir_cap, startup_info};
use svctest_fixtures::apps::{AGENT_APP, AGENT_ENTRY};

use crate::bootstrap::Caps;

use super::app_create::{Launch, Reply, created, expect_identity, expect_refused, run, send};
use super::app_read::row;
use super::job_leader::{Host, JobLeader};

/// The phase's name, in its messages.
const PHASE: &str = "procmgr_app_create";

/// The profile of the job-leader session with its tree left unmarked.
const SEALED_PROFILE: &[u8] = b"job-leader-sealed";

/// The name of the file an agent is created from, in
/// `/system/tests/fixtures/programs`.
const AGENT_FILE: &[u8] = b"program-modes";

/// The path a create names for [`AGENT_FILE`]: the one its creator walked.
const AGENT_PATH: &str = "/system/tests/fixtures/programs/program-modes";

/// The copy of [`AGENT_FILE`] the phase writes, with one segment raised past
/// procmgr's bound on an image's pages.
const LARGE_PATH: &str = "/data/owners/svctest/large-agent";

/// The argument an agent's argv starts with, before its mode.
const ARGV0: &str = "program-modes";

/// The agent's operation: check it runs as an agent of the agents app,
/// from [`AGENT_PATH`].
const AGENT_ARGS: [&str; 6] = [
    "app",
    "identity",
    AGENT_APP,
    AGENT_ENTRY,
    AGENT_PATH,
    "agent",
];

/// The agents of the phase: through `leader`, a host of the agents app
/// is refused an agent of an image past `IMAGE_PAGES_MAX` and then
/// creates one of the file itself, which svctest reads the identity of,
/// has the view service refuse to launch and to install
/// `identity_host`'s view on, install the host's view on, and runs; the
/// create is refused from svctest, from `identity_host`, from `leader`
/// itself, and on a launcher handle, and a size past procmgr's bound is
/// refused. `set` is the fixtures set.
pub(super) fn agents(set: &Set<'_>, leader: &JobLeader, identity_host: &Host)
{
    let launch = Launch {
        app: row(set, AGENT_APP).unwrap_or_else(|| panic!("{PHASE}: no row of {AGENT_APP}")),
        identifier: AGENT_APP,
        entry: AGENT_ENTRY,
    };
    let host = Host::start_as(leader, AGENT_APP, AGENT_ENTRY, PHASE);
    large_image(&host);
    // The create after that refusal, which procmgr serves.
    let reply = create_agent(host.relay(), None, &AGENT_ARGS);
    let handle = created(&reply, "the agent");
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_APP,
        Some((
            &launch,
            procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_AGENT,
        )),
        "the agent",
    );
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_INTERPRETER,
        None,
        "the agent",
    );
    expect_refused(
        &create_agent(handle, None, &[]),
        ipc::gate::REQUEST_REFUSED,
        "CREATE_UNSEALED on the agent's launcher handle",
    );
    let launched = host.launch(handle, "the agent", PHASE);
    assert_eq!(
        launched,
        ipc::viewd_errors::NOT_ADMITTED,
        "{PHASE}: the view service answered the launch of the agent {launched:#x}"
    );
    let foreign = identity_host.inherit(handle, "the agent", PHASE);
    assert_eq!(
        foreign,
        ipc::viewd_errors::NOT_INHERITABLE,
        "{PHASE}: the identity app's host installed its view on the agents app's agent, code {foreign:#x}"
    );
    let inherited = host.inherit(handle, "the agent", PHASE);
    assert_eq!(
        inherited,
        ipc::viewd_errors::SUCCESS,
        "{PHASE}: the view service refused the agent's install of its creator's view, code {inherited:#x}"
    );
    run(&reply, "the agent");
    for (endpoint, what) in [
        (
            startup_info().procmgr_endpoint,
            "CREATE_UNSEALED from svctest, which has no identity",
        ),
        (
            identity_host.relay(),
            "CREATE_UNSEALED from the identity app, whose entry does not carry runs-unsealed",
        ),
        (
            leader.relay(),
            "CREATE_UNSEALED from the job leader, a job root",
        ),
    ]
    {
        expect_refused(
            &create_agent(endpoint, None, &[]),
            procmgr_errors::UNAUTHORIZED,
            what,
        );
    }
    for (size, what) in [
        (0, "CREATE_UNSEALED of no bytes"),
        (
            procmgr_labels::READ_VERIFIED_IMAGE_MAX + 1,
            "CREATE_UNSEALED past READ_VERIFIED_IMAGE_MAX",
        ),
    ]
    {
        expect_refused(
            &create_agent(host.relay(), Some(size), &[]),
            procmgr_errors::INVALID_ARGUMENT,
            what,
        );
    }
    host.close(PHASE);
}

/// An agent of a copy of [`AGENT_FILE`] whose last `PT_LOAD` segment states
/// more pages in memory than `IMAGE_PAGES_MAX`, all but the file's own bytes
/// zeroes no file backs, is refused `INVALID_ELF` through `host`.
fn large_image(host: &Host)
{
    let mut image =
        std::fs::read(AGENT_PATH).unwrap_or_else(|e| panic!("{PHASE}: reading {AGENT_PATH}: {e}"));
    let bytes = (IMAGE_PAGES_MAX + 1) * syscall_abi::PAGE_SIZE;
    *last_load_memsz(&image)
        .and_then(|at| image.get_mut(at..)?.first_chunk_mut())
        .unwrap_or_else(|| panic!("{PHASE}: {AGENT_PATH} holds no PT_LOAD segment")) =
        bytes.to_le_bytes();
    std::fs::write(LARGE_PATH, &image)
        .unwrap_or_else(|e| panic!("{PHASE}: writing {LARGE_PATH}: {e}"));
    let (file, size) = namespace_lookup_file(root_dir_cap(), LARGE_PATH)
        .unwrap_or_else(|e| panic!("{PHASE}: look up {LARGE_PATH}: {e}"));
    let reply = create_agent_of(host.relay(), file, size, LARGE_PATH, &[]);
    std::fs::remove_file(LARGE_PATH)
        .unwrap_or_else(|e| panic!("{PHASE}: removing {LARGE_PATH}: {e}"));
    expect_refused(
        &reply,
        procmgr_errors::INVALID_ELF,
        "CREATE_UNSEALED of an image past IMAGE_PAGES_MAX",
    );
}

/// The offset in the ELF64 file `image` of the `p_memsz` of its last
/// `PT_LOAD` program header.
fn last_load_memsz(image: &[u8]) -> Option<usize>
{
    /// The offsets of `e_phoff`, `e_phentsize` and `e_phnum` in the file
    /// header, and of `p_memsz` in a program header.
    const PHOFF: usize = 32;
    const PHENTSIZE: usize = 54;
    const PHNUM: usize = 56;
    const MEMSZ: usize = 40;
    /// The `p_type` of a loaded segment.
    const PT_LOAD: u32 = 1;
    let half = |at: usize| {
        let bytes = image.get(at..)?.first_chunk()?;
        Some(usize::from(u16::from_le_bytes(*bytes)))
    };
    let table = u64::from_le_bytes(*image.get(PHOFF..)?.first_chunk()?);
    let table = usize::try_from(table).ok()?;
    let entry = half(PHENTSIZE)?;
    (0..half(PHNUM)?)
        .rev()
        .filter_map(|index| table.checked_add(index.checked_mul(entry)?))
        .find(|&at| image.get(at..).and_then(<[u8]>::first_chunk) == Some(&PT_LOAD.to_le_bytes()))?
        .checked_add(MEMSZ)
}

/// The same create refused in a tree no profile marked: a session of the
/// `job-leader-sealed` profile, the job-leader session with `unsealed` left
/// at its default, whose host of the agents app is refused `UNAUTHORIZED`.
/// `caps` holds sessiond's operator SEND.
pub(super) fn unmarked_tree(caps: &Caps)
{
    let leader = JobLeader::open_profile(caps, SEALED_PROFILE, PHASE);
    let host = Host::start_as(&leader, AGENT_APP, AGENT_ENTRY, PHASE);
    expect_refused(
        &create_agent(host.relay(), None, &[]),
        procmgr_errors::UNAUTHORIZED,
        "CREATE_UNSEALED from the agents app in a tree no profile marked unsealed",
    );
    host.close(PHASE);
    leader.close(PHASE);
}

/// Send `CREATE_UNSEALED` of [`AGENT_FILE`], named [`AGENT_PATH`], through
/// `endpoint`, with the size `size` in place of the file's when given
/// ([`create_agent_of`]); procmgr's reply.
fn create_agent(endpoint: u64, size: Option<u64>, args: &[&str]) -> Reply
{
    let programs = super::procmgr::fixture_programs_dir();
    let (file, _, file_size) =
        crate::ipc_util::ns::ns_lookup(programs, AGENT_FILE, 0xFFFF, current_ipc_buf())
            .unwrap_or_else(|e| panic!("{PHASE}: look up {AGENT_PATH}: {e:#x}"));
    let _ = syscall::cap_delete(programs);
    create_agent_of(endpoint, file, size.unwrap_or(file_size), AGENT_PATH, args)
}

/// Send `CREATE_UNSEALED` of the file cap `file` with the size `size`, named
/// `path`, through `endpoint` (procmgr's, a relay to it, or a handle), with an
/// argv of [`ARGV0`] and `args`; procmgr's reply. `file` and the argv's cap
/// are gone afterwards, whatever the outcome.
fn create_agent_of(endpoint: u64, file: u64, size: u64, path: &str, args: &[&str]) -> Reply
{
    let mut blob = format!("{ARGV0}\0");
    for arg in args
    {
        blob.push_str(arg);
        blob.push('\0');
    }
    let count = u64::try_from(args.len().saturating_add(1)).expect("an argv count fits a u64");
    let argv_env = ArgvEnvCap::new(blob.as_bytes(), count, b"", 0)
        .unwrap_or_else(|e| panic!("{PHASE}: building an argv cap failed ({e:?})"))
        .expect("a nonempty argv builds a cap");
    let label = procmgr_labels::CREATE_UNSEALED | procmgr_labels::CREATE_ARGV_ENV;
    let builder = IpcMessage::builder(label)
        .word(0, size)
        .words(1, &argv_env.header_words());
    let msg = procmgr_labels::with_unsealed_path(builder, label, path.as_bytes())
        .unwrap_or_else(|| panic!("{PHASE}: {path} does not encode"))
        .cap(file)
        .cap(argv_env.cap())
        .build();
    let reply = send(endpoint, &msg);
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // failed call or a refused transfer left here is freed
    // (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(file);
    argv_env.settle(reply.as_ref().map_or(0, Reply::label));
    reply.unwrap_or_else(|e| panic!("{PHASE}: CREATE_UNSEALED: ipc_call failed ({e})"))
}
