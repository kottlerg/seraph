// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/lib.rs

//! The decoders of sessiond's image inputs: the image profiles
//! ([`profile`]) and image policy ([`policy`])
//! (docs/session-supervision.md § Profiles), image grants ([`grants`])
//! (docs/application-model.md § Grants), and spaces ([`spaces`])
//! (docs/filesystem-layout.md § Owners); the rules that span the set of
//! profiles ([`set`]); and what a profile asks of a session's start, its
//! budget nodes and its leader's create ([`launch`]). Each is signed with the image
//! in the configuration role and read by sessiond through procmgr's verified
//! read; this crate decodes the body, under the parser rule
//! (docs/testing.md § Fuzzing).
//!
//! Every format is ASCII text of at most [`FILE_MAX`] bytes in the
//! `key = value` line grammar of `svc-grammar`. The vocabulary is closed:
//! an unknown key, a value its key does not take, and a key set twice each
//! refuse the whole file, with the line at fault ([`Error`]).
//! services/sessiond/docs/configuration.md
//! states each format's keys, values, defaults and refusals, and is the
//! authority for them.
//!
//! `no_std`, no allocation: every decoded value borrows the caller's text,
//! and a list is walked again from the validated text on each read. The
//! crate performs no IPC and issues no syscalls, so it stays host-testable
//! (docs/coding-standards.md § D. Testing Invariants).

#![cfg_attr(not(test), no_std)]

pub mod endpoints;
pub mod grants;
pub mod launch;
pub mod policy;
pub mod profile;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
pub mod record;
pub mod set;
pub mod spaces;
pub mod value;

/// The directory of the image profiles, under its signed index: one file
/// per profile, its name the profile's then [`PROFILE_SUFFIX`].
pub const PROFILES_DIR: &str = "/system/config/profiles";

/// The suffix of an image profile's file name, after the profile's name.
pub const PROFILE_SUFFIX: &str = ".profile";

/// Image policy's install path: one file, read alone, with no index.
pub const POLICY_PATH: &str = "/system/config/sessiond/policy.conf";

/// The install path of image policy's grants ceiling: the asks a machine
/// grant may give each identifier and entry in each scope, in the grants
/// format with `machine-grant` lines beside `grant` lines
/// (`grants::decode_ceiling`); one file, read alone, with no index. With no
/// file a machine grant gives no ask.
pub const MACHINE_GRANTS_PATH: &str = "/system/config/sessiond/machine.grants";

/// The directory of the image grants, under its signed index: one file per
/// profile, its name the profile's then [`GRANTS_SUFFIX`].
pub const GRANTS_DIR: &str = "/system/config/grants";

/// The suffix of a grants file's name, after its profile's name: of the
/// image's and of the provisioning statement's.
pub const GRANTS_SUFFIX: &str = ".grants";

/// The directory of a provisioning statement's machine grants, among its
/// members: one file per profile, its name the profile's then
/// [`GRANTS_SUFFIX`], under the statement's index.
pub const STATEMENT_GRANTS_DIR: &str = "grants";

/// The install path of the image's spaces: the spaces the image's
/// configuration defines, each granted to image profiles
/// (`spaces::decode`); one file, read alone, with no index. With no file the
/// image defines no space.
pub const SPACES_PATH: &str = "/system/config/sessiond/spaces.conf";

/// The name of a provisioning statement's spaces file, among its members, under
/// the statement's index. The configuration reader reads it whenever the index
/// names it, since the reader sees no image policy; sessiond takes its spaces
/// only when image policy's `machine-config.sections` names `spaces`.
pub const STATEMENT_SPACES_NAME: &str = "spaces.conf";

/// The longest file, in bytes: one verified read
/// (`procmgr_labels::READ_VERIFIED_MAX`), through which sessiond reads each
/// file whole.
pub const FILE_MAX: u64 = ipc::procmgr_labels::READ_VERIFIED_MAX;

/// Why a file is refused: the rule it breaks and the 1-based line at fault,
/// or 0 when the fault is the file's as a whole (its length, its name, a
/// required key it lacks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error
{
    /// The line at fault, 1-based; 0 for the whole file.
    pub line: usize,
    /// The rule the line breaks.
    pub kind: ErrorKind,
}

/// The rule a refused file breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind
{
    /// The file is longer than [`FILE_MAX`].
    TooLong,
    /// A byte is not printable ASCII, a tab, CR or LF.
    NotAscii,
    /// The line is neither blank, a comment, nor `key = value`.
    NoSeparator,
    /// The line's key is no key of the format.
    UnknownKey,
    /// The line sets a key an earlier line set.
    Repeated,
    /// The line's value is none its key takes; carries the key.
    Value(&'static str),
    /// The name a key carries after its prefix (`interface.<id>`,
    /// `rank.<profile>`) is not of the name form.
    KeyName,
    /// A list's names, or the lines of one prefix, are not strictly
    /// ascending, so a name repeats or the order is not the one form.
    Order,
    /// The profile's name, from its file name, is not of the name form.
    Name,
    /// The profile sets no `leader`.
    MissingLeader,
    /// The profile sets `owner`, which is never a profile field: an image
    /// profile's owner is derived from the profile.
    OwnerField,
    /// The profile's `requires` names the profile itself.
    SelfRequires,
    /// The profile's `clients` names the profile itself.
    SelfClients,
    /// `services_share` is not below a finite `memory_max`, so the jobs
    /// node would have no pages.
    ShareNotBelowMax,
    /// A `restart_limit` with no `restart_backoff`, or a backoff with no
    /// limit.
    RestartUnbounded,
    /// A server profile that does not start at boot: a server has no
    /// interface to open it.
    ServerNotAtBoot,
    /// A restart field on an interactive profile: sessiond restarts only a
    /// server session.
    RestartNotServer,
    /// The profile's `uses` names an endpoint of the profile itself.
    SelfUses,
    /// A `clients.<profile>` list names `<profile>` itself.
    SelfClient,
    /// `endpoints` on an interactive profile: only a server session serves
    /// declared endpoints.
    EndpointsNotServer,
    /// `endpoint_restart` on a profile that sets no `endpoints`: the shape
    /// of a restart acts on endpoints the profile serves.
    ShapeWithoutEndpoints,
    /// `clients` on a profile that sets no `endpoints`: the list admits
    /// clients to endpoints the profile serves.
    ClientsWithoutEndpoints,
    /// `endpoints` and `uses` entries together past
    /// `endpoints::LEADER_GRANTS_MAX`: a leader receives each in its granted
    /// table, which holds `process_abi::GRANTED_MAX` entries.
    LeaderGrantsPastMax,
    /// Image policy sets `machine-config.trust`, `owner-trust.trust`,
    /// `machine-config.sections` or `machine-config.profile-fields` with no
    /// `machine-config` line, which admits no statement to count or bound.
    WithoutAdmit,
    /// The line is past the most lines of its key the format takes.
    TooMany,
}

impl core::fmt::Display for Error
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        write!(f, "line {}: ", self.line)?;
        match self.kind
        {
            ErrorKind::TooLong => f.write_str("longer than one verified read"),
            ErrorKind::NotAscii => f.write_str("a byte that is not printable ASCII"),
            ErrorKind::NoSeparator => f.write_str("no '='"),
            ErrorKind::UnknownKey => f.write_str("unknown key"),
            ErrorKind::Repeated => f.write_str("a key set twice"),
            ErrorKind::Value(key) => write!(f, "a value {key} does not take"),
            ErrorKind::KeyName => f.write_str("a key's name is not of the name form"),
            ErrorKind::Order => f.write_str("names not strictly ascending"),
            ErrorKind::Name => f.write_str("the profile's name is not of the name form"),
            ErrorKind::MissingLeader => f.write_str("no leader"),
            ErrorKind::OwnerField => f.write_str("owner is never a profile field"),
            ErrorKind::SelfRequires => f.write_str("the profile requires itself"),
            ErrorKind::ShareNotBelowMax => f.write_str("services_share not below memory_max"),
            ErrorKind::RestartUnbounded =>
            {
                f.write_str("a restart limit without a backoff, or a backoff without a limit")
            }
            ErrorKind::ServerNotAtBoot => f.write_str("a server profile not started at boot"),
            ErrorKind::RestartNotServer => f.write_str("restart on an interactive profile"),
            ErrorKind::SelfClients => f.write_str("the profile admits itself as its own client"),
            ErrorKind::SelfUses => f.write_str("the profile uses its own endpoint"),
            ErrorKind::SelfClient => f.write_str("a profile admitted as its own client"),
            ErrorKind::EndpointsNotServer => f.write_str("endpoints on an interactive profile"),
            ErrorKind::ShapeWithoutEndpoints =>
            {
                f.write_str("endpoint_restart on a profile with no endpoints")
            }
            ErrorKind::ClientsWithoutEndpoints =>
            {
                f.write_str("clients on a profile with no endpoints")
            }
            ErrorKind::LeaderGrantsPastMax =>
            {
                f.write_str("endpoints and uses past the leader's granted table")
            }
            ErrorKind::WithoutAdmit =>
            {
                f.write_str("a trust count or a ceiling with no machine-config line")
            }
            ErrorKind::TooMany => f.write_str("more lines than the format takes"),
        }
    }
}

/// `bytes` as text when it is a file of the formats' alphabet: at most
/// [`FILE_MAX`] bytes, each a tab, LF, CR or printable ASCII.
///
/// # Errors
/// [`ErrorKind::TooLong`] at line 0; [`ErrorKind::NotAscii`] at the line
/// of the first byte outside the alphabet.
pub fn text(bytes: &[u8]) -> Result<&str, Error>
{
    if u64::try_from(bytes.len()).map_or(true, |len| len > FILE_MAX)
    {
        return Err(Error {
            line: 0,
            kind: ErrorKind::TooLong,
        });
    }
    let mut line = 1usize;
    for &byte in bytes
    {
        if byte == b'\n'
        {
            line = line.saturating_add(1);
        }
        else if !value::is_text_byte(byte)
        {
            return Err(Error {
                line,
                kind: ErrorKind::NotAscii,
            });
        }
    }
    core::str::from_utf8(bytes).map_err(|_| Error {
        line: 0,
        kind: ErrorKind::NotAscii,
    })
}

/// A line's refusal as an [`Error`] at that line.
fn at(line: usize) -> impl Fn(ErrorKind) -> Error + Copy
{
    move |kind| Error { line, kind }
}
