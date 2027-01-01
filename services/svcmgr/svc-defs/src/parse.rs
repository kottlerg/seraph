// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/parse.rs

//! Bespoke `key = value` parser for `.svc` service-definition files.
//!
//! The grammar is deliberately small: line-oriented, `#` introduces a
//! comment, whitespace around `=` is tolerated, and unknown keys are
//! a hard error so a typo can never silently degrade a service.
//!
//! See [`super`] for the [`Definition`] consumers and
//! `services/svcmgr/docs/service-definitions.md` for the authoritative
//! spec.

use namespace_protocol::rights as ns_rights;

use super::provides;
use super::stop::{StopClass, StopFacts, StopRefusal, core_role, stop_refusal};
use super::{Definition, NamespaceShape, ProvidedName, RestartPolicy, blob_len};

/// Reasons a `.svc` file is rejected. Stringified into the boot log so
/// an operator can find the bad line at a glance.
#[derive(Debug)]
pub enum ParseError
{
    /// A non-comment, non-blank line had no `=` separator.
    MissingEquals(usize),
    /// A recognised key appeared more than once in the same file.
    DuplicateKey(usize, &'static str),
    /// The key text did not match any known key.
    UnknownKey(usize, String),
    /// A mandatory key was missing.
    MissingKey(&'static str),
    /// The value parsed but failed a semantic check (range,
    /// combination with another field, …).
    InvalidValue(usize, &'static str),
    /// `restart` was not one of `never | on_failure | always`.
    BadRestart(usize, String),
    /// `critical` was not one of `yes | no`.
    BadCriticality(usize, String),
    /// `namespace` form was unrecognised. Expected `none`,
    /// `universal`, or `subtree:<path>:<rights>`.
    BadNamespace(usize, String),
    /// A right name in `subtree:…:<rights>` was not one of the
    /// known tokens.
    BadRights(usize, String),
    /// `argv` / `env` would not fit the child's argv/env region: both
    /// NUL-packed blobs together over `process_abi::ARGV_ENV_MAX_BYTES`
    /// (line `0`).
    TooLarge(usize, &'static str),
    /// The heap could not hold a copy of a recipe field (or of the text an
    /// error reports); the scan drops the recipe.
    OutOfMemory,
}

/// Reserve room for `additional` more bytes in `s`, or
/// [`ParseError::OutOfMemory`] when the heap cannot provide it.
fn reserve_str(s: &mut String, additional: usize) -> Result<(), ParseError>
{
    s.try_reserve_exact(additional)
        .map_err(|_| ParseError::OutOfMemory)
}

/// Copy `s` into a new `String`, or [`ParseError::OutOfMemory`].
pub(crate) fn owned(s: &str) -> Result<String, ParseError>
{
    let mut out = String::new();
    reserve_str(&mut out, s.len())?;
    out.push_str(s);
    Ok(out)
}

/// Append `item` to `v`, or [`ParseError::OutOfMemory`] when `v` cannot grow.
fn push<T>(v: &mut Vec<T>, item: T) -> Result<(), ParseError>
{
    v.try_reserve(1).map_err(|_| ParseError::OutOfMemory)?;
    v.push(item);
    Ok(())
}

/// Copy every whitespace-separated token of `value`, or
/// [`ParseError::OutOfMemory`].
fn owned_tokens(value: &str) -> Result<Vec<String>, ParseError>
{
    let mut out = Vec::new();
    for tok in value.split_whitespace()
    {
        push(&mut out, owned(tok)?)?;
    }
    Ok(out)
}

/// Bound a recipe's `argv` and `env` against the child's argv/env region:
/// the two NUL-packed blobs together must fit `max_bytes`
/// (`process_abi::ARGV_ENV_MAX_BYTES`, the bound `std::process::Command`
/// applies to its own spawns and procmgr to every create), else
/// [`ParseError::TooLarge`] on line `0`. No token count or per-blob bound
/// applies below it.
fn check_startup_blobs(argv: &[String], env: &[String], max_bytes: u64) -> Result<(), ParseError>
{
    let total = blob_len(argv).saturating_add(blob_len(env));
    if u64::try_from(total).map_or(true, |t| t > max_bytes)
    {
        return Err(ParseError::TooLarge(
            0,
            "argv and env together exceed the process ABI's argv/env region",
        ));
    }
    Ok(())
}

/// Bound a `subtree:<path>` value against `ipc::MAX_PATH_LEN`
/// (`services/svcmgr/docs/service-definitions.md` § Keys).
fn check_path_len(lineno: usize, path: &str, too_long: &'static str) -> Result<(), ParseError>
{
    if path.len() > ipc::MAX_PATH_LEN
    {
        return Err(ParseError::InvalidValue(lineno, too_long));
    }
    Ok(())
}

/// Whether `cwd` names `subtree` itself or a directory below it, compared
/// component-wise so `/data2` does not pass for `/data`. svcmgr walks `cwd`
/// from its universal root, so this check is what keeps a subtree-confined
/// child's working-directory cap at a directory inside its namespace;
/// [`crate::cwd_rights`] bounds that cap's rights. Namespace servers
/// reject `.` and `..` components (docs/namespace-model.md), so a path that
/// passes cannot walk back out.
fn cwd_within_subtree(cwd: &str, subtree: &str) -> bool
{
    let root = subtree.trim_end_matches('/');
    cwd == root
        || cwd
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Parse a `priority = ` / `sched_max = ` value: a decimal priority level
/// within the kernel's assignable userspace range
/// `[PRIORITY_MIN, PRIORITY_MAX]`.
fn parse_priority_value(lineno: usize, value: &str, key: &'static str) -> Result<u8, ParseError>
{
    let level: u8 = value
        .parse()
        .map_err(|_| ParseError::InvalidValue(lineno, key))?;
    if !(syscall_abi::PRIORITY_MIN..=syscall_abi::PRIORITY_MAX).contains(&level)
    {
        return Err(ParseError::InvalidValue(lineno, key));
    }
    Ok(level)
}

/// Parse the contents of a single `.svc` file. `name` is the filename
/// without the `.svc` suffix; it becomes the `Definition::name` value
/// and the key under which the service registers with svcmgr.
///
/// # Errors
///
/// Returns a [`ParseError`] naming the offending line when the contents violate
/// the grammar or a semantic rule: a service `name` that is empty or over
/// `ipc::svcmgr_labels::NAME_MAX` bytes ([`ParseError::InvalidValue`] on line
/// 0), a missing `=`, an unknown or duplicated key, a missing mandatory key, a
/// malformed value, an inconsistent combination (`cwd` with `namespace = none`,
/// a `cwd` of the root under `namespace = universal`, a `cwd` outside a
/// `namespace = subtree:` path or under one whose rights lack `LOOKUP`,
/// `log_sink` with `seed`/`provides`, `debug_authority`, `stop_authority`,
/// `entropy_authority`, `pmu_authority` or `session_creator`, a
/// `shutdown_actuator` that names no `provides` entry of the recipe of the
/// client kind carrying the right that admits the shutdown request without
/// `:grant` (`provides::actuates`) or sits on a `restart = never` service or
/// on one without `reserve = yes`,
/// `oom_stop = yes` on a recipe the stop rule refuses
/// (`super::stop::stop_refusal`), `stop_source` on a recipe without
/// `provides`, with an unbadged `provides` entry, or with `restart = never`,
/// `stop_endpoint = yes` without `stop_source`, `state = yes` under a namespace
/// that does not reach the state directory, `sched_max` below `priority`), a
/// `seed` name over `ipc::svcmgr_labels::NAME_MAX` bytes, a `binary` that is
/// not a canonical install path of at most `procmgr_labels::CREATE_NAME_MAX`
/// bytes, a subtree path over `ipc::MAX_PATH_LEN` or with no path components
/// ([`ParseError::InvalidValue`]), or `argv` and `env` that together would not
/// fit the child's argv/env region ([`ParseError::TooLarge`]). Every copy it
/// makes is fallible: a heap that cannot hold one returns
/// [`ParseError::OutOfMemory`].
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the `key = value` grammar whose per-key `match` is a flat table of \
              short arms sharing the duplicate-key and mandatory-key bookkeeping locals; moving \
              arms into helpers would thread those locals through every helper without buying \
              structural clarity"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "no single large local: the estimate sums the dozens of `String`, `Vec` and `Option` \
              accumulators (about 24 B each) and the temporaries of its entry loop, and the \
              compiled frame is under 2 KiB; on its caller's stack, 32 KiB at the smallest \
              (svcmgr's main thread)"
)]
pub fn parse(name: &str, contents: &str) -> Result<Definition, ParseError>
{
    if name.is_empty() || name.len() > ipc::svcmgr_labels::NAME_MAX
    {
        return Err(ParseError::InvalidValue(
            0,
            "service name exceeds NAME_MAX bytes",
        ));
    }
    let mut binary: Option<String> = None;
    let mut argv: Vec<String> = Vec::new();
    let mut env: Vec<String> = Vec::new();
    let mut restart: Option<RestartPolicy> = None;
    let mut system_critical: Option<bool> = None;
    let mut namespace: Option<NamespaceShape> = None;
    let mut cwd: Option<String> = None;
    let mut seed: Vec<String> = Vec::new();
    let mut provides: Vec<ProvidedName> = Vec::new();
    let mut log_sink: Option<bool> = None;
    let mut debug_authority: Option<bool> = None;
    let mut oom_stop: Option<bool> = None;
    let mut stop_authority: Option<bool> = None;
    let mut entropy_authority: Option<bool> = None;
    let mut pmu_authority: Option<bool> = None;
    let mut session_creator: Option<bool> = None;
    let mut reserve: Option<bool> = None;
    let mut private_image: Option<bool> = None;
    let mut state: Option<bool> = None;
    let mut stop_source: Option<StopClass> = None;
    let mut stop_endpoint: Option<bool> = None;
    let mut shutdown_name: Option<String> = None;
    let mut priority: Option<u8> = None;
    let mut sched_max: Option<u8> = None;

    let mut seen_argv = false;
    let mut seen_env = false;
    let mut seen_cwd = false;
    let mut seen_seed = false;
    let mut seen_provides = false;

    for entry in svc_grammar::entries(contents)
    {
        let svc_grammar::Entry {
            line: lineno,
            key,
            value,
        } = entry.map_err(|svc_grammar::MissingEquals(l)| ParseError::MissingEquals(l))?;

        match key
        {
            "binary" =>
            {
                if binary.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "binary"));
                }
                if value.is_empty() || !value.starts_with('/')
                {
                    return Err(ParseError::InvalidValue(lineno, "binary must be absolute"));
                }
                // svcmgr names the binary to procmgr by this path, which
                // procmgr verifies the image was signed under: a path
                // procmgr would refuse is refused here, at parse.
                if value.len() > ipc::procmgr_labels::CREATE_NAME_MAX
                    || !objsig::name_is_canonical(value.as_bytes())
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "binary path is not a canonical install path of at most CREATE_NAME_MAX \
                         bytes",
                    ));
                }
                binary = Some(owned(value)?);
            }
            "argv" =>
            {
                if seen_argv
                {
                    return Err(ParseError::DuplicateKey(lineno, "argv"));
                }
                seen_argv = true;
                argv = owned_tokens(value)?;
                // The blob is NUL-delimited, so an embedded NUL would split
                // one token into two on the child's side while the label
                // still carries the parser's count.
                if argv.iter().any(|tok| tok.contains('\0'))
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "argv tokens must not contain NUL",
                    ));
                }
            }
            "env" =>
            {
                if seen_env
                {
                    return Err(ParseError::DuplicateKey(lineno, "env"));
                }
                seen_env = true;
                for tok in value.split_whitespace()
                {
                    if !tok.contains('=')
                    {
                        return Err(ParseError::InvalidValue(
                            lineno,
                            "env tokens must be KEY=VAL",
                        ));
                    }
                    if tok.contains('\0')
                    {
                        return Err(ParseError::InvalidValue(
                            lineno,
                            "env tokens must not contain NUL",
                        ));
                    }
                    push(&mut env, owned(tok)?)?;
                }
            }
            "restart" =>
            {
                if restart.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "restart"));
                }
                restart = Some(match value
                {
                    "never" => RestartPolicy::Never,
                    "on_failure" => RestartPolicy::OnFailure,
                    "always" => RestartPolicy::Always,
                    other => return Err(ParseError::BadRestart(lineno, owned(other)?)),
                });
            }
            "critical" =>
            {
                if system_critical.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "critical"));
                }
                system_critical = Some(match value
                {
                    "yes" => true,
                    "no" => false,
                    other => return Err(ParseError::BadCriticality(lineno, owned(other)?)),
                });
            }
            "namespace" =>
            {
                if namespace.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "namespace"));
                }
                namespace = Some(parse_namespace(lineno, value)?);
            }
            "cwd" =>
            {
                if seen_cwd
                {
                    return Err(ParseError::DuplicateKey(lineno, "cwd"));
                }
                seen_cwd = true;
                if value.is_empty()
                {
                    return Err(ParseError::InvalidValue(lineno, "cwd must be non-empty"));
                }
                cwd = Some(owned(value)?);
            }
            "seed" =>
            {
                if seen_seed
                {
                    return Err(ParseError::DuplicateKey(lineno, "seed"));
                }
                seen_seed = true;
                seed = owned_tokens(value)?;
                if seed
                    .iter()
                    .any(|name| name.len() > ipc::svcmgr_labels::NAME_MAX)
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "seed name exceeds NAME_MAX",
                    ));
                }
            }
            "provides" =>
            {
                if seen_provides
                {
                    return Err(ParseError::DuplicateKey(lineno, "provides"));
                }
                seen_provides = true;
                for tok in value.split_whitespace()
                {
                    let read = provides::entry(name, tok.as_bytes())
                        .map_err(|refusal| ParseError::InvalidValue(lineno, refusal.message()))?;
                    // The name ends at the entry's first `:`, an ASCII byte,
                    // so the slice ends on a character boundary.
                    let entry_name = tok.get(..read.name_len).unwrap_or(tok);
                    push(
                        &mut provides,
                        ProvidedName {
                            name: owned(entry_name)?,
                            badge: read.badge,
                            grant: read.grant,
                            endpoint: read.endpoint,
                        },
                    )?;
                }
                if provides.is_empty()
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "provides must list at least one name",
                    ));
                }
            }
            "log_sink" =>
            {
                if log_sink.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "log_sink"));
                }
                log_sink = Some(match value
                {
                    "yes" => true,
                    "no" => false,
                    _ =>
                    {
                        return Err(ParseError::InvalidValue(
                            lineno,
                            "log_sink must be yes or no",
                        ));
                    }
                });
            }
            "debug_authority" =>
            {
                if debug_authority.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "debug_authority"));
                }
                debug_authority = Some(match value
                {
                    "yes" => true,
                    "no" => false,
                    _ =>
                    {
                        return Err(ParseError::InvalidValue(
                            lineno,
                            "debug_authority must be yes or no",
                        ));
                    }
                });
            }
            "oom_stop" =>
            {
                set_yes_no(
                    &mut oom_stop,
                    lineno,
                    value,
                    "oom_stop",
                    "oom_stop must be yes or no",
                )?;
            }
            "stop_authority" =>
            {
                set_yes_no(
                    &mut stop_authority,
                    lineno,
                    value,
                    "stop_authority",
                    "stop_authority must be yes or no",
                )?;
            }
            "entropy_authority" =>
            {
                set_yes_no(
                    &mut entropy_authority,
                    lineno,
                    value,
                    "entropy_authority",
                    "entropy_authority must be yes or no",
                )?;
            }
            "pmu_authority" =>
            {
                set_yes_no(
                    &mut pmu_authority,
                    lineno,
                    value,
                    "pmu_authority",
                    "pmu_authority must be yes or no",
                )?;
            }
            "session_creator" =>
            {
                set_yes_no(
                    &mut session_creator,
                    lineno,
                    value,
                    "session_creator",
                    "session_creator must be yes or no",
                )?;
            }
            "stop_source" =>
            {
                if stop_source.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "stop_source"));
                }
                stop_source = Some(StopClass::parse(value).ok_or(ParseError::InvalidValue(
                    lineno,
                    "stop_source must be program",
                ))?);
            }
            "stop_endpoint" =>
            {
                set_yes_no(
                    &mut stop_endpoint,
                    lineno,
                    value,
                    "stop_endpoint",
                    "stop_endpoint must be yes or no",
                )?;
            }
            "reserve" =>
            {
                set_yes_no(
                    &mut reserve,
                    lineno,
                    value,
                    "reserve",
                    "reserve must be yes or no",
                )?;
            }
            "private_image" =>
            {
                set_yes_no(
                    &mut private_image,
                    lineno,
                    value,
                    "private_image",
                    "private_image must be yes or no",
                )?;
            }
            "state" =>
            {
                set_yes_no(
                    &mut state,
                    lineno,
                    value,
                    "state",
                    "state must be yes or no",
                )?;
            }
            "shutdown_actuator" =>
            {
                if shutdown_name.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "shutdown_actuator"));
                }
                if value.is_empty() || value.contains(char::is_whitespace)
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "shutdown_actuator must be one provided name",
                    ));
                }
                shutdown_name = Some(owned(value)?);
            }
            "priority" =>
            {
                if priority.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "priority"));
                }
                priority = Some(parse_priority_value(
                    lineno,
                    value,
                    "priority must be a level in [1, 30]",
                )?);
            }
            "sched_max" =>
            {
                if sched_max.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "sched_max"));
                }
                sched_max = Some(parse_priority_value(
                    lineno,
                    value,
                    "sched_max must be a level in [1, 30]",
                )?);
            }
            other => return Err(ParseError::UnknownKey(lineno, owned(other)?)),
        }
    }

    let binary = binary.ok_or(ParseError::MissingKey("binary"))?;
    let restart = restart.ok_or(ParseError::MissingKey("restart"))?;
    let system_critical = system_critical.ok_or(ParseError::MissingKey("critical"))?;
    let namespace = namespace.ok_or(ParseError::MissingKey("namespace"))?;

    match (&namespace, &cwd)
    {
        (NamespaceShape::None, Some(_)) =>
        {
            return Err(ParseError::InvalidValue(
                0,
                "cwd is forbidden when namespace = none",
            ));
        }
        (NamespaceShape::Universal, Some(dir)) if names_root(dir) =>
        {
            return Err(ParseError::InvalidValue(
                0,
                "cwd must not be the root: the cwd walk cannot narrow it",
            ));
        }
        (NamespaceShape::Subtree { path, rights }, Some(dir)) =>
        {
            if !cwd_within_subtree(dir, path)
            {
                return Err(ParseError::InvalidValue(
                    0,
                    "cwd must be the namespace subtree path or a path below it",
                ));
            }
            // The cwd cap takes only the subtree's rights (`cwd_rights`);
            // without LOOKUP it could not resolve a relative path.
            if rights & ns_rights::LOOKUP == 0
            {
                return Err(ParseError::InvalidValue(
                    0,
                    "cwd under a subtree namespace needs LOOKUP in the subtree rights",
                ));
            }
        }
        _ =>
        {}
    }

    let state = state.unwrap_or(false);
    if state
    {
        check_state(name, &namespace)?;
    }

    let log_sink = log_sink.unwrap_or(false);
    if log_sink && (!seed.is_empty() || !provides.is_empty())
    {
        // A log-sink service's bootstrap caps are minted by svcmgr from the
        // reserved log-sink sources, so registry-resolved seeds / provided
        // endpoints have no slot in its round.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of seed and provides",
        ));
    }
    let debug_authority = debug_authority.unwrap_or(false);
    if log_sink && debug_authority
    {
        // The log sink's round is minted from the log-sink sources and has
        // no slot for the authority cap.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of debug_authority",
        ));
    }

    let stop_authority = stop_authority.unwrap_or(false);
    if log_sink && stop_authority
    {
        // As for debug_authority: the log sink's round has no slot for it.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of stop_authority",
        ));
    }

    let entropy_authority = entropy_authority.unwrap_or(false);
    if log_sink && entropy_authority
    {
        // As for debug_authority: the log sink's round has no slot for it.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of entropy_authority",
        ));
    }

    let pmu_authority = pmu_authority.unwrap_or(false);
    if log_sink && pmu_authority
    {
        // As for debug_authority: the log sink's round has no slot for it.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of pmu_authority",
        ));
    }

    let session_creator = session_creator.unwrap_or(false);
    if log_sink && session_creator
    {
        // As for debug_authority: the log sink's round has no slot for it.
        return Err(ParseError::InvalidValue(
            0,
            "log_sink is exclusive of session_creator",
        ));
    }

    let shutdown_actuator = match &shutdown_name
    {
        Some(entry) => Some(check_shutdown_actuator(name, entry, restart, &provides)?),
        None => None,
    };

    if stop_source.is_some()
    {
        check_stop_source(restart, &provides)?;
    }
    let stop_endpoint = stop_endpoint.unwrap_or(false);
    if stop_endpoint && stop_source.is_none()
    {
        // The endpoint serves the stop protocol and nothing else: a service
        // that is no stop source has no use for it, and svcmgr hands no SEND
        // on it to anyone.
        return Err(ParseError::InvalidValue(
            0,
            "stop_endpoint needs stop_source",
        ));
    }

    let reserve = reserve.unwrap_or(false);
    let private_image = private_image.unwrap_or(false);
    let oom_stop = oom_stop.unwrap_or(false);
    if oom_stop
    {
        // The rule svcmgr applies to each stop request, on what the recipe
        // alone shows: a recipe it would always refuse is a contradiction.
        let facts = StopFacts {
            launched: true,
            restart_never: matches!(restart, RestartPolicy::Never),
            critical: system_critical,
            core_role: core_role(
                log_sink,
                debug_authority,
                stop_authority,
                entropy_authority,
                pmu_authority,
                reserve,
                shutdown_actuator.is_some(),
                stop_source.is_some(),
            ),
            oom_stop,
        };
        if let Some(refusal) = stop_refusal(&facts)
        {
            return Err(ParseError::InvalidValue(0, oom_stop_refusal(refusal)));
        }
    }
    if shutdown_actuator.is_some() && !reserve
    {
        // The actuator drives a system sleep and is the last resort of a wake
        // that fails: outside the reserve, memory at the growth floor ends it
        // and refuses its restart.
        return Err(ParseError::InvalidValue(
            0,
            "shutdown_actuator needs reserve = yes",
        ));
    }

    // The service's own band must cover its starting level, so it can
    // always restore its initial priority. procmgr enforces the same
    // invariant on the wire; rejecting here surfaces the recipe error at
    // parse time instead of as a spawn failure.
    if let (Some(p), Some(m)) = (priority, sched_max)
        && m < p
    {
        return Err(ParseError::InvalidValue(0, "sched_max must be >= priority"));
    }

    check_startup_blobs(&argv, &env, process_abi::ARGV_ENV_MAX_BYTES)?;

    Ok(Definition {
        name: owned(name)?,
        binary,
        argv,
        env,
        restart,
        system_critical,
        namespace,
        cwd,
        seed,
        provides,
        log_sink,
        debug_authority,
        shutdown_actuator,
        oom_stop,
        stop_authority,
        entropy_authority,
        pmu_authority,
        session_creator,
        reserve,
        private_image,
        stop_source,
        stop_endpoint,
        state,
        priority,
        sched_max,
    })
}

/// Check a `state = yes` recipe of the service `name`: its namespace reaches
/// its state directory (`super::state_dir`), so the service can reach what
/// svcmgr creates for it: `universal`, or a subtree that is the directory or
/// a directory above it, compared by whole components
/// ([`cwd_within_subtree`]).
fn check_state(name: &str, namespace: &NamespaceShape) -> Result<(), ParseError>
{
    match namespace
    {
        NamespaceShape::None => Err(ParseError::InvalidValue(
            0,
            "state needs a namespace that reaches its directory",
        )),
        NamespaceShape::Universal => Ok(()),
        NamespaceShape::Subtree { path, .. } =>
        {
            let dir = super::state_dir(name).ok_or(ParseError::OutOfMemory)?;
            if cwd_within_subtree(&dir, path)
            {
                Ok(())
            }
            else
            {
                Err(ParseError::InvalidValue(
                    0,
                    "state needs the namespace subtree to be its directory or above it",
                ))
            }
        }
    }
}

/// Check a `stop_source` recipe: a source is reached on its service endpoint,
/// so it provides a name; every name it provides is badged (names a kind),
/// since a holder of an unbadged SEND could badge it with the stop kind (`ipc::stop_labels::STOP_BADGE`) and stop the source's candidates; and
/// it is restarted (`restart` other than `never`), since a source that ends
/// is otherwise gone for the rest of the boot.
fn check_stop_source(restart: RestartPolicy, provides: &[ProvidedName]) -> Result<(), ParseError>
{
    if provides.is_empty()
    {
        return Err(ParseError::InvalidValue(0, "stop_source needs provides"));
    }
    if provides.iter().any(|p| p.badge == 0)
    {
        return Err(ParseError::InvalidValue(
            0,
            "stop_source needs every provides entry to name a kind",
        ));
    }
    if matches!(restart, RestartPolicy::Never)
    {
        return Err(ParseError::InvalidValue(
            0,
            "stop_source needs a restartable service (restart other than never)",
        ));
    }
    Ok(())
}

/// Set a `yes | no` key's value `slot` from `value` on line `lineno`, or
/// the [`ParseError`] for a repeat of `key`, or for a value other than `yes`
/// or `no`, which reports `invalid`.
fn set_yes_no(
    slot: &mut Option<bool>,
    lineno: usize,
    value: &str,
    key: &'static str,
    invalid: &'static str,
) -> Result<(), ParseError>
{
    if slot.is_some()
    {
        return Err(ParseError::DuplicateKey(lineno, key));
    }
    *slot = Some(match value
    {
        "yes" => true,
        "no" => false,
        _ => return Err(ParseError::InvalidValue(lineno, invalid)),
    });
    Ok(())
}

/// The parse error for an `oom_stop = yes` recipe the eligibility rule
/// refuses for `refusal`. A recipe is launched by svcmgr when it is read, so
/// [`StopRefusal::NotLaunched`] and [`StopRefusal::NotOptedIn`] cannot
/// arise; they map to the general message.
const fn oom_stop_refusal(refusal: StopRefusal) -> &'static str
{
    match refusal
    {
        StopRefusal::RestartNever =>
        {
            "oom_stop needs a restartable service (restart other than never)"
        }
        StopRefusal::Critical => "oom_stop needs critical = no",
        StopRefusal::CoreRole =>
        {
            "oom_stop is exclusive of log_sink, debug_authority, stop_authority, \
             entropy_authority, pmu_authority, reserve, shutdown_actuator and stop_source"
        }
        StopRefusal::NotLaunched | StopRefusal::NotOptedIn => "oom_stop refused by the stop rule",
    }
}

/// Check a `shutdown_actuator = <name>` declaration against the rest of its
/// recipe and return a copy of the `provides` entry it names: `name` is one
/// of the recipe's own `provides` entries, of the client kind carrying the
/// right that admits the shutdown request on `service`'s endpoint and without
/// `:grant` (`provides::actuates`), since svcmgr stamps that entry's badge on
/// the SEND it calls the shutdown request through and the actuator's gate tests
/// the right (a `:grant` entry is refused: the shutdown request moves no cap, so
/// the actuator's name gives its seeders no `GRANT`); and the service is
/// restarted (`restart` other than `never`), since the shutdown request needs a
/// running actuator, whose liveness svcmgr reads from its entry, and derives the
/// SEND from the endpoint that entry holds, before it calls.
fn check_shutdown_actuator(
    service: &str,
    name: &str,
    restart: RestartPolicy,
    provides: &[ProvidedName],
) -> Result<ProvidedName, ParseError>
{
    let Some(entry) = provides.iter().find(|p| {
        p.name == name
            && !p.grant
            && p.endpoint == provides::Endpoint::Service
            && provides::actuates(service, p.badge)
    })
    else
    {
        return Err(ParseError::InvalidValue(
            0,
            "shutdown_actuator must name one of the recipe's provides entries granting the \
             shutdown right",
        ));
    };
    if matches!(restart, RestartPolicy::Never)
    {
        return Err(ParseError::InvalidValue(
            0,
            "shutdown_actuator needs a restartable service (restart other than never)",
        ));
    }
    Ok(ProvidedName {
        name: owned(&entry.name)?,
        badge: entry.badge,
        grant: entry.grant,
        endpoint: entry.endpoint,
    })
}

/// Parse the `namespace = …` value. Accepts the three documented
/// forms; everything else is [`ParseError::BadNamespace`].
fn parse_namespace(lineno: usize, value: &str) -> Result<NamespaceShape, ParseError>
{
    if value == "none"
    {
        return Ok(NamespaceShape::None);
    }
    if value == "universal"
    {
        return Ok(NamespaceShape::Universal);
    }
    if let Some(rest) = value.strip_prefix("subtree:")
    {
        let Some((path, rights_str)) = rest.rsplit_once(':')
        else
        {
            return Err(ParseError::BadNamespace(lineno, owned(value)?));
        };
        if path.is_empty() || !path.starts_with('/')
        {
            return Err(ParseError::BadNamespace(lineno, owned(value)?));
        }
        // A path with no components walks no NS_LOOKUP hop, so no namespace
        // server attenuates the cap to `<rights>` (see `names_root`): the
        // walk would fail for narrower rights or hand over the full root,
        // which `universal` already names.
        if names_root(path)
        {
            return Err(ParseError::InvalidValue(
                lineno,
                "namespace subtree path must name a directory below the root (use universal)",
            ));
        }
        check_path_len(
            lineno,
            path,
            "namespace subtree path exceeds MAX_PATH_LEN bytes",
        )?;
        let rights = parse_rights(lineno, rights_str)?;
        return Ok(NamespaceShape::Subtree {
            path: owned(path)?,
            rights,
        });
    }
    Err(ParseError::BadNamespace(lineno, owned(value)?))
}

/// A path with no components names the walk's anchor, the root, which
/// `std::os::seraph::namespace_lookup_dir` returns only for a request of
/// every right: no hop narrows it.
fn names_root(path: &str) -> bool
{
    path.split('/').all(str::is_empty)
}

/// Parse a `+`-joined list of named rights tokens (LOOKUP, STAT, …)
/// into a `namespace-protocol` rights mask. Unknown tokens fail loud.
fn parse_rights(lineno: usize, value: &str) -> Result<u32, ParseError>
{
    if value.is_empty()
    {
        return Err(ParseError::BadRights(lineno, owned(value)?));
    }
    let mut mask: u32 = 0;
    for tok in value.split('+')
    {
        let tok = tok.trim();
        let bit = match tok
        {
            "LOOKUP" => ns_rights::LOOKUP,
            "READDIR" => ns_rights::READDIR,
            "STAT" => ns_rights::STAT,
            "READ" => ns_rights::READ,
            "WRITE" => ns_rights::WRITE,
            "EXEC" => ns_rights::EXEC,
            "MUTATE_DIR" => ns_rights::MUTATE_DIR,
            "ADMIN" => ns_rights::ADMIN,
            other => return Err(ParseError::BadRights(lineno, owned(other)?)),
        };
        mask |= bit;
    }
    Ok(mask)
}

impl core::fmt::Display for ParseError
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::MissingEquals(l) => write!(f, "line {l}: missing `=` separator"),
            Self::DuplicateKey(l, k) => write!(f, "line {l}: duplicate key `{k}`"),
            Self::UnknownKey(l, k) => write!(f, "line {l}: unknown key `{k}`"),
            Self::MissingKey(k) => write!(f, "missing required key `{k}`"),
            Self::InvalidValue(l, why) => write!(f, "line {l}: {why}"),
            Self::BadRestart(l, v) =>
            {
                write!(
                    f,
                    "line {l}: bad restart value `{v}` (want never|on_failure|always)"
                )
            }
            Self::BadCriticality(l, v) =>
            {
                write!(f, "line {l}: bad critical value `{v}` (want yes|no)")
            }
            Self::BadNamespace(l, v) =>
            {
                write!(
                    f,
                    "line {l}: bad namespace `{v}` (want none|universal|subtree:<path>:<rights>)"
                )
            }
            Self::BadRights(l, v) => write!(f, "line {l}: bad rights `{v}`"),
            Self::TooLarge(l, why) => write!(f, "line {l}: {why} (argv/env region limit)"),
            Self::OutOfMemory => write!(f, "no memory to copy the recipe"),
        }
    }
}

#[cfg(test)]
mod tests
{
    use ipc::badge::{Badge, Kind, Rights};

    use super::*;
    use crate::build_blob;

    #[test]
    fn a_reservation_the_heap_cannot_meet_is_out_of_memory()
    {
        // The one way a host test can make a reservation fail: a request no
        // allocator can meet. The parser's string copies reserve through here.
        let mut s = String::new();
        assert!(matches!(
            reserve_str(&mut s, usize::MAX),
            Err(ParseError::OutOfMemory)
        ));
    }

    /// Minimal valid recipe body; tests append the lines under test.
    const BASE: &str =
        "binary = /system/services/x\nrestart = never\ncritical = no\nnamespace = none\n";

    fn parse_with(extra: &str) -> Result<Definition, ParseError>
    {
        let mut contents = String::from(BASE);
        contents.push_str(extra);
        parse("x", &contents)
    }

    #[test]
    fn full_recipe_parses_every_surface()
    {
        let contents = "\
# comment\n\
binary    = /system/services/timed\n\
argv      = timed /system/config/timed.conf\n\
env       = KEY=VAL\n\
restart   = on_failure\n\
critical  = yes\n\
namespace = subtree:/system/tests:LOOKUP+READ\n\
cwd       = /system/tests\n\
seed      = devmgr.registry\n\
priority  = 10\n\
sched_max = 12\n";
        let def = parse("timed", contents).expect("valid recipe");
        assert_eq!(def.binary, "/system/services/timed");
        assert_eq!(def.argv, ["timed", "/system/config/timed.conf"]);
        assert_eq!(def.restart, RestartPolicy::OnFailure);
        assert!(def.system_critical);
        assert!(matches!(def.namespace, NamespaceShape::Subtree { .. }));
        assert_eq!(def.cwd.as_deref(), Some("/system/tests"));
        assert_eq!(def.seed, ["devmgr.registry"]);
        assert_eq!(def.priority, Some(10));
        assert_eq!(def.sched_max, Some(12));
    }

    #[test]
    fn scheduling_keys_default_to_unspecified()
    {
        let def = parse_with("").expect("valid recipe");
        assert_eq!(def.priority, None);
        assert_eq!(def.sched_max, None);
    }

    #[test]
    fn priority_accepts_the_kernel_range_bounds()
    {
        assert_eq!(
            parse_with("priority = 1\n").expect("floor").priority,
            Some(1)
        );
        assert_eq!(
            parse_with("priority = 30\nsched_max = 30\n")
                .expect("ceiling")
                .priority,
            Some(30)
        );
    }

    #[test]
    fn priority_rejects_out_of_range_and_non_numeric_values()
    {
        assert!(matches!(
            parse_with("priority = 0\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("priority = 31\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("priority = high\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("sched_max = 256\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
    }

    #[test]
    fn sched_max_below_priority_is_rejected()
    {
        assert!(matches!(
            parse_with("priority = 10\nsched_max = 5\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        // Equal is the boundary case and must pass.
        let def = parse_with("priority = 5\nsched_max = 5\n").expect("equal band");
        assert_eq!((def.priority, def.sched_max), (Some(5), Some(5)));
    }

    #[test]
    fn sched_max_alone_is_accepted()
    {
        // Band without a starting level: procmgr clamps its default into
        // the band, so the combination is meaningful and must parse.
        let def = parse_with("sched_max = 5\n").expect("band only");
        assert_eq!((def.priority, def.sched_max), (None, Some(5)));
    }

    #[test]
    fn duplicate_scheduling_keys_are_rejected()
    {
        assert!(matches!(
            parse_with("priority = 5\npriority = 6\n"),
            Err(ParseError::DuplicateKey(_, "priority"))
        ));
        assert!(matches!(
            parse_with("sched_max = 5\nsched_max = 6\n"),
            Err(ParseError::DuplicateKey(_, "sched_max"))
        ));
    }

    /// A supervised (`restart = on_failure`), non-critical recipe with
    /// `extra` appended: the shape `oom_stop = yes` needs.
    fn supervised_with(extra: &str) -> Result<Definition, ParseError>
    {
        let contents = format!(
            "binary = /system/services/x\nrestart = on_failure\ncritical = no\nnamespace = none\n{extra}"
        );
        parse("stopsrc", &contents)
    }

    #[test]
    fn the_stop_and_reserve_keys_are_off_unless_the_recipe_sets_them()
    {
        let def = parse_with("").expect("default");
        assert!(!def.oom_stop && !def.stop_authority && !def.reserve);
        for key in ["oom_stop", "stop_authority", "reserve"]
        {
            let set = supervised_with(&format!("{key} = yes\n")).expect("set");
            assert_eq!(
                (set.oom_stop, set.stop_authority, set.reserve),
                (key == "oom_stop", key == "stop_authority", key == "reserve"),
                "{key}"
            );
            let cleared = supervised_with(&format!("{key} = no\n")).expect("cleared");
            assert!(!cleared.oom_stop && !cleared.stop_authority && !cleared.reserve);
            assert!(
                matches!(
                    supervised_with(&format!("{key} = maybe\n")),
                    Err(ParseError::InvalidValue(_, _))
                ),
                "{key}"
            );
            assert!(
                matches!(
                    supervised_with(&format!("{key} = no\n{key} = no\n")),
                    Err(ParseError::DuplicateKey(_, k)) if k == key
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn the_private_image_key_is_off_unless_the_recipe_sets_it()
    {
        assert!(!parse_with("").expect("default").private_image);
        assert!(
            supervised_with("private_image = yes\n")
                .expect("yes")
                .private_image
        );
        assert!(
            !supervised_with("private_image = no\n")
                .expect("no")
                .private_image
        );
        assert!(matches!(
            supervised_with("private_image = maybe\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
    }

    #[test]
    fn oom_stop_is_refused_on_a_recipe_the_stop_rule_refuses()
    {
        // Each line, with oom_stop = yes on a supervised, non-critical,
        // core-role-free recipe, makes a recipe the rule always refuses.
        for extra in [
            "critical = yes\n",
            "log_sink = yes\n",
            "debug_authority = yes\n",
            "stop_authority = yes\n",
            "entropy_authority = yes\n",
            "pmu_authority = yes\n",
            "reserve = yes\n",
            "provides = p:client+shutdown\nshutdown_actuator = p\n",
        ]
        {
            let contents = format!(
                "binary = /system/services/x\nrestart = on_failure\nnamespace = none\noom_stop = yes\n{}{extra}",
                if extra.starts_with("critical")
                {
                    ""
                }
                else
                {
                    "critical = no\n"
                }
            );
            assert!(
                matches!(
                    parse("pwrmgr", &contents),
                    Err(ParseError::InvalidValue(0, _))
                ),
                "{extra:?}"
            );
        }
        // restart = never: BASE is never restarted.
        assert!(matches!(
            parse_with("oom_stop = yes\n"),
            Err(ParseError::InvalidValue(0, _))
        ));
        // The eligible shape parses, with restart = always as well.
        assert!(
            supervised_with("oom_stop = yes\n")
                .expect("eligible")
                .oom_stop
        );
        let always = "binary = /system/services/x\nrestart = always\ncritical = no\nnamespace = none\n\
                      oom_stop = yes\n";
        assert!(parse("x", always).expect("eligible, always").oom_stop);
    }

    #[test]
    fn a_stop_source_names_the_program_class_once()
    {
        let def = supervised_with("provides = s.ctl:client\nstop_source = program\n")
            .expect("a program source");
        assert_eq!(def.stop_source, Some(StopClass::Program));
        assert_eq!(parse_with("").expect("default").stop_source, None);
        for bad in ["service", "yes", ""]
        {
            assert!(
                matches!(
                    supervised_with(&format!("provides = s.ctl:client\nstop_source = {bad}\n")),
                    Err(ParseError::InvalidValue(_, _))
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            supervised_with(
                "provides = s.ctl:client\nstop_source = program\nstop_source = program\n"
            ),
            Err(ParseError::DuplicateKey(_, "stop_source"))
        ));
    }

    // Defect guarded: a `:grant` entry published without its right
    // (reachable through QUERY_ENDPOINT with GRANT), or GRANT leaking onto
    // the entries beside it.
    #[test]
    fn a_grant_entry_carries_its_rights_and_alone_takes_grant()
    {
        let mut contents = String::from(BASE);
        contents.push_str(
            "provides = s.op:client+operator:grant s.ctl:client+operator s.pub:client s.raw\n",
        );
        let def = parse("sessiond", &contents).expect("every form");
        let got: Vec<(&str, u64, bool)> = def
            .provides
            .iter()
            .map(|p| (p.name.as_str(), p.badge, p.grant))
            .collect();
        let operator = Badge::new(
            Kind::CLIENT,
            ipc::sessiond_labels::OPERATOR_AUTHORITY,
            provides::PROVIDED_IDENTITY,
        )
        .unwrap()
        .raw();
        let client = Badge::new(Kind::CLIENT, Rights::NONE, provides::PROVIDED_IDENTITY)
            .unwrap()
            .raw();
        assert_eq!(
            got,
            [
                ("s.op", operator, true),
                ("s.ctl", operator, false),
                ("s.pub", client, false),
                ("s.raw", 0, false),
            ]
        );
        assert!(matches!(
            parse_with("provides = s.op:auth:grant\n"),
            Err(ParseError::InvalidValue(_, why)) if why.starts_with("provides")
        ));
    }

    // Defect caught: a recipe that names a kind its provider does not define,
    // or a raw bit position, seeding a badge its provider never meant to
    // hand out.
    #[test]
    fn a_kind_the_provider_does_not_define_is_refused()
    {
        let recipe = |provides: &str| {
            format!(
                "binary = /system/services/x\nrestart = on_failure\ncritical = no\n\
                 namespace = none\nprovides = {provides}\nstop_source = program\n"
            )
        };
        let def = parse("stopsrc", &recipe("stopsrc.ctl:client")).expect("stopsrc's client kind");
        assert_eq!(
            def.provides[0].badge,
            Badge::new(Kind::CLIENT, Rights::NONE, provides::PROVIDED_IDENTITY)
                .unwrap()
                .raw()
        );
        for (provides, why) in [
            ("stopsrc.ctl:handle", provides::Refusal::UnknownKind),
            (
                "stopsrc.ctl:client+publish",
                provides::Refusal::UnknownRight,
            ),
            ("stopsrc.ctl:63", provides::Refusal::RawBit),
            ("stopsrc.ctl:stop", provides::Refusal::StopKind),
        ]
        {
            assert!(
                matches!(
                    parse("stopsrc", &recipe(provides)),
                    Err(ParseError::InvalidValue(5, got)) if got == why.message()
                ),
                "{provides}"
            );
        }
        // A provider with no row names no kind at all.
        assert!(matches!(
            parse("x", &recipe("x.ctl:client")),
            Err(ParseError::InvalidValue(5, got)) if got == provides::Refusal::NoKinds.message()
        ));
    }

    // Defect caught: a stop endpoint on a service that is no stop source,
    // which svcmgr would create and hand no one, or a key read under another
    // spelling of yes.
    #[test]
    fn a_stop_endpoint_needs_a_stop_source()
    {
        let def = supervised_with(
            "provides = s.ctl:client\nstop_source = program\nstop_endpoint = yes\n",
        )
        .expect("a stop source with its own stop endpoint");
        assert!(def.stop_endpoint);
        assert!(
            !supervised_with("provides = s.ctl:client\nstop_source = program\n")
                .expect("a stop source served on its service endpoint")
                .stop_endpoint
        );
        assert!(matches!(
            supervised_with("provides = s.ctl:client\nstop_endpoint = yes\n"),
            Err(ParseError::InvalidValue(
                0,
                "stop_endpoint needs stop_source"
            ))
        ));
        assert!(supervised_with("stop_endpoint = no\n").is_ok_and(|d| !d.stop_endpoint));
        assert!(matches!(
            supervised_with("provides = s.ctl:client\nstop_source = program\nstop_endpoint = on\n"),
            Err(ParseError::InvalidValue(
                _,
                "stop_endpoint must be yes or no"
            ))
        ));
        assert!(matches!(
            supervised_with(
                "provides = s.ctl:client\nstop_source = program\nstop_endpoint = yes\n\
                 stop_endpoint = yes\n"
            ),
            Err(ParseError::DuplicateKey(_, "stop_endpoint"))
        ));
    }

    #[test]
    fn a_stop_source_needs_badged_provides_and_supervision()
    {
        // No provides: nothing to reach the source on.
        assert!(matches!(
            supervised_with("stop_source = program\n"),
            Err(ParseError::InvalidValue(0, _))
        ));
        // An unbadged entry, alone or beside badged ones: its holders could
        // badge it with the stop kind. A public twin of a badged name is a
        // `:client` entry, which is badged.
        for provides in ["s.ctl", "s.ctl:client s.raw", "s.raw s.ctl:client"]
        {
            assert!(
                matches!(
                    supervised_with(&format!("provides = {provides}\nstop_source = program\n")),
                    Err(ParseError::InvalidValue(0, _))
                ),
                "{provides:?}"
            );
        }
        assert_eq!(
            supervised_with("provides = s.ctl:client s.pub:client\nstop_source = program\n")
                .expect("every entry badged")
                .stop_source,
            Some(StopClass::Program)
        );
        assert_eq!(
            supervised_with("provides = s.op:client:grant\nstop_source = program\n")
                .expect("a :grant entry is badged")
                .stop_source,
            Some(StopClass::Program)
        );
        // restart = never: BASE is never restarted.
        let mut never = String::from(BASE);
        never.push_str("provides = s.ctl:client\nstop_source = program\n");
        assert!(matches!(
            parse("stopsrc", &never),
            Err(ParseError::InvalidValue(0, _))
        ));
    }

    #[test]
    fn a_stop_source_holds_a_core_role_so_oom_stop_is_refused()
    {
        assert!(matches!(
            supervised_with("provides = s.ctl:client\nstop_source = program\noom_stop = yes\n"),
            Err(ParseError::InvalidValue(0, _))
        ));
    }

    #[test]
    fn the_log_sink_cannot_hold_the_stop_authority()
    {
        assert!(matches!(
            parse_with("log_sink = yes\nstop_authority = yes\n"),
            Err(ParseError::InvalidValue(0, _))
        ));
        // A never-restarted recipe may hold it.
        assert!(
            parse_with("stop_authority = yes\n")
                .expect("never-restarted holder")
                .stop_authority
        );
    }

    #[test]
    fn entropy_authority_is_off_unless_the_recipe_sets_it()
    {
        assert!(!parse_with("").expect("default").entropy_authority);
        assert!(
            parse_with("entropy_authority = yes\n")
                .expect("set")
                .entropy_authority
        );
        assert!(
            !parse_with("entropy_authority = no\n")
                .expect("cleared")
                .entropy_authority
        );
        assert!(matches!(
            parse_with("entropy_authority = maybe\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("entropy_authority = yes\nentropy_authority = yes\n"),
            Err(ParseError::DuplicateKey(_, "entropy_authority"))
        ));
    }

    #[test]
    fn the_log_sink_cannot_hold_the_entropy_authority()
    {
        assert!(matches!(
            parse_with("log_sink = yes\nentropy_authority = yes\n"),
            Err(ParseError::InvalidValue(0, _))
        ));
    }

    #[test]
    fn pmu_authority_is_off_unless_the_recipe_sets_it()
    {
        assert!(!parse_with("").expect("default").pmu_authority);
        assert!(
            parse_with("pmu_authority = yes\n")
                .expect("set")
                .pmu_authority
        );
        assert!(
            !parse_with("pmu_authority = no\n")
                .expect("cleared")
                .pmu_authority
        );
        assert!(matches!(
            parse_with("pmu_authority = maybe\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("pmu_authority = yes\npmu_authority = yes\n"),
            Err(ParseError::DuplicateKey(_, "pmu_authority"))
        ));
    }

    #[test]
    fn the_log_sink_cannot_hold_the_pmu_authority()
    {
        assert!(matches!(
            parse_with("log_sink = yes\npmu_authority = yes\n"),
            Err(ParseError::InvalidValue(
                0,
                "log_sink is exclusive of pmu_authority"
            ))
        ));
    }

    #[test]
    fn session_creator_is_off_unless_the_recipe_sets_it()
    {
        assert!(!parse_with("").expect("default").session_creator);
        assert!(
            parse_with("session_creator = yes\n")
                .expect("set")
                .session_creator
        );
        assert!(
            !parse_with("session_creator = no\n")
                .expect("cleared")
                .session_creator
        );
        assert!(matches!(
            parse_with("session_creator = maybe\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("session_creator = yes\nsession_creator = yes\n"),
            Err(ParseError::DuplicateKey(_, "session_creator"))
        ));
    }

    // Defect caught: a log sink created with a session creator its
    // svcmgr-minted round has no slot for, the cap left undelivered.
    #[test]
    fn the_log_sink_cannot_hold_a_session_creator()
    {
        assert!(matches!(
            parse_with("log_sink = yes\nsession_creator = yes\n"),
            Err(ParseError::InvalidValue(
                0,
                "log_sink is exclusive of session_creator"
            ))
        ));
    }

    #[test]
    fn debug_authority_is_off_unless_the_recipe_sets_it()
    {
        assert!(!parse_with("").expect("default").debug_authority);
        assert!(
            parse_with("debug_authority = yes\n")
                .expect("set")
                .debug_authority
        );
        assert!(
            !parse_with("debug_authority = no\n")
                .expect("cleared")
                .debug_authority
        );
        assert!(matches!(
            parse_with("debug_authority = maybe\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
        assert!(matches!(
            parse_with("debug_authority = yes\ndebug_authority = yes\n"),
            Err(ParseError::DuplicateKey(_, "debug_authority"))
        ));
    }

    #[test]
    fn the_log_sink_cannot_hold_the_debug_authority()
    {
        assert!(matches!(
            parse_with("log_sink = yes\ndebug_authority = yes\n"),
            Err(ParseError::InvalidValue(_, _))
        ));
    }

    /// A supervised provider recipe declaring `shutdown_actuator = <name>`.
    fn actuator_recipe(provides: &str, name: &str) -> String
    {
        format!(
            "binary = /system/services/x\nrestart = on_failure\ncritical = no\nnamespace = none\n\
             provides = {provides}\nreserve = yes\nshutdown_actuator = {name}\n"
        )
    }

    /// The badge of a pwrmgr entry `<name>:client+shutdown`.
    fn shutdown_badge() -> u64
    {
        Badge::new(
            Kind::CLIENT,
            ipc::pwrmgr_labels::SHUTDOWN_AUTHORITY,
            provides::PROVIDED_IDENTITY,
        )
        .unwrap()
        .raw()
    }

    // Defect guarded: an actuator carrying the badge of a right-less entry
    // that shares its name, which svcmgr would stamp on the SEND it calls
    // through.
    #[test]
    fn a_shutdown_actuator_takes_the_right_of_a_name_also_denied()
    {
        let def = parse(
            "pwrmgr",
            &actuator_recipe("x.off:client x.off:client+shutdown", "x.off"),
        )
        .expect("actuator recipe");
        assert_eq!(
            def.shutdown_actuator.expect("declared actuator").badge,
            shutdown_badge()
        );
    }

    #[test]
    fn a_shutdown_actuator_names_its_own_provided_name_granting_the_right()
    {
        let def = parse(
            "pwrmgr",
            &actuator_recipe("x.off:client+shutdown x.deny:client", "x.off"),
        )
        .expect("actuator recipe");
        let actuator = def.shutdown_actuator.expect("declared actuator");
        assert_eq!(
            (actuator.name.as_str(), actuator.badge),
            ("x.off", shutdown_badge())
        );
        assert!(parse_with("").expect("no key").shutdown_actuator.is_none());
    }

    // Defect guarded: an actuator name svcmgr cannot call with authority
    // (another service's name, a provided name without a right, or one whose
    // right admits another request), which would surface only when a critical service dies.
    #[test]
    fn a_shutdown_actuator_name_without_authority_from_the_recipe_is_rejected()
    {
        for (provides, name) in [
            ("x.off:client+shutdown", "y.off"),
            ("x.off:client x.on:client+shutdown", "x.off"),
            ("x.off", "x.off"),
            ("x.off:client+shutdown:grant", "x.off"),
            ("x.off:client+suspend", "x.off"),
            ("x.off:client+shutdown x.nap:client+suspend", "x.nap"),
        ]
        {
            assert!(matches!(
                parse("pwrmgr", &actuator_recipe(provides, name)),
                Err(ParseError::InvalidValue(0, why)) if why.starts_with("shutdown_actuator must name")
            ));
        }
    }

    // Defect guarded: a right of the shutdown right's position that admits
    // another request on another provider's endpoint taken for it.
    #[test]
    fn a_provider_that_serves_no_shutdown_request_has_no_actuator()
    {
        for (service, entry) in [
            ("acpid", "x.off:client+power"),
            ("crashd", "x.off:client+live-core"),
            ("sessiond", "x.off:client+operator"),
        ]
        {
            assert!(matches!(
                parse(service, &actuator_recipe(entry, "x.off")),
                Err(ParseError::InvalidValue(0, why)) if why.starts_with("shutdown_actuator must name")
            ));
        }
    }

    // Defect guarded: an unsupervised actuator, whose liveness svcmgr has no
    // entry to read before it calls.
    #[test]
    fn a_shutdown_actuator_must_be_supervised()
    {
        let recipe =
            actuator_recipe("x.off:client+shutdown", "x.off").replace("on_failure", "never");
        assert!(matches!(
            parse("pwrmgr", &recipe),
            Err(ParseError::InvalidValue(0, why)) if why.starts_with("shutdown_actuator needs")
        ));
    }

    // Defect guarded: an actuator outside the system reserve, which memory at
    // the growth floor ends, and whose restart it refuses, while a wake waits
    // on it.
    #[test]
    fn a_shutdown_actuator_must_be_in_the_reserve()
    {
        let recipe = actuator_recipe("x.off:client+shutdown", "x.off");
        assert!(parse("pwrmgr", &recipe).expect("actuator recipe").reserve);
        for without in [
            recipe.replace("reserve = yes\n", ""),
            recipe.replace("reserve = yes", "reserve = no"),
        ]
        {
            assert!(matches!(
                parse("pwrmgr", &without),
                Err(ParseError::InvalidValue(
                    0,
                    "shutdown_actuator needs reserve = yes"
                ))
            ));
        }
    }

    #[test]
    fn a_shutdown_actuator_value_is_one_name_given_once()
    {
        let twice = format!(
            "{}shutdown_actuator = x.off\n",
            actuator_recipe("x.off:client+shutdown", "x.off")
        );
        assert!(matches!(
            parse("pwrmgr", &twice),
            Err(ParseError::DuplicateKey(_, "shutdown_actuator"))
        ));
        assert!(matches!(
            parse(
                "pwrmgr",
                &actuator_recipe("x.off:client+shutdown x.on:client+shutdown", "x.off x.on")
            ),
            Err(ParseError::InvalidValue(7, _))
        ));
    }

    #[test]
    fn unknown_key_remains_a_hard_error()
    {
        assert!(matches!(
            parse_with("priorty = 5\n"),
            Err(ParseError::UnknownKey(_, _))
        ));
    }

    #[test]
    fn startup_tokens_containing_nul_are_rejected()
    {
        // A NUL inside a token would add a string boundary to the packed
        // blob without adding to the label's count; both keys refuse it.
        assert!(matches!(
            parse_with("argv = a\0b\n"),
            Err(ParseError::InvalidValue(5, why)) if why.starts_with("argv tokens")
        ));
        assert!(matches!(
            parse_with("env = K=v\0w\n"),
            Err(ParseError::InvalidValue(5, why)) if why.starts_with("env tokens must not")
        ));
    }

    /// An `argv` line with one token whose NUL-packed blob is `bytes` long.
    fn argv_line(bytes: usize) -> String
    {
        format!("argv = {}\n", "a".repeat(bytes - 1))
    }

    /// An `env` line with one `K=...` token whose NUL-packed blob is `bytes`
    /// long.
    fn env_line(bytes: usize) -> String
    {
        format!("env = K={}\n", "v".repeat(bytes - 3))
    }

    // Defect guarded: a parser that still refuses a recipe at the former
    // inline wire limits (255 tokens, 256 B per blob, 64 words together),
    // which the argv/env region no longer has.
    #[test]
    fn startup_blobs_past_the_former_inline_limits_are_accepted()
    {
        let tokens = format!("argv = {}\n", vec!["t"; 300].join(" "));
        let many = parse_with(&tokens).expect("300 argv tokens");
        assert_eq!(build_blob(&many.argv), (b"t\0".repeat(300), 300));
        let both = format!("{}{}", argv_line(9000), env_line(5000));
        let big = parse_with(&both).expect("argv and env past 256 B each");
        assert_eq!(
            build_blob(&big.argv).0.len() + build_blob(&big.env).0.len(),
            14_000
        );
    }

    // Defect guarded: a bound that counts one blob alone, or excludes the
    // NULs, so a recipe procmgr would refuse reaches svcmgr's launch path.
    #[test]
    fn startup_blobs_are_bounded_together_by_the_region()
    {
        let argv = vec![String::from("abc")];
        let env = vec![String::from("K=v")];
        check_startup_blobs(&argv, &env, 8).unwrap();
        assert!(matches!(
            check_startup_blobs(&argv, &env, 7),
            Err(ParseError::TooLarge(0, why)) if why.starts_with("argv and env together")
        ));
        check_startup_blobs(&[], &[], 0).unwrap();
    }

    /// Recipe whose `binary` is an absolute path of exactly `len` bytes.
    fn recipe_with_binary_len(len: usize) -> String
    {
        format!(
            "binary = /{}\nrestart = never\ncritical = no\nnamespace = none\n",
            "b".repeat(len - 1)
        )
    }

    /// Recipe whose `namespace` is a subtree of an absolute path of exactly
    /// `len` bytes.
    fn recipe_with_subtree_len(len: usize) -> String
    {
        format!(
            "binary = /system/services/x\nrestart = never\ncritical = no\n\
             namespace = subtree:/{}:LOOKUP\n",
            "s".repeat(len - 1)
        )
    }

    #[test]
    fn binary_path_is_bounded_by_create_name_max()
    {
        let max = ipc::procmgr_labels::CREATE_NAME_MAX;
        let at = parse("x", &recipe_with_binary_len(max)).expect("at CREATE_NAME_MAX");
        assert_eq!(at.binary.len(), max);
        assert!(matches!(
            parse("x", &recipe_with_binary_len(max + 1)),
            Err(ParseError::InvalidValue(1, why)) if why.starts_with("binary path")
        ));
    }

    #[test]
    fn binary_path_must_be_canonical()
    {
        for path in [
            "/system/services//timed",
            "/system/services/timed/",
            "/system/services/./timed",
            "/system/services/../services/timed",
        ]
        {
            let recipe =
                format!("binary = {path}\nrestart = never\ncritical = no\nnamespace = none\n");
            assert!(
                matches!(
                    parse("x", &recipe),
                    Err(ParseError::InvalidValue(1, why)) if why.starts_with("binary path")
                ),
                "{path}"
            );
        }
        let ok =
            "binary = /system/services/timed\nrestart = never\ncritical = no\nnamespace = none\n";
        parse("x", ok).expect("a canonical binary path parses");
    }

    #[test]
    fn namespace_subtree_path_is_bounded_by_max_path_len()
    {
        let at = parse("x", &recipe_with_subtree_len(ipc::MAX_PATH_LEN)).expect("at MAX_PATH_LEN");
        assert!(matches!(
            at.namespace,
            NamespaceShape::Subtree { ref path, .. } if path.len() == ipc::MAX_PATH_LEN
        ));
        assert!(matches!(
            parse("x", &recipe_with_subtree_len(ipc::MAX_PATH_LEN + 1)),
            Err(ParseError::InvalidValue(4, why)) if why.starts_with("namespace subtree path")
        ));
    }

    /// Recipe confined to `subtree:/data` with the given `cwd`.
    fn subtree_recipe_with_cwd(cwd: &str) -> String
    {
        format!(
            "binary = /system/services/x\nrestart = never\ncritical = no\n\
             namespace = subtree:/data:LOOKUP\ncwd = {cwd}\n"
        )
    }

    #[test]
    fn subtree_cwd_at_or_below_the_subtree_is_accepted()
    {
        for cwd in ["/data", "/data/", "/data/logs"]
        {
            let def = parse("x", &subtree_recipe_with_cwd(cwd)).expect("cwd inside subtree");
            assert_eq!(def.cwd.as_deref(), Some(cwd));
        }
    }

    #[test]
    fn subtree_path_trailing_slash_is_normalised_for_the_cwd_check()
    {
        let recipe = |subtree: &str, cwd: &str| {
            format!(
                "binary = /system/services/x\nrestart = never\ncritical = no\n\
                 namespace = subtree:{subtree}:LOOKUP\ncwd = {cwd}\n"
            )
        };
        for (subtree, cwd) in [("/data/", "/data"), ("/data/", "/data/logs")]
        {
            parse("x", &recipe(subtree, cwd)).expect("cwd inside subtree");
        }
        assert!(matches!(
            parse("x", &recipe("/data/", "/data2")),
            Err(ParseError::InvalidValue(0, why)) if why.starts_with("cwd must be")
        ));
    }

    #[test]
    fn subtree_path_with_no_components_is_rejected()
    {
        for path in ["/", "//"]
        {
            let recipe = format!(
                "binary = /system/services/x\nrestart = never\ncritical = no\n\
                 namespace = subtree:{path}:LOOKUP\n"
            );
            assert!(matches!(
                parse("x", &recipe),
                Err(ParseError::InvalidValue(4, why)) if why.starts_with("namespace subtree path must")
            ));
        }
    }

    #[test]
    fn subtree_cwd_needs_lookup_in_the_subtree_rights()
    {
        let recipe = "binary = /system/services/x\nrestart = never\ncritical = no\n\
                      namespace = subtree:/data:READ+STAT\ncwd = /data\n";
        assert!(matches!(
            parse("x", recipe),
            Err(ParseError::InvalidValue(0, why)) if why.starts_with("cwd under a subtree")
        ));
    }

    #[test]
    fn subtree_cwd_outside_the_subtree_is_rejected()
    {
        // `/` would hand the child a cap on svcmgr's universal root;
        // `/data2` shares the subtree's byte prefix but not its directory.
        for cwd in ["/", "/etc", "/data2", "data"]
        {
            assert!(matches!(
                parse("x", &subtree_recipe_with_cwd(cwd)),
                Err(ParseError::InvalidValue(0, why)) if why.starts_with("cwd must be")
            ));
        }
    }

    // svcmgr serves seeds over as many bootstrap rounds as they need, so a
    // seed list longer than one round's cap slots is a valid recipe.
    #[test]
    fn seeds_past_one_bootstrap_round_parse_in_order()
    {
        let provider = parse_with("provides = p\nseed = a b c d e f\n")
            .expect("RECV + 6 seeds span two rounds");
        assert_eq!(provider.seed, ["a", "b", "c", "d", "e", "f"]);
    }

    // Defect caught: a seed name past the registry's bound taken, so the
    // service launches with an empty slot for a name no registry can hold.
    #[test]
    fn a_seed_name_is_bounded_by_the_one_name_limit()
    {
        let at = "a".repeat(ipc::svcmgr_labels::NAME_MAX);
        let taken = parse_with(&format!("seed = b {at}\n")).expect("a seed at NAME_MAX");
        assert_eq!(taken.seed, ["b", at.as_str()]);
        assert!(matches!(
            parse_with(&format!("seed = b {at}a\n")),
            Err(ParseError::InvalidValue(5, "seed name exceeds NAME_MAX"))
        ));
    }

    #[test]
    fn cwd_of_the_root_under_universal_is_rejected()
    {
        for cwd in ["/", "//"]
        {
            let recipe = format!(
                "binary = /system/services/x\nrestart = never\ncritical = no\n\
                 namespace = universal\ncwd = {cwd}\n"
            );
            assert!(matches!(
                parse("x", &recipe),
                Err(ParseError::InvalidValue(0, why)) if why.starts_with("cwd must not be the root")
            ));
        }
    }

    #[test]
    fn service_name_is_bounded_by_the_one_name_limit()
    {
        let recipe = "binary = /x\nrestart = never\ncritical = no\nnamespace = none\n";
        let at = "a".repeat(ipc::svcmgr_labels::NAME_MAX);
        assert_eq!(parse(&at, recipe).expect("name at NAME_MAX").name, at);
        let over = "a".repeat(ipc::svcmgr_labels::NAME_MAX + 1);
        assert!(matches!(
            parse(&over, recipe),
            Err(ParseError::InvalidValue(0, _))
        ));
        assert!(matches!(
            parse("", recipe),
            Err(ParseError::InvalidValue(0, _))
        ));
    }

    /// Recipe of service `x` with the namespace `namespace` and `state = {state}`.
    fn state_recipe(namespace: &str, state: &str) -> String
    {
        format!(
            "binary = /system/services/x\nrestart = never\ncritical = no\n\
             namespace = {namespace}\nstate = {state}\n"
        )
    }

    // Defect caught: a `state = yes` recipe refused under a namespace that
    // reaches its directory, or `state` not read.
    #[test]
    fn state_is_taken_under_a_namespace_reaching_its_directory()
    {
        for namespace in [
            "universal",
            "subtree:/data/machine/state/x:LOOKUP+WRITE+MUTATE_DIR",
            "subtree:/data/machine/state/x/:LOOKUP",
            "subtree:/data/machine/state:LOOKUP",
            "subtree:/data:LOOKUP",
        ]
        {
            let def = parse("x", &state_recipe(namespace, "yes")).expect(namespace);
            assert!(def.state, "{namespace}");
        }
        let def = parse("x", &state_recipe("none", "no")).expect("state = no");
        assert!(!def.state);
        let def = parse("x", &subtree_recipe_with_cwd("/data")).expect("no state key");
        assert!(!def.state);
    }

    // Defect caught: a `state = yes` recipe taken when its namespace cannot
    // reach the directory svcmgr makes for it (none, another service's, a
    // name sharing a prefix), or a bad or repeated `state` value.
    #[test]
    fn state_is_refused_under_a_namespace_not_reaching_its_directory()
    {
        for namespace in [
            "none",
            "subtree:/data/machine/state/y:LOOKUP",
            "subtree:/data/machine/state/xx:LOOKUP",
            "subtree:/data/machine/statex:LOOKUP",
            "subtree:/data/machine/state/x/sub:LOOKUP",
        ]
        {
            assert!(
                matches!(
                    parse("x", &state_recipe(namespace, "yes")),
                    Err(ParseError::InvalidValue(0, why)) if why.starts_with("state needs")
                ),
                "{namespace}"
            );
        }
        assert!(matches!(
            parse("x", &state_recipe("universal", "maybe")),
            Err(ParseError::InvalidValue(5, "state must be yes or no"))
        ));
        let twice = format!("{}state = yes\n", state_recipe("universal", "yes"));
        assert!(matches!(
            parse("x", &twice),
            Err(ParseError::DuplicateKey(6, "state"))
        ));
    }

    #[test]
    fn the_state_directory_is_under_the_state_root()
    {
        assert_eq!(
            crate::state_dir("crasher-boot").as_deref(),
            Some("/data/machine/state/crasher-boot")
        );
    }
}
