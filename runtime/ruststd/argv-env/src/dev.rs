// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/argv-env/src/dev.rs

//! The paths under `/dev` a process's runtime answers from its own tables,
//! never its namespace (runtime/ruststd/README.md § Descriptors): its stdio
//! streams at `/dev/stdin`, `/dev/stdout`, `/dev/stderr` and
//! `/dev/fd/0` to `/dev/fd/2`, and the descriptor `n` its spawner passed at
//! `/dev/fd/<n>`, the capability its named caps hold under `fd.<n>`
//! ([`DESCRIPTOR_PREFIX`]). [`dev_path`] reads a path; the std overlay opens
//! what it names.

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

/// The prefix of a descriptor's name among a process's named caps: the
/// spawner passes descriptor `n` under `fd.<n>`, `n` in decimal.
pub const DESCRIPTOR_PREFIX: &str = "fd.";

/// One of a process's stdio streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream
{
    /// Standard input, descriptor 0.
    Stdin,
    /// Standard output, descriptor 1.
    Stdout,
    /// Standard error, descriptor 2.
    Stderr,
}

/// What a path under `/dev` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevPath<'a>
{
    /// A stdio stream.
    Stream(Stream),
    /// The descriptor whose name among the named caps is
    /// [`DESCRIPTOR_PREFIX`] followed by this component of the path, as
    /// written: it is looked up by name, never read as a number.
    Descriptor(&'a str),
}

/// What `path` names under `/dev`, or `None` for a path the namespace
/// answers. The path is absolute, and its components, with empty ones and
/// `.` skipped, are `dev` then `stdin`, `stdout` or `stderr`, or `dev`,
/// `fd` and one more, which is a stream for `0`, `1` or `2` and a
/// descriptor otherwise. A component `..` makes it no such path.
#[must_use]
pub fn dev_path(path: &str) -> Option<DevPath<'_>>
{
    let rest = path.strip_prefix('/')?;
    let mut parts = rest.split('/').filter(|c| !c.is_empty() && *c != ".");
    let first = parts.next();
    let second = parts.next();
    let third = parts.next();
    if first != Some("dev") || parts.next().is_some()
    {
        return None;
    }
    match (second?, third)
    {
        ("stdin", None) | ("fd", Some("0")) => Some(DevPath::Stream(Stream::Stdin)),
        ("stdout", None) | ("fd", Some("1")) => Some(DevPath::Stream(Stream::Stdout)),
        ("stderr", None) | ("fd", Some("2")) => Some(DevPath::Stream(Stream::Stderr)),
        ("fd", Some(name)) if name != ".." => Some(DevPath::Descriptor(name)),
        _ => None,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a stdio name or a descriptor read from the namespace
    // instead of the runtime, a path outside the four forms answered by the
    // runtime, or a descriptor's component read as a number, so `/dev/fd/03`
    // opens descriptor 3.
    #[test]
    fn the_runtime_answers_the_stdio_names_and_fd_alone()
    {
        for (path, stream) in [
            ("/dev/stdin", Stream::Stdin),
            ("/dev/stdout", Stream::Stdout),
            ("/dev/stderr", Stream::Stderr),
            ("/dev/fd/0", Stream::Stdin),
            ("//dev/./fd//1", Stream::Stdout),
            ("/dev/fd/2/", Stream::Stderr),
        ]
        {
            assert_eq!(dev_path(path), Some(DevPath::Stream(stream)), "{path}");
        }
        assert_eq!(dev_path("/dev/fd/3"), Some(DevPath::Descriptor("3")));
        assert_eq!(dev_path("/dev/fd/03"), Some(DevPath::Descriptor("03")));
        for path in [
            "dev/fd/3",
            "/dev",
            "/dev/fd",
            "/dev/fd/3/x",
            "/dev/fd/..",
            "/dev/null",
            "/dev/stdin/x",
            "/files/dev/fd/3",
            "/dev/../dev/fd/3",
        ]
        {
            assert_eq!(dev_path(path), None, "{path}");
        }
    }
}
