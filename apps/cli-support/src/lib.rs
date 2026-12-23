// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/cli-support/src/lib.rs

//! What every command-line tool under `apps/` shares: its flags read
//! from the front of its arguments ([`split_flags`]), an operand resolved
//! against the working directory ([`resolve`]), its error lines
//! ([`report`], [`usage`]) and its exit status ([`EXIT_FAILURE`],
//! [`EXIT_USAGE`]).
//!
//! A tool reports a failed operand on a line of its own on stderr,
//! `<tool>: <operand>: <error>`, goes on with the operands after it, and
//! exits [`EXIT_FAILURE`] once it has run them all; a malformed command line
//! is a usage line and [`EXIT_USAGE`], before any operand runs.

use std::fmt::Display;
use std::io;

/// The exit status of a tool one of whose operands failed.
pub const EXIT_FAILURE: i32 = 1;

/// The exit status of a tool whose command line it could not read.
pub const EXIT_USAGE: i32 = 2;

/// The flags at the front of `args`, and the operands after them.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed<'a>
{
    /// Each flag given, in the order given; a flag given twice is here twice.
    pub flags: Vec<char>,
    /// The arguments after the flags.
    pub operands: &'a [String],
}

/// Split `args` into the flags at its front and the operands after them.
///
/// A flag argument is `-` followed by one or more flag letters, which may
/// cluster (`-rf`). The flags end at the first argument that is not one, at
/// `-` alone, or after `--`, which is dropped. Every letter must be in
/// `allowed`.
///
/// # Errors
///
/// The first letter not in `allowed`.
pub fn split_flags<'a>(args: &'a [String], allowed: &str) -> Result<Parsed<'a>, char>
{
    let mut flags = Vec::new();
    let mut rest = args;
    while let Some((first, tail)) = rest.split_first()
    {
        if first == "--"
        {
            rest = tail;
            break;
        }
        let Some(letters) = first.strip_prefix('-').filter(|l| !l.is_empty())
        else
        {
            break;
        };
        for letter in letters.chars()
        {
            if !allowed.contains(letter)
            {
                return Err(letter);
            }
            flags.push(letter);
        }
        rest = tail;
    }
    Ok(Parsed {
        flags,
        operands: rest,
    })
}

/// The line count of a `-n <count>` (or `-n<count>`) option at the front of
/// `args`, `default` without one, and the operands after it. A `--` after the
/// option (or in its place) ends the options and is dropped; `-` alone is an
/// operand.
///
/// # Errors
///
/// The option's value, or the missing value as an empty string, when it is
/// not a decimal count; or the first other argument starting with `-` before
/// the operands, a flag the tool does not take.
pub fn line_count(args: &[String], default: usize) -> Result<(usize, &[String]), String>
{
    let Some((first, tail)) = args.split_first()
    else
    {
        return Ok((default, args));
    };
    let (value, rest) = if first == "--" || first == "-" || !first.starts_with('-')
    {
        return Ok((default, operands(args)?));
    }
    else if first == "-n"
    {
        match tail.split_first()
        {
            Some((value, rest)) => (value.as_str(), rest),
            None => return Err(String::new()),
        }
    }
    else if let Some(value) = first.strip_prefix("-n")
    {
        (value, tail)
    }
    else
    {
        return Err(first.clone());
    };
    match value.parse::<usize>()
    {
        Ok(count) if !value.starts_with('+') => Ok((count, operands(rest)?)),
        _ => Err(value.to_owned()),
    }
}

/// The operands of `args`, which follow the options: a leading `--` dropped,
/// and any other leading argument that starts with `-` but is not `-` alone
/// refused.
fn operands(args: &[String]) -> Result<&[String], String>
{
    match args.split_first()
    {
        Some((first, rest)) if first == "--" => Ok(rest),
        Some((first, _)) if first.starts_with('-') && first != "-" => Err(first.clone()),
        _ => Ok(args),
    }
}

/// `operand` as the path a tool opens: an absolute operand with its `.` and
/// `..` collapsed, and a relative one joined to the working directory and
/// collapsed, as the shell resolves its own paths (`shell_path::resolve_path`).
/// The runtime's walk refuses `.` and `..` components, so only a resolved
/// path reaches the parent of the working directory. With no working
/// directory path to join (`std::env::current_dir` fails), a relative operand
/// is returned as it is, and opens through the working directory's capability.
///
/// # Errors
///
/// `NotFound` for an empty operand, which names no file: joined to the
/// working directory it would name that directory.
pub fn resolve(operand: &str) -> io::Result<String>
{
    let cwd = std::env::current_dir().ok();
    match absolute_in(cwd.as_ref().and_then(|c| c.to_str()), operand)
    {
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(operand.to_owned()),
        resolved => resolved,
    }
}

/// `operand` resolved as [`resolve`] does, but only to an absolute path. A
/// tool that compares two operands' paths (`cp`, `mv`) uses this, since a
/// relative path and an absolute one can name the same file.
///
/// # Errors
///
/// `NotFound` for an empty operand, and `InvalidInput` for a relative one
/// when the working directory's path is unknown.
pub fn absolute(operand: &str) -> io::Result<String>
{
    let cwd = std::env::current_dir().ok();
    absolute_in(cwd.as_ref().and_then(|c| c.to_str()), operand)
}

/// [`absolute`] against the working directory path `cwd`, `None` when it
/// is unknown.
///
/// # Errors
///
/// Those of [`absolute`].
pub fn absolute_in(cwd: Option<&str>, operand: &str) -> io::Result<String>
{
    if operand.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "an empty path names no file",
        ));
    }
    if operand.starts_with('/')
    {
        return Ok(shell_path::resolve_path("/", operand));
    }
    cwd.filter(|c| c.starts_with('/'))
        .map(|c| shell_path::resolve_path(c, operand))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "relative, and the working directory's path is unknown",
            )
        })
}

/// Write `<tool>: <subject>: <error>` on stderr.
pub fn report(tool: &str, subject: &str, error: &dyn Display)
{
    eprintln!("{tool}: {subject}: {error}");
}

/// Write `<tool>: usage: <tool> <synopsis>` on stderr and exit
/// [`EXIT_USAGE`].
pub fn usage(tool: &str, synopsis: &str) -> !
{
    eprintln!("{tool}: usage: {tool} {synopsis}");
    std::process::exit(EXIT_USAGE);
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn args(list: &[&str]) -> Vec<String>
    {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    // Defect guarded: a flag reader that stops at a cluster's first letter,
    // takes an operand after the flags for a flag, or keeps `--`.
    #[test]
    fn flags_end_at_the_first_operand_and_clusters_split()
    {
        let a = args(&["-rf", "-v", "dir", "-x"]);
        let parsed = split_flags(&a, "rfv").unwrap();
        assert_eq!(parsed.flags, vec!['r', 'f', 'v']);
        assert_eq!(parsed.operands, &a[2..]);

        let b = args(&["-r", "--", "-f"]);
        let parsed = split_flags(&b, "rf").unwrap();
        assert_eq!(parsed.flags, vec!['r']);
        assert_eq!(parsed.operands, &b[2..]);
    }

    // Defect guarded: `-` alone, the conventional name of standard input,
    // read as an empty flag cluster and dropped.
    #[test]
    fn a_lone_dash_is_an_operand()
    {
        let a = args(&["-", "x"]);
        let parsed = split_flags(&a, "r").unwrap();
        assert_eq!(parsed.flags, Vec::<char>::new());
        assert_eq!(parsed.operands, &a[..]);
    }

    // Defect guarded: an unknown flag accepted and ignored, so a command
    // runs with a meaning its caller did not ask for.
    #[test]
    fn a_letter_outside_the_allowed_set_is_refused()
    {
        assert_eq!(split_flags(&args(&["-rq", "x"]), "r"), Err('q'));
    }

    // Defect guarded: a count option read in only one of its two spellings,
    // or the operand after it taken as its value.
    #[test]
    fn a_line_count_takes_either_spelling_and_defaults_without_one()
    {
        let a = args(&["-n", "3", "f"]);
        assert_eq!(line_count(&a, 10), Ok((3, &a[2..])));
        let b = args(&["-n7", "f"]);
        assert_eq!(line_count(&b, 10), Ok((7, &b[1..])));
        let c = args(&["f"]);
        assert_eq!(line_count(&c, 10), Ok((10, &c[..])));
        assert_eq!(line_count(&[], 10), Ok((10, &[][..])));
    }

    // Defect guarded: a malformed count read as zero or as the default, so
    // the tool prints a slice its caller did not ask for.
    #[test]
    fn a_line_count_that_is_no_count_is_refused()
    {
        assert_eq!(line_count(&args(&["-n"]), 10), Err(String::new()));
        assert_eq!(
            line_count(&args(&["-n", "x", "f"]), 10),
            Err("x".to_owned())
        );
        assert_eq!(line_count(&args(&["-n+3", "f"]), 10), Err("+3".to_owned()));
        assert_eq!(line_count(&args(&["-n-1", "f"]), 10), Err("-1".to_owned()));
    }

    // Defect guarded: an unknown flag, a bare-number count or `--` before the
    // operands opened as a file name, which exits 1 where the command line is
    // a usage error.
    #[test]
    fn a_flag_other_than_the_count_is_refused_and_dashdash_ends_the_options()
    {
        assert_eq!(line_count(&args(&["-x", "f"]), 10), Err("-x".to_owned()));
        assert_eq!(line_count(&args(&["-5", "f"]), 10), Err("-5".to_owned()));
        assert_eq!(
            line_count(&args(&["-n", "2", "-x", "f"]), 10),
            Err("-x".to_owned())
        );
        let a = args(&["--", "-x"]);
        assert_eq!(line_count(&a, 10), Ok((10, &a[1..])));
        let b = args(&["-n", "2", "--", "-x"]);
        assert_eq!(line_count(&b, 10), Ok((2, &b[3..])));
        let c = args(&["-", "f"]);
        assert_eq!(line_count(&c, 10), Ok((10, &c[..])));
    }

    // Defect guarded: a relative operand compared with an absolute one while
    // the working directory's path is unknown, so `cp f /d/f` run in `/d`
    // truncates the file it reads.
    #[test]
    fn an_operand_is_absolute_only_against_a_known_working_directory()
    {
        let refused = |cwd| absolute_in(cwd, "f.txt").unwrap_err().kind();
        assert_eq!(refused(None), io::ErrorKind::InvalidInput);
        assert_eq!(refused(Some("rel")), io::ErrorKind::InvalidInput);
        assert_eq!(absolute_in(None, "/d/./f.txt").unwrap(), "/d/f.txt");
        assert_eq!(absolute_in(Some("/d/x"), "../f.txt").unwrap(), "/d/f.txt");
    }

    // Defect guarded: an empty operand joined to the working directory, so
    // `rm -r ""` removes it.
    #[test]
    fn an_empty_operand_names_no_file()
    {
        assert_eq!(
            absolute_in(Some("/d"), "").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            absolute_in(None, "").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(resolve("").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(absolute("").unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    // Defect guarded: an absolute operand passed on with a `..` the
    // runtime's walk refuses.
    #[test]
    fn an_absolute_operand_is_collapsed()
    {
        assert_eq!(resolve("/data/../programs/./ls").unwrap(), "/programs/ls");
    }
}
