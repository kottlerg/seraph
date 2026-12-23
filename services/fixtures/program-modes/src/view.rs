// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/view.rs

//! The `view` mode: the program of the programs set's launch apps
//! (`test.seraph.asks.*`), which usertest launches through the view service's
//! `LAUNCH_VIEW` (services/viewd/docs/ipc-interface.md § `LAUNCH_VIEW`). Each
//! argument after the mode is one check of the view this process runs with:
//!
//! - `lists:<dir>:<n1>,<n2>,...`: `<dir>` lists exactly the names given, in
//!   any order; an empty list is an empty directory.
//! - `absent:<path>`: `<path>` is not found.
//! - `notfound:<path>`: a lookup of `<path>` answers not found, not a
//!   refusal or another error.
//! - `unreadable:<file>`: reading `<file>` whole fails, at its open or at a
//!   read: the view service answers `IO_ERROR` to the open of a file whose
//!   store copy is not as long as its seal's line, and to the read of a block
//!   whose hash is not its line's (services/viewd/docs/apps.md § Block checks).
//! - `writable:<dir>`: a file made in `<dir>` takes 16 bytes, reads them back
//!   and is removed.
//! - `readonly:<dir>`: `<dir>` lists, and a file made in it is refused:
//!   `PermissionDenied`, or `Unsupported` where the directory's server serves
//!   no create, as the view service's own directories.
//! - `same:<a>:<b>`: `<a>` and `<b>` list the same names, and a file made in
//!   `<a>`, when one can be, reads back in `<b>`: one directory at two names.
//! - `cwd:<dir>`: a file made in `<dir>` reads back at its name alone, from
//!   the working directory.
//! - `here:<dir>`: each name `<dir>` lists is reached at its name alone,
//!   from the working directory, for one that takes no file.
//! - `reads:<file>`: `<file>` reads whole, and holds a byte.
//! - `opens:<n>`, the last check: this process's own program opens `<n>`
//!   times, every open held, and the process then exits 0 without closing
//!   one, as a killed client does.
//! - `holds:<name>`: this process was given a capability named `<name>`, in
//!   its granted table (services/viewd/docs/launch.md § Named capabilities);
//!   `lacks:<name>`, that it was given none of that name.
//! - `clock:<name>`: this process was given a capability named `<name>`, and
//!   `std::time::SystemTime::now`, which looks for `timed` by name first,
//!   reads past the Unix epoch.
//! - `unregistered:<name>`: this process holds no service registry
//!   (`std::os::seraph::registry::registry_cap` is 0), and a registry lookup
//!   of `<name>` finds nothing.
//! - `env:<key>=<value>`: the environment holds `<key>` at `<value>`;
//!   `env:<key>`, with no `=`, that it does not hold `<key>`.
//! - `late:<key>=<value>`: a read of the environment under a call deadline
//!   that has passed does not hold `<key>`, and a read after it holds it at
//!   `<value>`; the first check to read the environment.
//! - `exe:<path>`: `std::env::current_exe` is `<path>`.
//! - `pwd:<path>`: `std::env::current_dir` is `<path>`.
//! - `spawn:<outcome>:<cwd>:<path>`, followed by the child's arguments up to
//!   a lone `;` or the last argument: `std::process::Command` spawns
//!   `<path>` with them, in the working directory `<cwd>` (`-` for none
//!   named), and the spawn is `<outcome>`: `ok`, the child exits 0, `both`,
//!   two children spawned at once from two threads each exit 0, or the
//!   spawn's error kind, `notfound`, `denied`, `unsupported` or `invalid`,
//!   with no child started.
//! - `descriptor:<path>:<file>`: this process has a number, and it spawns
//!   `<path>` twice with the arguments `view report:3`, passing a node cap
//!   of `<file>` as descriptor 3 and its standard output piped: each child
//!   reports the number `Child::id` names, this process's number as its
//!   parent's, and the length and hash of `<file>`'s bytes, and the two
//!   numbers differ.
//! - `report:<n>`: write on `/dev/stdout` this process's number, its
//!   parent's, and the length and hash of the bytes read at `/dev/fd/<n>`,
//!   one line, for the `descriptor` check of its spawner.
//!
//! It runs every check, writes one line on stderr for each that fails, and
//! exits 0 when all hold and with a code of its own when one does not.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Exit code: an argument names no check or does not parse, or none was given.
const EXIT_USAGE: u8 = 3;

/// Exit code: a check did not hold.
const EXIT_CHECK: u8 = 4;

/// The file the `writable` and `readonly` checks make in a directory.
const PROBE: &str = "launch-probe";

/// The bytes the `writable` check writes and reads back.
const PROBE_BYTES: [u8; 16] = *b"seraph-view-test";

/// Run the checks `std::env::args()` names after the mode.
pub fn main() -> ExitCode
{
    let args: Vec<String> = std::env::args().skip(2).collect();
    if args.is_empty()
    {
        eprintln!("program-modes view: no check given");
        return ExitCode::from(EXIT_USAGE);
    }
    let mut code = None;
    let mut rest = args.as_slice();
    while let Some((arg, after)) = rest.split_first()
    {
        let outcome = if let Some(operand) = arg.strip_prefix("spawn:")
        {
            let end = after.iter().position(|a| a == ";").unwrap_or(after.len());
            let (child_args, next) = after.split_at(end);
            rest = next.get(1..).unwrap_or_default();
            spawn(operand, child_args)
        }
        else
        {
            rest = after;
            check(arg)
        };
        if let Err((exit, reason)) = outcome
        {
            eprintln!("program-modes view: {arg}: {reason}");
            code.get_or_insert(exit);
        }
    }
    code.map_or(ExitCode::SUCCESS, ExitCode::from)
}

/// Run the `spawn` check whose operand is `operand`
/// (`<outcome>:<cwd>:<path>`), the child taking the arguments `child_args`.
fn spawn(operand: &str, child_args: &[String]) -> Result<(), (u8, String)>
{
    let mut parts = operand.splitn(3, ':');
    let (Some(want), Some(cwd), Some(path)) = (parts.next(), parts.next(), parts.next())
    else
    {
        return Err((EXIT_USAGE, "spawn: no outcome, cwd and path".to_string()));
    };
    let expected = match want
    {
        "ok" => Spawned::Exits,
        "both" => Spawned::Twice,
        "notfound" => Spawned::Refused(std::io::ErrorKind::NotFound),
        "denied" => Spawned::Refused(std::io::ErrorKind::PermissionDenied),
        "unsupported" => Spawned::Refused(std::io::ErrorKind::Unsupported),
        "invalid" => Spawned::Refused(std::io::ErrorKind::InvalidInput),
        _ => return Err((EXIT_USAGE, format!("spawn: no outcome {want}"))),
    };
    let run = || {
        let mut command = std::process::Command::new(path);
        command.args(child_args);
        if cwd != "-"
        {
            command.current_dir(cwd);
        }
        command.status()
    };
    let held = match expected
    {
        Spawned::Exits => exited(path, run()),
        Spawned::Twice => twice(path, &run),
        Spawned::Refused(kind) => match run()
        {
            Err(e) if e.kind() == kind => Ok(()),
            Err(e) => Err(format!("{path} refused {e}, not {want}")),
            Ok(status) => Err(format!("{path} ran ({status}), not refused {want}")),
        },
    };
    held.map_err(|reason| (EXIT_CHECK, reason))
}

/// What a `spawn` check expects of its spawn.
#[derive(Clone, Copy)]
enum Spawned
{
    /// The child is spawned and exits 0.
    Exits,
    /// Two children, spawned at once from two threads, each exit 0.
    Twice,
    /// The spawn fails with the kind, and no child starts.
    Refused(std::io::ErrorKind),
}

/// Whether the spawn of `path` that ended `status` ran a child that exited 0.
fn exited(path: &str, status: std::io::Result<std::process::ExitStatus>) -> Result<(), String>
{
    match status
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{path} exited {status}")),
        Err(e) => Err(format!("{path} not spawned: {e}")),
    }
}

/// Run `run`, a spawn of `path` to its exit, on two threads released at
/// once, so that their requests to the view service race: whether both
/// children exited 0.
fn twice(
    path: &str,
    run: &(impl Fn() -> std::io::Result<std::process::ExitStatus> + Sync),
) -> Result<(), String>
{
    let barrier = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            barrier.wait();
            run()
        });
        barrier.wait();
        let first = run();
        (first, other.join())
    });
    let second = second.map_err(|_| "the second spawning thread panicked".to_string())?;
    exited(path, first).and(exited(path, second))
}

/// Run the check `arg` names: its exit code and the reason it failed.
fn check(arg: &str) -> Result<(), (u8, String)>
{
    let Some((kind, operand)) = arg.split_once(':')
    else
    {
        return Err((EXIT_USAGE, "no check named".to_string()));
    };
    let held = match kind
    {
        "lists" =>
        {
            let Some((dir, names)) = operand.split_once(':')
            else
            {
                return Err((EXIT_USAGE, "lists: no directory and names".to_string()));
            };
            lists(dir, names)
        }
        "same" =>
        {
            let Some((first, second)) = operand.split_once(':')
            else
            {
                return Err((EXIT_USAGE, "same: no two directories".to_string()));
            };
            same(first, second)
        }
        "cwd" => cwd(operand),
        "reads" => reads(operand),
        "opens" => opens(operand),
        "env" => env(operand),
        "late" => late(operand),
        "exe" => exe(operand),
        "pwd" => pwd(operand),
        "here" => here(operand),
        "absent" => absent(operand),
        "notfound" => not_found(operand),
        "unreadable" => unreadable(operand),
        "writable" => writable(operand),
        "readonly" => readonly(operand),
        "holds" => holds(operand),
        "lacks" => lacks(operand),
        "clock" => clock(operand),
        "unregistered" => unregistered(operand),
        "descriptor" =>
        {
            let Some((path, file)) = operand.split_once(':')
            else
            {
                return Err((EXIT_USAGE, "descriptor: no path and file".to_string()));
            };
            descriptor(path, file)
        }
        "report" => report(operand),
        _ => return Err((EXIT_USAGE, format!("no check {kind}"))),
    };
    held.map_err(|reason| (EXIT_CHECK, reason))
}

/// The names `dir` lists.
fn listing(dir: &str) -> Result<BTreeSet<String>, String>
{
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{dir} not read: {e}"))?
    {
        let entry = entry.map_err(|e| format!("{dir} not read: {e}"))?;
        found.insert(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(found)
}

/// Check `first` and `second` list the same names, and a file made in
/// `first`, when one can be, reads back in `second`.
fn same(first: &str, second: &str) -> Result<(), String>
{
    let (one, other) = (listing(first)?, listing(second)?);
    if one != other
    {
        return Err(format!("{first} lists {one:?}, {second} {other:?}"));
    }
    let path = probe_path(first);
    if std::fs::write(&path, PROBE_BYTES).is_err()
    {
        return Ok(());
    }
    let read = std::fs::read(probe_path(second));
    let _ = std::fs::remove_file(&path);
    match read
    {
        Ok(read) if read == PROBE_BYTES => Ok(()),
        Ok(read) => Err(format!("{second} reads the probe back as {read:?}")),
        Err(e) => Err(format!(
            "a probe made in {first} is not read in {second}: {e}"
        )),
    }
}

/// Check a file made in `dir` reads back at its name alone.
fn cwd(dir: &str) -> Result<(), String>
{
    let path = probe_path(dir);
    std::fs::write(&path, PROBE_BYTES).map_err(|e| format!("{path} not written: {e}"))?;
    let read = std::fs::read(PROBE);
    let _ = std::fs::remove_file(&path);
    match read
    {
        Ok(read) if read == PROBE_BYTES => Ok(()),
        Ok(read) => Err(format!("{PROBE} reads back {read:?}")),
        Err(e) => Err(format!("{PROBE} not read from the working directory: {e}")),
    }
}

/// Check each name `dir` lists is reached at its name alone, from the
/// working directory.
fn here(dir: &str) -> Result<(), String>
{
    let names = listing(dir)?;
    if names.is_empty()
    {
        return Err(format!("{dir} lists nothing to reach"));
    }
    for name in names
    {
        std::fs::metadata(&name)
            .map_err(|e| format!("{name} of {dir} not reached from the working directory: {e}"))?;
    }
    Ok(())
}

/// Check `dir` lists exactly the comma-separated `names`.
fn lists(dir: &str, names: &str) -> Result<(), String>
{
    let want: BTreeSet<String> = names
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    let found = listing(dir)?;
    if found == want
    {
        Ok(())
    }
    else
    {
        Err(format!("{dir} lists {found:?}, not {want:?}"))
    }
}

/// Check `path` is not found.
fn absent(path: &str) -> Result<(), String>
{
    match std::fs::metadata(path)
    {
        Err(_) => Ok(()),
        Ok(_) => Err(format!("{path} is found")),
    }
}

/// Check a lookup of `path` answers not found, not a refusal or another
/// error.
fn not_found(path: &str) -> Result<(), String>
{
    match std::fs::metadata(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{path} answers {e}, not not found")),
        Ok(_) => Err(format!("{path} is found")),
    }
}

/// Check this process was given a capability under `name`
/// (`std::os::seraph::bootstrap_cap`).
fn holds(name: &str) -> Result<(), String>
{
    match std::os::seraph::bootstrap_cap(name)
    {
        Some(cap) if cap != 0 => Ok(()),
        _ => Err(format!("no capability named {name}")),
    }
}

/// Check this process was given no capability under `name`.
fn lacks(name: &str) -> Result<(), String>
{
    match std::os::seraph::bootstrap_cap(name)
    {
        None => Ok(()),
        Some(_) => Err(format!("a capability named {name}")),
    }
}

/// Check this process was given a capability under `name` and the wall clock
/// reads past the Unix epoch (`std::time::SystemTime::now`).
fn clock(name: &str) -> Result<(), String>
{
    holds(name)?;
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    if since.is_zero()
    {
        return Err(format!("the wall clock reads the Unix epoch, {name} held"));
    }
    Ok(())
}

/// Check this process holds no service registry
/// (`std::os::seraph::registry::registry_cap` is 0) and a registry lookup of
/// `name` finds nothing.
fn unregistered(name: &str) -> Result<(), String>
{
    let cap = std::os::seraph::registry::registry_cap();
    if cap != 0
    {
        return Err(format!("a service registry cap {cap:#x}"));
    }
    match std::os::seraph::registry::lookup(name.as_bytes())
    {
        None => Ok(()),
        Some(_) => Err(format!("the registry resolves {name}")),
    }
}

/// Check `path` reads whole and holds a byte.
fn reads(path: &str) -> Result<(), String>
{
    match std::fs::read(path)
    {
        Ok(bytes) if !bytes.is_empty() => Ok(()),
        Ok(_) => Err(format!("{path} reads empty")),
        Err(e) => Err(format!("{path} not read: {e}")),
    }
}

/// How long an `opens` check asks again for an open it is refused: the
/// kernel frees a dead client's capabilities after its parent sees it end.
const OPENS_WAIT: Duration = Duration::from_secs(5);

/// Open this process's own program `count` times, holding every open, then
/// end the process by the exit syscall, 0, without the exit hook in which
/// std closes what is open: to the view service, a client that was killed.
/// Returns only for a check that does not hold.
fn opens(count: &str) -> Result<(), String>
{
    let count: usize = count.parse().map_err(|e| format!("no count: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut held = Vec::with_capacity(count);
    let started = Instant::now();
    while held.len() < count
    {
        match std::fs::File::open(&exe)
        {
            Ok(file) => held.push(file),
            Err(e) if started.elapsed() >= OPENS_WAIT =>
            {
                return Err(format!(
                    "{} opened {} times, not {count}: {e}",
                    exe.display(),
                    held.len()
                ));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    syscall::process_exit(0)
}

/// Check the environment holds `<key>` at `<value>` for an `operand` of
/// `<key>=<value>`, and does not hold `<key>` for one of `<key>` alone.
fn env(operand: &str) -> Result<(), String>
{
    let (key, want) = match operand.split_once('=')
    {
        Some((key, value)) => (key, Some(value)),
        None => (operand, None),
    };
    let found = std::env::var(key).ok();
    if found.as_deref() == want
    {
        Ok(())
    }
    else
    {
        Err(format!("{key} is {found:?}, not {want:?}"))
    }
}

/// Check, for an `operand` of `<key>=<value>`, that a read of the
/// environment under a call deadline that has passed does not hold `<key>`
/// and one after it holds `<key>` at `<value>`: the compatibility values an
/// access cannot learn, a later one sets. Meaningful only as the first check
/// to read the environment.
fn late(operand: &str) -> Result<(), String>
{
    let Some((key, want)) = operand.split_once('=')
    else
    {
        return Err(format!("{operand}: no value"));
    };
    let passed = std::time::Instant::now();
    let early = std::os::seraph::with_call_deadline(passed, || std::env::var(key).ok());
    if let Some(early) = early
    {
        return Err(format!("{key} is {early:?} under a passed deadline"));
    }
    env(operand).map_err(|reason| format!("after a passed deadline: {reason}, want {want}"))
}

/// Check `std::env::current_exe` is `path`.
fn exe(path: &str) -> Result<(), String>
{
    match std::env::current_exe()
    {
        Ok(found) if found == std::path::Path::new(path) => Ok(()),
        Ok(found) => Err(format!("current_exe is {}", found.display())),
        Err(e) => Err(format!("current_exe failed: {e}")),
    }
}

/// Check `std::env::current_dir` is `path`.
fn pwd(path: &str) -> Result<(), String>
{
    match std::env::current_dir()
    {
        Ok(found) if found == std::path::Path::new(path) => Ok(()),
        Ok(found) => Err(format!("current_dir is {}", found.display())),
        Err(e) => Err(format!("current_dir failed: {e}")),
    }
}

/// Check reading `path` whole fails.
fn unreadable(path: &str) -> Result<(), String>
{
    match std::fs::read(path)
    {
        Err(_) => Ok(()),
        Ok(bytes) => Err(format!("{path} is read, {} bytes", bytes.len())),
    }
}

/// The probe file's path in `dir`.
fn probe_path(dir: &str) -> String
{
    format!("{}/{PROBE}", dir.trim_end_matches('/'))
}

/// Check a file made in `dir` takes [`PROBE_BYTES`], reads them back and is
/// removed.
fn writable(dir: &str) -> Result<(), String>
{
    let path = probe_path(dir);
    std::fs::write(&path, PROBE_BYTES).map_err(|e| format!("{path} not written: {e}"))?;
    let read = std::fs::read(&path).map_err(|e| format!("{path} not read back: {e}"))?;
    if read != PROBE_BYTES
    {
        let _ = std::fs::remove_file(&path);
        return Err(format!("{path} reads back {read:?}"));
    }
    std::fs::remove_file(&path).map_err(|e| format!("{path} not removed: {e}"))
}

/// Check `dir` lists and a file made in it is refused.
fn readonly(dir: &str) -> Result<(), String>
{
    std::fs::read_dir(dir).map_err(|e| format!("{dir} not read: {e}"))?;
    let path = probe_path(dir);
    match std::fs::File::create(&path)
    {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(format!(
            "{path} refused {e:?}, not PermissionDenied or Unsupported"
        )),
        Ok(file) =>
        {
            drop(file);
            let _ = std::fs::remove_file(&path);
            Err(format!("{path} was made"))
        }
    }
}

/// The FNV-1a hash of `bytes`, which the `report` and `descriptor` checks
/// compare a file's bytes by.
fn fnv1a(bytes: &[u8]) -> u64
{
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The line the `report` check writes: a process's number, its parent's,
/// and the length and hash of the bytes it read.
fn report_line(number: u32, parent: u32, bytes: &[u8]) -> String
{
    format!("{number} {parent} {} {:016x}\n", bytes.len(), fnv1a(bytes))
}

/// Check this process has a number, and that two children of `path` spawned
/// with descriptor 3 naming `file` each report the number `Child::id`
/// names, this process's number as their parent's, and `file`'s bytes read
/// at `/dev/fd/3`, under two different numbers.
fn descriptor(path: &str, file: &str) -> Result<(), String>
{
    use std::os::seraph::process::CommandExt;

    let own = std::process::id();
    if own == 0
    {
        return Err("this process has no number".to_string());
    }
    let bytes = std::fs::read(file).map_err(|e| format!("{file} not read: {e}"))?;
    let mut numbers = Vec::new();
    for _ in 0..2
    {
        let (node, _) =
            std::os::seraph::namespace_lookup_file(std::os::seraph::root_dir_cap(), file)
                .map_err(|e| format!("{file} not walked to: {e}"))?;
        let child = std::process::Command::new(path)
            .args(["view", "report:3"])
            .descriptor(3, node)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("{path} not spawned: {e}"))?;
        let number = child.id();
        let output = child
            .wait_with_output()
            .map_err(|e| format!("{path} not waited for: {e}"))?;
        if !output.status.success()
        {
            return Err(format!("{path} exited {}", output.status));
        }
        let want = report_line(number, own, &bytes);
        if output.stdout != want.as_bytes()
        {
            return Err(format!(
                "{path} reported {:?}, not {want:?}",
                String::from_utf8_lossy(&output.stdout)
            ));
        }
        if number == 0 || numbers.contains(&number)
        {
            return Err(format!("{path} was numbered {number}, after {numbers:?}"));
        }
        numbers.push(number);
    }
    Ok(())
}

/// Write the `report` line for the bytes read at `/dev/fd/<n>` on
/// `/dev/stdout`.
fn report(n: &str) -> Result<(), String>
{
    use std::io::Write;

    let path = format!("/dev/fd/{n}");
    let bytes = std::fs::read(&path).map_err(|e| format!("{path} not read: {e}"))?;
    let line = report_line(
        std::process::id(),
        std::os::seraph::process::parent_id(),
        &bytes,
    );
    let mut stdout = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/stdout")
        .map_err(|e| format!("/dev/stdout not opened: {e}"))?;
    stdout
        .write_all(line.as_bytes())
        .map_err(|e| format!("/dev/stdout not written: {e}"))
}
