// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/put_back.rs

//! Files a phase changes on the disk for its own run, put back when it is
//! done with them and when the run fails while they are changed, so a later
//! boot of the same disk starts from the files the build wrote.
//!
//! svctest's targets abort on panic, so a failing phase runs no `Drop`:
//! [`PutBack`]'s covers the passing path alone, and svctest's panic hook puts
//! back whatever is still recorded ([`on_failure`]). An allocation failure and
//! a fault of svctest's own process put nothing back.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// The bound on the calls with which the panic hook puts files back: a bound
/// for a hang, since the fail marker waits for them.
const FAILURE_BOUND: Duration = Duration::from_secs(5);

/// One file to put back.
struct File
{
    path: String,
    /// The bytes to write, `None` for a file to remove.
    bytes: Option<Vec<u8>>,
}

impl File
{
    fn put(&self) -> std::io::Result<()>
    {
        match &self.bytes
        {
            Some(bytes) => std::fs::write(&self.path, bytes),
            None => match std::fs::remove_file(&self.path)
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                done => done,
            },
        }
    }
}

/// The files recorded and not yet put back, oldest first. No call is made and
/// nothing panics under the lock.
static RECORDED: Mutex<Vec<Arc<File>>> = Mutex::new(Vec::new());

fn recorded() -> MutexGuard<'static, Vec<Arc<File>>>
{
    RECORDED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The files a phase records through it, put back when it is dropped, the
/// last recorded first; one that cannot be put back fails the phase. A
/// `PutBack` made while another lives is dropped before it, and phases of the
/// concurrent group (`crate::phases::CONCURRENT`) use none.
pub struct PutBack
{
    phase: &'static str,
    /// How many files older values had recorded.
    older: usize,
}

impl PutBack
{
    pub fn new(phase: &'static str) -> Self
    {
        Self {
            phase,
            older: recorded().len(),
        }
    }

    /// Record the file at `path` with the bytes it holds now.
    pub fn keep(&self, path: String)
    {
        let bytes =
            std::fs::read(&path).unwrap_or_else(|e| panic!("{}: reading {path}: {e}", self.phase));
        recorded().push(Arc::new(File {
            path,
            bytes: Some(bytes),
        }));
    }

    /// A value that has recorded that no file is to be left at `path`.
    pub fn removing(phase: &'static str, path: String) -> Self
    {
        let put_back = Self::new(phase);
        recorded().push(Arc::new(File { path, bytes: None }));
        put_back
    }
}

impl Drop for PutBack
{
    fn drop(&mut self)
    {
        // A file stays recorded until it is back, so the panic hook tries it and
        // the older ones again when it cannot be put back here.
        loop
        {
            let file = recorded().get(self.older..).and_then(<[_]>::last).cloned();
            let Some(file) = file
            else
            {
                break;
            };
            file.put()
                .unwrap_or_else(|e| panic!("{}: putting back {}: {e}", self.phase, file.path));
            recorded().pop();
        }
    }
}

/// Put back every file still recorded, the last recorded first, within
/// [`FAILURE_BOUND`], and log each that could not be. The panic hook's part:
/// it never waits for the lock, which the failing thread may hold.
pub fn on_failure()
{
    let files = match RECORDED.try_lock()
    {
        Ok(mut files) => std::mem::take(&mut *files),
        Err(TryLockError::Poisoned(files)) => std::mem::take(&mut *files.into_inner()),
        Err(TryLockError::WouldBlock) =>
        {
            std::os::seraph::log!(error: "the files the phase changed were not put back");
            return;
        }
    };
    let now = Instant::now();
    let deadline = now.checked_add(FAILURE_BOUND).unwrap_or(now);
    std::os::seraph::with_call_deadline(deadline, || {
        for file in files.iter().rev()
        {
            match file.put()
            {
                Ok(()) => std::os::seraph::log!("put back {}", file.path),
                Err(e) => std::os::seraph::log!(error: "putting back {}: {e}", file.path),
            }
        }
    });
}
