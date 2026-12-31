// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/trees.rs

//! The trees of the view's apps, each read from its seal
//! (services/viewd/docs/apps.md § Trees).
//!
//! At an app's first reach procmgr verifies its seal: viewd asks it for the
//! app's file `seal` (`READ_APP_FILE`), a name no seal a store holds lists
//! (`objsig::app::store::is_reserved`). procmgr looks a path up in the seal
//! only once the directory's seal verifies in the app role under the row's
//! pin and its body's SHA-512 is the row's seal hash
//! (services/procmgr/docs/ipc-interface.md § `READ_APP_FILE`, steps 5 and
//! 6), so its `NOT_IN_SEAL` answers that the seal verified, with no file
//! read; every refusal before the lookup refuses the app. procmgr refuses
//! the request `BUSY` while the view service's process tree has no free
//! place among the requests that wait on a sender's server, and the request
//! is sent again after `ipc::procmgr_busy`'s pause, for
//! `viewd_apps::PROCMGR_BUSY_WAIT_MS` at most (`viewd_apps::wait_admitted`),
//! the apps thread serving nothing meanwhile. The verification and the reads
//! of a build are the request's own, under its deadline
//! (`viewd_apps::REQUEST_DEADLINE_MS`). The verification
//! is kept for the view's life. viewd then reads the seal and
//! its sub-listings from the store itself, the body checked against the
//! seal hash and each sub-listing against its reference, so the lines it
//! builds the tree from are those procmgr verified, and builds the tree
//! (`viewd_apps::Index`), the seal and its sub-listings among its files
//! (`viewd_apps::SealFile`). The last [`TREES_HELD`] trees reached are held;
//! another is built again from the store, to the same node numbers.

use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::{Contents, Line, Listing, SEAL_OBJECT_MAX, Seal, store};
use std::os::seraph::{root_dir_cap, startup_info};
use viewd_apps::{FileLine, Index, SealFile};

use super::{Apps, Place};
use crate::bound::Bound;
use crate::walk;

/// The app trees viewd holds at once, the least recently reached dropped
/// past it (docs/limits.md).
pub(super) const TREES_HELD: usize = 4;

/// The trees held and the apps whose seals procmgr has verified.
pub(super) struct Trees
{
    /// The trees held, by app index, the most recently reached last.
    held: Vec<(usize, Arc<Index>)>,
    /// The apps whose seals procmgr has verified, by app index.
    verified: Vec<usize>,
}

impl Trees
{
    pub(super) const fn new() -> Self
    {
        Self {
            held: Vec::new(),
            verified: Vec::new(),
        }
    }

    /// The tree of `app`, when it is held, as the most recently reached.
    fn get(&mut self, app: usize) -> Option<Arc<Index>>
    {
        let at = self.held.iter().position(|(held, _)| *held == app)?;
        let entry = self.held.remove(at);
        let tree = Arc::clone(&entry.1);
        self.held.push(entry);
        Some(tree)
    }

    /// Hold `tree` as `app`'s, dropping the least recently reached past
    /// [`TREES_HELD`]; a tree held for `app` meanwhile is kept instead.
    fn hold(&mut self, app: usize, tree: Arc<Index>) -> Arc<Index>
    {
        if let Some(held) = self.get(app)
        {
            return held;
        }
        if self.held.len() >= TREES_HELD
        {
            self.held.remove(0);
        }
        if self.held.try_reserve(1).is_ok()
        {
            self.held.push((app, Arc::clone(&tree)));
        }
        tree
    }
}

/// The rights of the store directory procmgr reads the manifest through:
/// those `READ_APP_FILE` walks it with.
const DIRECTORY_RIGHTS: namespace_protocol::NamespaceRights = crate::resolve::DIRECTORY_RIGHTS;

impl Apps
{
    /// The tree of the view's app at `app`: held, or read from the store
    /// once its seal is verified. `None`, logged, when the view holds no such
    /// app, procmgr refuses its seal, or its seal does not read or builds no
    /// tree.
    pub(super) fn tree(&self, app: usize, bound: &Bound) -> Option<Arc<Index>>
    {
        let verified = {
            let mut trees = self.trees();
            if let Some(tree) = trees.get(app)
            {
                return Some(tree);
            }
            trees.verified.contains(&app)
        };
        let place = self.places.get(app)?;
        let ident = String::from_utf8_lossy(&place.identifier);
        if !verified
        {
            let verified = bound.run(
                |&code| code == procmgr_errors::BUSY || code == procmgr_errors::IO_ERROR,
                || verify(place),
            );
            if let Err(code) = verified
            {
                if code == procmgr_errors::BUSY
                {
                    std::os::seraph::log!(
                        warn: "apps: {ident}: the seal's verification was refused BUSY for {} ms",
                        viewd_apps::PROCMGR_BUSY_WAIT_MS
                    );
                }
                else
                {
                    std::os::seraph::log!(warn: "apps: {ident}: the seal is refused, code {code:#x}");
                }
                return None;
            }
            let mut trees = self.trees();
            if trees.verified.try_reserve(1).is_ok()
            {
                trees.verified.push(app);
            }
        }
        let tree = match read_tree(place, bound)
        {
            Ok(tree) => Arc::new(tree),
            Err(why) =>
            {
                std::os::seraph::log!(warn: "apps: {ident}: no tree: {why}");
                return None;
            }
        };
        Some(self.trees().hold(app, tree))
    }
}

/// `place`'s store directory, reached within [`Bound::run`]'s call deadline on a
/// bound of its own: a walk on the request's would count that from a phase's end
/// itself, and leave `run`, whose deadline the phase used up, no phase to make its
/// operation again for.
fn store_directory(place: &Place, ipc_buf: *mut u64) -> Option<u64>
{
    let bound = Bound::start(viewd_apps::REQUEST_DEADLINE_MS);
    walk::directory(
        &bound,
        root_dir_cap(),
        &place.directory,
        DIRECTORY_RIGHTS,
        ipc_buf,
    )
    .ok()
}

/// Have procmgr verify `place`'s seal: `READ_APP_FILE` of the reserved
/// path `seal`, which procmgr looks up only once the seal verifies, so its
/// `NOT_IN_SEAL` answers that it did; a read it makes, of a seal that lists
/// the name after all, is given back unread. A `BUSY` refusal is sent again
/// for `viewd_apps::PROCMGR_BUSY_WAIT_MS` at most (`viewd_apps::wait_admitted`),
/// and `BUSY` is the code once that has passed. Each attempt is given what
/// remains of the request's deadline. procmgr's refusal code
/// otherwise, or `IO_ERROR` when the store directory is not reached or a call
/// fails.
fn verify(place: &Place) -> Result<(), u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let directory = store_directory(place, ipc_buf).ok_or(procmgr_errors::IO_ERROR)?;
    let request = procmgr_labels::ReadAppFileRequest {
        pin: place.pin,
        seal_hash: place.seal_hash,
        path: store::SEAL.as_bytes(),
    };
    let mut words = [0u64; procmgr_labels::READ_APP_FILE_MAX_WORDS];
    let Some(count) = request.encode(&mut words)
    else
    {
        let _ = syscall::cap_delete(directory);
        return Err(procmgr_errors::INVALID_ARGUMENT);
    };
    let mut msg = IpcMessage::builder(procmgr_labels::READ_APP_FILE)
        .words(0, words.get(..count).unwrap_or_default())
        .cap(directory)
        .build();
    let procmgr = startup_info().procmgr_endpoint;
    // A verification goes first: the jobs threads' manifest reads wait for
    // it (`crate::PROCMGR_ORDER`).
    let first = crate::PROCMGR_ORDER.first();
    let start = std::time::Instant::now();
    let reply = viewd_apps::wait_admitted(
        &mut msg,
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        |msg, until| unsafe { ipc::ipc_call_within(procmgr, msg, ipc_buf, until) },
        || false,
        |ms| {
            let _ = syscall::thread_sleep(ms);
        },
        |caps| {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
        },
        || start.elapsed(),
        std::os::seraph::call_time_left,
    );
    drop(first);
    // The directory cap is gone whatever the outcome: the request's cap is
    // the one the last attempt sent, or the one the last refusal carried
    // back; one the call moved has a stale handle, whose delete fails, and
    // one a failed call left here is freed (docs/ipc-design.md § Message
    // Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.map_err(|why| match why
    {
        viewd_apps::Unadmitted::Busy => procmgr_errors::BUSY,
        viewd_apps::Unadmitted::Failed(_) => procmgr_errors::IO_ERROR,
    })?;
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    match reply.label
    {
        procmgr_errors::NOT_IN_SEAL => Ok(()),
        procmgr_errors::SUCCESS =>
        {
            let answer = procmgr_labels::ReadVerifiedReply::decode(reply.words())
                .ok_or(procmgr_errors::IO_ERROR)?;
            // SAFETY: `ipc_buf` is this thread's registered IPC buffer; the
            // run's cap is deleted above and nothing of it is mapped.
            let released = unsafe {
                fs_session::charged::release_regions(
                    startup_info().memmgr_endpoint,
                    &[answer.region],
                    ipc_buf,
                )
            };
            if !released
            {
                std::os::seraph::log!(warn: "apps: a verified read's run was not given back");
            }
            Ok(())
        }
        refused => Err(refused),
    }
}

/// The bytes of the file `name` of the store directory `place` names, a
/// file of at most `max` bytes.
fn read_store_file(
    bound: &Bound,
    place: &Place,
    name: &str,
    max: usize,
) -> Result<Vec<u8>, &'static str>
{
    read_bounded(bound, &place.directory, name, max).map_err(|why| match why
    {
        Unread::Failed => "a seal file does not read",
        Unread::TooLong => "a seal file is longer than a seal's",
    })
}

/// Why [`read_bounded`] read no file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread
{
    /// The file is absent or does not read, or the heap cannot hold it.
    Failed,
    /// The file is longer than the bound: no byte of it was read.
    TooLong,
}

/// The bytes of the file `name` of the store directory `directory`, which is
/// read only when it holds at most `max` bytes, and never past the length
/// checked. The open, the reads and the close end within `bound` together, so a
/// store's server that does not answer holds the calling thread, the main
/// thread's and a jobs thread's among them, no longer.
pub(crate) fn read_bounded(
    bound: &Bound,
    directory: &[u8],
    name: &str,
    max: usize,
) -> Result<Vec<u8>, Unread>
{
    bound.run(
        |why| *why == Unread::Failed,
        || read_whole(directory, name, max),
    )
}

/// The body of [`read_bounded`], once, its calls under the read's deadline.
fn read_whole(directory: &[u8], name: &str, max: usize) -> Result<Vec<u8>, Unread>
{
    let directory = core::str::from_utf8(directory).map_err(|_| Unread::Failed)?;
    let file = File::open(format!("{directory}/{name}")).map_err(|_| Unread::Failed)?;
    let size = file.metadata().map_err(|_| Unread::Failed)?.len();
    if usize::try_from(size).map_or(true, |size| size > max)
    {
        return Err(Unread::TooLong);
    }
    let mut bytes = Vec::new();
    file.take(size)
        .read_to_end(&mut bytes)
        .map_err(|_| Unread::Failed)?;
    Ok(bytes)
}

/// The tree of `place`'s seal, read from its store directory: the body
/// checked against the row's seal hash, each sub-listing against its
/// reference, and the seal and its sub-listings served beside the lines.
/// Why it builds none otherwise.
fn read_tree(place: &Place, bound: &Bound) -> Result<Index, &'static str>
{
    let object = read_store_file(bound, place, store::SEAL, SEAL_OBJECT_MAX)?;
    let signed = objsig::trailer::split(&object).map_err(|_| "the seal does not split")?;
    if crypto::sha512(signed.body()) != place.seal_hash
    {
        return Err("the seal is not the row's");
    }
    let seal = Seal::parse(signed.body()).map_err(|_| "the seal does not parse")?;
    // procmgr verifies the seal under the identifiers its trailer names; the
    // row names the app the view serves at this name.
    if seal.identifier != place.identifier.as_slice()
    {
        return Err("the seal is another app's");
    }
    let mut seal_files = Vec::new();
    seal_files
        .try_reserve_exact(1)
        .map_err(|_| "no memory for the seal's files")?;
    seal_files.push(SealFile::Object {
        length: object.len() as u64,
        body: place.seal_hash,
    });
    let mut lines = Vec::new();
    let mut take = |line: Line<'_>| -> Result<(), &'static str> {
        if lines.len() >= viewd_apps::LINES_MAX
        {
            return Err("the seal holds more lines than a tree");
        }
        lines
            .try_reserve(1)
            .map_err(|_| "no memory for the lines")?;
        lines.push(FileLine::of(&line).ok_or("no memory for the lines")?);
        Ok(())
    };
    match &seal.contents
    {
        Contents::Inline(items) => items.iter().try_for_each(&mut take)?,
        Contents::Listings(references) =>
        {
            seal_files
                .try_reserve_exact(references.count())
                .map_err(|_| "no memory for the seal's files")?;
            for (index, reference) in references.iter().enumerate()
            {
                let name = format!("{}{index}", store::LISTING_PREFIX);
                let bytes = read_store_file(bound, place, &name, objsig::app::LISTING_MAX)?;
                let listing = Listing::<Line<'_>>::open(&bytes, &seal.contents, index)
                    .map_err(|_| "a sub-listing is not its reference's")?;
                listing.items().iter().try_for_each(&mut take)?;
                seal_files.push(SealFile::Listing {
                    index: u32::try_from(index).map_err(|_| "a sub-listing past a u32")?,
                    length: u64::from(reference.len),
                    digest: *reference.digest,
                });
            }
        }
    }
    Index::build(lines, seal_files).map_err(|e| match e
    {
        viewd_apps::IndexError::TooLarge => "the seal names more than a tree holds",
        viewd_apps::IndexError::Conflict => "the seal names a path twice",
        viewd_apps::IndexError::Name => "the seal names a path the protocol does not carry",
        viewd_apps::IndexError::Memory => "no memory for the tree",
    })
}
