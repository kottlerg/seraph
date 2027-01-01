// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/vfsd.rs

//! sessiond's calls to vfsd's session minter, `vfsd.sessions`
//! (services/vfsd/docs/vfs-ipc-interface.md § Session minter): each session's
//! vfsd endpoint, made at its open and ended at its end, and the watch of
//! `/data/owners` (services/sessiond/README.md § Session endpoints).
//!
//! vfsd never calls sessiond, and each of its waits on a filesystem driver is
//! bounded, so a thread of sessiond's waits in these calls on nothing of
//! sessiond's own. Once sessiond serves, only the threads that open sessions
//! call vfsd (the service threads, the boot thread and the thread that applies
//! a statement), and the end thread: a session's end on any thread, the stop
//! thread's included, ends the session's capabilities (`crate::ends`) and
//! posts the session to the end queue ([`Vfsd::close`]), and the end thread
//! alone tells vfsd ([`Vfsd::serve_ends`]).

use std::time::Duration;

use ipc::vfsd_labels::{
    self as vl, MinterRequest, OwnersNotice, OwnersState, RootPath, SessionId, minter_message,
};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, vfsd_errors};
use namespace_protocol::rights::NamespaceRights;
use syscall::EventEntry;
use syscall_abi::SyscallError;

use sessiond_table::OwnersMount;
use sessiond_table::waits::until_admitted;

use crate::calls::call;
use crate::ends::Ends;

/// Entries of the end queue: one for each session vfsd holds open at most
/// (`vfsd_labels::MAX_SESSIONS`). An entry is a session sessiond ended whose
/// `END_SESSION` has not been sent, which vfsd still holds open, so the queue
/// is never full.
const END_ENTRIES: u32 = 1024;
const _: () = assert!(END_ENTRIES as usize == vl::MAX_SESSIONS);

/// How long a root vfsd refuses `BUSY` is asked for again before the refusal
/// stands, in milliseconds, a device phase not counted (docs/limits.md): as
/// long as sessiond waits on procmgr's `BUSY`. vfsd gives it only for a sleep.
const ROOT_BUSY_WAIT_MS: u64 = 30_000;

/// The path of the root every leader receives by name.
const ROOT_PATH: &[u8] = b"/";

/// The path of the crash-read capability's root: the crash service's
/// directory, every owner's cores (docs/filesystem-layout.md § The machine's
/// tree).
const CRASH_PATH: &[u8] = b"/data/machine/crash";

/// The rights of the crash-read capability: look up, list, stat and read, no
/// write and no change to a directory.
const CRASH_READ: u32 = namespace_protocol::rights::LOOKUP
    | namespace_protocol::rights::READDIR
    | namespace_protocol::rights::STAT
    | namespace_protocol::rights::READ;

/// What a session's open with vfsd made, which its session entry holds.
#[derive(Clone, Copy)]
pub struct Opened
{
    /// The endpoint's original.
    pub endpoint: u64,
    /// The `SEND|GRANT` parent of vfsd's minting SEND.
    pub parent: u64,
    /// vfsd's id of the session.
    pub session: u64,
    /// The session's root at `/`.
    pub root: u64,
}

/// sessiond's side of the session minter.
pub struct Vfsd
{
    /// The session-minter SEND, seeded as `vfsd.sessions`.
    minter: u64,
    /// The end queue, an `EventQueue` sessiond made, with every right: an
    /// ended session's id and endpoint original, posted by
    /// [`Self::close`] and received by [`Self::serve_ends`].
    ends: u64,
    /// The Notification vfsd sets the owners notices on; a member of the
    /// service threads' wait set.
    owners: u64,
    /// What each session's parent is made and ended through.
    done: Ends,
}

impl Vfsd
{
    /// Start sessiond's side on the session minter `minter`: drop every
    /// session and watch an earlier instance left (`RESET_SESSIONS`), make
    /// the end queue, and watch `/data/owners` on a Notification of its own
    /// (`WATCH_OWNERS`). `None`, logged, when a step fails: sessiond does
    /// not start without them.
    pub fn start(minter: u64, done: Ends) -> Option<Self>
    {
        let reset = request(minter, &MinterRequest::Reset, "RESET_SESSIONS")?;
        if reset.word(0) != 0
        {
            std::os::seraph::log!(
                "vfsd dropped {} sessions of an earlier instance",
                reset.word(0)
            );
        }
        let ends = std::os::seraph::object_slab_retype(
            std::os::seraph::event_queue_retype_bytes(u64::from(END_ENTRIES), 0),
            |slab| syscall::event_queue_create(slab, END_ENTRIES).ok(),
        );
        let owners = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        );
        let (Some(ends), Some(owners)) = (ends, owners)
        else
        {
            std::os::seraph::log!(error: "the vfsd end queue or owners notification was not made");
            return None;
        };
        let Ok(notification) = syscall::cap_derive(owners, syscall::RIGHTS_NTF_NOTIFY)
        else
        {
            std::os::seraph::log!(error: "the owners notification's copy was not made");
            return None;
        };
        request(
            minter,
            &MinterRequest::Watch { notification },
            "WATCH_OWNERS",
        )?;
        Some(Self {
            minter,
            ends,
            owners,
            done,
        })
    }

    /// The Notification vfsd sets the owners notices on.
    pub const fn owners(&self) -> u64
    {
        self.owners
    }

    /// Take the bits pending on the owners Notification, read as vfsd's
    /// notice by the parser rule, bits vfsd does not set logged: whether a
    /// notice was pending. Any notice is followed by a read of the state,
    /// which decides what changed.
    pub fn take_notice(&self) -> bool
    {
        let Ok(bits) = syscall::notification_try_wait(self.owners)
        else
        {
            return false;
        };
        match OwnersNotice::from_bits(bits)
        {
            Some(notice) => std::os::seraph::log!(debug: "owners notice {notice:?}"),
            None =>
            {
                std::os::seraph::log!(warn: "an owners notice carried bits {bits:#x} vfsd does not set");
            }
        }
        true
    }

    /// vfsd's state of `/data/owners` (`OWNERS_STATE`), read by the parser
    /// rule; `None`, logged, when the call fails or the reply is malformed.
    pub fn owners_state(&self) -> Option<OwnersState>
    {
        let reply = call(self.minter, &minter_message(&MinterRequest::OwnersState)).ok()?;
        let state = OwnersState::from_reply(&reply);
        delete_caps(&reply);
        if state.is_none()
        {
            std::os::seraph::log!(warn: "vfsd's owners state reply was malformed ({:#x})", reply.label);
        }
        state
    }

    /// Slots [`Self::open`] takes beyond what the session keeps: the
    /// receive-only copy, the SEND minted from the parent and the charge
    /// handle, alive together until vfsd's reply.
    pub const OPEN_SLOTS: u64 = 3;

    /// Open a session with vfsd, its record page charged to the node
    /// `node`: make its endpoint and keep the original, derive the
    /// receive-only copy and the `SEND|GRANT` parent, hand vfsd the copy, a
    /// `SEND|GRANT` derived from the parent and a charge-only handle to the
    /// node (`OPEN_SESSION`), and ask for its root at `/` (`PATH_ROOT`). The
    /// code `CREATE_FAILED` carries on a failure, vfsd's own or 0, nothing
    /// left made and a session vfsd opened closed ([`Self::close`]).
    pub fn open(&self, node: u64) -> Result<Opened, u64>
    {
        let endpoint = std::os::seraph::create_endpoint().ok_or(0u64)?;
        let receive = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_RECEIVE).unwrap_or(0);
        let parent = self
            .done
            .make(|| syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT).ok())
            .unwrap_or(0);
        let unmade = |code: u64| {
            self.done.end(parent);
            delete(receive);
            delete(endpoint);
            code
        };
        if receive == 0 || parent == 0
        {
            return Err(unmade(0));
        }
        let mint =
            syscall::cap_derive(parent, syscall::RIGHTS_EP_SEND_GRANT).map_err(|_| unmade(0))?;
        let charge = charge_handle(node)
            .inspect_err(|_| delete(mint))
            .map_err(unmade)?;
        let open = minter_message(&MinterRequest::Open {
            receive,
            mint,
            charge,
        });
        let reply = call(self.minter, &open);
        // The caps vfsd received have stale handles, whose delete the kernel
        // refuses; a call that failed before delivery left them here.
        for cap in [mint, charge]
        {
            delete(cap);
        }
        let reply = reply.map_err(|_| unmade(0))?;
        delete_caps(&reply);
        let session = match (reply.label, SessionId::from_word(reply.word(0)))
        {
            (vfsd_errors::SUCCESS, Some(id)) => id.word(),
            (vfsd_errors::SUCCESS, None) => return Err(unmade(0)),
            (code, _) => return Err(unmade(code)),
        };
        // vfsd holds the receive side from here on; sessiond's copy goes.
        delete(receive);
        let opened = Opened {
            endpoint,
            parent,
            session,
            root: 0,
        };
        let root = RootPath::new(ROOT_PATH).ok_or(0u64).and_then(|path| {
            self.root_of(&MinterRequest::PathRoot {
                session: SessionId::from_word(session).ok_or(0u64)?,
                rights: NamespaceRights::ALL.raw(),
                path,
            })
        });
        match root
        {
            Ok(root) => Ok(Opened { root, ..opened }),
            Err(code) =>
            {
                self.close(&opened, &[]);
                Err(code)
            }
        }
    }

    /// The root of the owner `owner`'s directory under `/data/owners` that
    /// vfsd mints on the session `session` (`OWNER_ROOT`), making the
    /// directory when it is absent, or the code vfsd refused it with
    /// (`vfsd_errors::NO_MOUNT` while no mount is at `/data/owners`; 0 when
    /// the call failed).
    pub fn owner_root(&self, session: u64, owner: [u8; 16]) -> Result<u64, u64>
    {
        self.owner_root_at(session, owner, NamespaceRights::ALL)
    }

    /// [`Self::owner_root`] at the rights `rights`: a space's root, at the
    /// rights of its grant (`crate::spaces`).
    pub fn owner_root_at(
        &self,
        session: u64,
        owner: [u8; 16],
        rights: NamespaceRights,
    ) -> Result<u64, u64>
    {
        let session = SessionId::from_word(session).ok_or(0u64)?;
        self.root_of(&MinterRequest::OwnerRoot {
            session,
            rights: rights.raw(),
            owner: vl::OwnerId(owner),
        })
    }

    /// The crash-read capability of the session `session`: the read-only root
    /// vfsd mints on it at [`CRASH_PATH`] (`PATH_ROOT`), every owner's cores,
    /// or the code vfsd refused it with (0 when the call failed). Minted on
    /// the session's endpoint, it ends with the session wherever it went
    /// ([`Self::close`]).
    pub fn crash_root(&self, session: u64) -> Result<u64, u64>
    {
        let session = SessionId::from_word(session).ok_or(0u64)?;
        let path = RootPath::new(CRASH_PATH).ok_or(0u64)?;
        self.root_of(&MinterRequest::PathRoot {
            session,
            rights: NamespaceRights::from_raw(CRASH_READ).raw(),
            path,
        })
    }

    /// The root a `PATH_ROOT` or `OWNER_ROOT` request mints, or the code
    /// vfsd refused it with (0 when the call failed or the reply carried no
    /// root). Sent again after a `BUSY`, which vfsd gives while a sleep holds
    /// the disks to keep a thread free (services/vfsd/docs/namespace-composition.md
    /// § A held disk). Only devmgr's word that a sleep is under way extends that
    /// past [`ROOT_BUSY_WAIT_MS`]: a `BUSY` that goes on without one is the
    /// refusal then.
    fn root_of(&self, request: &MinterRequest) -> Result<u64, u64>
    {
        let message = minter_message(request);
        until_admitted(
            crate::sleeps::clock(),
            Duration::from_millis(ROOT_BUSY_WAIT_MS),
            || {
                let reply = call(self.minter, &message).map_err(|_| 0u64)?;
                match (reply.label, reply.caps())
                {
                    (vfsd_errors::SUCCESS, &[root]) => Ok(root),
                    (code, _) =>
                    {
                        delete_caps(&reply);
                        Err(
                            if code == vfsd_errors::SUCCESS
                            {
                                0
                            }
                            else
                            {
                                code
                            },
                        )
                    }
                }
            },
            |root| *root == Err(vfsd_errors::BUSY),
        )
    }

    /// Close the session `opened` names, whose roots sessiond holds in
    /// `roots`: end the parent, and with it every capability vfsd minted
    /// for it wherever it went, delete the roots, and post the
    /// session's id and the endpoint's original to the end queue, on which
    /// the end thread tells vfsd and deletes the original. No call: any
    /// thread, the stop thread's included, closes a session without waiting
    /// on vfsd.
    pub fn close(&self, opened: &Opened, roots: &[u64])
    {
        self.done.end(opened.parent);
        for &root in roots
        {
            delete(root);
        }
        if opened.endpoint == 0
        {
            return;
        }
        let entry = EventEntry {
            payload: opened.session,
            tag: opened.endpoint,
        };
        if let Err(e) = syscall::event_post_entry(self.ends, entry)
        {
            // vfsd keeps the session until sessiond's next instance resets
            // its sessions; its capabilities end above.
            std::os::seraph::log!(warn: "a vfsd session's end was not queued, err={e}");
            delete(opened.endpoint);
        }
    }

    /// The end thread: for each session the end queue holds, tell vfsd it
    /// ended (`END_SESSION`), then delete its endpoint's original. Never
    /// returns.
    pub fn serve_ends(&self) -> !
    {
        loop
        {
            let entry = match syscall::event_recv_entry(self.ends, 0)
            {
                Ok(entry) => entry,
                Err(e) if e == SyscallError::Interrupted as i64 => continue,
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "end queue receive failed, err={e}");
                    let _ = syscall::thread_sleep(crate::WAIT_RETRY_MS);
                    continue;
                }
            };
            if let Some(session) = SessionId::from_word(entry.payload)
            {
                let _ = request(self.minter, &MinterRequest::End { session }, "END_SESSION");
            }
            delete(entry.tag);
        }
    }
}

/// Send `request` on the minter `minter`: its reply when it is
/// `SUCCESS`, its caps deleted; `None`, logged as `what`, otherwise.
fn request(minter: u64, request: &MinterRequest, what: &str) -> Option<IpcMessage>
{
    let msg = minter_message(request);
    let reply = call(minter, &msg);
    for &cap in msg.caps()
    {
        delete(cap);
    }
    match reply
    {
        Ok(reply) =>
        {
            delete_caps(&reply);
            if reply.label == vfsd_errors::SUCCESS
            {
                return Some(reply);
            }
            std::os::seraph::log!(warn: "vfsd refused {what} ({:#x})", reply.label);
            None
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{what} to vfsd failed, err={e}");
            None
        }
    }
}

/// A charge-only handle to the node `node` names (memmgr's
/// `NODE_CHARGE_HANDLE`), or memmgr's code (0 when the call failed).
pub(crate) fn charge_handle(node: u64) -> Result<u64, u64>
{
    let reply =
        call(node, &IpcMessage::new(memmgr_labels::NODE_CHARGE_HANDLE)).map_err(|_| 0u64)?;
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[handle]) => Ok(handle),
        (code, _) =>
        {
            delete_caps(&reply);
            Err(
                if code == memmgr_errors::SUCCESS
                {
                    0
                }
                else
                {
                    code
                },
            )
        }
    }
}

/// Delete every cap `reply` carries.
fn delete_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        delete(cap);
    }
}

/// Delete `cap` when it is not 0.
fn delete(cap: u64)
{
    if cap != 0
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Whether vfsd's report `state` finds a mount at `/data/owners`.
pub const fn mount_of(state: &OwnersState) -> OwnersMount
{
    if state.present
    {
        OwnersMount::Mounted
    }
    else
    {
        OwnersMount::Absent
    }
}
