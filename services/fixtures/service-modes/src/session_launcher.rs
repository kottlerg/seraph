// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/service-modes/src/session_launcher.rs

//! The session-launcher test fixture: a supervised service created with a session
//! creator, which relays the requests on its service endpoint to procmgr
//! through it, and installs the views of children made by
//! `CREATE_FROM_APP` through view installers it mints with it
//! (services/fixtures/service-modes/README.md#session-launcher; the protocol
//! is `ipc::session_launcher_labels`).
//!
//! svcmgr delivers the receive side of the service endpoint of the name the
//! recipe provides, `ipc::session_launcher_labels::NAME`, in bootstrap slot
//! 0, and the session creator its recipe's `session_creator = yes` asks for
//! in the slot after it. The fixture's main thread serves the service
//! endpoint. The SENDs it grants are on an endpoint of its own, which a
//! second thread serves, since a receive-only cap mints no SEND: each badged
//! with the slot that holds its grant, which both threads reach under one
//! lock.
//!
//! svctest's `procmgr_app_create` phase starts an app's hidden entry through
//! the fixture, which the session creator's `HIDDEN_ENTRY` right admits, and
//! sends a label the kind does not serve, which procmgr's request gate
//! refuses; svctest's app phases have each app child's view installed
//! through it before the child starts.

use std::sync::{Arc, Mutex, MutexGuard};

use ipc::badge::{Badge, Kind, Rights};
use ipc::procmgr_labels::{
    INSTALL_ABORT, INSTALL_COMMIT, MINT_VIEW_INSTALLER, VIEW_BUNDLE, VIEW_CWD, VIEW_ROOT,
};
use ipc::{IpcMessage, procmgr_errors, session_launcher_labels as launcher};

/// Bytes of stack the fixture touches at start, below its loop's frame.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

/// The kind of a granted SEND's badge on the grants endpoint: a plain client
/// badge, whose identity names the grant.
const GRANT_KIND: Kind = Kind::new::<0>();

/// The bits of a granted SEND's identity that hold its slot's generation;
/// the bits below hold the slot plus one, so no identity is zero.
const GENERATION_SHIFT: u32 = 8;

pub fn main() -> !
{
    std::os::seraph::log::register_name(b"session-launcher");
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    // Slot 0 is the service endpoint; the recipe seeds nothing and takes no
    // authority cap, so the session creator follows.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let [service, session_creator] =
        unsafe { ipc::bootstrap::request_slots::<2>(info.creator_endpoint, ipc_buf) }
            .unwrap_or([0; 2]);
    let grants = std::os::seraph::create_endpoint().unwrap_or(0);
    if service == 0 || session_creator == 0 || grants == 0
    {
        std::os::seraph::log!(
            error: "no endpoint (service {}, session creator {}, grants {})",
            service != 0,
            session_creator != 0,
            grants != 0
        );
        syscall::thread_exit();
    }
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let fixture = Arc::new(Fixture {
        session_creator,
        grants,
        slots: Mutex::new([Slot::FREE; launcher::SLOTS]),
    });
    let granted = Arc::clone(&fixture);
    if std::thread::Builder::new()
        .spawn(move || granted.serve_grants())
        .is_err()
    {
        std::os::seraph::log!(error: "no thread for the grants endpoint");
        syscall::thread_exit();
    }
    std::os::seraph::log!("serving");
    fixture.serve(service, ipc_buf)
}

/// [`ipc::recv_guard::RecvGuard`] hook of the fixture's receive loops: log
/// the first failure of a streak and the fatal one.
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            std::os::seraph::log!(warn: "ipc_recv failing, err={err}");
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            std::os::seraph::log!(error: "ipc_recv wedged, err={err}");
        }
    }
}

/// A grant's slot: the view installer whose root is the child the grant
/// went to, and the generation its granted SEND's badge carries.
#[derive(Clone, Copy)]
struct Slot
{
    /// The installer; `0` while the slot is free.
    installer: u64,
    /// Bumped when the slot is freed, so the SEND an earlier grant put in a
    /// granted table names no later grant.
    generation: u8,
}

impl Slot
{
    const FREE: Slot = Slot {
        installer: 0,
        generation: 0,
    };
}

/// The fixture's state, which its two threads share.
struct Fixture
{
    /// The session creator, procmgr's SEND of that kind.
    session_creator: u64,
    /// The endpoint the granted SENDs are on, which the second thread serves.
    grants: u64,
    /// The grants. An install through a slot's installer runs under the lock,
    /// so a release waits for it.
    slots: Mutex<[Slot; launcher::SLOTS]>,
}

impl Fixture
{
    /// The grants, under the lock; a thread that panicked holding it left
    /// them whole, since each change is one assignment.
    fn slots(&self) -> MutexGuard<'_, [Slot; launcher::SLOTS]>
    {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The main thread: serve the service endpoint, the fixture's own labels
    /// here and every other label relayed to procmgr.
    fn serve(&self, service: u64, ipc_buf: *mut u64) -> !
    {
        serve_loop(service, ipc_buf, |msg| {
            if !launcher::is_fixture_label(msg.label)
            {
                return self.relay(msg, ipc_buf);
            }
            let answer = match msg.label
            {
                launcher::INSTALL => self.install(msg, ipc_buf),
                launcher::RELEASE => self.release(msg),
                _ => Err(launcher::REFUSED),
            };
            // A request's caps the handler did not move are freed.
            forget_sent(msg.caps(), None);
            answer.unwrap_or_else(IpcMessage::new)
        })
    }

    /// The second thread: serve the grants endpoint, whose SENDs the
    /// fixture put in granted tables.
    fn serve_grants(&self) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        serve_loop(self.grants, ipc_buf, |msg| {
            let answer = match (msg.label, granted_slot(msg.badge))
            {
                (launcher::INSTALL_CHILD, Some(slot)) => self.install_child(msg, slot, ipc_buf),
                (launcher::PROBE, Some(slot)) if msg.caps().is_empty() =>
                {
                    self.granted_installer(slot).map(|_| {
                        IpcMessage::builder(procmgr_errors::SUCCESS)
                            .word(0, slot_word(slot.0))
                            .build()
                    })
                }
                _ => Err(launcher::REFUSED),
            };
            forget_sent(msg.caps(), None);
            answer.unwrap_or_else(IpcMessage::new)
        })
    }

    /// Relay `msg` to procmgr through the session creator: procmgr's reply,
    /// or [`launcher::RELAY_FAILED`] when the call failed. A `BUSY` refusal
    /// is relayed as it came, the request's caps with it, for the requester
    /// to ask again (`ipc::procmgr_busy`).
    fn relay(&self, msg: &IpcMessage, ipc_buf: *mut u64) -> IpcMessage
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(self.session_creator, msg, ipc_buf) };
        forget_sent(msg.caps(), reply.as_ref().ok());
        reply.unwrap_or_else(|e| {
            std::os::seraph::log!(warn: "relay of label {:#x} failed, err={e}", msg.label);
            IpcMessage::new(launcher::RELAY_FAILED)
        })
    }

    /// The installer of the grant `(slot, generation)` names, while the slot
    /// still holds that grant.
    fn granted_installer(&self, (slot, generation): (usize, u8)) -> Result<u64, u64>
    {
        self.slots()
            .get(slot)
            .filter(|held| held.installer != 0 && held.generation == generation)
            .map(|held| held.installer)
            .ok_or(launcher::REFUSED)
    }

    /// [`launcher::INSTALL`]; the reply, or the code to reply alone.
    fn install(&self, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<IpcMessage, u64>
    {
        let flags = msg.word(0);
        let staged = [VIEW_ROOT, VIEW_CWD, VIEW_BUNDLE]
            .into_iter()
            .filter(|&flag| flags & flag != 0)
            .count();
        let Some((&[child], view)) = msg.caps().split_at_checked(1)
        else
        {
            return Err(launcher::REFUSED);
        };
        if flags & !launcher::INSTALL_FLAGS != 0 || msg.words().len() != 1 || view.len() != staged
        {
            return Err(launcher::REFUSED);
        }
        let mut next = view.iter().copied();
        let mut take = |flag: u64| (flags & flag != 0).then(|| next.next()).flatten();
        let staged = (take(VIEW_ROOT), take(VIEW_CWD), take(VIEW_BUNDLE));
        if flags & launcher::GRANT_INSTALLS == 0
        {
            let installer = mint(self.session_creator, child, ipc_buf)?;
            let outcome = install_view(installer, child, staged, None, ipc_buf);
            let _ = syscall::cap_delete(installer);
            return outcome.map(|()| IpcMessage::new(procmgr_errors::SUCCESS));
        }
        // The slot is taken for the whole install, so no other install takes
        // it meanwhile.
        let mut slots = self.slots();
        let (index, slot) = slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.installer == 0)
            .ok_or(launcher::REFUSED)?;
        let send = granted_send(self.grants, index, slot.generation)?;
        let installer = mint(self.session_creator, child, ipc_buf).inspect_err(|_| {
            let _ = syscall::cap_delete(send);
        })?;
        let outcome = install_view(installer, child, staged, Some(send), ipc_buf);
        if outcome.is_ok()
        {
            slot.installer = installer;
        }
        drop(slots);
        match outcome
        {
            Ok(()) => Ok(IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, slot_word(index))
                .build()),
            Err(code) =>
            {
                let _ = syscall::cap_delete(installer);
                Err(code)
            }
        }
    }

    /// [`launcher::RELEASE`]; the reply, or the code to reply alone.
    fn release(&self, msg: &IpcMessage) -> Result<IpcMessage, u64>
    {
        if msg.words().len() != 1 || !msg.caps().is_empty()
        {
            return Err(launcher::REFUSED);
        }
        let mut slots = self.slots();
        let slot = usize::try_from(msg.word(0))
            .ok()
            .and_then(|index| slots.get_mut(index))
            .filter(|slot| slot.installer != 0)
            .ok_or(launcher::REFUSED)?;
        let _ = syscall::cap_delete(slot.installer);
        slot.installer = 0;
        slot.generation = slot.generation.wrapping_add(1);
        Ok(IpcMessage::new(procmgr_errors::SUCCESS))
    }

    /// [`launcher::INSTALL_CHILD`] on the grant `slot` names; the reply, or
    /// the code to reply alone.
    fn install_child(
        &self,
        msg: &IpcMessage,
        slot: (usize, u8),
        ipc_buf: *mut u64,
    ) -> Result<IpcMessage, u64>
    {
        let (&[child], true) = (msg.caps(), msg.words().is_empty())
        else
        {
            return Err(launcher::REFUSED);
        };
        // The install runs under the lock, so a release of the slot waits.
        let slots = self.slots();
        let installer = slots
            .get(slot.0)
            .filter(|held| held.installer != 0 && held.generation == slot.1)
            .map(|held| held.installer)
            .ok_or(launcher::REFUSED)?;
        let outcome = install_view(installer, child, (None, None, None), None, ipc_buf);
        drop(slots);
        outcome.map(|()| IpcMessage::new(procmgr_errors::SUCCESS))
    }
}

/// Serve each request on `endpoint` with `serve`, on this thread's IPC
/// buffer `ipc_buf`, deleting a request's caps it did not move.
fn serve_loop(
    endpoint: u64,
    ipc_buf: *mut u64,
    mut serve: impl FnMut(&IpcMessage) -> IpcMessage,
) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let msg = match unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        let reply = serve(&msg);
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        if unsafe { ipc::ipc_reply(&reply, ipc_buf) }.is_err()
        {
            // The caller is gone, or the transfer was refused: the
            // reply's caps are still here.
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
        }
    }
}

/// The grant a SEND on the grants endpoint names by its `badge`: its slot
/// and the slot's generation.
fn granted_slot(badge: u64) -> Option<(usize, u8)>
{
    let badge = Badge::from_raw(badge);
    if badge.kind() != GRANT_KIND || badge.rights() != Rights::NONE
    {
        return None;
    }
    let identity = badge.identity();
    let slot = usize::try_from(identity & 0xFF).ok()?.checked_sub(1)?;
    let generation = u8::try_from(identity >> GENERATION_SHIFT).ok()?;
    Some((slot, generation))
}

/// A SEND on the grants endpoint `grants` badged for the grant of slot
/// `index` at `generation`.
fn granted_send(grants: u64, index: usize, generation: u8) -> Result<u64, u64>
{
    let identity = (u64::from(generation) << GENERATION_SHIFT) | slot_word(index).saturating_add(1);
    let badge = Badge::new(GRANT_KIND, Rights::NONE, identity).ok_or(launcher::REFUSED)?;
    syscall::cap_derive_badge(grants, syscall::RIGHTS_EP_SEND_GRANT, badge.raw())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// A view installer over the child `launcher` names, minted through
/// `session_creator`; procmgr's code when it refused.
fn mint(session_creator: u64, launcher: u64, ipc_buf: *mut u64) -> Result<u64, u64>
{
    let msg = IpcMessage::builder(MINT_VIEW_INSTALLER)
        .cap(copy(launcher)?)
        .build();
    let reply = call(session_creator, &msg, ipc_buf).map_err(|_| launcher::REFUSED)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[installer]) => Ok(installer),
        (label, caps) =>
        {
            forget_sent(caps, None);
            Err(
                if label == procmgr_errors::SUCCESS
                {
                    launcher::REFUSED
                }
                else
                {
                    label
                },
            )
        }
    }
}

/// Install the view of the child `child` names through `installer`: open
/// it with `root`, `cwd` and `bundle`, grant `granted` as
/// [`launcher::INSTALLS_NAME`] when given, and commit it. procmgr's code of
/// the first round it refused, after an abort of the install opened. The
/// view's caps are gone afterwards, as `granted` is.
fn install_view(
    installer: u64,
    child: u64,
    (root, cwd, bundle): (Option<u64>, Option<u64>, Option<u64>),
    granted: Option<u64>,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    let opened = copy(child).and_then(|copied| {
        let open = ipc::procmgr_labels::install_open(copied, root, cwd, bundle);
        round(installer, &open, ipc_buf)
    });
    if opened.is_err()
    {
        if let Some(send) = granted
        {
            let _ = syscall::cap_delete(send);
        }
        return opened;
    }
    let rest = granted
        .map_or(Ok(()), |send| {
            let grants = copy(child).and_then(|copied| {
                ipc::procmgr_labels::install_grants(
                    copied,
                    &[launcher::INSTALLS_NAME.as_bytes()],
                    &[send],
                )
                .ok_or(launcher::REFUSED)
            });
            let outcome = grants.and_then(|msg| round(installer, &msg, ipc_buf));
            // A round refused before the grant leaves the SEND here.
            let _ = syscall::cap_delete(send);
            outcome
        })
        .and_then(|()| {
            let commit = ipc::procmgr_labels::install_step(copy(child)?, INSTALL_COMMIT);
            round(installer, &commit, ipc_buf)
        });
    if rest.is_err()
        && let Ok(copied) = copy(child)
    {
        let abort = ipc::procmgr_labels::install_step(copied, INSTALL_ABORT);
        let _ = round(installer, &abort, ipc_buf);
    }
    rest
}

/// Send the `INSTALL_VIEW` round `msg` on `installer`; procmgr's code
/// when it refused the round.
fn round(installer: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<(), u64>
{
    let reply = call(installer, msg, ipc_buf).map_err(|_| launcher::REFUSED)?;
    forget_sent(reply.caps(), None);
    if reply.label == procmgr_errors::SUCCESS
    {
        Ok(())
    }
    else
    {
        Err(reply.label)
    }
}

/// Send procmgr `msg` through `target`, asking again while procmgr refuses
/// it `BUSY` (`ipc::procmgr_busy::call`, with no deadline): its answer, or
/// the call's error. The caps `msg` carries are gone afterwards, as
/// [`forget_sent`] says, and so are those a refusal carried back.
fn call(target: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<IpcMessage, i64>
{
    let mut sent = *msg;
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::procmgr_busy::call(target, &mut sent, ipc_buf, || None) };
    forget_sent(msg.caps(), reply.as_ref().ok());
    forget_sent(sent.caps(), reply.as_ref().ok());
    reply
}

/// Delete `sent`, the caps of a request: a cap the call moved has a stale
/// handle, whose delete fails, and one a refused transfer left here is freed.
/// A slot a cap of `reply` took is no request cap's any more
/// (docs/ipc-design.md § Message Format).
fn forget_sent(sent: &[u64], reply: Option<&IpcMessage>)
{
    let kept = reply.map_or(&[][..], IpcMessage::caps);
    for &cap in sent
    {
        if !kept.contains(&cap)
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// A copy of the handle `cap` for one request, which the request moves:
/// `MINT_VIEW_INSTALLER` and each `INSTALL_VIEW` round name the child by a
/// cap procmgr takes.
fn copy(cap: u64) -> Result<u64, u64>
{
    syscall::cap_derive(cap, syscall::RIGHTS_EP_SEND).map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// The slot `index` as a data word; [`launcher::SLOTS`] bounds it.
fn slot_word(index: usize) -> u64
{
    u64::try_from(index).unwrap_or(u64::MAX)
}
