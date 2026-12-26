// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/ipc_util/gate.rs

//! The refusals of a server's request gate (`ipc::gate`), seen through a cap
//! on the endpoint the server gates and the table it gates it by.
//!
//! A [`GateCheck`] names the table, the cap and the server, and each of its
//! checks sends one request the gate refuses, built from the table's rows of
//! the label: a label with no row, a data word or a capability more or fewer
//! than its rows admit, a badge of a kind the label has no row for, and a badge
//! without the row's right. Each check fails the phase unless the reply is the
//! gate's refusal for that reason and carries no cap. The requests carry the
//! Receive right of fresh endpoints, and a check also fails unless each of them is gone once the
//! refusal is seen: a call on an endpoint no capability may receive on fails at
//! once with `NoReceiver` (docs/ipc-design.md § Endpoints). On a cap without
//! `GRANT`, whose calls the kernel lets carry no capability, a request carries
//! none; the gate checks the capability count last, so only the refusal of too
//! many capabilities needs `GRANT`.
//!
//! The gate answers a fault message it refuses with the kernel's kill reply,
//! which carries no reason, since the kernel reads any other reply to a fault as
//! an answer to it. No call can carry the fault label (core/kernel/docs/syscalls.md
//! § `SYS_IPC_CALL`), so that check has a thread of svctest's fault on the cap.

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::sync::mpsc;
use std::time::Duration;

use ipc::IpcMessage;
use ipc::gate::{Layout, REQUEST_REFUSED, Refusal, Row, Table, refusal_of};
use namespace_protocol::driver::{self, DriverLayout, DriverOp};
use syscall_abi::{FAULT_CLASS_VM, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, SyscallError};

/// Bound on the call that checks an endpoint has no Receive right left: a
/// bound for a hang, not a timing. The call fails at once with `NoReceiver`,
/// and waits the bound out only when the server kept the Receive right.
const PROBE_BOUND_MS: u32 = 30_000;

/// Bound on the refusal of a fault: a bound for a hang, not a timing. The
/// thread that faults is answered once, and waits the bound out only when the
/// server's reply had it fault again.
const FAULT_BOUND: Duration = Duration::from_secs(30);

/// Stack the thread that faults has backed before it starts, so that it takes no
/// fault but the one it makes while its faults go to the server: past the two
/// syscalls it makes then.
const FAULT_STACK_TOUCH: usize = 16 * 1024;

/// Bytes the faulting syscall asks for.
const FAULT_LEN: usize = 8;

/// What [`fault_through`] saw.
struct FaultThrough
{
    /// The bind of the thread's virtual-memory class to the server's endpoint.
    bound: Result<(), i64>,
    /// The syscall whose copy faulted.
    copied: Result<u64, i64>,
    /// The bind back to memmgr.
    back: Result<(), i64>,
}

/// Bind this thread's virtual-memory class to `send`, have the kernel write to
/// the page at `va`, and bind the class back to memmgr. The thread's stack is
/// backed, and nothing here allocates, so no other fault of its reaches the
/// server.
fn fault_through(send: u64, va: u64) -> FaultThrough
{
    let own = std::os::seraph::thread::current_thread_cap();
    let pager = startup_info().pager_endpoint_cap;
    let bound = syscall::thread_set_fault_handler(own, send, FAULT_CLASS_VM);
    // SAFETY: `va` is a page this process reserved and backs with nothing, so
    // no reference covers it, and the kernel refuses the copy unless the
    // handler bound above resolves its fault.
    let copied = unsafe { syscall::getrandom_raw(va as *mut u8, FAULT_LEN) };
    let back = syscall::thread_set_fault_handler(own, pager, FAULT_CLASS_VM);
    FaultThrough {
        bound,
        copied,
        back,
    }
}

/// The gate of one endpoint, as a phase checks its refusals.
pub struct GateCheck<'a, Op: 'static, L>
{
    /// The table the server decides the endpoint's requests by.
    pub table: &'a Table<Op, L>,
    /// A cap that may send on the endpoint, whose badge is the one the checks
    /// send on.
    pub send: u64,
    /// The endpoint, as a failure names it.
    pub server: &'a str,
    /// The phase that checks it, as a failure names it.
    pub phase: &'a str,
}

/// The gate of `server`, which serves namespace caps by the fs-driver
/// protocol's table, seen through `send` by `phase`.
pub const fn driver_gate<'a>(
    send: u64,
    server: &'a str,
    phase: &'a str,
) -> GateCheck<'a, DriverOp, DriverLayout>
{
    GateCheck {
        table: &driver::TABLE,
        send,
        server,
        phase,
    }
}

impl<Op: Copy, L: Layout> GateCheck<'_, Op, L>
{
    /// A label the table has no row for is refused as unknown.
    pub fn refuses_unknown_label(&self)
    {
        let label = (0..=u64::MAX)
            .find(|&label| self.rows(label).next().is_none())
            .unwrap_or_else(|| {
                panic!("{}: {}'s table serves every label", self.phase, self.server)
            });
        self.refuses_other_label(label);
    }

    /// `label`, which another endpoint serves and this one's table has no row
    /// for, is refused as unknown.
    pub fn refuses_other_label(&self, label: u64)
    {
        self.refuses_probed(label, 0, MSG_CAP_SLOTS_MAX, Refusal::UnknownLabel);
    }

    /// `label` with one data word fewer than its rows ask is refused for its
    /// word count.
    pub fn refuses_too_few_words(&self, label: u64)
    {
        let (words, caps) = self.least(label);
        let fewer = words.checked_sub(1).unwrap_or_else(|| {
            panic!(
                "{}: {}'s label {label:#x} asks for no data word",
                self.phase, self.server
            )
        });
        self.refuses_probed(label, fewer, caps, Refusal::WordCount);
    }

    /// `label` with one data word more than its rows admit, as a client of a
    /// protocol that began each request with a version word sent it, is
    /// refused for its word count.
    pub fn refuses_extra_words(&self, label: u64)
    {
        let (_, caps) = self.least(label);
        let most = self
            .rows(label)
            .map(|row| usize::from(row.words.most()))
            .max();
        let words = most.unwrap_or(0).saturating_add(1);
        assert!(
            words <= MSG_DATA_WORDS_MAX,
            "{}: {}'s label {label:#x} admits every data word a message carries",
            self.phase,
            self.server
        );
        self.refuses_probed(label, words, caps, Refusal::WordCount);
    }

    /// `label` with one capability fewer than its rows ask is refused for its
    /// capability count.
    pub fn refuses_too_few_caps(&self, label: u64)
    {
        let (words, caps) = self.least(label);
        let fewer = caps.checked_sub(1).unwrap_or_else(|| {
            panic!(
                "{}: {}'s label {label:#x} asks for no capability",
                self.phase, self.server
            )
        });
        self.refuses_probed(label, words, fewer, Refusal::CapCount);
    }

    /// `label` with one capability more than its rows admit is refused for its
    /// capability count. The cap must carry `GRANT`.
    pub fn refuses_extra_caps(&self, label: u64)
    {
        let (words, _) = self.least(label);
        let most = self
            .rows(label)
            .map(|row| usize::from(row.caps.most()))
            .max();
        let caps = most.unwrap_or(0).saturating_add(1);
        assert!(
            caps <= MSG_CAP_SLOTS_MAX,
            "{}: {}'s label {label:#x} admits every capability a message carries",
            self.phase,
            self.server
        );
        assert!(
            self.grants(),
            "{}: the cap on {} carries no GRANT",
            self.phase,
            self.server
        );
        self.refuses_probed(label, words, caps, Refusal::CapCount);
    }

    /// `label`, whole, is refused for the kind of the cap's badge, which none
    /// of the label's rows is for.
    pub fn refuses_wrong_kind(&self, label: u64)
    {
        let (words, caps) = self.least(label);
        self.refuses_probed(label, words, caps, Refusal::WrongKind);
    }

    /// `label`, whole, is refused for the right the cap's badge lacks.
    pub fn refuses_missing_right(&self, label: u64)
    {
        let (words, caps) = self.least(label);
        self.refuses_probed(label, words, caps, Refusal::MissingRight);
    }

    /// A fault delivered on the cap, whose badge the table serves no fault on,
    /// is refused with `FAULT_REPLY_KILL`: a thread of svctest's binds its
    /// virtual-memory class to the endpoint, as any holder of a cap on it may,
    /// and has the kernel write to a page nothing backs. A refusal fails that
    /// syscall with `InvalidAddress` and leaves the thread running
    /// (docs/fault-handling.md § Kernel Copies). Any reply the kernel reads as
    /// a resume makes the thread fault again without end, which
    /// [`FAULT_BOUND`] turns into a failure.
    pub fn refuses_fault(&self)
    {
        let (send, phase, server) = (self.send, self.phase, self.server);
        let page = std::os::seraph::reserve_pages(1)
            .unwrap_or_else(|e| panic!("{phase}: reserving a page to fault on failed: {e:?}"));
        let va = page.va_start();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .spawn_backed::<FAULT_STACK_TOUCH, _, _>(move || {
                let _ = tx.send(fault_through(send, va));
            })
            .unwrap_or_else(|e| panic!("{phase}: spawning the faulting thread failed: {e}"));
        let seen = rx.recv_timeout(FAULT_BOUND).unwrap_or_else(|e| {
            panic!("{phase}: {server} did not refuse a fault within {FAULT_BOUND:?} ({e})")
        });
        let _ = thread.join();
        std::os::seraph::unreserve_pages(page);
        assert_eq!(
            seen.bound,
            Ok(()),
            "{phase}: binding a thread's faults to {server}"
        );
        assert_eq!(
            seen.copied,
            Err(SyscallError::InvalidAddress as i64),
            "{phase}: {server} did not refuse a fault"
        );
        assert_eq!(
            seen.back,
            Ok(()),
            "{phase}: binding a thread's faults back to memmgr"
        );
    }

    /// The request of `label` with the data words `words` and the
    /// capabilities `caps` is refused for `reason`, by a reply that carries no
    /// cap. The gate deletes `caps`. Its own frame holds the message.
    #[inline(never)]
    fn refuses(&self, label: u64, words: &[u64], caps: &[u64], reason: Refusal)
    {
        let mut builder = IpcMessage::builder(label).words(0, words);
        for &held in caps
        {
            builder = builder.cap(held);
        }
        let (phase, server) = (self.phase, self.server);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(self.send, &builder.build(), ipc_buf) }
            .unwrap_or_else(|e| panic!("{phase}: call of {server}'s label {label:#x} failed: {e}"));
        assert_eq!(
            (reply.label, refusal_of(&reply)),
            (REQUEST_REFUSED, Some(reason)),
            "{phase}: {server}'s label {label:#x} with {} data words and {} caps replied {:#x} \
             with data[0] {}",
            words.len(),
            caps.len(),
            reply.label,
            reply.word(0)
        );
        assert!(
            reply.caps().is_empty(),
            "{phase}: the refusal of {server}'s label {label:#x} carried a cap"
        );
    }

    /// Whether the cap carries `GRANT`, without which the kernel refuses a call
    /// that carries a capability.
    fn grants(&self) -> bool
    {
        let info = syscall::cap_info(self.send, syscall::CAP_INFO_TAG_RIGHTS).unwrap_or_else(|e| {
            panic!(
                "{}: reading the rights of the cap on {} failed: {e}",
                self.phase, self.server
            )
        });
        info & syscall::RIGHTS_EP_GRANT != 0
    }

    /// The table's rows of `label`.
    fn rows(&self, label: u64) -> impl Iterator<Item = &'static Row<Op>>
    {
        self.table
            .rows()
            .iter()
            .filter(move |row| row.matches(label))
    }

    /// The fewest data words and the fewest capabilities every row of `label`
    /// admits.
    fn least(&self, label: u64) -> (usize, usize)
    {
        let words = self
            .rows(label)
            .map(|row| usize::from(row.words.least()))
            .max();
        let caps = self
            .rows(label)
            .map(|row| usize::from(row.caps.least()))
            .max();
        words.zip(caps).unwrap_or_else(|| {
            panic!(
                "{}: {}'s table has no row for label {label:#x}",
                self.phase, self.server
            )
        })
    }

    /// The request of `label` with `words` zero words and the Receive rights
    /// of `caps` fresh endpoints, none on a cap without `GRANT`, is refused for
    /// `reason`, and each Receive right is gone once it is.
    fn refuses_probed(&self, label: u64, words: usize, caps: usize, reason: Refusal)
    {
        let (phase, server) = (self.phase, self.server);
        let caps = if self.grants() { caps } else { 0 };
        let mut probes = Vec::with_capacity(caps);
        let mut carried = Vec::with_capacity(caps);
        for _ in 0..caps
        {
            let endpoint = std::os::seraph::create_endpoint()
                .unwrap_or_else(|| panic!("{phase}: creating a probe endpoint failed"));
            probes.push(
                syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
                    .unwrap_or_else(|e| panic!("{phase}: deriving a probe's Send cap failed: {e}")),
            );
            carried.push(endpoint);
        }
        self.refuses(label, &vec![0; words], &carried, reason);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        for (slot, probe) in probes.into_iter().enumerate()
        {
            // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
            let answer = unsafe {
                ipc::ipc_call_timeout(probe, &IpcMessage::new(0), ipc_buf, PROBE_BOUND_MS)
            };
            assert_eq!(
                answer.map(|reply| reply.label),
                Err(SyscallError::NoReceiver as i64),
                "{phase}: {server} kept caps[{slot}] of the refused label {label:#x}"
            );
            let _ = syscall::cap_delete(probe);
        }
    }
}
