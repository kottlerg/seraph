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
//! A refused fault message is answered with the kernel's kill reply, which
//! carries no reason, since the kernel reads any other reply to a fault as an
//! answer to it.

use ipc::IpcMessage;
use ipc::gate::{FAULT_WORDS, Layout, REQUEST_REFUSED, Refusal, Row, Table, refusal_of};
use namespace_protocol::driver::{self, DriverLayout, DriverOp};
use syscall_abi::{
    FAULT_LABEL, FAULT_REPLY_KILL, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, SyscallError,
};

/// Bound on the call that checks an endpoint has no Receive right left: a
/// bound for a hang, not a timing. The call fails at once with `NoReceiver`,
/// and waits the bound out only when the server kept the Receive right.
const PROBE_BOUND_MS: u32 = 30_000;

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

    /// A forged fault message, on a badge the table serves no fault on, is
    /// refused.
    pub fn refuses_fault(&self)
    {
        let words = usize::from(FAULT_WORDS.most());
        self.refused_probed(FAULT_LABEL, words, MSG_CAP_SLOTS_MAX, None);
    }

    /// The request of `label` with the data words `words` and the
    /// capabilities `caps` is refused for `reason`, `None` for the refusal of a
    /// fault message, by a reply that carries no cap. The gate deletes `caps`.
    /// Its own frame holds the message.
    #[inline(never)]
    fn refuses(&self, label: u64, words: &[u64], caps: &[u64], reason: Option<Refusal>)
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
            (reason.map_or(FAULT_REPLY_KILL, |_| REQUEST_REFUSED), reason),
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
        self.refused_probed(label, words, caps, Some(reason));
    }

    /// [`Self::refuses_probed`], `reason` `None` for the refusal of a fault
    /// message.
    fn refused_probed(&self, label: u64, words: usize, caps: usize, reason: Option<Refusal>)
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
