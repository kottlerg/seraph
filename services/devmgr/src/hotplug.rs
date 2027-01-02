// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/hotplug.rs

//! PCI Express hotplug: the slots devmgr manages under a native-control
//! grant and the poller thread that watches their Slot Status, the slots
//! whose firmware drives hotplug and acpid's events for them, and the add and
//! removal jobs the control thread runs for each arrival and departure and its
//! check jobs for a card a sleep may have changed, as
//! [hotplug.md](../docs/hotplug.md) specifies. The register logic, the BAR
//! assignment and the poller's decisions are the host-tested
//! `firmware::hotplug`; this module maps the configuration pages and runs
//! them.

use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use firmware::acpid::{Address, Bridges, Osc, address};
use firmware::acpid_request::HotplugEvent;
use firmware::hotplug::{
    self as hp, Action, Admission, LINK_ACTIVE, LINK_STATUS, LastCard, SLOT_CONTROL, SLOT_STATUS,
    SLOTCTL_EVENT_ENABLES, SLOTSTA_COMMAND_COMPLETED, SLOTSTA_LATCHES, Slot, SlotState,
};
use firmware::pci_records::RecordState;
use firmware::scan::{ConfigSpace, MAX_BARS, PciDevice};
use firmware::turn::{HOTPLUG_JOBS, Turn};
use firmware::withdrawal::{Clear, WITHDRAWAL_WAIT};
use restart_budget::RestartBudget;
use std::os::seraph::thread::BuilderExt;
use syscall_abi::PAGE_SIZE;

use crate::acpi::Reply;
use crate::bind::{self, ConfigRegs};
use crate::withdrawal::Withdrawals;
use crate::{Registry, caps, settle};
use ipc::devmgr_errors as errors;
use ipc::devmgr_labels;

/// The step of the poller's waits for a Slot Control command and for a
/// link, in milliseconds.
const WAIT_STEP_MS: u64 = 10;

/// Where a slot's native-control grant stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grant
{
    /// No grant is known yet ([`hp::SlotGrant::Wait`]): the host bridge's
    /// `_OSC` result has not arrived, or withholds native control while
    /// devmgr does not know its platform description tables yet. Or a grant
    /// has come while devmgr's `CSpace` headroom is short
    /// ([`hp::held_grant`]), and a later turn settles it.
    Waiting,
    /// devmgr manages the slot: the poller watches it.
    Managed,
    /// The host bridge's `_OSC` withholds native hotplug control, or failed,
    /// and the platform description tables, known, grant none: the firmware
    /// drives the slot, and acpid posts its jobs from the firmware's
    /// `Notify`.
    Firmware,
    /// The slot could not be handed to the poller, or its BAR pages could not
    /// be held; devmgr acts on none of its events.
    Unmanaged,
}

/// A hotplug slot the boot scan found and devmgr may manage.
struct Candidate
{
    slot: Slot,
    grant: Grant,
    /// Whether the slot's grant has waited for devmgr's `CSpace` headroom,
    /// which is logged once.
    held_back: bool,
    /// The add jobs of acpid that recorded a function, whose binds each add a
    /// catalog entry kept for the boot: a slot has a budget of them, as a
    /// driver has of its restarts, so removal and add events in turn for a
    /// card that stays add entries no faster.
    adds: RestartBudget,
    /// Its removal job, from its start until the withdrawals it waits for are
    /// over ([`Hotplug::empty`]).
    leaving: Option<Leaving>,
    /// The last card taken from it, which a card present after a system sleep
    /// is compared with.
    last: LastCard,
}

/// A removal job that waits for the withdrawals of the drivers behind its slot.
struct Leaving
{
    owner: Owner,
    since: Instant,
    /// The drivers it withdrew.
    withdrawn: usize,
}

impl Leaving
{
    /// How long its owner is still kept waiting; `None` for one that is not:
    /// the poller, which waits for the slot's power off alone, and acpid once it
    /// was answered.
    fn left(&self) -> Option<Duration>
    {
        match self.owner
        {
            Owner::Acpi(_) => Some(WITHDRAWAL_WAIT.saturating_sub(self.since.elapsed())),
            Owner::Native | Owner::Answered => None,
        }
    }
}

/// A job the poller or acpid posts to the control thread, which runs the
/// jobs in the order they were posted, one at a time.
enum Job
{
    /// The card in slot `.0` (its index among the candidates) was powered
    /// up, or the firmware reports it present: record and bind the functions
    /// behind it ([`add`]).
    Added(usize, Owner),
    /// The card in slot `.0` is leaving: withdraw and remove the functions
    /// behind it ([`Hotplug::empty`]), then complete the job as its owner says.
    Removed(usize, Owner),
    /// The poller powered up slot `.0`, which was off as the machine slept:
    /// tell it whether the card is another one than the removed one
    /// ([`Hotplug::check`]).
    Check(usize),
}

/// Who posted a job, which is who drives the slot, and so how the job
/// completes.
enum Owner
{
    /// The poller, for a slot devmgr manages: a removal completes by telling
    /// the poller, which powers the slot off.
    Native,
    /// acpid, for a slot the firmware drives: the job completes with the
    /// reply sent here, after which acpid runs a removal's `_EJ0`.
    Acpi(mpsc::SyncSender<Reply>),
    /// acpid, whose removal job was answered before its end: it asks again
    /// before it runs `_EJ0`.
    Answered,
}

impl Owner
{
    /// Complete an acpid job with `reply`; a native job has none.
    fn reply(&self, reply: Reply)
    {
        if let Self::Acpi(to) = self
        {
            // The worker waits for its reply; one that is gone leaves
            // nothing to tell.
            let _ = to.send(reply);
        }
    }
}

/// A managed slot as the poller holds it.
struct Polled
{
    /// The slot's index among the candidates, which its jobs carry.
    index: usize,
    slot: Slot,
    /// A derivation of the port's configuration page cap.
    page: u64,
    /// What lay behind the slot when it was managed ([`behind`]).
    behind: hp::Behind,
    state: SlotState,
}

/// What the control thread tells the poller of a slot, each on the one channel,
/// so the poller learns of a card a sleep changed before the completion of the
/// removal that ran across the sleep.
enum Handed
{
    /// A slot to manage, taken over ([`take_over`]).
    Slot(Polled),
    /// After a system sleep, what lies behind the slot of this index, when it
    /// is not every recorded function as it was ([`Hotplug::recheck`]); or that
    /// its check job found another card ([`Hotplug::check`]).
    Slept(usize, hp::Behind),
    /// The removal or check job of the slot of this index completed, so the
    /// poller powers it off.
    Removed(usize),
}

/// devmgr's hotplug slots, the channel of the jobs, and the control thread's
/// ends of what it shares with the poller.
pub struct Hotplug
{
    candidates: Vec<Candidate>,
    /// The matching platform description table's `pcie_native_hotplug` once
    /// devmgr knows its tables (`Some(false)` when it knows there is none);
    /// `None` before ([`Hotplug::tables_known`]).
    platform_grant: Option<bool>,
    /// devmgr's own address space, which the poller maps pages in.
    aspace: u64,
    /// The control thread's job notification, which the poller signals
    /// with each job it posts.
    job_note: u64,
    /// What the control thread shares with the poller; `None` until the first
    /// slot is managed and the poller started.
    poller: Option<Poller>,
    /// The jobs' channel, which the poller and [`Hotplug::post_acpi`] post
    /// on.
    posted: mpsc::Sender<Job>,
    jobs: mpsc::Receiver<Job>,
}

/// The control thread's ends of what it shares with the poller.
struct Poller
{
    /// The slots to manage, those a sleep may have changed, and those whose
    /// removal or check job completed, in the order the poller is to take them.
    slots: mpsc::Sender<Handed>,
    /// Whether the poller leaves the slots alone, for a system sleep. The
    /// poller holds it for each pass over the slots, and the control thread
    /// only to change it, holding no other lock.
    paused: Arc<Mutex<bool>>,
}

impl Hotplug
{
    /// The hotplug slots of `found` devmgr may manage, none managed yet: a
    /// slot whose subtree holds an IOMMU unit's function (a record the IOMMU
    /// pass bound, which `records` holds bound before any other pass runs) is
    /// not, logged; a window that lies outside every boot aperture
    /// (`apertures`, each `(base, end)`) is closed, logged, since no BAR in it
    /// could be carved. `platform_grant` is the matching platform description
    /// table's grant when devmgr knows its tables already (a boot module's
    /// table matched), `None` when it does not yet.
    pub fn new(
        found: Vec<Slot>,
        records: &bind::Records,
        platform_grant: Option<bool>,
        apertures: &[(u64, u64)],
        job_note: u64,
        aspace: u64,
    ) -> Self
    {
        let iommu: Vec<Address> = records
            .pci
            .devices()
            .iter()
            .enumerate()
            .filter(|&(i, _)| records.pci.state(i) == Some(RecordState::Bound))
            .map(|(_, d)| address(d))
            .collect();
        let mut candidates = Vec::new();
        for mut slot in found
        {
            let (s, b, d, f) = slot.port;
            if let Some(&(_, ib, id, ifn)) = iommu.iter().find(|&&a| slot.holds(a))
            {
                std::os::seraph::log!(
                    warn: "hotplug: slot {}:{}:{}.{}: not managed, IOMMU function {}:{}.{} behind \
                           it",
                    s,
                    b,
                    d,
                    f,
                    ib,
                    id,
                    ifn
                );
                continue;
            }
            for (what, window) in [
                ("memory", &mut slot.memory),
                ("prefetchable", &mut slot.prefetchable),
            ]
            {
                if let Some(w) = *window
                    && !w.inside(apertures)
                {
                    std::os::seraph::log!(
                        warn: "hotplug: slot {}:{}:{}.{}: {} window {:#x}..{:#x} closed, outside \
                               every aperture",
                        s,
                        b,
                        d,
                        f,
                        what,
                        w.base,
                        w.end
                    );
                    *window = None;
                }
            }
            if candidates.try_reserve(1).is_err()
            {
                std::os::seraph::log!(warn: "hotplug: no memory to hold slot {}:{}:{}.{}", s, b, d, f);
                continue;
            }
            let (base, end) = slot.memory.map_or((0, 0), |w| (w.base, w.end));
            std::os::seraph::log!(
                "hotplug: slot {}:{}:{}.{} found, bus={} memory={:#x}..{:#x}",
                s,
                b,
                d,
                f,
                slot.secondary,
                base,
                end
            );
            candidates.push(Candidate {
                slot,
                grant: Grant::Waiting,
                held_back: false,
                adds: RestartBudget::new(),
                leaving: None,
                last: LastCard::Unseen,
            });
        }
        let (posted, jobs) = mpsc::channel();
        Self {
            candidates,
            platform_grant,
            aspace,
            job_note,
            poller: None,
            posted,
            jobs,
        }
    }

    /// Whether devmgr knows its platform description tables: a boot module's
    /// table matched, or [`Self::set_tables`] has recorded the outcome of the
    /// read from the root filesystem.
    pub const fn tables_known(&self) -> bool
    {
        self.platform_grant.is_some()
    }

    /// Record that devmgr knows its platform description tables, `grant`
    /// being the matching table's `pcie_native_hotplug` (`false` when none
    /// matched). A grant once known is kept.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`grant` is the matching platform description table's `pcie_native_hotplug` value"
    )]
    pub fn set_tables(&mut self, grant: bool)
    {
        if self.platform_grant.is_none()
        {
            self.platform_grant = Some(grant);
        }
    }

    /// Settle each slot whose grant has come ([`hp::slot_grant`]). A slot
    /// whose host bridge's `_OSC` result among `bridges` grants native
    /// hotplug control, or whose platform table does, is managed, the record
    /// of its port held in `records` ([`hp::hold_port`]). A slot whose host
    /// bridge's `_OSC` result withholds it, or failed, is left to the
    /// firmware ([`Grant::Firmware`]), logged, once the platform description
    /// tables are known and grant none; until then it waits, as does a slot
    /// with no `_OSC` result. Either keeps capabilities, so a slot whose grant
    /// has come waits while devmgr's `CSpace` headroom is short and its
    /// top-up refused ([`hp::held_grant`]), logged once, and a later turn
    /// settles it.
    pub fn grant(
        &mut self,
        bridges: &Bridges,
        records: &mut bind::Records,
        caps: &mut caps::DevmgrCaps,
    )
    {
        for index in 0..self.candidates.len()
        {
            let Some(candidate) = self.candidates.get(index)
            else
            {
                continue;
            };
            if candidate.grant != Grant::Waiting
            {
                continue;
            }
            let slot = candidate.slot;
            let (s, b, _, _) = slot.port;
            let osc = hp::host_bridge(bridges, s, b).and_then(|bridge| bridge.osc);
            let decided = hp::slot_grant(osc, self.platform_grant);
            let settled = hp::held_grant(decided, crate::headroom::hold);
            if settled != decided
            {
                if !candidate.held_back
                {
                    let (_, _, d, f) = slot.port;
                    std::os::seraph::log!(
                        warn: "hotplug: slot {}:{}:{}.{}: grant deferred, CSpace short of its \
                               headroom",
                        s,
                        b,
                        d,
                        f
                    );
                }
                if let Some(candidate) = self.candidates.get_mut(index)
                {
                    candidate.held_back = true;
                }
                continue;
            }
            let grant = match (settled, osc)
            {
                (hp::SlotGrant::Manage(by), _) =>
                {
                    let by = match by
                    {
                        hp::GrantBy::PlatformTable => "platform-table",
                        hp::GrantBy::Osc => "_OSC",
                    };
                    self.manage(index, slot, records, caps, by)
                }
                (hp::SlotGrant::Firmware, Some(osc)) => firmware(slot, osc, records, caps),
                (hp::SlotGrant::Firmware | hp::SlotGrant::Wait, _) => continue,
            };
            if let Some(candidate) = self.candidates.get_mut(index)
            {
                candidate.grant = grant;
            }
        }
    }

    /// Post acpid's job of `event` at the slot of the port `port`, whose
    /// reply goes on `reply` when it ends ([`Hotplug::run`]). A port that is
    /// no slot of the boot scan is answered `NO_DEVICE` here, logged.
    pub fn post_acpi(&self, event: HotplugEvent, port: Address, reply: mpsc::SyncSender<Reply>)
    {
        let Some(index) = self.candidates.iter().position(|c| c.slot.port == port)
        else
        {
            let (s, b, d, f) = port;
            std::os::seraph::log!(
                warn: "hotplug: port {}:{}:{}.{}: acpid event dropped, no hotplug slot there",
                s,
                b,
                d,
                f
            );
            let _ = reply.send(Reply::status(errors::NO_DEVICE));
            return;
        };
        let owner = Owner::Acpi(reply);
        let job = match event
        {
            HotplugEvent::Added => Job::Added(index, owner),
            HotplugEvent::Removed => Job::Removed(index, owner),
        };
        // The control thread runs the jobs next, after this; a send that
        // fails drops the job's reply, which the worker answers.
        let _ = self.posted.send(job);
    }

    /// Hand slot `index` to the poller, starting the poller with the first,
    /// and hold its port's record and the BAR pages of the functions behind
    /// it ([`hold_behind`]); `by` names the grant in the log line. The slot
    /// is taken over here, before the hand-over ([`take_over`]), so every
    /// event latched after the log line is the poller's to act on, whichever
    /// thread runs first.
    fn manage(
        &mut self,
        index: usize,
        slot: Slot,
        records: &mut bind::Records,
        caps: &mut caps::DevmgrCaps,
        by: &str,
    ) -> Grant
    {
        let (s, b, d, f) = slot.port;
        let page = bind::config_page(caps, slot.port)
            .and_then(|page| syscall::cap_derive(page, syscall::RIGHTS_ALL).ok());
        let Some(page) = page
        else
        {
            std::os::seraph::log!(
                warn: "hotplug: slot {}:{}:{}.{}: not managed, no configuration page for the port",
                s,
                b,
                d,
                f
            );
            return Grant::Unmanaged;
        };
        let Some(held) = hold_behind(&slot, records, caps)
        else
        {
            let _ = syscall::cap_delete(page);
            std::os::seraph::log!(
                warn: "hotplug: slot {}:{}:{}.{}: not managed, BAR pages of the functions behind \
                       it not held",
                s,
                b,
                d,
                f
            );
            return Grant::Unmanaged;
        };
        if self.poller.is_none()
        {
            self.poller = start_poller(self.posted.clone(), self.job_note, self.aspace);
        }
        let behind = behind(&slot, records, caps);
        // A replaced card is removed before one is added, which reads it.
        let last = if behind == hp::Behind::Recorded
        {
            LastCard::Added(read_card(&slot, caps))
        }
        else
        {
            LastCard::Unseen
        };
        let mut polled = Polled {
            index,
            slot,
            page,
            behind,
            state: SlotState::Empty,
        };
        if self.poller.is_some()
        {
            take_over(&mut polled, self.aspace);
        }
        let sent = self
            .poller
            .as_ref()
            .map(|poller| poller.slots.send(Handed::Slot(polled)));
        if !matches!(sent, Some(Ok(())))
        {
            let _ = syscall::cap_delete(page);
            release(caps, &held);
            std::os::seraph::log!(
                warn: "hotplug: slot {}:{}:{}.{}: not managed, no poller",
                s,
                b,
                d,
                f
            );
            return Grant::Unmanaged;
        }
        // The poller now writes the port's Slot Control and Slot Status. The
        // control thread, which runs this, also serves acpid's configuration
        // accesses, so none is made between the hand-over and the hold.
        hp::hold_port(&mut records.pci, slot.port);
        if let Some(candidate) = self.candidates.get_mut(index)
        {
            candidate.last = last;
        }
        std::os::seraph::log!(
            "hotplug: slot {}:{}:{}.{} managed, granted_by={}",
            s,
            b,
            d,
            f,
            by
        );
        Grant::Managed
    }

    /// Keep the poller off the slots until [`Self::resume`], once its pass
    /// under way ends: a system sleep saves and restores their registers.
    pub fn pause(&self)
    {
        self.set_paused(true);
    }

    /// Let the poller read the slots again.
    pub fn resume(&self)
    {
        self.set_paused(false);
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`paused` is the value of the flag of that name"
    )]
    fn set_paused(&self, paused: bool)
    {
        if let Some(poller) = &self.poller
        {
            *poller.paused.lock().unwrap_or_else(PoisonError::into_inner) = paused;
        }
    }

    /// Answer each acpid whose eject waits for a withdrawal `WITHDRAWING`,
    /// logged, as a system sleep's device phase opens: no removal goes on while
    /// it is open, and the way into the sleep needs the registry worker each of
    /// them holds. The removals go on after the phase, and acpid asks again.
    pub fn answer_ejects(&mut self)
    {
        for candidate in &mut self.candidates
        {
            if let Some(leaving) = &mut candidate.leaving
                && matches!(leaving.owner, Owner::Acpi(_))
            {
                let (s, b, d, f) = candidate.slot.port;
                std::os::seraph::log!(
                    warn: "hotplug: slot {}:{}:{}.{}: eject request not done before a sleep, a \
                           driver still being withdrawn",
                    s,
                    b,
                    d,
                    f
                );
                leaving.owner.reply(Reply::status(errors::WITHDRAWING));
                leaving.owner = Owner::Answered;
            }
        }
    }

    /// Whether the function at `at` lies behind any hotplug slot.
    pub fn holds(&self, at: Address) -> bool
    {
        self.candidates
            .iter()
            .any(|candidate| candidate.slot.holds(at))
    }

    /// Once a system sleep is over, before [`Self::resume`]: tell the poller
    /// each managed slot behind which a recorded function no longer reads as
    /// its record, or the wake did not take one back ([`behind`]), or whose
    /// card is another one than the last ([`LastCard::after_sleep`]), so that it
    /// asks for the slot's removal; and each other one with nothing recorded
    /// behind it, whose card it has checked when the slot is off
    /// ([`hp::after_sleep`]). The sleep cleared the latches that would tell
    /// it of another card, nothing in the slot's registers tells it of a card
    /// not taken back, and the rest the poller reads by itself.
    pub fn recheck(&self, records: &bind::Records, caps: &mut caps::DevmgrCaps)
    {
        let Some(poller) = &self.poller
        else
        {
            return;
        };
        for (index, candidate) in self.candidates.iter().enumerate()
        {
            if candidate.grant != Grant::Managed
            {
                continue;
            }
            let behind = behind(&candidate.slot, records, caps);
            let behind = candidate
                .last
                .after_sleep(behind, || read_card(&candidate.slot, caps));
            if behind != hp::Behind::Recorded
            {
                let _ = poller.slots.send(Handed::Slept(index, behind));
            }
        }
    }

    /// The check job of slot `index`, which was off as the machine slept and
    /// which the poller has powered up: tell the poller whether the card in it is
    /// another one than the one removed from it ([`LastCard::another`]), then
    /// that the job completed, so it powers the slot off and another card up.
    fn check(&self, index: usize, caps: &mut caps::DevmgrCaps)
    {
        let Some(candidate) = self.candidates.get(index)
        else
        {
            return;
        };
        let another = candidate.last.another(read_card(&candidate.slot, caps));
        let (s, b, d, f) = candidate.slot.port;
        std::os::seraph::log!(
            "hotplug: slot {}:{}:{}.{}: card checked after a sleep, {}",
            s,
            b,
            d,
            f,
            if another
            {
                "another card"
            }
            else
            {
                "not another card"
            }
        );
        if let Some(poller) = &self.poller
        {
            if another
            {
                let _ = poller
                    .slots
                    .send(Handed::Slept(index, hp::Behind::Replaced));
            }
            let _ = poller.slots.send(Handed::Removed(index));
        }
    }

    /// Run the jobs the poller and acpid posted, at most [`HOTPLUG_JOBS`], in
    /// the order they were posted, each to its end before the next: one slot's
    /// removal job posted while its add job waits runs after it, and withdraws
    /// what it bound. Returns whether more can be posted, so the control loop
    /// goes round without waiting.
    ///
    /// An add job records the functions behind the slot ([`add`]), then,
    /// once the drivers directory is installed, binds them in a
    /// drivers-directory pass of their own settle batch, the hotplug batch.
    /// Before `SET_DRIVERS_DIR` the functions are only recorded, and its pass
    /// binds them. A removal job withdraws their drivers, removes them once the
    /// withdrawals are over, in a later turn when a driver derived much
    /// ([`Self::empty`]), then posts the slot to the poller, which powers it off.
    /// Until then a card is not added: acpid's job is answered `WITHDRAWING`.
    ///
    /// acpid's job runs only on a slot the firmware drives, and is refused,
    /// logged, on any other. Its add job records nothing while live records
    /// lie behind the slot, as a device check of a card already recorded
    /// does, nor past the slot's budget of adds, when it is refused, logged,
    /// `OUT_OF_RESOURCES`. Each acpid job ends with its reply: the functions
    /// recorded or removed.
    ///
    /// An add job keeps capabilities, so while devmgr's `CSpace` headroom
    /// is short and its top-up refused it is refused, logged, and records
    /// nothing (`firmware::headroom::hotplug_refusal`): acpid's is answered
    /// `OUT_OF_RESOURCES`, and a managed slot's card stays unrecorded until
    /// its removal. A removal job runs whatever the headroom.
    ///
    /// A check job, the poller's, only reads the card ([`Self::check`]).
    pub fn run(
        &mut self,
        registry: &Registry,
        records: &mut bind::Records,
        carve: &mut bind::Carve,
        watch: &mut settle::DriverWatch,
        ipc_buf: *mut u64,
    ) -> bool
    {
        self.go_on_removing(records, carve.caps);
        self.remove_gone(records, carve.caps);
        let mut turn = Turn::new(HOTPLUG_JOBS);
        while let Some(job) = turn.next(|| self.jobs.try_recv().ok())
        {
            // A settle of an earlier job's batch can take the IOMMU driver's
            // death; its restart runs before this job binds or withdraws.
            crate::restart_iommu_if_due(registry, carve, watch, ipc_buf);
            let (index, owner, removal) = match job
            {
                Job::Added(index, owner) => (index, owner, false),
                Job::Removed(index, owner) => (index, owner, true),
                Job::Check(index) =>
                {
                    self.check(index, carve.caps);
                    continue;
                }
            };
            let Some(candidate) = self.candidates.get_mut(index)
            else
            {
                owner.reply(Reply::status(errors::NO_DEVICE));
                continue;
            };
            let (slot, grant) = (candidate.slot, candidate.grant);
            let (s, b, d, f) = slot.port;
            if matches!(owner, Owner::Acpi(_)) && grant != Grant::Firmware
            {
                std::os::seraph::log!(
                    warn: "hotplug: slot {}:{}:{}.{}: acpid's {} refused, slot state: {}",
                    s,
                    b,
                    d,
                    f,
                    if removal { "eject request" } else { "device check" },
                    match grant
                    {
                        Grant::Waiting => "no grant yet",
                        Grant::Managed => "managed",
                        Grant::Firmware | Grant::Unmanaged => "not managed",
                    }
                );
                owner.reply(Reply::status(errors::REFUSED));
                continue;
            }
            if removal
            {
                if matches!(owner, Owner::Acpi(_))
                {
                    std::os::seraph::log!(
                        "hotplug: slot {}:{}:{}.{}: removing functions: firmware eject request",
                        s,
                        b,
                        d,
                        f
                    );
                }
                self.empty(index, owner, registry, records, carve.caps, ipc_buf);
                continue;
            }
            // What the slot held is not all given back yet.
            let clear = carve.caps.withdrawals.clear_of(|at| slot.holds(at));
            if candidate.leaving.is_some() || clear.is_none()
            {
                std::os::seraph::log!(
                    warn: "hotplug: slot {}:{}:{}.{}: card not added, a driver behind it is being \
                           withdrawn",
                    s,
                    b,
                    d,
                    f
                );
                owner.reply(Reply::status(errors::WITHDRAWING));
                continue;
            }
            run_add(candidate, &owner, registry, records, carve, watch, ipc_buf);
        }
        turn.spent()
    }

    /// Start the removal job of slot `index`, posted by `owner`: withdraw the
    /// drivers behind it ([`empty`]), and go on at once when their withdrawals
    /// are over ([`Self::go_on_removing`]). The card of a managed slot is read
    /// first when its add job did not ([`LastCard::removing`]). An eject asked for again joins the
    /// job whose owner was answered before its end; any other of a slot whose
    /// removal waits is answered `WITHDRAWING`.
    fn empty(
        &mut self,
        index: usize,
        owner: Owner,
        registry: &Registry,
        records: &mut bind::Records,
        caps: &mut caps::DevmgrCaps,
        ipc_buf: *mut u64,
    )
    {
        let Some(candidate) = self.candidates.get_mut(index)
        else
        {
            return;
        };
        let since = Instant::now();
        match &mut candidate.leaving
        {
            Some(leaving) if matches!(leaving.owner, Owner::Answered) =>
            {
                leaving.owner = owner;
                leaving.since = since;
            }
            Some(_) =>
            {
                owner.reply(Reply::status(errors::WITHDRAWING));
                return;
            }
            None =>
            {
                if candidate.grant == Grant::Managed
                {
                    candidate.last = candidate.last.removing(|| read_card(&candidate.slot, caps));
                }
                let withdrawn = empty(
                    &candidate.slot,
                    registry,
                    records,
                    &mut caps.withdrawals,
                    ipc_buf,
                );
                candidate.leaving = Some(Leaving {
                    owner,
                    since,
                    withdrawn,
                });
            }
        }
        self.go_on_removing(records, caps);
    }

    /// Go on with each removal job that waits: once no withdrawal of a driver
    /// behind its slot is under way, remove the functions ([`remove`]) and
    /// complete it as its owner says; one whose acpid has waited
    /// [`WITHDRAWAL_WAIT`] is answered `WITHDRAWING`, logged, and goes on.
    fn go_on_removing(&mut self, records: &mut bind::Records, caps: &mut caps::DevmgrCaps)
    {
        for (index, candidate) in self.candidates.iter_mut().enumerate()
        {
            let slot = candidate.slot;
            let Some(leaving) = &mut candidate.leaving
            else
            {
                continue;
            };
            let Some(clear) = caps.withdrawals.clear_of(|at| slot.holds(at))
            else
            {
                if leaving.left() == Some(Duration::ZERO)
                {
                    let (s, b, d, f) = slot.port;
                    std::os::seraph::log!(
                        warn: "hotplug: slot {}:{}:{}.{}: eject request not done in time, a driver \
                               still being withdrawn",
                        s,
                        b,
                        d,
                        f
                    );
                    leaving.owner.reply(Reply::status(errors::WITHDRAWING));
                    leaving.owner = Owner::Answered;
                }
                continue;
            };
            let removed = remove(&slot, leaving.withdrawn, records, caps, &clear);
            candidate.last = candidate.last.removed();
            match &leaving.owner
            {
                Owner::Native =>
                {
                    // The slot is powered off whatever the job found, so the
                    // poller never holds it removing.
                    let completed = Handed::Removed(index);
                    let sent = self.poller.as_ref().map(|p| p.slots.send(completed));
                    if !matches!(sent, Some(Ok(())))
                    {
                        std::os::seraph::log!(
                            warn: "hotplug: no poller to power off a removed slot"
                        );
                    }
                }
                Owner::Acpi(_) => leaving.owner.reply(Reply::success(&[
                    u64::try_from(removed).unwrap_or(u64::MAX)
                ])),
                Owner::Answered =>
                {}
            }
            candidate.leaving = None;
        }
    }

    /// Remove each function a wake found gone, its record leaving, once the
    /// withdrawal of its driver is over, in a later turn when that driver
    /// derived much. A function behind a managed slot, or behind one whose
    /// removal job waits, is left to that slot's job. Of one behind any other
    /// slot the held BAR pages go back to the apertures, as a removal job's do,
    /// for the card that takes its place. The firmware placed what lies behind
    /// no slot, and nothing is added there: its pages stay held, and its
    /// registers are left alone.
    fn remove_gone(&self, records: &mut bind::Records, caps: &mut caps::DevmgrCaps)
    {
        for index in 0..records.pci.devices().len()
        {
            if records.pci.state(index) != Some(RecordState::Leaving)
            {
                continue;
            }
            let Some(at) = records.pci.devices().get(index).map(address)
            else
            {
                continue;
            };
            let slots = || self.candidates.iter().filter(|c| c.slot.holds(at));
            if slots().any(|c| c.grant == Grant::Managed || c.leaving.is_some())
            {
                continue;
            }
            let Some(clear) = caps.withdrawals.clear_of(|other| other == at)
            else
            {
                continue;
            };
            let (s, b, d, f) = at;
            if slots().next().is_none()
            {
                records.pci.remove(index);
                records.release_removed();
                std::os::seraph::log!("sleep: {}:{}:{}.{}: function gone, removed", s, b, d, f);
                continue;
            }
            let (returned, error) = match take_out(|other| other == at, records, caps, &clear)
                .returned
            {
                Ok(returned) => (returned, None),
                Err((returned, error)) => (returned, Some(error)),
            };
            if let Some(error) = error
            {
                std::os::seraph::log!(
                    warn: "hotplug: {}:{}:{}.{}: held BAR pages not all returned, err={:?}",
                    s,
                    b,
                    d,
                    f,
                    error
                );
            }
            std::os::seraph::log!(
                "hotplug: {}:{}:{}.{}: function gone in a sleep, removed, bar_spans_returned={}",
                s,
                b,
                d,
                f,
                returned
            );
        }
    }

    /// How long the control thread may wait before an acpid whose eject waits
    /// is due its answer, in milliseconds; `None` with none.
    pub fn wait_ms(&self) -> Option<u64>
    {
        let left = self
            .candidates
            .iter()
            .filter_map(|candidate| candidate.leaving.as_ref()?.left())
            .min()?;
        Some(
            u64::try_from(left.as_millis())
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
    }
}

/// Run the add job of `candidate`'s slot, posted by `owner`, to its reply
/// ([`Hotplug::run`]): an acpid job records nothing while live records lie
/// behind the slot, and is refused once the slot's budget of them
/// (`Candidate::adds`) is spent for its window, charged only for a job that
/// records a function; any add job is refused, recording nothing, while
/// devmgr's `CSpace` headroom is short and its top-up refused
/// (`firmware::headroom::hotplug_refusal`); else [`add`], then [`bind_added`]
/// when it recorded a function. The card is the slot's last one from then on
/// (`Candidate::last`), not read when the job is refused.
fn run_add(
    candidate: &mut Candidate,
    owner: &Owner,
    registry: &Registry,
    records: &mut bind::Records,
    carve: &mut bind::Carve,
    watch: &mut settle::DriverWatch,
    ipc_buf: *mut u64,
)
{
    let slot = candidate.slot;
    let (s, b, d, f) = slot.port;
    let mut charged = candidate.adds;
    if matches!(owner, Owner::Acpi(_))
    {
        if records.live_pci().any(|r| slot.holds(address(r)))
        {
            std::os::seraph::log!(
                debug: "hotplug: slot {}:{}:{}.{}: device check found the recorded card",
                s,
                b,
                d,
                f
            );
            owner.reply(Reply::success(&[0]));
            return;
        }
        if !charged.try_charge(crate::now_ns())
        {
            std::os::seraph::log!(
                warn: "hotplug: slot {}:{}:{}.{}: card not added, {} adds within {} s",
                s,
                b,
                d,
                f,
                restart_budget::RESTART_BURST,
                restart_budget::RESTART_WINDOW_NS / 1_000_000_000
            );
            owner.reply(Reply::status(errors::OUT_OF_RESOURCES));
            return;
        }
        std::os::seraph::log!(
            "hotplug: slot {}:{}:{}.{}: card added, firmware device check",
            s,
            b,
            d,
            f
        );
    }
    if let Some(code) = firmware::headroom::hotplug_refusal(devmgr_labels::HOTPLUG_ADDED)
        && !crate::headroom::hold()
    {
        std::os::seraph::log!(
            warn: "hotplug: slot {}:{}:{}.{}: card not added, CSpace short of its headroom",
            s,
            b,
            d,
            f
        );
        candidate.last = LastCard::Added(None);
        owner.reply(Reply::status(code));
        return;
    }
    let added = add(&slot, records, carve.caps);
    candidate.last = LastCard::Added(read_card(&slot, carve.caps));
    if added > 0
    {
        candidate.adds = charged;
        bind_added(registry, records, carve, watch, ipc_buf);
    }
    owner.reply(Reply::success(&[u64::try_from(added).unwrap_or(u64::MAX)]));
}

/// Bind the functions an add job recorded, in a drivers-directory pass of
/// their own settle batch, the hotplug batch, once the drivers directory is
/// installed; before `SET_DRIVERS_DIR` its pass binds them.
fn bind_added(
    registry: &Registry,
    records: &mut bind::Records,
    carve: &mut bind::Carve,
    watch: &mut settle::DriverWatch,
    ipc_buf: *mut u64,
)
{
    let (dir, dir_path) = {
        let state = registry.lock();
        (state.drivers_dir_cap, state.drivers_dir_path)
    };
    if dir == 0
    {
        std::os::seraph::log!(
            debug: "hotplug: added functions wait for the drivers-directory pass"
        );
        return;
    }
    crate::spawn_dir_drivers(
        "hotplug batch",
        records,
        carve,
        dir,
        dir_path.as_bytes(),
        watch,
        registry,
        ipc_buf,
    );
}

/// Leave `slot` to the firmware, its host bridge's `_OSC` result `osc`
/// withholding native hotplug control or failed: hold the BAR pages of the
/// functions behind it ([`hold_behind`]), as for a managed slot, so no
/// placement of a later add job lands on them, and log the grant.
/// [`Grant::Unmanaged`], logged, when the pages cannot be held. The poller
/// never watches the slot, and devmgr writes none of the port's registers.
fn firmware(slot: Slot, osc: Osc, records: &bind::Records, caps: &mut caps::DevmgrCaps) -> Grant
{
    let (s, b, d, f) = slot.port;
    if hold_behind(&slot, records, caps).is_none()
    {
        std::os::seraph::log!(
            warn: "hotplug: slot {}:{}:{}.{}: not managed, BAR pages of the functions behind it \
                   not held",
            s,
            b,
            d,
            f
        );
        return Grant::Unmanaged;
    }
    if osc.evaluated
    {
        std::os::seraph::log!(
            "hotplug: slot {}:{}:{}.{}: left to firmware, osc_control={:#x}",
            s,
            b,
            d,
            f,
            osc.control
        );
    }
    else
    {
        std::os::seraph::log!(
            "hotplug: slot {}:{}:{}.{}: left to firmware, osc_status={:#x}",
            s,
            b,
            d,
            f,
            osc.status
        );
    }
    Grant::Firmware
}

/// Start the poller thread, which owns the managed slots it is sent; the
/// control thread's ends, or `None`, logged, when the thread cannot be started.
fn start_poller(posted: mpsc::Sender<Job>, job_note: u64, aspace: u64) -> Option<Poller>
{
    let (sender, slots) = mpsc::channel::<Handed>();
    let paused = Arc::new(Mutex::new(false));
    let pause = Arc::clone(&paused);
    let started = std::thread::Builder::new()
        .name("hotplug".into())
        .spawn_at_priority(ipc::sched_policy::DEVMGR_PRIORITY, move || {
            poll_loop(&slots, &pause, &posted, job_note, aspace);
        });
    if started.is_err()
    {
        std::os::seraph::log!(warn: "hotplug: poller thread not started");
        return None;
    }
    Some(Poller {
        slots: sender,
        paused,
    })
}

/// The poller: every [`hp::HOTPLUG_POLL_MS`], unless it is `paused`, take what
/// the control thread handed over, in the order it was sent ([`take_handed`]),
/// then read and act on each managed slot's Slot Status. With no slot yet it
/// waits for the first.
fn poll_loop(
    slots: &mpsc::Receiver<Handed>,
    paused: &Mutex<bool>,
    posted: &mpsc::Sender<Job>,
    job_note: u64,
    aspace: u64,
) -> !
{
    let mut managed: Vec<Polled> = Vec::new();
    loop
    {
        // No slot to poll and none to power off: the poller started with its
        // first slot on the way, so it waits for that slot rather than a
        // period.
        if managed.is_empty()
            && let Ok(handed) = slots.recv()
        {
            take_handed(&mut managed, handed, aspace);
        }
        let paused = paused.lock().unwrap_or_else(PoisonError::into_inner);
        if !*paused
        {
            while let Ok(handed) = slots.try_recv()
            {
                take_handed(&mut managed, handed, aspace);
            }
            for slot in &mut managed
            {
                poll(slot, aspace, posted, job_note);
            }
        }
        drop(paused);
        let _ = syscall::thread_sleep(hp::HOTPLUG_POLL_MS);
    }
}

/// Take what the control thread handed over: a slot to poll, taken over already
/// ([`take_over`]); word of what a sleep left in one, whose next poll then acts
/// on it ([`hp::after_sleep`]); or a slot whose removal or check job completed,
/// powered off ([`power_off`]).
fn take_handed(managed: &mut Vec<Polled>, handed: Handed, aspace: u64)
{
    match handed
    {
        Handed::Slot(slot) => add_polled(managed, slot),
        Handed::Slept(index, behind) =>
        {
            if let Some(slot) = managed.iter_mut().find(|s| s.index == index)
            {
                slot.state = hp::after_sleep(slot.state, behind);
            }
        }
        Handed::Removed(index) =>
        {
            if let Some(slot) = managed.iter_mut().find(|s| s.index == index)
            {
                power_off(slot, aspace);
            }
        }
    }
}

/// Add `slot` to the poller's `managed` slots; with no memory to, drop its
/// page derivation, logged.
fn add_polled(managed: &mut Vec<Polled>, slot: Polled)
{
    if managed.try_reserve(1).is_err()
    {
        let _ = syscall::cap_delete(slot.page);
        let (s, b, d, f) = slot.slot.port;
        std::os::seraph::log!(
            warn: "hotplug: slot {}:{}:{}.{}: not watched, no memory to poll it",
            s,
            b,
            d,
            f
        );
        return;
    }
    managed.push(slot);
}

/// Run `access` on the port's configuration registers, mapped for the call;
/// `None`, logged, when the page cannot be mapped.
fn with_port<R>(slot: &Polled, aspace: u64, access: impl FnOnce(&ConfigRegs) -> R) -> Option<R>
{
    crate::with_mmio_mapped(aspace, slot.page, 1, "hotplug slot", |va| {
        // SAFETY: `with_mmio_mapped` maps the whole configuration page at `va` for
        // this closure, which reaches it only through `regs`'s raw volatile
        // accesses.
        let regs = unsafe { ConfigRegs::new(va) };
        access(&regs)
    })
}

/// Take over a slot, on the control thread before it is handed to the
/// poller ([`Hotplug::manage`]): turn its event interrupts off (the poller
/// reads the latches instead), clear its latches, and hold it as what lay
/// behind it when it was managed ([`hp::initial`]): the first poll removes a
/// recorded card that left before take-over, removes and then adds a card
/// that replaced it, and brings up an unrecorded card present.
fn take_over(slot: &mut Polled, aspace: u64)
{
    let s = slot.slot;
    // A port that cannot be mapped is logged by `with_port`; its state is
    // still the records'.
    let _ = with_port(slot, aspace, |regs| {
        let control = regs.read16(s.register(SLOT_CONTROL));
        set_control(regs, &s, control, control & !SLOTCTL_EVENT_ENABLES);
        let status = regs.read16(s.register(SLOT_STATUS));
        clear_latches(regs, &s, status);
    });
    slot.state = hp::initial(slot.behind);
}

/// Read a managed slot's Slot Status, clear the latches it holds, and act
/// on it ([`hp::next`]), reading Link Status as well when Data Link Layer
/// State Changed is latched on a slot that reports its link.
fn poll(slot: &mut Polled, aspace: u64, posted: &mpsc::Sender<Job>, job_note: u64)
{
    let s = slot.slot;
    let (seg, b, d, f) = s.port;
    let current = slot.state;
    let post = |job: Job| {
        if posted.send(job).is_ok()
        {
            let _ = syscall::notification_send(job_note, 1);
        }
    };
    let state = with_port(slot, aspace, |regs| {
        let status = regs.read16(s.register(SLOT_STATUS));
        clear_latches(regs, &s, status);
        let link_down = s.link_reporting && hp::link_changed(status) && {
            let link = regs.read16(s.register(LINK_STATUS));
            link != u16::MAX && link & LINK_ACTIVE == 0
        };
        let (state, action) = hp::next(current, status, link_down);
        let control = || regs.read16(s.register(SLOT_CONTROL));
        match action
        {
            Action::None => state,
            Action::Blink =>
            {
                std::os::seraph::log!(
                    "hotplug: slot {}:{}:{}.{}: attention button pressed, removal in {} ms",
                    seg,
                    b,
                    d,
                    f,
                    hp::ABORT_POLLS.saturating_mul(hp::HOTPLUG_POLL_MS)
                );
                set_control(regs, &s, control(), hp::blink(control(), s.capabilities));
                state
            }
            Action::Cancel =>
            {
                std::os::seraph::log!(
                    "hotplug: slot {}:{}:{}.{}: removal cancelled, attention button pressed again",
                    seg,
                    b,
                    d,
                    f
                );
                set_control(
                    regs,
                    &s,
                    control(),
                    hp::indicator_on(control(), s.capabilities),
                );
                state
            }
            Action::Remove =>
            {
                std::os::seraph::log!(
                    "hotplug: slot {}:{}:{}.{}: removing functions: {}",
                    seg,
                    b,
                    d,
                    f,
                    hp::removal_cause(current, status, link_down)
                );
                post(Job::Removed(slot.index, Owner::Native));
                state
            }
            Action::PowerUp if power_up(regs, &s, hp::power_on) =>
            {
                std::os::seraph::log!("hotplug: slot {}:{}:{}.{}: card added", seg, b, d, f);
                post(Job::Added(slot.index, Owner::Native));
                SlotState::Occupied
            }
            Action::Check
                if power_up(regs, &s, |control, capabilities| {
                    hp::blink(hp::power_on(control, capabilities), capabilities)
                }) =>
            {
                post(Job::Check(slot.index));
                state
            }
            Action::PowerUp | Action::Check => link_failed(regs, &s, action),
        }
    });
    if let Some(state) = state
    {
        slot.state = state;
    }
}

/// Power off a slot whose card's link did not come up on `action`, a power-up
/// or a check, logged; the state it is then held in: off for a check, which
/// learned nothing of the card, else failed.
fn link_failed(regs: &ConfigRegs, slot: &Slot, action: Action) -> SlotState
{
    let (seg, b, d, f) = slot.port;
    std::os::seraph::log!(
        warn: "hotplug: slot {}:{}:{}.{}: powered off, card link down",
        seg,
        b,
        d,
        f
    );
    turn_off(regs, slot);
    if action == Action::Check
    {
        SlotState::Off
    }
    else
    {
        SlotState::Failed
    }
}

/// Power off a slot whose removal or check job completed ([`turn_off`]). The
/// slot is then off while the card the removal removed is
/// present, else empty, a card inserted or asked for meanwhile powered up
/// on the next poll ([`hp::completed`]), its latches cleared.
fn power_off(slot: &mut Polled, aspace: u64)
{
    let s = slot.slot;
    let (seg, b, d, f) = s.port;
    let current = slot.state;
    let state = with_port(slot, aspace, |regs| {
        turn_off(regs, &s);
        let status = regs.read16(s.register(SLOT_STATUS));
        clear_latches(regs, &s, status);
        (hp::completed(current, status), hp::present(status))
    });
    let (state, present) = state.unwrap_or_else(|| (hp::completed(current, u16::MAX), false));
    std::os::seraph::log!(
        "hotplug: slot {}:{}:{}.{}: powered off, card={}",
        seg,
        b,
        d,
        f,
        if state == SlotState::Off
        {
            "present"
        }
        else if present
        {
            "inserted"
        }
        else
        {
            "none"
        }
    );
    slot.state = state;
}

/// Turn a slot off: the power controller off, then, once its power is gone
/// ([`hp::POWER_OFF_MS`]), the power indicator off, two Slot Control writes, so
/// a slot that acts on the write leaving both off (QEMU's) does so once the
/// controller is off.
fn turn_off(regs: &ConfigRegs, slot: &Slot)
{
    let control = regs.read16(slot.register(SLOT_CONTROL));
    let off = hp::power_controller_off(control, slot.capabilities);
    set_control(regs, slot, control, off);
    if off != control
    {
        let _ = syscall::thread_sleep(hp::POWER_OFF_MS);
    }
    set_control(regs, slot, off, hp::indicator_off(off, slot.capabilities));
}

/// Write Slot Control `value` ([`write_control`]) when it differs from
/// `control`, the value read, and the port answered.
fn set_control(regs: &ConfigRegs, slot: &Slot, control: u16, value: u16)
{
    if control != u16::MAX && value != control
    {
        write_control(regs, slot, value);
    }
}

/// Clear the event latches Slot Status `status` holds (RW1C).
fn clear_latches(regs: &ConfigRegs, slot: &Slot, status: u16)
{
    let latched = status & SLOTSTA_LATCHES;
    if status != u16::MAX && latched != 0
    {
        regs.write16(slot.register(SLOT_STATUS), latched);
    }
}

/// Power the slot on, Slot Control written as `on` makes it of its value and the
/// slot's capabilities, and wait for its link: up to [`hp::SLOT_WAIT_MS`] for
/// Data Link Layer Link Active, then [`hp::LINK_SETTLE_MS`], where the port
/// reports it; [`hp::SLOT_WAIT_MS`] where it does not. Returns whether the
/// link came up (always, where it is not reported). The latches the
/// power-up set are cleared.
fn power_up(regs: &ConfigRegs, slot: &Slot, on: impl FnOnce(u16, u32) -> u16) -> bool
{
    let control = regs.read16(slot.register(SLOT_CONTROL));
    set_control(regs, slot, control, on(control, slot.capabilities));
    let up = if slot.link_reporting
    {
        let link = || {
            let status = regs.read16(slot.register(LINK_STATUS));
            status != u16::MAX && status & LINK_ACTIVE != 0
        };
        let up = wait_for(hp::SLOT_WAIT_MS, link);
        if up
        {
            let _ = syscall::thread_sleep(hp::LINK_SETTLE_MS);
        }
        up
    }
    else
    {
        let _ = syscall::thread_sleep(hp::SLOT_WAIT_MS);
        true
    };
    clear_latches(regs, slot, regs.read16(slot.register(SLOT_STATUS)));
    up
}

/// Write Slot Control and, where the slot reports Command Completed, wait
/// up to [`hp::SLOT_WAIT_MS`] for the command to complete, the latch cleared
/// before the write and after. A command that does not complete in time is
/// logged; the poller goes on.
fn write_control(regs: &ConfigRegs, slot: &Slot, value: u16)
{
    let status = slot.register(SLOT_STATUS);
    if slot.command_completion()
    {
        regs.write16(status, SLOTSTA_COMMAND_COMPLETED);
    }
    regs.write16(slot.register(SLOT_CONTROL), value);
    if !slot.command_completion()
    {
        return;
    }
    let completed = wait_for(hp::SLOT_WAIT_MS, || {
        let s = regs.read16(status);
        s != u16::MAX && s & SLOTSTA_COMMAND_COMPLETED != 0
    });
    regs.write16(status, SLOTSTA_COMMAND_COMPLETED);
    if !completed
    {
        let (seg, b, d, f) = slot.port;
        std::os::seraph::log!(
            warn: "hotplug: slot {}:{}:{}.{}: Slot Control write {:#x} did not complete",
            seg, b, d, f, value
        );
    }
}

/// Whether `done` holds within `ms` milliseconds, checked every
/// [`WAIT_STEP_MS`].
fn wait_for(ms: u64, done: impl Fn() -> bool) -> bool
{
    let mut waited = 0;
    while waited < ms
    {
        if done()
        {
            return true;
        }
        let _ = syscall::thread_sleep(WAIT_STEP_MS);
        waited = waited.saturating_add(WAIT_STEP_MS);
    }
    done()
}

/// One function's configuration page, mapped, as a `ConfigSpace` that holds
/// only that function: every other address reads all ones.
struct FunctionSpace<'a>
{
    regs: &'a ConfigRegs,
    at: (u8, u8, u8),
}

impl FunctionSpace<'_>
{
    fn here(&self, bus: u8, dev: u8, func: u8) -> bool
    {
        (bus, dev, func) == self.at
    }
}

impl ConfigSpace for FunctionSpace<'_>
{
    fn read8(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u8
    {
        if self.here(bus, dev, func)
        {
            self.regs.read8(reg)
        }
        else
        {
            u8::MAX
        }
    }

    fn read16(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u16
    {
        if self.here(bus, dev, func)
        {
            self.regs.read16(reg)
        }
        else
        {
            u16::MAX
        }
    }

    fn read32(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u32
    {
        if self.here(bus, dev, func)
        {
            self.regs.read32(reg)
        }
        else
        {
            u32::MAX
        }
    }

    fn write16(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u16)
    {
        if self.here(bus, dev, func)
        {
            self.regs.write16(reg, val);
        }
    }

    fn write32(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u32)
    {
        if self.here(bus, dev, func)
        {
            self.regs.write32(reg, val);
        }
    }
}

/// The add job of an arrival at `slot`: read each function of device 0 on
/// the slot's secondary bus (a downstream port forwards configuration
/// requests to device 0 only), place its MMIO BARs in the ranges of the
/// slot's windows the apertures still hold ([`hp::free_ranges`]), program
/// them, and admit it ([`admit`]). A type-1 function is logged and not
/// descended into; a function whose BARs do not fit, or do not read back as
/// programmed, is logged and not recorded, so no driver is bound to it, and
/// the apertures are as they were. Returns the number of records appended.
fn add(slot: &Slot, records: &mut bind::Records, caps: &mut caps::DevmgrCaps) -> usize
{
    let (segment, bus) = (slot.port.0, slot.secondary);
    let mut appended = 0usize;
    let mut functions = 1u8;
    let mut func = 0u8;
    while func < functions
    {
        let mut free = Vec::new();
        if hp::free_ranges(caps.apertures.spans(), slot, &mut free).is_err()
        {
            std::os::seraph::log!(
                warn: "hotplug: bus {}:{}: functions not added, no memory for the free ranges",
                segment,
                bus
            );
            break;
        }
        let found = with_function(caps, (segment, bus, 0, func), |cfg| {
            let found = hp::place(cfg, slot, (bus, 0, func), &free);
            // Bit 7 of a present function 0's Header Type marks a
            // multi-function device, whose functions 1 to 7 are read too.
            if func == 0
                && !matches!(found, hp::Found::Absent)
                && cfg.read8(bus, 0, 0, 0x0E) & 0x80 != 0
            {
                functions = 8;
            }
            found
        });
        let at = |d: &PciDevice| (d.vendor_id, d.device_id);
        match found
        {
            None | Some(hp::Found::Absent) =>
            {
                if func == 0
                {
                    std::os::seraph::log!(
                        warn: "hotplug: bus {}:{}: no function answers",
                        segment,
                        bus
                    );
                }
            }
            Some(hp::Found::Ready(device)) =>
            {
                if admit(device, (segment, bus, 0, func), records, caps)
                {
                    appended = appended.saturating_add(1);
                }
            }
            Some(hp::Found::Unplaced(device, why)) =>
            {
                let (vendor, id) = at(&device);
                let (register, what) = match why
                {
                    hp::Unplaced::BadSize(r) => (r, "its size is no power of two"),
                    hp::Unplaced::NoWindow(r) => (r, "no window of the slot can hold it"),
                    hp::Unplaced::NoRoom(r) => (r, "the slot's windows have no room for it"),
                };
                std::os::seraph::log!(
                    warn: "hotplug: {}:{}:0.{} {:04x}:{:04x} not recorded, BAR {} not placed: {}",
                    segment,
                    bus,
                    func,
                    vendor,
                    id,
                    register,
                    what
                );
            }
            Some(hp::Found::NotProgrammed(device)) =>
            {
                let (vendor, id) = at(&device);
                std::os::seraph::log!(
                    warn: "hotplug: {}:{}:0.{} {:04x}:{:04x} not recorded, BARs did not read back \
                           as written",
                    segment,
                    bus,
                    func,
                    vendor,
                    id
                );
            }
        }
        func = func.saturating_add(1);
    }
    appended
}

/// Admit the function `device` at `at`, its BARs placed and programmed: hold
/// its BAR pages, moving each page span ([`hp::bar_spans`]) out of the
/// apertures into the held BAR pages ([`Withdrawals::held`]),
/// where a bind carves them and no region grant or later placement reaches
/// them, then append its record ([`hp::admit`]). A type-1 function holds
/// nothing and is not recorded. Pages that cannot be held, or whose record
/// is refused, are returned to the apertures, logged, the function not
/// recorded. Returns whether its record was appended.
fn admit(
    device: PciDevice,
    at: Address,
    records: &mut bind::Records,
    caps: &mut caps::DevmgrCaps,
) -> bool
{
    let (segment, bus, _, func) = at;
    let (vendor, id) = (device.vendor_id, device.device_id);
    let mut spans = [(0u64, 0u64); MAX_BARS];
    let mut count = 0usize;
    if device.bridge_buses.is_none()
    {
        for (to, span) in spans.iter_mut().zip(hp::bar_spans(&device))
        {
            *to = span;
            count = count.saturating_add(1);
        }
    }
    let spans = spans.get(..count).unwrap_or(&[]);
    if let Err(e) = caps
        .apertures
        .move_all(&mut caps.withdrawals.held, spans, PAGE_SIZE)
    {
        std::os::seraph::log!(
            warn: "hotplug: {}:{}:0.{} {:04x}:{:04x} not recorded, BAR pages not held, err={:?}",
            segment,
            bus,
            func,
            vendor,
            id,
            e
        );
        return false;
    }
    match hp::admit(device, |d| records.pci.append(d))
    {
        Admission::Appended(index) =>
        {
            std::os::seraph::log!(
                "hotplug: {}:{}:0.{} {:04x}:{:04x} recorded as PCI record {}",
                segment,
                bus,
                func,
                vendor,
                id,
                index
            );
            true
        }
        Admission::Bridge =>
        {
            std::os::seraph::log!(
                warn: "hotplug: {}:{}:0.{} {:04x}:{:04x} not descended into, a bridge",
                segment,
                bus,
                func,
                vendor,
                id
            );
            false
        }
        Admission::Refused(e) =>
        {
            release(caps, spans);
            std::os::seraph::log!(
                warn: "hotplug: {}:{}:0.{} {:04x}:{:04x} not recorded, {}",
                segment,
                bus,
                func,
                vendor,
                id,
                hp::refusal(e)
            );
            false
        }
    }
}

/// Hold the BAR pages of the functions behind `slot` that the apertures
/// still hold: move the part of the page span ([`hp::bar_spans`]) of each
/// MMIO BAR of each live record behind it that each aperture span covers out
/// of the apertures into the held BAR pages
/// ([`Withdrawals::held`]), so no placement in the slot's windows,
/// which takes only what the apertures hold, lands on them, and a bind
/// carves them from there. A bound function's BARs were carved at its bind,
/// whole or up to what its driver maps, so only what its bind left is moved.
/// Returns the ranges held, or `None`, none held, when the moves fail.
fn hold_behind(
    slot: &Slot,
    records: &bind::Records,
    caps: &mut caps::DevmgrCaps,
) -> Option<Vec<(u64, u64)>>
{
    let mut held: Vec<(u64, u64)> = Vec::new();
    for device in records.live_pci().filter(|d| slot.holds(address(d)))
    {
        for (base, len) in hp::bar_spans(device)
        {
            let end = base.saturating_add(len);
            for s in caps.apertures.spans()
            {
                let (from, to) = (s.base.max(base), s.end.min(end));
                // BARs that share a page share its span, held once.
                let taken = held
                    .iter()
                    .any(|&(b, l)| b < to && from < b.saturating_add(l));
                if from < to && !taken
                {
                    held.try_reserve(1).ok()?;
                    held.push((from, to.saturating_sub(from)));
                }
            }
        }
    }
    caps.apertures
        .move_all(&mut caps.withdrawals.held, &held, PAGE_SIZE)
        .ok()?;
    Some(held)
}

/// Return the held BAR pages `spans`, each a span [`hold_behind`] or
/// [`add`] moved whole, from [`Withdrawals::held`] to the
/// apertures, each joined there with the spans of its aperture beside it. One
/// the apertures cannot grow to hold stays held, logged, where only a bind
/// reaches it.
fn release(caps: &mut caps::DevmgrCaps, spans: &[(u64, u64)])
{
    let mut kept = 0usize;
    for &(base, size) in spans
    {
        let returned = caps
            .withdrawals
            .held
            .move_back(&mut caps.apertures, base, size, PAGE_SIZE);
        if returned.is_err()
        {
            kept = kept.saturating_add(1);
        }
    }
    if kept > 0
    {
        std::os::seraph::log!(warn: "hotplug: {} held BAR spans not returned", kept);
    }
}

/// The first part of the removal job of `slot` ([`hp::empty`]): mark each live
/// record behind it leaving and begin the withdrawal of its driver
/// ([`Registry::withdraw_at`]), which asks the driver nothing. Returns how many
/// drivers it withdrew.
fn empty(
    slot: &Slot,
    registry: &Registry,
    records: &mut bind::Records,
    withdrawals: &mut Withdrawals,
    ipc_buf: *mut u64,
) -> usize
{
    let mut withdrawn = 0usize;
    hp::empty(slot, &mut records.pci, |at| {
        if registry.withdraw_at(at, withdrawals, ipc_buf)
        {
            withdrawn = withdrawn.saturating_add(1);
        }
    });
    withdrawn
}

/// Remove the functions `of` holds for ([`hp::remove`]), once no withdrawal of a
/// driver of theirs is under way (`clear`), each having given the pages of its
/// device's BAR caps back to the held BAR pages: quiesce each function
/// ([`hp::quiesce`]); return the held BAR pages inside their BARs to the
/// apertures, whole, each joined there with the spans of its aperture beside it;
/// mark the records removed; and return each removed record's instance to its
/// driver's instance limit ([`bind::Records::release_removed`]).
fn take_out(
    of: impl Fn(Address) -> bool,
    records: &mut bind::Records,
    caps: &mut caps::DevmgrCaps,
    clear: &Clear,
) -> hp::Removal
{
    let mut held = core::mem::take(&mut caps.withdrawals.held);
    let mut free = core::mem::take(&mut caps.apertures);
    let removal = hp::remove(of, &mut records.pci, &mut held, &mut free, clear, |at| {
        let (_, bus, dev, func) = at;
        let _ = with_function(caps, at, |cfg| hp::quiesce(cfg, (bus, dev, func)));
    });
    caps.withdrawals.held = held;
    caps.apertures = free;
    records.release_removed();
    removal
}

/// The rest of the removal job of `slot`: remove the functions behind it
/// ([`take_out`]). `withdrawn` is how many drivers the job withdrew. Returns
/// the number of records removed.
fn remove(
    slot: &Slot,
    withdrawn: usize,
    records: &mut bind::Records,
    caps: &mut caps::DevmgrCaps,
    clear: &Clear,
) -> usize
{
    let (s, b, d, f) = slot.port;
    let removal = take_out(|at| slot.holds(at), records, caps, clear);
    let returned = match removal.returned
    {
        Ok(returned) => returned,
        Err((returned, error)) =>
        {
            std::os::seraph::log!(
                warn: "hotplug: slot {}:{}:{}.{}: held BAR pages not all returned, err={:?}",
                s,
                b,
                d,
                f,
                error
            );
            returned
        }
    };
    std::os::seraph::log!(
        "hotplug: slot {}:{}:{}.{}: removal done, functions={} drivers_withdrawn={} \
         bar_spans_returned={}",
        s,
        b,
        d,
        f,
        removal.functions,
        withdrawn,
        returned
    );
    removal.functions
}

/// What lies behind `slot` as it is managed or a sleep is over
/// ([`hp::Behind::of`]). A function that no longer reads as its record
/// ([`hp::same_function`]) is logged, its card removed or replaced while the
/// slot's grant waited or the machine slept. One whose configuration page
/// cannot be read is taken as recorded.
fn behind(slot: &Slot, records: &bind::Records, caps: &mut caps::DevmgrCaps) -> hp::Behind
{
    let functions = (0..records.pci.devices().len()).filter_map(|index| {
        let state = records
            .pci
            .state(index)
            .filter(|&state| state != RecordState::Removed)?;
        let record = records
            .pci
            .devices()
            .get(index)
            .filter(|record| slot.holds(address(record)))?;
        let at = address(record);
        let reads = with_function(caps, at, |cfg| hp::same_function(cfg, record)) != Some(false);
        if !reads
        {
            let (s, b, d, f) = slot.port;
            std::os::seraph::log!(
                "hotplug: slot {}:{}:{}.{}: card replaced, {}:{}:{}.{} {:04x}:{:04x} no longer \
                 reads as recorded",
                s,
                b,
                d,
                f,
                at.0,
                at.1,
                at.2,
                at.3,
                record.vendor_id,
                record.device_id
            );
        }
        Some((reads, state))
    });
    hp::Behind::of(functions)
}

/// The card in `slot`, as its function 0 reads ([`hp::Card::read`]); `None`
/// when none answers, or its configuration page cannot be read.
fn read_card(slot: &Slot, caps: &mut caps::DevmgrCaps) -> Option<hp::Card>
{
    let bus = slot.secondary;
    with_function(caps, (slot.port.0, bus, 0, 0), |cfg| {
        hp::Card::read(cfg, bus)
    })?
}

/// Run `access` on the function at `at` (segment, bus, device, function),
/// its configuration page carved ([`bind::config_page`]) and mapped for the
/// call; `None`, logged, when the page cannot be carved or mapped.
fn with_function<R>(
    caps: &mut caps::DevmgrCaps,
    at: Address,
    access: impl FnOnce(&FunctionSpace<'_>) -> R,
) -> Option<R>
{
    let (segment, bus, dev, func) = at;
    let Some(page) = bind::config_page(caps, at)
    else
    {
        std::os::seraph::log!(
            warn: "hotplug: {}:{}:{}.{}: not read, no configuration page",
            segment,
            bus,
            dev,
            func
        );
        return None;
    };
    crate::with_mmio_mapped(caps.self_aspace, page, 1, "hotplug function", |va| {
        // SAFETY: `with_mmio_mapped` maps the whole configuration page at `va` for
        // this closure, which reaches it only through `regs`'s raw volatile
        // accesses.
        let regs = unsafe { ConfigRegs::new(va) };
        access(&FunctionSpace {
            regs: &regs,
            at: (bus, dev, func),
        })
    })
}
