// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/withdrawal.rs

//! The withdrawal of a driver, live or dead, from its device
//! (services/devmgr/docs/responsibilities.md § Withdrawal). The order is the
//! host-tested `firmware::withdrawal`'s; this module does to the driver, its
//! device and its capabilities what it says, and keeps each withdrawal under
//! way until the copies the driver derived have ended (`crate::ends`).

use driver_binding::decl::ClassName;
use firmware::acpid::Address;
use firmware::resource::SpanTable;
use firmware::restart::{RecordId, Teardown};
use firmware::withdrawal::{self, Clear, Copies, Ends, Taken, Withdraw};

use crate::bind::{RestartSource, Silenced};
use crate::ends::{Reaper, Room};
use crate::{ServedDriver, spawn};

/// How a driver's next start is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start
{
    /// Against its record's restart budget: the driver died.
    Charged,
    /// Not at all: devmgr withdrew it for a system sleep.
    Free,
}

/// What follows a withdrawal.
#[derive(Clone, Copy)]
pub enum Next
{
    Nothing,
    /// The driver, of `class` and device badge `badge`, may be started again.
    Restart
    {
        class: ClassName,
        badge: u64,
        start: Start,
    },
}

/// A driver whose withdrawal is over, for the caller to start again.
pub struct Withdrawn
{
    pub class: ClassName,
    pub badge: u64,
    pub start: Start,
    /// What was left of the driver.
    pub teardown: Teardown,
    /// What it is started again from, holding a platform record's
    /// capabilities; `None` for one whose install path was not kept.
    pub source: Option<RestartSource>,
}

/// A driver under withdrawal.
struct Leaving
{
    driver: ServedDriver,
    next: Next,
    /// What silencing its PCI function came to, until the function's reset.
    silenced: Option<Silenced>,
    /// The copies of the capabilities on its registers.
    copies: Copies,
    ipc_buf: *mut u64,
}

impl Leaving
{
    fn badge(&self) -> u64
    {
        let pci = self.driver.dev_caps.as_ref().map(|d| d.device_badge);
        let platform = self.driver.platform_caps.as_ref().map(|d| d.device_badge);
        pci.or(platform).unwrap_or(0)
    }

    /// The release token of a driver whose memory procmgr holds.
    fn token(&self) -> Option<u64>
    {
        self.driver
            .dev_caps
            .as_ref()
            .map(|d| d.release_token)
            .filter(|&token| token != 0)
    }
}

impl Withdraw for Leaving
{
    fn stop(&mut self)
    {
        self.driver.stop(self.ipc_buf);
    }

    fn take(&mut self, withdrawal: u64) -> Ends
    {
        let mut ends = Ends::default();
        // Each driver with a device has room, promised before its start.
        let mut room = self.driver.room.take();
        let mut end = |cap, class| match &mut room
        {
            Some(room) => room.end_copies(cap, withdrawal, class, &mut ends),
            None => ends.came_out(class, Copies::Left),
        };
        if let Some(dev_caps) = &self.driver.dev_caps
        {
            self.silenced = Some(dev_caps.silence());
            dev_caps.given().for_each(|(cap, class)| end(cap, class));
        }
        if let Some(platform) = &self.driver.platform_caps
        {
            platform.given().for_each(|(cap, class)| end(cap, class));
        }
        if let Some(room) = &mut room
        {
            self.driver.endpoints.end(room);
        }
        ends
    }

    fn quiet(&mut self, copies: Copies) -> Taken
    {
        self.copies = copies;
        match (&self.driver.dev_caps, self.silenced.take())
        {
            (Some(dev_caps), Some(silenced)) => dev_caps.reset(silenced, copies),
            // A platform device has no DMA and no reset: it is quiet once no
            // copy of its registers is left.
            _ => Taken {
                unreachable: true,
                quiet: copies == Copies::Gone,
            },
        }
    }

    fn holds_memory(&self) -> bool
    {
        self.token().is_some()
    }

    fn release(&mut self) -> bool
    {
        let released = self
            .token()
            .is_some_and(|token| spawn::release_held(token, self.ipc_buf));
        if released
        {
            std::os::seraph::log!(
                "device {}: driver withdrawn, its memory released",
                self.badge()
            );
        }
        released
    }

    fn quarantine(&mut self)
    {
        std::os::seraph::log!(
            warn: "device {}: not confirmed quiet, driver memory held for the boot",
            self.badge()
        );
    }
}

/// The withdrawals, their reaper, and the held BAR pages they give back to.
pub struct Withdrawals
{
    /// The held BAR pages: pages of PCI functions' BARs that no bind holds,
    /// moved out of the apertures (`caps::DevmgrCaps::apertures`) or given back
    /// to them. A hot-added function's are moved here when its BARs are placed,
    /// a boot-scanned one's behind a managed hotplug slot when its slot is
    /// managed, and the BAR caps of a withdrawn driver's device, or of a bind
    /// that failed, are given back here (`bind::PciDeviceCaps::release`). A bind
    /// carves a function's BAR caps from here first ([`crate::carve_bar`]); a
    /// region grant, which carves from the apertures alone, never reaches them,
    /// and no placement in a slot's windows, which takes only what the apertures
    /// hold, lands on them. A hotplug removal returns those of the removed
    /// functions to the apertures (`firmware::hotplug::remove`).
    pub held: SpanTable<u64>,
    /// `None` until `main` starts it, before the first driver.
    reaper: Option<Reaper>,
    list: withdrawal::Withdrawals<Leaving>,
}

impl Withdrawals
{
    pub const fn new() -> Self
    {
        Self {
            held: SpanTable::new(),
            reaper: None,
            list: withdrawal::Withdrawals::new(),
        }
    }

    /// Start the reaper, which signals `job_note` ([`Reaper::start`]).
    /// Whether it runs.
    #[must_use]
    pub fn start(&mut self, job_note: u64) -> bool
    {
        self.reaper = Reaper::start(job_note);
        self.reaper.is_some()
    }

    /// Room for the end of one endpoint, before it is given away; `None` when
    /// the heap cannot grow.
    pub fn endpoint_room(&self) -> Option<Room>
    {
        self.reaper.as_ref()?.room(1)
    }

    /// Room for the withdrawal of a driver, whose capabilities take `ends` ends,
    /// before the driver is started; `None` when the heap cannot grow. It is
    /// kept beside the driver ([`ServedDriver`]), or given back
    /// ([`Self::recall`]) when the driver is not started.
    pub fn promise(&mut self, ends: usize) -> Option<Room>
    {
        let room = self.reaper.as_ref()?.room(ends)?;
        self.list.promise().then_some(room)
    }

    /// Give back the room of a driver that was not started.
    pub fn recall(&mut self, room: Room)
    {
        drop(room);
        self.list.recall();
    }

    /// Withdraw `driver`, live or dead, `next` following. Returns the driver to
    /// start again when its withdrawal is over already, as it is unless the
    /// driver derived much; else [`Self::take_over`] returns it once it is.
    pub fn begin(
        &mut self,
        driver: ServedDriver,
        next: Next,
        ipc_buf: *mut u64,
    ) -> Option<Withdrawn>
    {
        if driver.room.is_none()
        {
            // The IOMMU driver: devmgr keeps only its handle here
            // (`crate::iommu`).
            driver.stop(ipc_buf);
            driver.forget_process();
            return None;
        }
        let begun = self.list.begin(Leaving {
            driver,
            next,
            silenced: None,
            copies: Copies::Gone,
            ipc_buf,
        });
        begun.and_then(|(leaving, teardown)| self.finish(leaving, teardown))
    }

    /// Withdraw `driver`, live or dead, for good.
    pub fn end(&mut self, driver: ServedDriver, ipc_buf: *mut u64)
    {
        let _ = self.begin(driver, Next::Nothing, ipc_buf);
    }

    /// Go on with the withdrawals whose ends the reaper has finished. Returns
    /// one driver to start again whose withdrawal that ended; `None` when none
    /// is left.
    pub fn take_over(&mut self) -> Option<Withdrawn>
    {
        while let Some(ended) = self.reaper.as_ref()?.take_ended()
        {
            let over = self
                .list
                .ended(ended.withdrawal, ended.class, ended.copies)
                .and_then(|(leaving, teardown)| self.finish(leaving, teardown));
            if over.is_some()
            {
                return over;
            }
        }
        None
    }

    /// Release what is left of a driver whose withdrawal is over: its process
    /// handle and release token, without which a hold not released stays for the
    /// rest of the boot, and its device's capabilities, those on a PCI
    /// function's BARs given back to the held BAR pages. A platform record's
    /// go to the driver's next start: they cannot be carved again once released.
    fn finish(&mut self, leaving: Leaving, teardown: Teardown) -> Option<Withdrawn>
    {
        let Leaving {
            mut driver,
            next,
            copies,
            ..
        } = leaving;
        driver.forget_process();
        if let Some(dev_caps) = &driver.dev_caps
        {
            dev_caps.release(&mut self.held, copies);
        }
        let mut platform = driver.platform_caps.take();
        let withdrawn = match next
        {
            Next::Nothing => None,
            Next::Restart {
                class,
                badge,
                start,
            } =>
            {
                if let Some(source) = &mut driver.restart
                {
                    source.platform = platform.take();
                }
                Some(Withdrawn {
                    class,
                    badge,
                    start,
                    teardown,
                    source: driver.restart.take(),
                })
            }
        };
        if let Some(platform) = platform
        {
            platform.release();
        }
        withdrawn
    }

    /// That no driver's withdrawal is under way.
    pub fn clear(&self) -> Option<Clear>
    {
        self.list.clear(|_| true)
    }

    /// That no withdrawal of the driver of a PCI function whose address `of`
    /// holds for is under way.
    pub fn clear_of(&self, of: impl Fn(Address) -> bool) -> Option<Clear>
    {
        self.list.clear(|leaving| {
            leaving
                .driver
                .dev_caps
                .as_ref()
                .is_some_and(|dev_caps| of(dev_caps.address))
        })
    }

    /// How many drivers under withdrawal may be started again.
    pub fn restarts(&mut self) -> usize
    {
        self.list
            .drivers_mut()
            .filter(|leaving| matches!(leaving.next, Next::Restart { .. }))
            .count()
    }

    /// Have no driver under withdrawal started again whose record `drops` holds
    /// for, `dropped` given the class of each that would have been.
    pub fn drop_restarts(
        &mut self,
        drops: impl Fn(RecordId) -> bool,
        mut dropped: impl FnMut(&ClassName),
    )
    {
        for leaving in self.list.drivers_mut()
        {
            let record = leaving.driver.restart.as_ref().map(|source| source.record);
            if let Next::Restart { class, .. } = leaving.next
                && record.is_some_and(&drops)
            {
                leaving.next = Next::Nothing;
                dropped(&class);
            }
        }
    }
}
