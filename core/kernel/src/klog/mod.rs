// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/klog/mod.rs

//! The kernel log: the kernel's address-free console lines as records a
//! userspace reader drains, so that while a reader is attached the kernel
//! does not write the serial port beside it.
//!
//! Before a reader attaches, and after one stalls, [`print`] writes each line
//! straight to the console as it always did. While one is attached it
//! appends the line to the ring instead, and the CPU signals the reader's bound
//! notification at its next timer tick, or before it halts. Failure reports ([`print_direct`]), the
//! panic handler and the hardlockup detector's report always write directly,
//! after printing the records no reader has acknowledged ([`flush`]). The
//! design, the lock order and the reader protocol are in
//! `core/kernel/docs/kernel-log.md`.

pub mod ring;

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use syscall::KLOG_LINE_MAX;

use crate::console::Sink;
use crate::ipc::notification::NotificationState;
use crate::sched::thread::ThreadControlBlock;
use crate::sync::Spinlock;
use ring::{Cursor, Ring};
use syscall::KLOG_STALL_MS;

/// Bytes of the kernel log ring.
pub const KLOG_RING_BYTES: usize = 16 * 1024;

/// A kernel line's severity, as RFC 5424 numbers it and a record's level byte
/// carries it (`syscall::KernelLogRecord::level`). The placement rule is
/// services/logd/docs/ipc-interface.md § Levels. The kernel has no debug
/// level: a line it writes directly passes no filter, so a debug line would
/// show in every boot until a reader attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Level
{
    /// The system cannot go on.
    Emergency = 0,
    /// An operator must act now.
    Alert = 1,
    /// A component lost, with the system degrading around it.
    Critical = 2,
    /// A failure the kernel does not recover from in the part it concerns.
    Error = 3,
    /// An anomaly the kernel recovers from or degrades around.
    Warn = 4,
    /// A significant normal event, shown once.
    Notice = 5,
    /// Lifecycle a default boot shows once per event.
    Info = 6,
}

impl Level
{
    /// The level's RFC 5424 severity, as a record's level byte and the console
    /// prefix (`console_prefix::tag`) number it.
    #[must_use]
    pub const fn severity(self) -> u64
    {
        self as u64
    }

    /// The level a record's level byte holds; a byte past informational,
    /// which the kernel never writes, reads as informational.
    #[must_use]
    pub fn of_record(byte: u8) -> Self
    {
        match byte
        {
            0 => Self::Emergency,
            1 => Self::Alert,
            2 => Self::Critical,
            3 => Self::Error,
            4 => Self::Warn,
            5 => Self::Notice,
            _ => Self::Info,
        }
    }
}

/// A byte count in the form a size takes in a log message
/// (`shared/byte-size`).
pub use byte_size::ByteSize;

/// The ring, in words.
const RING_WORDS: usize = KLOG_RING_BYTES / 8;

/// The kernel log ring.
static RING: Ring<RING_WORDS> = Ring::new();

/// Serialises appends, reads and every change to the reader's cursor. Taken
/// with interrupts disabled. The only lock taken under it is the console's
/// (`console::CONSOLE_LOCK`), by a line written while no reader is attached.
static KLOG_LOCK: Spinlock = Spinlock::new();

/// The reader's cursor (`ring::Cursor`), one atomic per field so the
/// lock-free paths can read it. Written under [`KLOG_LOCK`], except that
/// [`flush`] raises `COMMITTED` without it.
static ATTACHED: AtomicBool = AtomicBool::new(false);
static COMMITTED: AtomicU64 = AtomicU64::new(0);
static LAST_READ_SEQ: AtomicU64 = AtomicU64::new(0);
static SINCE_US: AtomicU64 = AtomicU64::new(0);
static STALLED_AT: AtomicU64 = AtomicU64::new(0);

/// A record was appended since the reader was last signalled ([`signal_pending`]).
static SIGNAL_OWED: AtomicBool = AtomicBool::new(false);

/// The reader's notification and the bits it is signalled with.
///
/// Its lock serialises the binding's change, its clearing when the notification
/// is freed, and the signal through it. The signal takes, under it, the
/// notification's lock and, for a notification in a wait set, the wait set's
/// lock, then the woken waiter's `sched_lock` and a CPU's scheduler lock; so it is
/// never taken while any of those is held
/// (core/kernel/docs/kernel-log.md § Lock order).
pub(crate) struct Binding
{
    lock: Spinlock,
    /// The notification the reader bound, null when none is bound. Written only
    /// under `lock`, with `Release`, so that [`Self::forget`] can read it without
    /// the lock (its comment says why that suffices).
    sig: AtomicPtr<NotificationState>,
    /// The bits to signal it with, under `lock`.
    bits: AtomicU64,
}

/// The binding of the log's reader.
static BINDING: Binding = Binding::new();

/// The cursor as the atomics hold it.
fn load_cursor() -> Cursor
{
    Cursor {
        attached: ATTACHED.load(Ordering::Relaxed),
        committed: COMMITTED.load(Ordering::Acquire),
        last_read_seq: LAST_READ_SEQ.load(Ordering::Relaxed),
        since_us: SINCE_US.load(Ordering::Relaxed),
        stalled_at: STALLED_AT.load(Ordering::Relaxed),
    }
}

/// Print one line: append it as a record while a reader is attached, else
/// write it directly to `sink`. The path of `kprintln!` and
/// `kprintln_fault!`.
///
/// The line is formed under [`KLOG_LOCK`], straight into the ring or onto the
/// console, so a `Display` implementation it formats must not print.
pub fn print(level: Level, sink: Sink, args: core::fmt::Arguments)
{
    // SAFETY: released below on every path; no lock that is taken under
    // KLOG_LOCK is held here (the console lock is only ever taken after it).
    let saved = unsafe { KLOG_LOCK.lock_raw() };
    let us = crate::console::now_us();
    if ATTACHED.load(Ordering::Relaxed)
    {
        append(level, us.unwrap_or(0), args);
    }
    else
    {
        // Written under KLOG_LOCK, so an attach (which takes it) finds no
        // line half written directly and no line both written and appended.
        // SAFETY: the console is initialised before any line is printed.
        unsafe { crate::console::write_line(sink, us, level, args) };
    }
    // SAFETY: paired with lock_raw above.
    unsafe { KLOG_LOCK.unlock_raw(saved) };
}

/// Append one line as a record formed at `us`, and leave the reader's signal
/// pending ([`signal_pending`]). Under [`KLOG_LOCK`].
fn append(level: Level, us: u64, args: core::fmt::Arguments)
{
    let mut w = RING.begin();
    let _ = core::fmt::Write::write_fmt(&mut w, args);
    let seq = RING.commit(w, us, level as u8);
    let mut c = load_cursor();
    c.on_append(seq, us);
    SINCE_US.store(c.since_us, Ordering::Relaxed);
    SIGNAL_OWED.store(true, Ordering::Release);
}

/// [`print`] for a userspace fault diagnostic, which written directly goes to
/// the serial port only: the path of `kprintln_fault!`, as a function a
/// register dump shared with kernel traps can take.
pub fn print_fault(level: Level, args: core::fmt::Arguments)
{
    print(level, Sink::Serial, args);
}

/// Print one line directly to the console, after the records no reader has
/// acknowledged ([`flush`]). The path of `kprintln_direct!`.
pub fn print_direct(level: Level, args: core::fmt::Arguments)
{
    flush(FlushOut::Console);
    // SAFETY: the console is initialised before any line is printed.
    unsafe { crate::console::write_line(Sink::Console, crate::console::now_us(), level, args) };
}

/// Where [`flush`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushOut
{
    /// The serial port, through the console lock.
    Console,
    /// The serial port, through `console::panic_write_fmt`, which takes no
    /// lock: the panic handler's path.
    Panic,
    /// The serial port, through `console::nmi_write_fmt`, which takes no
    /// lock and leaves the console lock as it found it: the hardlockup
    /// detector's path, in an NMI or SBI SSE handler
    /// (`sched::hardlockup::on_overflow`).
    Nmi,
}

/// Print, oldest first, every record no reader has acknowledged, to the
/// serial port, each as a direct kernel line with its own timestamp, and
/// raise the committed mark past them.
///
/// Takes no lock to read: the ring is read with [`Ring::read_unlocked`], so a
/// CPU that panicked holding [`KLOG_LOCK`], or one wedged holding it, cannot
/// stop the flush. A record that cannot be read whole (the appender is
/// overwriting it) ends the walk with one line saying so. Two CPUs flushing at
/// once can print a record twice.
pub fn flush(out: FlushOut)
{
    flush_ring(&RING, &COMMITTED, &mut |us, level, args| {
        emit(out, us, level, args);
    });
}

/// [`flush`] of `ring` past the mark `committed`, each line given to `emit`
/// with its timestamp and its level.
fn flush_ring<const W: usize>(
    ring: &Ring<W>,
    committed: &AtomicU64,
    emit: &mut dyn FnMut(Option<u64>, Level, core::fmt::Arguments<'_>),
)
{
    let mark = committed.load(Ordering::Acquire);
    if ring.newest_seq() <= mark
    {
        return;
    }
    let mut text = [0u8; KLOG_LINE_MAX];
    let (mut pos, head) = ring.bounds();
    let mut expect = None;
    let mut last = mark;
    while pos < head
    {
        let Some(m) = ring.read_unlocked(pos, expect, &mut text)
        else
        {
            emit(
                None,
                Level::Warn,
                format_args!("klog: flush stopped at a record being overwritten"),
            );
            break;
        };
        if m.seq > mark
        {
            let line = text.get(..m.len).unwrap_or_default();
            let line = core::str::from_utf8(line).unwrap_or("<not UTF-8>");
            emit(
                Some(m.us),
                Level::of_record(m.level),
                format_args!("{line}"),
            );
            last = m.seq;
        }
        expect = Some(m.seq.wrapping_add(1));
        pos = pos.wrapping_add(ring::record_bytes(m.len));
    }
    committed.fetch_max(last, Ordering::AcqRel);
}

/// Write one flushed line to `out`.
fn emit(out: FlushOut, us: Option<u64>, level: Level, args: core::fmt::Arguments)
{
    match out
    {
        FlushOut::Console =>
        {
            // SAFETY: the console is initialised before any record exists.
            unsafe { crate::console::write_line(Sink::Serial, us, level, args) };
        }
        FlushOut::Panic =>
        {
            // SAFETY: as above; panic_write_fmt takes no lock.
            unsafe {
                crate::console::panic_write_fmt(format_args!(
                    "{}{}\n",
                    crate::console::prefix(us, level),
                    args
                ));
            }
        }
        FlushOut::Nmi =>
        {
            // SAFETY: as above; nmi_write_fmt takes no lock.
            unsafe {
                crate::console::nmi_write_fmt(format_args!(
                    "{}{}\n",
                    crate::console::prefix(us, level),
                    args
                ));
            }
        }
    }
}

/// Apply a read's acknowledgement `ack_seq` (`ring::Cursor::acknowledge`) and
/// return the sequence number the read starts at (`ring::Cursor::start_seq`):
/// a reader that acknowledges what it has written and asks for `from_seq` 0
/// gets the records after them, and none a flush has already printed.
///
/// The acknowledgement only raises the committed mark, so a read that faults
/// and re-executes applies it again to the same effect.
pub fn read_start(from_seq: u64, ack_seq: u64) -> u64
{
    // SAFETY: released below; nothing here takes a lock.
    let saved = unsafe { KLOG_LOCK.lock_raw() };
    let mut c = load_cursor();
    c.acknowledge(ack_seq, RING.newest_seq());
    COMMITTED.fetch_max(c.committed, Ordering::AcqRel);
    let start = c.start_seq(from_seq);
    // SAFETY: paired with lock_raw above.
    unsafe { KLOG_LOCK.unlock_raw(saved) };
    start
}

/// Copy the records from `from` on into `out` under [`KLOG_LOCK`]
/// (`ring::Ring::copy_out`): the bytes written and the last sequence number.
pub fn copy_out(from: u64, out: &mut [u8]) -> (usize, u64)
{
    // SAFETY: released below; nothing in copy_out takes a lock.
    let saved = unsafe { KLOG_LOCK.lock_raw() };
    let r = RING.copy_out(from, out);
    // SAFETY: paired with lock_raw above.
    unsafe { KLOG_LOCK.unlock_raw(saved) };
    r
}

/// Record a completed read (`ring::Cursor::on_read`): attach the reader,
/// raise the committed mark to `ack_seq`, and note the last record it
/// returned and, when it attached the reader or returned a new record, its
/// time. A read that attaches a reader a stall detached appends one record
/// saying so, naming the record the stall report named.
pub fn complete_read(ack_seq: u64, returned_last: u64)
{
    // SAFETY: released below; nothing here takes a lock.
    let saved = unsafe { KLOG_LOCK.lock_raw() };
    let us = crate::console::now_us().unwrap_or(0);
    let mut c = load_cursor();
    let reattached = c.on_read(ack_seq, returned_last, RING.newest_seq(), us);
    COMMITTED.fetch_max(c.committed, Ordering::AcqRel);
    LAST_READ_SEQ.store(c.last_read_seq, Ordering::Relaxed);
    SINCE_US.store(c.since_us, Ordering::Relaxed);
    STALLED_AT.store(c.stalled_at, Ordering::Relaxed);
    ATTACHED.store(true, Ordering::Release);
    if let Some(record) = reattached
    {
        // Every line written directly while the reader was detached was
        // written under KLOG_LOCK, so this record follows the last of them:
        // the reader writes it after them, closing the span of direct lines
        // the stall report opened (core/kernel/docs/kernel-log.md § Readers).
        append(
            Level::Info,
            us,
            format_args!("klog: reader attached again, record={record}"),
        );
    }
    // SAFETY: paired with lock_raw above.
    unsafe { KLOG_LOCK.unlock_raw(saved) };
}

/// Signal the reader when records were appended since it was last signalled. Called by
/// the timer tick of a CPU that runs a thread, and by the idle loop, with interrupts
/// masked up to its halt, so an append on a CPU is signalled at that CPU's next tick or
/// before it halts, whichever comes first (core/kernel/docs/kernel-log.md § Reader
/// notification). One load when there is nothing to do.
///
/// # Safety
/// Interrupts are disabled, and the caller holds no lock.
#[cfg(not(test))]
#[inline]
pub unsafe fn signal_pending()
{
    if signal_owed() && SIGNAL_OWED.swap(false, Ordering::Acquire)
    {
        // SAFETY: caller contract.
        unsafe { signal_reader() };
    }
}

/// Whether the next [`signal_pending`], on any CPU, has something to do. A CPU neither
/// halts nor stops while it has: a CPU that does not run makes no tick.
#[cfg(not(test))]
pub fn signal_owed() -> bool
{
    SIGNAL_OWED.load(Ordering::Relaxed)
}

/// The microsecond at which the reader stalls if it reads nothing before then
/// (`ring::Cursor::stall_due`), or `None`: what a CPU that stops its tick arms its
/// timer for, so the stall is found when it is due with every CPU idle
/// (`sched::idle_tick`). Loads alone.
#[cfg(not(test))]
pub fn stall_due_us() -> Option<u64>
{
    if !ATTACHED.load(Ordering::Relaxed)
    {
        return None;
    }
    load_cursor().stall_due(RING.newest_seq(), KLOG_STALL_MS.saturating_mul(1000))
}

/// The timer tick's check, on every CPU: end the attach of a reader that has
/// stalled (`ring::Cursor::stalled`), checked first without the lock and again
/// under it, and report the stall in the same hold. Loads alone while no
/// reader has stalled; of the CPUs whose ticks find one stall, the first to
/// take the lock reports it.
#[cfg(not(test))]
pub fn check_stall()
{
    if !ATTACHED.load(Ordering::Relaxed)
    {
        return;
    }
    let Some(now) = crate::console::now_us()
    else
    {
        return;
    };
    let stall_us = KLOG_STALL_MS.saturating_mul(1000);
    if !load_cursor().stalled(RING.newest_seq(), now, stall_us)
    {
        return;
    }
    // SAFETY: released below; the console lock, the one lock taken under
    // KLOG_LOCK, is taken only after it.
    let saved = unsafe { KLOG_LOCK.lock_raw() };
    let mut c = load_cursor();
    if c.stalled(RING.newest_seq(), now, stall_us)
    {
        let record = c.detach();
        STALLED_AT.store(c.stalled_at, Ordering::Relaxed);
        ATTACHED.store(false, Ordering::Release);
        // Written in the hold that detaches the reader, so it is the first
        // line written directly, and the attach that ends the span finds it
        // written (core/kernel/docs/kernel-log.md § Readers).
        // SAFETY: the console is initialised before any record exists.
        unsafe {
            crate::console::write_line(
                Sink::Console,
                Some(now),
                Level::Warn,
                format_args!(
                    "klog: reader stalled, record={record} stalled_for={} ms",
                    now.saturating_sub(c.since_us) / 1000
                ),
            );
        }
    }
    // SAFETY: paired with lock_raw above.
    unsafe { KLOG_LOCK.unlock_raw(saved) };
}

/// Signal the bound notification, if any, and wake the waiter it released.
///
/// The signal is an interrupt's ([`crate::ipc::interrupt_signals::signal`]): one hold
/// of the notification's lock, since the caller can open no interrupt window. What that
/// hold leaves stands on this CPU's list, which names the notification and keeps it, so
/// it is finished whatever becomes of the binding.
///
/// The wake of the waiter needs no notification, and comes after the binding's lock.
///
/// # Safety
/// Interrupts are disabled, and the caller holds no lock.
#[cfg(not(test))]
#[cold]
#[inline(never)]
unsafe fn signal_reader()
{
    let send = |sig, bits| {
        // SAFETY: interrupts are disabled (contract); the binding's lock, held for the
        // call, comes before the notification's, and keeps the notification allocated.
        unsafe { crate::ipc::interrupt_signals::signal(sig, bits) }
    };
    if let Some(tcb) = BINDING.signal(send)
    {
        // SAFETY: tcb is the waiter whose wait the send ended, which the
        // wake it is owed keeps allocated; the
        // waker is the timer tick or the idle loop, not a thread, so the wake
        // takes no hint.
        let target_cpu = unsafe { crate::sched::select_target_cpu(tcb) };
        // SAFETY: tcb and target_cpu are valid; as in irq's signal.
        unsafe { crate::sched::enqueue_and_wake(tcb, target_cpu) };
    }
}

impl Binding
{
    /// No notification bound.
    pub(crate) const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            sig: AtomicPtr::new(core::ptr::null_mut()),
            bits: AtomicU64::new(0),
        }
    }

    /// Signal the bound notification, if any, through `send`, which gets it and its
    /// bits and returns the thread whose wait it ended.
    ///
    /// `send` runs under `lock`, which keeps the notification allocated: the binding
    /// holds no reference on it, and its deallocation clears the binding under this
    /// lock first ([`Self::forget`]). Its last reference can be gone already.
    pub(crate) fn signal(
        &self,
        send: impl FnOnce(*mut NotificationState, u64) -> Option<*mut ThreadControlBlock>,
    ) -> Option<*mut ThreadControlBlock>
    {
        // SAFETY: released below. The send takes, under it, the
        // notification's lock and, for a notification in a wait set, the wait
        // set's lock and the woken waiter's sched_lock and a CPU's scheduler
        // lock; the caller holds no lock, and no holder of those takes
        // this one.
        let saved = unsafe { self.lock.lock_raw() };
        let sig = self.sig.load(Ordering::Relaxed);
        let woken = if sig.is_null()
        {
            None
        }
        else
        {
            send(sig, self.bits.load(Ordering::Relaxed))
        };
        // SAFETY: paired with lock_raw above.
        unsafe { self.lock.unlock_raw(saved) };
        woken
    }

    /// Bind `sig`, signalled with `bits`, in place of any earlier notification; a null
    /// `sig` unbinds. `sig` is null or a live notification that the caller holds pinned.
    pub(crate) fn bind(&self, sig: *mut NotificationState, bits: u64)
    {
        // SAFETY: released below; nothing here takes a lock.
        let saved = unsafe { self.lock.lock_raw() };
        self.bits.store(bits, Ordering::Relaxed);
        self.sig.store(sig, Ordering::Release);
        // SAFETY: paired with lock_raw above.
        unsafe { self.lock.unlock_raw(saved) };
    }

    /// Clear the binding if it names `sig`, which is being deallocated.
    ///
    /// The check without the lock is enough. `sig`'s last reference is gone, and
    /// with it every pin, so no bind can store `sig` after this load: a bind that
    /// stored it did so before releasing its pin, which happens before the
    /// deallocation. A load that finds another value reads a store made, under
    /// `lock` and with `Release`, after every critical section that read
    /// `sig` from the binding, the signal through `sig` among them; the
    /// `Acquire` load orders those sections before the state is freed.
    fn forget(&self, sig: *mut NotificationState)
    {
        if self.sig.load(Ordering::Acquire) != sig
        {
            return;
        }
        // SAFETY: released below; nothing here takes a lock.
        let saved = unsafe { self.lock.lock_raw() };
        if self.sig.load(Ordering::Relaxed) == sig
        {
            self.bits.store(0, Ordering::Relaxed);
            self.sig.store(core::ptr::null_mut(), Ordering::Release);
        }
        // SAFETY: paired with lock_raw above.
        unsafe { self.lock.unlock_raw(saved) };
    }
}

/// Bind `sig` as the reader's notification, signalled with `bits`, replacing
/// any earlier binding; a null `sig` unbinds. The binding holds no reference
/// on the notification: its deallocation clears the binding
/// ([`forget_notification`]).
///
/// # Safety
/// `sig` is null or a live notification the caller holds pinned.
pub unsafe fn bind(sig: *mut NotificationState, bits: u64)
{
    BINDING.bind(sig, bits);
}

/// Clear the log's binding if it names `sig`, which is being deallocated. Called
/// with no lock held, before the notification's state is freed, on every
/// notification's deallocation, so it takes the binding's lock only when the
/// binding names `sig` ([`Binding::forget`]).
pub fn forget_notification(sig: *mut NotificationState)
{
    BINDING.forget(sig);
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: the reader's signal sent to the notification it read from the
    // binding after it released the binding's lock, which a deallocation's
    // forget_notification could pass first; or sent to one that is bound no more.
    #[test]
    fn the_readers_signal_sends_to_the_bound_notification_under_the_bindings_lock()
    {
        let binding = Binding::new();
        let mut state = NotificationState::new();
        let sig = &raw mut state;
        let mut sent = 0;
        let mut signal = |binding: &Binding| {
            let before = sent;
            let woken = binding.signal(|to, bits| {
                assert_eq!((to, bits), (sig, 5));
                // SAFETY: nothing to release when it is refused, as it must be.
                assert!(unsafe { binding.lock.try_lock_raw() }.is_none());
                sent += 1;
                None
            });
            assert!(woken.is_none());
            sent - before
        };
        assert_eq!(signal(&binding), 0);
        binding.bind(sig, 5);
        assert_eq!(signal(&binding), 1);
        binding.forget(core::ptr::null_mut());
        assert_eq!(signal(&binding), 1);
        binding.forget(sig);
        assert_eq!(signal(&binding), 0);
    }

    // Defect caught: a flush that prints a record the reader acknowledged,
    // drops one it did not, prints them out of order or without their
    // timestamps or their levels, or leaves the mark below what it printed,
    // so the next report prints them again.
    #[test]
    fn a_flush_prints_the_unacknowledged_records_once_in_order()
    {
        extern crate std;
        use std::string::{String, ToString};
        use std::vec::Vec;
        let ring = Ring::<RING_WORDS>::new();
        for (text, us, level) in [
            ("one", 10, Level::Info),
            ("two", 20, Level::Warn),
            ("three", 30, Level::Emergency),
        ]
        {
            let mut w = ring.begin();
            let _ = core::fmt::Write::write_str(&mut w, text);
            ring.commit(w, us, level as u8);
        }
        let committed = AtomicU64::new(1);
        let mut lines: Vec<(Option<u64>, Level, String)> = Vec::new();
        flush_ring(&ring, &committed, &mut |us, level, args| {
            lines.push((us, level, args.to_string()));
        });
        assert_eq!(
            lines,
            [
                (Some(20), Level::Warn, "two".to_string()),
                (Some(30), Level::Emergency, "three".to_string())
            ]
        );
        assert_eq!(committed.load(Ordering::Relaxed), 3);
        lines.clear();
        flush_ring(&ring, &committed, &mut |us, level, args| {
            lines.push((us, level, args.to_string()));
        });
        assert_eq!(lines, Vec::new());
    }

    // Defect caught: a record's level byte read back as another level, so a
    // flushed line or a reader shows it at the wrong severity.
    #[test]
    fn a_level_survives_its_record_byte()
    {
        for level in [
            Level::Emergency,
            Level::Alert,
            Level::Critical,
            Level::Error,
            Level::Warn,
            Level::Notice,
            Level::Info,
        ]
        {
            assert_eq!(Level::of_record(level as u8), level);
        }
        assert_eq!(Level::of_record(7), Level::Info);
    }

    // Defect caught: the lock-free check in `forget_notification` clearing a
    // binding that names another notification, or leaving the binding of the
    // one being freed, which the tick would then signal after the free.
    #[test]
    fn forget_clears_only_the_binding_of_the_notification_it_names()
    {
        let mut a = core::mem::MaybeUninit::<NotificationState>::uninit();
        let mut b = core::mem::MaybeUninit::<NotificationState>::uninit();
        let (a, b) = (a.as_mut_ptr(), b.as_mut_ptr());
        // Neither pointer is dereferenced: bind and forget only store and compare them.
        let binding = Binding::new();
        binding.bind(a, 0b10);
        binding.forget(b);
        assert_eq!(binding.sig.load(Ordering::Relaxed), a);
        assert_eq!(binding.bits.load(Ordering::Relaxed), 0b10);
        binding.forget(a);
        assert!(binding.sig.load(Ordering::Relaxed).is_null());
        assert_eq!(binding.bits.load(Ordering::Relaxed), 0);
    }
}
