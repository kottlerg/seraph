// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/serial/src/main.rs

//! Seraph userspace serial (UART) device driver.
//!
//! Bound by devmgr to the UART's platform device record, it receives the
//! resource list (`driver_binding::resources`): the UART's register window
//! (an `IoPort` range on x86-64, an `Mmio` range on RISC-V), its wired line
//! when the record has one, a RECV cap on its service endpoint, and its
//! devmgr query cap. Once the UART is set up it reports ready
//! (`devmgr_labels::DRIVER_READY`) on the query cap: devmgr serves the
//! driver's endpoint only after that report, and the driver exits when
//! devmgr refuses it. Owns the UART end-to-end and is the sole
//! driver-mediated path for userspace serial bytes in both directions:
//! real-logd and every other writer reach it via
//! [`serial_labels::SERIAL_WRITE_BYTES`]; the terminal reads input via
//! [`serial_labels::SERIAL_READ_BYTES`], waking on the notification it
//! registers through [`serial_labels::SERIAL_REGISTER_RX_NOTIFY`]. Those two
//! are served on the receive side, an endpoint of the driver's own
//! ([`receive_side`]) that a client asks for on the service endpoint
//! ([`serial_labels::SERIAL_OPEN_RECEIVE`]).
//!
//! With the UART's line, the driver is interrupt-driven: the main thread is
//! the transmitter, the only thread that touches the UART,
//! [`SERVICE_THREADS`] service threads serve the service endpoint, and one
//! more thread, which never waits on the transmitter, the receive side. A
//! write is
//! copied into the transmit ring and answered; the transmit interrupt drains
//! the ring into the UART's FIFO. Received bytes are moved into the receive
//! ring on the receive interrupt, and a read takes them from there. So no
//! request waits on the UART except a write that asks to
//! ([`serial_labels::SERIAL_WRITE_SENT`]) or that finds the ring full, and
//! a read never waits behind a write, however many wait. Without the line the
//! driver is polled: one thread serves both endpoints in turn, and writes and
//! reads the UART itself, so a read waits for one write at most
//! (`services/drivers/serial/README.md` § Transmit and receive).
//!
//! Unlike the sibling RTC drivers, this driver MUST NOT call
//! `std::os::seraph::log!`; the rule and its ground are in
//! `docs/console-model.md` § Logging constraint on the serial and framebuffer
//! drivers. Diagnostics are dropped; a fatal bootstrap failure ends the
//! driver silently: `thread_exit` before a second thread runs, and
//! `ipc::setup_failure::exit`, the whole process, after. The driver is debuggable: logd's serial writer is the only logd
//! thread that waits on it (`services/logd/docs/ipc-interface.md` § Output
//! sinks), and a stopped transmitter holds a write for [`TX_STALL_MS`] at
//! most.

mod arch;

use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use arch::current::{Uart, serial_init};
use driver_binding::resources::{self, PlatformDelivery};
use ipc::gate::{Admitted, gate};
use ipc::serial_labels::{MESSAGE_BYTES, TX_STALL_MS};
use ipc::serve::{Reply, next_request, next_request_timeout};
use ipc::{IpcMessage, serial_errors, serial_labels};
use serial::ring::{self, Consumer, Producer, RX_RING_BYTES, Ring, TX_RING_BYTES};
use serial::uart::{self, Cause};
use serial::wait::StallWatch;
use std::os::seraph::startup_info;

// ── Declaration ────────────────────────────────────────────────────────────

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations): the console UART the SPCR
// names, or an ACPI namespace device of `_HID` `PNP0501`.
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "serial",
    class: Some("serial"),
    matches: &[
        driver_binding::decl::Match::Spcr(0x00),
        driver_binding::decl::Match::Spcr(0x12),
        driver_binding::decl::Match::AcpiHid("PNP0501")
    ],
    instance_limit: Some(1),
    interrupt: driver_binding::decl::Interrupt::OPTIONAL,
    dma: false,
    dma_width: None,
    phys_access: false,
    reset: driver_binding::decl::Reset::None,
    tier: driver_binding::decl::Tier::Auxiliary,
    kept: false,
});

// ── Constants ──────────────────────────────────────────────────────────────

/// Service threads of the interrupt-driven driver. A write can wait on the
/// transmitter (a `SERIAL_WRITE_SENT` write, or one that finds the ring
/// full), so a thread is kept for each writer that does so in a running
/// system, logd's serial writer and the terminal's output. Further writes
/// wait in the service endpoint's queue; the receive side has a thread of its
/// own.
const SERVICE_THREADS: usize = 2;

/// The bit the kernel sets on the transmitter's notification when the UART's
/// line fires (`SYS_IRQ_REGISTER`).
const IRQ_BIT: u64 = 1;

/// The bit a service thread sets on the transmitter's notification to have
/// it look at the rings: bytes appended, a write waiting for the transmitter
/// to empty, or room freed in the receive ring.
const KICK_BIT: u64 = 1 << 1;

/// The longest the transmitter sleeps, in milliseconds, while bytes wait in
/// the transmit ring or a write waits for the transmitter to empty. It
/// reloads the FIFO if a transmit interrupt was lost, and looks again for
/// the transmitter-empty status, which raises no interrupt.
const TX_WATCHDOG_MS: u64 = 10;

/// How long the transmitter spins on LSR for the transmitter-empty status
/// once its FIFO is empty: the shift register's last character, one
/// character time (87 µs at 115200 baud, 1.04 ms at 9600), with margin.
/// Past it the transmitter looks again after [`TX_WATCHDOG_MS`].
const DRAIN_SPIN: Duration = Duration::from_millis(2);

/// IIR reads one service pass makes at most: a UART whose interrupt keeps
/// reasserting cannot hold the transmitter in one pass.
const IIR_READS: usize = 32;

/// The transmit ring: written by the service threads, drained by the
/// transmitter.
static TX_RING: Ring<TX_RING_BYTES> = Ring::new();

/// The receive ring: filled by the transmitter, read by the receive side's
/// thread.
static RX_RING: Ring<RX_RING_BYTES> = Ring::new();

// ── Bootstrap ──────────────────────────────────────────────────────────────

/// The UART's interrupt: its cap and the mode the record gives it.
#[derive(Clone, Copy)]
struct Irq
{
    cap: u64,
    mode: u64,
}

/// Receive the resource list (`driver_binding::resources`): the UART's
/// register window, an `IoPort` or `Mmio` range, its wired line if the
/// record has one, and the endpoints.
fn bootstrap(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<PlatformDelivery>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let list = unsafe { resources::receive(creator_endpoint, ipc_buf) }.ok()?;
    PlatformDelivery::from_list(&list)
}

/// Create a notification object.
fn create_notification() -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
}

/// Make the receive side, the endpoint the read operations are served on,
/// beneath the driver's service endpoint in the derivation tree
/// (`SYS_CAP_CREATE`'s anchor), so devmgr's revoke of the service endpoint at
/// the driver's withdrawal takes it and every client's SEND on it.
fn receive_side(service_ep: u64) -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::endpoint_retype_bytes()?, |slab| {
        syscall::cap_create_endpoint_anchored(slab, service_ep).ok()
    })
}

/// The driver's two endpoints.
#[derive(Clone, Copy)]
struct Endpoints
{
    /// The service endpoint: writes, and requests for the receive side.
    service: u64,
    /// The receive side: reads and RX-notify registrations.
    receive: u64,
}

// ── Progress ───────────────────────────────────────────────────────────────

/// The transmit ring's progress count: the bytes it has handed to the UART
/// plus those known to have left it. A wait on the transmitter is bounded by
/// how long this stands still.
fn tx_progress() -> u64
{
    TX_RING.sent().wrapping_add(TX_RING.drained())
}

/// Milliseconds since `start`.
fn elapsed_ms(start: Instant) -> u64
{
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// ── Interrupt-driven: shared state ─────────────────────────────────────────

/// What the transmitter, the service threads and the receive side's thread
/// share, for the driver's life.
struct Shared
{
    /// The transmit ring's producer. A write holds it while it appends, and
    /// while it waits for room, so writes enter the ring whole and in the
    /// order they took it.
    tx: Mutex<Producer<'static, TX_RING_BYTES>>,
    /// The transmitter's notification: the UART's line sets [`IRQ_BIT`], a
    /// thread that serves a request [`KICK_BIT`].
    transmitter: u64,
    /// Each service thread's notification while it waits on the
    /// transmitter, else 0; the transmitter signals each one set when it
    /// makes progress.
    waiting: [AtomicU64; SERVICE_THREADS],
    /// Each service thread's transmit-ring mark while its write waits to see
    /// it leave the UART (`SERIAL_WRITE_SENT`), else 0. The transmitter
    /// holds its loads at the lowest one ahead of the drained count
    /// ([`ring::next_drain_mark`]).
    drain_marks: [AtomicU64; SERVICE_THREADS],
    /// The client's RX notification, 0 until one is registered. Signalled
    /// under the lock, so a registration never deletes the cap between the
    /// read of the slot and the signal.
    rx_notify: Mutex<u64>,
}

// ── Interrupt-driven: the transmitter ──────────────────────────────────────

/// The main thread of the interrupt-driven driver: the only thread that
/// touches the UART. It loads the transmit FIFO from the transmit ring,
/// moves received bytes into the receive ring, and settles the drained count
/// when the UART's transmitter is empty.
struct Transmitter
{
    uart: Uart,
    shared: &'static Shared,
    tx: Consumer<'static, TX_RING_BYTES>,
    rx: Producer<'static, RX_RING_BYTES>,
    irq: Irq,
    /// Bytes one FIFO load writes ([`uart::transmit_load`]).
    load: usize,
    /// Whether the receive ring was full with bytes still in the UART: the
    /// receive interrupt is off until a read frees room.
    rx_paused: bool,
    /// The IER value last written; `None` before the first write.
    ier: Option<u8>,
}

impl Transmitter
{
    /// Serve the UART for the driver's life: service it, sleep until its
    /// line fires, a service thread kicks, or the watchdog runs out, and
    /// service it again. The line is acknowledged after the pass that
    /// follows its fire, and the next pass reads the UART again: the x86-64
    /// line is edge-triggered, so a source raised while the line was masked
    /// leaves it raised with no new edge.
    fn run(mut self) -> !
    {
        self.load = uart::transmit_load(self.uart.read(uart::IIR));
        self.set_interrupts();
        // irq_register leaves a first binding masked; the first ack arms it.
        let _ = syscall::irq_ack(self.irq.cap);
        // No diagnostic hook: a line logged here would be written back
        // through this driver (see the module doc).
        let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
        loop
        {
            self.service();
            let timeout = if self.tx_wanted() { TX_WATCHDOG_MS } else { 0 };
            match syscall::notification_wait_timeout(self.shared.transmitter, timeout)
            {
                Ok(bits) =>
                {
                    guard.on_success();
                    if bits & IRQ_BIT != 0
                    {
                        self.service();
                        let _ = syscall::irq_ack(self.irq.cap);
                    }
                }
                Err(e) => guard.on_failure(e),
            }
        }
    }

    /// One pass over the UART: clear each pending interrupt the IIR names,
    /// move received bytes into the receive ring, load the transmit FIFO or
    /// settle the drained count, set IER to match, and wake the service
    /// threads waiting on the transmitter if it moved.
    fn service(&mut self)
    {
        let before = tx_progress();
        if self.rx_paused && self.rx.room() > 0
        {
            self.rx_paused = false;
        }
        for _ in 0..IIR_READS
        {
            match uart::cause(self.uart.read(uart::IIR))
            {
                // An identification no 16550 defines has no source to clear.
                Cause::None | Cause::Other => break,
                Cause::LineStatus =>
                {
                    let _ = self.uart.read(uart::LSR);
                }
                Cause::ReceivedData | Cause::ReceiveTimeout => self.receive(),
                // The IIR read that named it cleared it.
                Cause::TransmitEmpty => self.transmit(),
                Cause::ModemStatus =>
                {
                    let _ = self.uart.read(uart::MSR);
                }
            }
        }
        // A kick, a lost interrupt, or a receive resumed with bytes already
        // waiting raises no IIR cause; look at LSR whatever the IIR said.
        self.receive();
        self.transmit();
        self.set_interrupts();
        if tx_progress() != before
        {
            self.wake_waiters();
        }
    }

    /// Move the bytes the UART holds into the receive ring, and signal the
    /// client's RX notification if any came. With the ring full and bytes
    /// still in the UART, turn the receive interrupt off until a read frees
    /// room: the UART's FIFO keeps the bytes meanwhile, and overruns, as it
    /// did before the ring, only once the client stops reading.
    fn receive(&mut self)
    {
        let mut received = false;
        while !self.rx_paused && self.uart.read(uart::LSR) & uart::LSR_DATA_READY != 0
        {
            if self.rx.room() == 0
            {
                self.rx_paused = true;
                self.set_interrupts();
                break;
            }
            let byte = self.uart.read(uart::DATA);
            let _ = self.rx.push(&[byte]);
            received = true;
        }
        if received
        {
            let client = self
                .shared
                .rx_notify
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *client != 0
            {
                let _ = syscall::notification_send(*client, 1);
            }
        }
    }

    /// Load the transmit FIFO from the ring when LSR reports it empty. Once
    /// every byte up to the lowest waiting write's mark is loaded
    /// ([`ring::hold_for_drain`]), load nothing more: wait the shift
    /// register's last character out ([`DRAIN_SPIN`]), settle the drained
    /// count once the transmitter is empty, and load again. A transmitter not
    /// empty within the spin is looked at again at the next wake.
    fn transmit(&mut self)
    {
        let mut lsr = self.uart.read(uart::LSR);
        if lsr & uart::LSR_THR_EMPTY == 0
        {
            return;
        }
        if !ring::hold_for_drain(TX_RING.sent(), TX_RING.drained(), self.next_drain_mark())
        {
            self.load_fifo();
            return;
        }
        let start = Instant::now();
        while lsr & uart::LSR_TX_EMPTY == 0
        {
            if start.elapsed() >= DRAIN_SPIN
            {
                return;
            }
            core::hint::spin_loop();
            lsr = self.uart.read(uart::LSR);
        }
        // Nothing was loaded since the hold began, so every byte taken is
        // off the transmitter. The FIFO is empty too: load the bytes behind
        // the mark now, not at the next wake.
        self.tx.settle();
        self.load_fifo();
    }

    /// Write up to one FIFO load ([`uart::transmit_load`]) from the ring to
    /// THR, which the caller saw empty.
    fn load_fifo(&mut self)
    {
        let uart = self.uart;
        self.tx.take(self.load, |byte| uart.write(uart::DATA, byte));
    }

    /// The lowest mark a write waits to see leave the UART that has not been
    /// seen to, else 0.
    fn next_drain_mark(&self) -> u64
    {
        ring::next_drain_mark(
            self.shared
                .drain_marks
                .iter()
                .map(|mark| mark.load(Ordering::Acquire)),
            TX_RING.drained(),
        )
    }

    /// Whether a write waits for bytes to leave the UART that have not been
    /// seen to.
    fn draining(&self) -> bool
    {
        self.next_drain_mark() != 0
    }

    /// Whether the transmitter has work the UART's transmit side will end:
    /// bytes to load, or a write waiting for the transmitter to empty.
    fn tx_wanted(&self) -> bool
    {
        !self.tx.is_empty() || self.draining()
    }

    /// Write IER for the current state ([`uart::interrupt_enable`]) when it
    /// differs from the value last written. Enabling the transmit interrupt
    /// while THR is empty raises it at once, which starts the next load.
    fn set_interrupts(&mut self)
    {
        let ier = uart::interrupt_enable(self.rx_paused, self.tx_wanted());
        if self.ier != Some(ier)
        {
            self.uart.write(uart::IER, ier);
            self.ier = Some(ier);
        }
    }

    /// Signal every service thread waiting on the transmitter. The fence
    /// pairs with the one in [`Server::wait_for`]: a thread that published
    /// its notification after this pass read its slot sees the progress
    /// before it sleeps.
    fn wake_waiters(&self)
    {
        fence(Ordering::SeqCst);
        for slot in &self.shared.waiting
        {
            let notification = slot.load(Ordering::SeqCst);
            if notification != 0
            {
                let _ = syscall::notification_send(notification, 1);
            }
        }
    }
}

// ── Interrupt-driven: the threads that serve requests ──────────────────────

impl Shared
{
    /// Have the transmitter look at the rings.
    fn kick(&self)
    {
        let _ = syscall::notification_send(self.transmitter, KICK_BIT);
    }
}

/// One service thread of the interrupt-driven driver.
struct Server
{
    shared: &'static Shared,
    /// This thread's slot of [`Shared::waiting`].
    slot: &'static AtomicU64,
    /// This thread's slot of [`Shared::drain_marks`].
    drain_mark: &'static AtomicU64,
    /// This thread's notification, which the transmitter signals through
    /// [`Self::slot`].
    wake: u64,
}

impl Server
{
    /// Serve the service endpoint for the driver's life.
    fn run(&self, endpoints: Endpoints) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // No diagnostic hook: a line logged here would be written back
        // through this driver (see the module doc). The kernel's rate-limited
        // recv-failure line and the guard's exit remain the signal.
        let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
        // The other service threads receive on this endpoint too.
        let mut reply = Reply::pooled();
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            let msg = match unsafe { next_request(endpoints.service, &mut reply, ipc_buf) }
            {
                Ok(msg) => msg,
                Err(e) =>
                {
                    guard.on_failure(e);
                    continue;
                }
            };
            guard.on_success();
            serial_labels::serve(&msg, endpoints.receive, &mut reply, |write| {
                self.write(write)
            });
        }
    }

    /// Append `bytes` to the transmit ring, waiting for room, and kick the
    /// transmitter. With `sent`, wait further until the bytes have left
    /// the UART. `Err` with the bytes taken when a wait sees the transmitter
    /// make no progress for [`TX_STALL_MS`]: none, since the ring stayed full,
    /// or, with `sent`, all of them, queued and not yet seen to leave.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the producer guard is held over the wait for room, so writes enter the ring \
                  in the order they took it"
    )]
    fn write(
        &self,
        serial_labels::Write { bytes, sent }: serial_labels::Write<'_>,
    ) -> Result<(), usize>
    {
        let mark = {
            let mut tx = self
                .shared
                .tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            loop
            {
                if let Some(mark) = tx.push(bytes)
                {
                    // Published before a later write can append behind it,
                    // so the transmitter holds at it however far the ring
                    // moves on.
                    if sent
                    {
                        self.drain_mark.store(mark, Ordering::Release);
                    }
                    break mark;
                }
                self.shared.kick();
                if !self.wait_for(|| tx.room() >= bytes.len())
                {
                    return Err(0);
                }
            }
        };
        if !bytes.is_empty()
        {
            self.shared.kick();
        }
        if !sent
        {
            return Ok(());
        }
        self.shared.kick();
        let drained = self.wait_for(|| TX_RING.drained() >= mark);
        self.drain_mark.store(0, Ordering::Release);
        if drained { Ok(()) } else { Err(bytes.len()) }
    }

    /// Wait until `done` holds: `true` then, `false` once the transmitter
    /// has made no progress for [`TX_STALL_MS`] ([`StallWatch`]). The
    /// thread publishes its notification in its slot before it looks at
    /// `done` the last time, so progress made after that look signals it
    /// (the fence pairs with [`Transmitter::wake_waiters`]'s).
    fn wait_for(&self, done: impl Fn() -> bool) -> bool
    {
        let start = Instant::now();
        let mut watch = StallWatch::new(TX_STALL_MS, tx_progress(), 0);
        loop
        {
            if done()
            {
                return true;
            }
            self.slot.store(self.wake, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            let outcome = if done()
            {
                Some(true)
            }
            else if let Some(left) = watch.remaining(tx_progress(), elapsed_ms(start))
            {
                // `left` is non-zero, so the wait is bounded.
                let _ = syscall::notification_wait_timeout(self.wake, left);
                None
            }
            else
            {
                Some(false)
            };
            self.slot.store(0, Ordering::SeqCst);
            if let Some(outcome) = outcome
            {
                return outcome;
            }
        }
    }
}

/// The receive side's one thread of the interrupt-driven driver: reads and
/// registrations. It waits on nothing but its endpoint.
struct ReceiveServer
{
    shared: &'static Shared,
    /// The receive ring's consumer.
    rx: Consumer<'static, RX_RING_BYTES>,
}

impl ReceiveServer
{
    /// Serve the receive side for the driver's life.
    fn run(mut self, receive: u64) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // No diagnostic hook, as in [`Server::run`].
        let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
        let mut reply = Reply::new();
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            let msg = match unsafe { next_request(receive, &mut reply, ipc_buf) }
            {
                Ok(msg) => msg,
                Err(e) =>
                {
                    guard.on_failure(e);
                    continue;
                }
            };
            guard.on_success();
            reply.set(match gate(&serial_labels::RECEIVE_TABLE, &msg)
            {
                Ok(admitted) => match admitted.op()
                {
                    serial_labels::ReceiveOp::Read => self.read(),
                    serial_labels::ReceiveOp::RegisterRxNotify =>
                    {
                        self.register_rx_notify(serial_labels::rx_notification(&admitted))
                    }
                },
                Err(refused) => refused.reply(),
            });
        }
    }

    /// Take what the receive ring holds, up to one reply, and kick the
    /// transmitter: a receive paused on a full ring resumes, and the
    /// transmitter reads the UART, so a receive interrupt the line lost is
    /// recovered by the client's next read.
    fn read(&mut self) -> IpcMessage
    {
        let mut buf = [0u8; MESSAGE_BYTES];
        let mut slots = buf.iter_mut();
        let n = self.rx.take(MESSAGE_BYTES, |byte| {
            if let Some(slot) = slots.next()
            {
                *slot = byte;
            }
        });
        self.shared.kick();
        serial_labels::received(buf.get(..n).unwrap_or_default())
    }

    /// Keep `notification` as the client's RX notification, which the
    /// transmitter signals when bytes arrive, replacing (and deleting) the
    /// one kept before. Refused when the registration carried none the driver
    /// may signal; the one kept before stays.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the `rx_notify` guard is held over the delete of the replaced cap, so the \
                  transmitter never signals a slot that is deleted or reused"
    )]
    fn register_rx_notify(&self, notification: Option<u64>) -> IpcMessage
    {
        let Some(notification) = notification
        else
        {
            return IpcMessage::new(serial_errors::REGISTER_FAILED);
        };
        let mut client = self
            .shared
            .rx_notify
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = core::mem::replace(&mut *client, notification);
        if old != 0
        {
            let _ = syscall::cap_delete(old);
        }
        IpcMessage::new(serial_errors::SUCCESS)
    }
}

/// Set up the interrupt-driven driver: split the rings, bind the UART's line
/// to the transmitter's notification, and start the threads that serve
/// `endpoints`: the receive side's, held until a service thread runs, and the
/// service threads. `None` when any of it fails before a service thread
/// runs; the driver is then polled, the receive side's thread has ended
/// without a receive, and the line, bound but never acknowledged, stays masked.
fn start_interrupt_driven(uart: Uart, irq: Irq, endpoints: Endpoints) -> Option<Transmitter>
{
    let (tx_producer, tx_consumer) = TX_RING.split()?;
    let (rx_producer, rx_consumer) = RX_RING.split()?;
    let transmitter = create_notification()?;
    if syscall::irq_register(irq.cap, transmitter, irq.mode).is_err()
    {
        let _ = syscall::cap_delete(transmitter);
        return None;
    }
    let shared: &'static Shared = Box::leak(Box::new(Shared {
        tx: Mutex::new(tx_producer),
        transmitter,
        waiting: [const { AtomicU64::new(0) }; SERVICE_THREADS],
        drain_marks: [const { AtomicU64::new(0) }; SERVICE_THREADS],
        rx_notify: Mutex::new(0),
    }));
    let (serve, held) = std::sync::mpsc::channel::<()>();
    let receive_server = ReceiveServer {
        shared,
        rx: rx_consumer,
    };
    std::thread::Builder::new()
        .spawn(move || {
            if held.recv().is_ok()
            {
                receive_server.run(endpoints.receive);
            }
        })
        .ok()?;
    let mut started = 0usize;
    for (slot, drain_mark) in shared.waiting.iter().zip(&shared.drain_marks)
    {
        let Some(wake) = create_notification()
        else
        {
            break;
        };
        let server = Server {
            shared,
            slot,
            drain_mark,
            wake,
        };
        if std::thread::Builder::new()
            .spawn(move || {
                server.run(endpoints);
            })
            .is_err()
        {
            let _ = syscall::cap_delete(wake);
            break;
        }
        started = started.saturating_add(1);
    }
    if started == 0
    {
        return None;
    }
    // The receive side's thread holds the other end until this arrives.
    let _ = serve.send(());
    Some(Transmitter {
        uart,
        shared,
        tx: tx_consumer,
        rx: rx_producer,
        irq,
        load: 1,
        rx_paused: false,
        ier: None,
    })
}

// ── Polled ─────────────────────────────────────────────────────────────────

/// Spin until LSR shows `bit`; `false` once it has not for [`TX_STALL_MS`].
fn poll_lsr(uart: Uart, bit: u8) -> bool
{
    let start = Instant::now();
    while uart.read(uart::LSR) & bit == 0
    {
        if elapsed_ms(start) >= TX_STALL_MS
        {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Write `bytes` to the UART one at a time, each once THR is empty; with
/// `sent`, then wait for the transmitter to empty. `Err` with the bytes
/// written when the UART takes no byte, or does not empty, for
/// [`TX_STALL_MS`]; the bytes after the stall are not written.
fn poll_write(
    uart: Uart,
    serial_labels::Write { bytes, sent }: serial_labels::Write<'_>,
) -> Result<(), usize>
{
    for (written, &byte) in bytes.iter().enumerate()
    {
        if !poll_lsr(uart, uart::LSR_THR_EMPTY)
        {
            return Err(written);
        }
        uart.write(uart::DATA, byte);
    }
    if sent && !poll_lsr(uart, uart::LSR_TX_EMPTY)
    {
        return Err(bytes.len());
    }
    Ok(())
}

/// The polled driver's wait set over its two endpoints, each badged with its
/// own handle.
fn polled_wait_set(endpoints: Endpoints) -> Option<u64>
{
    const MEMBERS: u32 = 2;
    let set = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(MEMBERS)),
        |slab| syscall::wait_set_create(slab, MEMBERS).ok(),
    )?;
    for endpoint in [endpoints.service, endpoints.receive]
    {
        syscall::wait_set_add(set, endpoint, endpoint).ok()?;
    }
    Some(set)
}

/// The polled driver's one thread: serve both endpoints, writing and reading
/// the UART itself. The wait set `set` returns the endpoints that hold a
/// request in turn, one request each time, so a read waits for one write at
/// most. A read drains what the UART's receive FIFO holds; with no interrupt
/// to signal a client, an RX-notify registration is refused, and a client
/// polls on a timeout.
fn polled_loop(uart: Uart, endpoints: Endpoints, set: u64, ipc_buf: *mut u64) -> !
{
    // No diagnostic hook: a line logged here would be written back through
    // this loop (see the module doc). The kernel's rate-limited recv-failure
    // line and the guard's exit remain the signal.
    let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
    let mut reply = Reply::in_wait_set();
    let mut msg = IpcMessage::new(0);
    loop
    {
        // No reply rides the set's wait.
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { reply.flush(endpoints.service, ipc_buf) };
        let received = syscall::wait_set_wait(set).and_then(|endpoint| {
            // SAFETY: as above.
            unsafe {
                next_request_timeout(
                    endpoint,
                    &mut reply,
                    ipc_buf,
                    syscall::WAIT_TRY_ONCE,
                    &mut msg,
                )
            }
            .map(|()| endpoint)
        });
        let endpoint = match received
        {
            Ok(endpoint) => endpoint,
            // The caller gave up between the set's wake and the receive.
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => continue,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        if endpoint == endpoints.receive
        {
            reply.set(match gate(&serial_labels::RECEIVE_TABLE, &msg)
            {
                Ok(admitted) => serve_polled_receive(uart, &admitted),
                Err(refused) => refused.reply(),
            });
        }
        else
        {
            serial_labels::serve(&msg, endpoints.receive, &mut reply, |write| {
                poll_write(uart, write)
            });
        }
    }
}

/// Serve the receive side's request `admitted` on the polled `uart`, and
/// return its reply.
fn serve_polled_receive(uart: Uart, admitted: &Admitted<'_, serial_labels::ReceiveOp>)
-> IpcMessage
{
    match admitted.op()
    {
        serial_labels::ReceiveOp::Read =>
        {
            let mut buf = [0u8; MESSAGE_BYTES];
            // Fill `buf` from the front until the UART holds no byte or
            // `buf` is full.
            let n = buf
                .iter_mut()
                .map_while(|slot| {
                    (uart.read(uart::LSR) & uart::LSR_DATA_READY != 0).then(|| {
                        *slot = uart.read(uart::DATA);
                    })
                })
                .count();
            serial_labels::received(buf.get(..n).unwrap_or_default())
        }
        serial_labels::ReceiveOp::RegisterRxNotify =>
        {
            if let Some(notification) = serial_labels::rx_notification(admitted)
            {
                let _ = syscall::cap_delete(notification);
            }
            IpcMessage::new(serial_errors::REGISTER_FAILED)
        }
    }
}

// ── Entry ──────────────────────────────────────────────────────────────────

fn main() -> !
{
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some(device) = bootstrap(info.creator_endpoint, ipc_buf)
    else
    {
        syscall::thread_exit();
    };
    let service = device.endpoints.service;

    // SAFETY: `info.self_aspace` is this process's address space, and
    // `device.registers` is the register window devmgr delivered, whose cap
    // the call maps (riscv64) or binds to this thread (x86-64) only after
    // checking its kind and size.
    let Some(uart) =
        (unsafe { serial_init(info.self_thread, info.self_aspace, &device.registers) })
    else
    {
        syscall::thread_exit();
    };
    let Some(receive) = receive_side(service)
    else
    {
        syscall::thread_exit();
    };
    let endpoints = Endpoints { service, receive };
    // The interrupt is optional at bind: without the line, or when the
    // interrupt-driven set-up fails, the driver is polled.
    let transmitter = device
        .wired
        .and_then(|(cap, mode)| start_interrupt_driven(uart, Irq { cap, mode }, endpoints));
    let polled_set = if transmitter.is_some()
    {
        0
    }
    else if let Some(set) = polled_wait_set(endpoints)
    {
        set
    }
    else
    {
        ipc::setup_failure::exit();
    };

    // SAFETY: ipc_buf is the registered IPC buffer page.
    if unsafe { ipc::report_driver_ready(device.endpoints.devmgr_query, ipc_buf) }.is_err()
    {
        // The service threads may already run: end the process, so they go
        // with it and devmgr sees the driver die.
        ipc::setup_failure::exit();
    }
    match transmitter
    {
        Some(transmitter) => transmitter.run(),
        None => polled_loop(uart, endpoints, polled_set, ipc_buf),
    }
}
