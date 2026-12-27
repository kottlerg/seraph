// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/debug-echo/src/main.rs

//! Debug-port fixture: answers fixed GDB remote serial protocol packets on
//! the debug port, so the `debug-port` case proves the transport from
//! the host to a guest service and back without a debugger stub.
//!
//! It follows the debug port across devmgr's restart of its driver
//! (`device_tracker`), so the test's kill of the driver proves the follow
//! too.
//!
//! The packets it answers, and the markers it logs, are specified in
//! `services/fixtures/debug-echo/README.md`.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use device_tracker::Device;

use gdb_rsp::command::Command;
use gdb_rsp::frame::{AckMode, Event, PacketReader, PacketWriter, unescape};
use gdb_rsp::{Error, PACKET_SIZE};
use ipc::serial_labels::MESSAGE_BYTES;
use ipc::{IpcMessage, reply, serial_errors, serial_labels};

/// Logged once the fixture holds the debug port and waits for packets: the
/// host test connects on seeing it. Kept in sync with
/// `xtask/src/commands/test/debug_port/echo.rs`.
const READY_MARKER: &str = "READY on the debug port";

/// The vendor query the fixture echoes: `qSeraph.Echo:<data>` is answered
/// with `<data>`, unescaped and escaped again.
const ECHO_QUERY: &[u8] = b"qSeraph.Echo:";

/// The bounded wait between reads, in milliseconds: the driver signals the
/// RX notification on each interrupt, and the timeout recovers a lost one.
const RX_WAIT_MS: u64 = 20;

fn main()
{
    std::os::seraph::log::register_name(b"debug-echo");
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some(debug_port_class) = bootstrap_seed(info.creator_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!("no devmgr.class.debug-port seed");
        return;
    };
    let Some(port) = Port::open(debug_port_class, ipc_buf)
    else
    {
        std::os::seraph::log!("no debug port served");
        return;
    };
    if let Err(why) = check_registration(&port, ipc_buf)
    {
        std::os::seraph::log!("RX notification check failed: {why}");
        return;
    }
    std::os::seraph::log!("{READY_MARKER}");
    // The guard, a temporary of this statement, lives as long as `serve`,
    // which never returns.
    serve(
        &mut BUFFERS.lock().unwrap_or_else(PoisonError::into_inner),
        port,
        ipc_buf,
    );
}

/// Pull the bootstrap round; slot 0 is the recipe's
/// `seed = devmgr.class.debug-port`.
fn bootstrap_seed(creator_ep: u64, ipc_buf: *mut u64) -> Option<u64>
{
    if creator_ep == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let [cap] = unsafe { ipc::bootstrap::request_slots::<1>(creator_ep, ipc_buf) }.ok()?;
    (cap != 0).then_some(cap)
}

/// The debug port: the `debug-port` class's current driver, followed across
/// devmgr's restart of it (`device_tracker`), its receive side, and the
/// notification its driver signals on receive (`0` with none).
struct Port
{
    device: Device,
    rx: u64,
    receive_side: serial_labels::ReceiveSide,
}

impl Port
{
    /// Follow the debug port through `debug_port_class`, the `debug-port`
    /// class SEND, and take its first live driver, waited for without a bound
    /// while devmgr serves none. `None` when the class cannot be followed
    /// and serves none.
    fn open(debug_port_class: u64, ipc_buf: *mut u64) -> Option<Self>
    {
        // SAFETY: ipc_buf is the registered IPC buffer.
        let device = unsafe { Device::start(debug_port_class, "debug port", ipc_buf) };
        device.await_first("debug port")?;
        let rx = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        )
        .unwrap_or(0);
        Some(Self {
            device,
            rx,
            receive_side: serial_labels::ReceiveSide::new(rx),
        })
    }

    /// Read the bytes the port holds into `buf`; returns the count, 0 when the
    /// class serves no driver or the read failed.
    fn read(&mut self, buf: &mut [u8; MESSAGE_BYTES], ipc_buf: *mut u64) -> usize
    {
        self.device
            .current()
            .and_then(|driver| {
                // SAFETY: ipc_buf is the registered IPC buffer.
                unsafe {
                    self.receive_side
                        .read((driver.cap, driver.generation), buf, ipc_buf)
                }
            })
            .unwrap_or(0)
    }

    /// Write `bytes`. Dropped while the class serves no driver, as bytes
    /// written to a dead one, or refused by it, are.
    fn write(&self, bytes: &[u8], ipc_buf: *mut u64)
    {
        if let Some(driver) = self.device.current()
        {
            // SAFETY: ipc_buf is the registered IPC buffer.
            let _ = unsafe { serial_labels::write_all(driver.cap, bytes, ipc_buf) };
        }
    }

    /// Wait for received bytes, at most [`RX_WAIT_MS`].
    fn wait(&self)
    {
        if self.rx == 0
        {
            std::thread::sleep(Duration::from_millis(RX_WAIT_MS));
        }
        else
        {
            let _ = syscall::notification_wait_timeout(self.rx, RX_WAIT_MS);
        }
    }
}

/// Check that the port's driver keeps its registered notification to a
/// capability it may signal: on a receive side of the fixture's own, it takes a
/// working notification, and refuses an endpoint, a notification it may only
/// wait on, and no capability at all.
///
/// # Errors
/// What went wrong at the first step that failed, for the log.
fn check_registration(port: &Port, ipc_buf: *mut u64) -> Result<(), &'static str>
{
    if port.rx == 0
    {
        return Err("the fixture has no notification to register");
    }
    let driver = port.device.current().ok_or("no driver is served")?;
    // SAFETY: ipc_buf is the registered IPC buffer.
    let side = unsafe { serial_labels::open_receive(driver.cap, ipc_buf) }
        .ok_or("the driver opened no receive side")?;
    let checked = check_receive_side(side, port.rx, ipc_buf);
    let _ = syscall::cap_delete(side);
    checked
}

/// [`check_registration`] on the receive side `side`, with the working
/// notification `rx`.
fn check_receive_side(side: u64, rx: u64, ipc_buf: *mut u64) -> Result<(), &'static str>
{
    // SAFETY: ipc_buf is the registered IPC buffer.
    if !unsafe { serial_labels::register_rx_notify(side, rx, ipc_buf) }
    {
        return Err("the driver refused a working notification");
    }
    if !refused_registration(
        side,
        &IpcMessage::new(serial_labels::SERIAL_REGISTER_RX_NOTIFY),
        ipc_buf,
    )
    {
        return Err("the driver did not refuse a registration with no capability");
    }
    let wrong = [
        (
            syscall::cap_derive(side, syscall::RIGHTS_EP_SEND),
            "the driver did not refuse an endpoint",
        ),
        (
            syscall::cap_derive(rx, syscall_abi::RIGHTS_NTF_WAIT),
            "the driver did not refuse a notification it may only wait on",
        ),
    ];
    let mut checked = Ok(());
    for (cap, taken) in wrong
    {
        let Ok(cap) = cap
        else
        {
            checked = checked.and(Err("the fixture derived no capability to offer"));
            continue;
        };
        let request = IpcMessage::builder(serial_labels::SERIAL_REGISTER_RX_NOTIFY)
            .cap(cap)
            .build();
        if !refused_registration(side, &request, ipc_buf)
        {
            checked = checked.and(Err(taken));
        }
        // Gone already when the call moved it (docs/ipc-design.md
        // § Message Format).
        let _ = syscall::cap_delete(cap);
    }
    checked
}

/// Whether `request`, a registration on the receive side `side`, is answered
/// `REGISTER_FAILED`.
fn refused_registration(side: u64, request: &IpcMessage, ipc_buf: *mut u64) -> bool
{
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(side, request, ipc_buf) }.is_ok_and(|reply| {
        reply::take::<0, 0>(&reply, &[serial_errors::REGISTER_FAILED])
            == Err(reply::Fault::Refused(serial_errors::REGISTER_FAILED))
    })
}

/// The fixture's packet buffers: the reader's, the last reply, which a `-`
/// asks for again, the reply being built, and an echo query's unescaped data.
struct Buffers
{
    reader: PacketReader<PACKET_SIZE>,
    last: [u8; PACKET_SIZE],
    reply: [u8; PACKET_SIZE],
    data: [u8; PACKET_SIZE],
}

/// The packet buffers, 16 KiB, in the image rather than on the 32 KiB
/// main-thread stack the serve loop runs on. The serve loop holds the lock
/// for the process's life; nothing else takes it.
static BUFFERS: Mutex<Buffers> = Mutex::new(Buffers {
    reader: PacketReader::new(),
    last: [0; PACKET_SIZE],
    reply: [0; PACKET_SIZE],
    data: [0; PACKET_SIZE],
});

/// The fixture's connection state: its buffers, the acknowledgement mode, and
/// the length of the last reply.
struct Session<'a>
{
    buffers: &'a mut Buffers,
    acks: AckMode,
    last_len: usize,
}

/// Serve packets on the port forever, with the packet buffers `buffers`.
fn serve(buffers: &mut Buffers, mut port: Port, ipc_buf: *mut u64) -> !
{
    let mut session = Session {
        buffers,
        acks: AckMode::default(),
        last_len: 0,
    };
    let mut buf = [0u8; MESSAGE_BYTES];
    loop
    {
        let n = port.read(&mut buf, ipc_buf);
        if n == 0
        {
            port.wait();
            continue;
        }
        for &byte in buf.iter().take(n)
        {
            session.take(byte, &port, ipc_buf);
        }
    }
}

impl Session<'_>
{
    /// Take one received byte; acknowledge and answer what it completes.
    fn take(&mut self, byte: u8, port: &Port, ipc_buf: *mut u64)
    {
        let Buffers {
            reader,
            last,
            reply,
            data,
        } = &mut *self.buffers;
        let (ack, answer) = {
            let Some(event) = reader.push(byte)
            else
            {
                return;
            };
            let ack = self.acks.response(&event);
            let answer = match event
            {
                Event::Packet(body) => answer(body, reply, data),
                Event::Overflow => error_reply(2, reply),
                Event::Interrupt => stop_reply(2, reply),
                Event::Nack =>
                {
                    if let Some(last) = last.get(..self.last_len)
                    {
                        port.write(last, ipc_buf);
                    }
                    Answer::None
                }
                Event::Ack | Event::BadChecksum => Answer::None,
            };
            (ack, answer)
        };
        if let Some(a) = ack
        {
            port.write(&[a], ipc_buf);
        }
        let (len, no_ack_after) = match answer
        {
            Answer::None => return,
            Answer::Packet(len) => (len, false),
            Answer::NoAckOk(len) => (len, true),
        };
        let (Some(sent), Some(kept)) = (reply.get(..len), last.get_mut(..len))
        else
        {
            return;
        };
        port.write(sent, ipc_buf);
        kept.copy_from_slice(sent);
        self.last_len = len;
        if no_ack_after
        {
            self.acks.enter_no_ack();
            std::os::seraph::log!("no-ack mode");
        }
    }
}

/// What a received event is answered with: nothing, or a packet of the
/// given length in the reply buffer, after which `NoAckOk` enters no-ack
/// mode.
enum Answer
{
    None,
    Packet(usize),
    NoAckOk(usize),
}

/// Answer one packet body into `out`; `data` takes an echo query's
/// unescaped data.
fn answer(body: &[u8], out: &mut [u8], data: &mut [u8]) -> Answer
{
    if let Some(escaped) = body.strip_prefix(ECHO_QUERY)
    {
        return echo_reply(escaped, out, data);
    }
    match Command::parse(body)
    {
        Ok(Command::Supported(_)) => packet(out, |w| {
            w.supported();
        }),
        Ok(Command::StartNoAckMode) => match packet(out, |w| {
            w.ok();
        })
        {
            Answer::Packet(len) | Answer::NoAckOk(len) => Answer::NoAckOk(len),
            Answer::None => Answer::None,
        },
        Ok(Command::HaltReason) => stop_reply(5, out),
        Ok(_) => packet(out, |_| {}),
        Err(Error::Malformed | Error::Overflow) => error_reply(1, out),
    }
}

/// The echo of `qSeraph.Echo:<data>`: the data, unescaped into `data`, then
/// escaped again by the writer.
fn echo_reply(escaped: &[u8], out: &mut [u8], data: &mut [u8]) -> Answer
{
    match unescape(escaped, data)
    {
        Ok(n) => packet(out, |w| {
            w.bytes(data.get(..n).unwrap_or_default());
        }),
        Err(_) => error_reply(1, out),
    }
}

fn stop_reply(signal: u8, out: &mut [u8]) -> Answer
{
    packet(out, |w| {
        w.stop_signal(signal);
    })
}

fn error_reply(code: u8, out: &mut [u8]) -> Answer
{
    packet(out, |w| {
        w.error(code);
    })
}

/// Write one packet whose body `body` fills into `out`.
fn packet(out: &mut [u8], body: impl FnOnce(&mut PacketWriter<'_>)) -> Answer
{
    let mut w = PacketWriter::new(out);
    body(&mut w);
    if let Ok(len) = w.finish()
    {
        Answer::Packet(len)
    }
    else
    {
        std::os::seraph::log!("reply past the packet buffer");
        Answer::None
    }
}
