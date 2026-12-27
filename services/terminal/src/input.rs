// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/terminal/src/input.rs

//! Input sources, one producer thread each, all feeding the consumer's channel
//! as raw [`Msg::Input`] byte runs. Each calls the current driver of its
//! class ([`Device`]); a failed call waits for a newer driver, the restarted
//! instance devmgr serves, for at most [`RETRY_WAIT`], and calls again:
//! - [`keyboard_loop`]: block on the virtio-input keysym stream and decode
//!   key-down events to bytes.
//! - [`serial_loop`]: wake on serial receive interrupts and forward the UART's
//!   received bytes verbatim.
//!
//! Decoding to bytes happens in each source, so the consumer's line discipline
//! is source-agnostic — keyboard and serial bytes flow through the same path.

use std::sync::mpsc::Sender;
use std::time::Duration;

use ipc::{IpcMessage, input_labels, keysym, serial_labels};

use crate::Msg;
use device_tracker::{Device, Driver};

/// Bounded wait between serial RX drains. The serial driver signals the
/// registered notification each time it moves received bytes into its
/// receive ring, and a signal sent during a drain stays pending for the next
/// wait. The bound is the polling of a driver that holds no IRQ cap and
/// refuses the registration. Matches the virtio-input driver's poll interval.
const SERIAL_RX_POLL_MS: u64 = 20;

/// How long a thread whose call on its driver failed waits for a newer
/// driver before it calls the one it holds again: long enough that a driver
/// failing at once is not called in a loop, short enough that a failure
/// devmgr follows with no withdrawal costs one second of input.
const RETRY_WAIT: Duration = Duration::from_secs(1);

/// After a failed call on `held`, the driver to call next: a newer one, or
/// `held` again once [`RETRY_WAIT`] has passed. Logs the first failure on
/// each driver, `what` naming the call.
fn after_failure(device: &Device, held: Driver, what: &str, logged: &mut Option<u64>) -> Driver
{
    if *logged != Some(held.generation)
    {
        *logged = Some(held.generation);
        std::os::seraph::log!(
            warn: "{what} failed on driver ordinal {}",
            held.ordinal
        );
    }
    device.await_newer(held, RETRY_WAIT).unwrap_or(held)
}

/// Block reading the keysym stream of the current input driver, `first` at
/// the start, and forward decoded bytes as [`Msg::Input`]. Returns (ending
/// the thread) only on a closed channel.
pub fn keyboard_loop(device: &Device, first: Driver, tx: &Sender<Msg>)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "keyboard thread has no IPC buffer");
        return;
    }
    let mut driver = first;
    let mut logged = None;
    loop
    {
        let req = IpcMessage::new(input_labels::INPUT_READ_EVENTS);
        // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(driver.cap, &req, ipc_buf) };
        let Some(events) = reply
            .as_ref()
            .ok()
            .and_then(|reply| input_labels::read_reply(reply).ok())
        else
        {
            driver = after_failure(device, driver, "INPUT_READ_EVENTS", &mut logged);
            continue;
        };
        let mut bytes = Vec::new();
        for &[event] in events
        {
            let (ks, _mods, pressed) = keysym::unpack_event(event);
            // Act on key-down only; the matching release would double every key.
            if !pressed || is_modifier(ks)
            {
                continue;
            }
            decode_keysym(ks, &mut bytes);
        }
        if !bytes.is_empty() && tx.send(Msg::Input(bytes)).is_err()
        {
            return;
        }
    }
}

/// Wake on serial receive interrupts and forward incoming UART bytes as
/// [`Msg::Input`]. Opens the receive side of the current serial driver,
/// `first` at the start, and of each driver that replaces it, registers a
/// notification there ([`serial_labels::ReceiveSide`]), then loops: drain
/// everything available, then wait on the notification with a bounded
/// timeout (see [`SERIAL_RX_POLL_MS`]). A refused registration is not fatal:
/// the bounded wait then degrades to timed polling.
/// Received bytes are raw — the consumer's line discipline already handles CR,
/// DEL/BS, and printables, so no decoding is needed here. Returns (ending the
/// thread) only on a failure to create the notification or a closed channel.
pub fn serial_loop(device: &Device, first: Driver, tx: &Sender<Msg>)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "serial RX thread has no IPC buffer");
        return;
    }

    // Notification the driver kicks on receive-data-ready.
    let Some(notif) =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    else
    {
        std::os::seraph::log!(error: "serial RX notification create failed");
        return;
    };
    let mut driver = first;
    let mut receive_side = serial_labels::ReceiveSide::new(notif);
    let mut buf = [0u8; serial_labels::MESSAGE_BYTES];
    let mut logged = None;
    loop
    {
        // Drain everything currently buffered before sleeping.
        loop
        {
            // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer.
            let read =
                unsafe { receive_side.read((driver.cap, driver.generation), &mut buf, ipc_buf) };
            let Some(run) = read.and_then(|count| buf.get(..count))
            else
            {
                driver = after_failure(device, driver, "SERIAL_READ_BYTES", &mut logged);
                continue;
            };
            if run.is_empty()
            {
                break;
            }
            if tx.send(Msg::Input(run.to_vec())).is_err()
            {
                return;
            }
        }
        // Block until the next RX interrupt, bounded so an edge-triggered miss
        // (or a missing IRQ) is recovered by the next drain.
        let _ = syscall::notification_wait_timeout(notif, SERIAL_RX_POLL_MS);
    }
}

/// Modifier keys arrive as their own keysym events; they carry no byte.
fn is_modifier(ks: u32) -> bool
{
    (keysym::SHIFT_L..=keysym::ALT_R).contains(&ks)
}

/// Map one keysym to its byte(s). Printable keysyms are Unicode codepoints;
/// Return becomes CR (the consumer translates CR→LF), Backspace becomes BS.
/// Other named keys (arrows, Home/End/Delete, Tab, Escape) are dropped in
/// v0.0.1.
fn decode_keysym(ks: u32, out: &mut Vec<u8>)
{
    match ks
    {
        keysym::RETURN => out.push(b'\r'),
        keysym::BACKSPACE => out.push(0x08),
        printable if printable < 0xFF00 =>
        {
            if let Some(c) = char::from_u32(printable)
            {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        _ =>
        {}
    }
}
