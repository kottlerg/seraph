// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/qmp.rs

//! Minimal QMP (QEMU Machine Protocol) client for the QMP-driven tests.
//! Connects to QEMU's `-qmp unix:...` socket, completes the capabilities
//! handshake, and issues the handful of commands the harnesses need:
//! `input-send-event` (interactive-input test), `migrate` + `query-migrate`
//! and `quit` (snapshot-resume test), `stop` + `pmemsave` (the ACPI table
//! capture), `blockdev-add`, `device_add` and `device_del` (the hotplug
//! test), and
//! `block_set_io_throttle` and `query-pci` (the `blk-stall` case),
//! `system_powerdown` (the power-button test), `system_reset` (the persistent-store
//! test), `query-current-machine`, `query-status` and `system_wakeup`
//! (`cargo xtask wake`), and `x-query-virtio`, `x-query-virtio-queue-status` and
//! `x-query-virtio-queue-element` (the stall record, `crate::stall_record`); and
//! waits for the
//! `SHUTDOWN` event (the reboot and power-button tests, and the classified
//! run, `commands/run/classified.rs`) and the
//! `DEVICE_DELETED` event (the hotplug test).
//!
//! Hand-rolled (no JSON dependency): the messages are fixed strings or
//! `format!` templates, the free-form values (the migrate URI, the memory
//! dump's path) JSON-escaped by `json_string`, and responses are matched by
//! substring.
//! QMP messages are newline-delimited JSON.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Context as _, Result, bail};

/// A handshaken QMP connection.
struct Client
{
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client
{
    /// Connect to the QMP socket and complete the capabilities handshake.
    fn connect(socket: &Path) -> Result<Self>
    {
        let stream = connect_with_retry(socket)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .context("setting QMP read timeout")?;
        let writer = stream.try_clone().context("cloning QMP stream")?;
        let mut client = Self {
            writer,
            reader: BufReader::new(stream),
        };

        // QMP greeting banner (one line) precedes the capabilities handshake.
        read_line(&mut client.reader).context("reading QMP greeting")?;
        client.send(r#"{"execute":"qmp_capabilities"}"#)?;
        client.read_result().context("qmp_capabilities handshake")?;
        Ok(client)
    }

    fn send(&mut self, json: &str) -> Result<()>
    {
        send_line(&mut self.writer, json)
    }

    /// Read QMP lines until a command result, skipping asynchronous `event`
    /// lines. Returns the `return` line for callers that inspect its payload;
    /// bails on an `error` result.
    fn read_result(&mut self) -> Result<String>
    {
        for _ in 0..64
        {
            let line = read_line(&mut self.reader)?;
            if line.contains("\"error\"")
            {
                bail!("QMP error: {}", line.trim());
            }
            if line.contains("\"return\"")
            {
                return Ok(line);
            }
            // Otherwise an asynchronous event; keep reading.
        }
        bail!("QMP: no command result after 64 lines")
    }

    /// Wait up to `timeout` for QEMU's `SHUTDOWN` event and return its
    /// `reason`.
    fn wait_shutdown(&mut self, timeout: Duration) -> Result<String>
    {
        self.watch_shutdown(timeout)?
            .context("QMP connection closed before the SHUTDOWN event")
    }

    /// Wait up to `timeout` for QEMU's `SHUTDOWN` event and return its
    /// `reason`; `None` when QEMU closes the connection first, as it does
    /// when it is killed.
    fn watch_shutdown(&mut self, timeout: Duration) -> Result<Option<String>>
    {
        let start = Instant::now();
        loop
        {
            let left = timeout
                .checked_sub(start.elapsed())
                .filter(|left| !left.is_zero())
                .with_context(|| format!("no SHUTDOWN event within {}s", timeout.as_secs()))?;
            self.reader
                .get_ref()
                .set_read_timeout(Some(left))
                .context("setting QMP read timeout")?;
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .context("waiting for the SHUTDOWN event")?;
            if read == 0
            {
                return Ok(None);
            }
            if let Some(reason) = shutdown_reason(&line)
            {
                return Ok(Some(reason.to_owned()));
            }
        }
    }
}

/// Write the QMP command `json` and its newline terminator to `out` in one
/// write. QEMU runs a command as soon as its JSON object closes, without
/// waiting for the newline, so after a command that ends the connection
/// (`quit`) QEMU can exit before a terminator written on its own arrives,
/// and that write fails with `EPIPE` although the command ran.
fn send_line(out: &mut impl Write, json: &str) -> Result<()>
{
    let mut line = String::with_capacity(json.len().saturating_add(1));
    line.push_str(json);
    line.push('\n');
    out.write_all(line.as_bytes()).context("QMP write")?;
    out.flush().context("QMP flush")?;
    Ok(())
}

/// Connect to the QMP socket, complete the handshake, and inject each
/// `(qcode, down)` event via `input-send-event`, in order. Callers build the
/// event list (taps are a down/up pair; held modifiers wrap the keys they
/// modify).
pub fn inject_events(socket: &Path, events: &[(&str, bool)]) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    for &(qcode, down) in events
    {
        // Omit the `device` argument: in headless mode virtio-keyboard is the
        // sole keyboard, so the event routes to it unambiguously.
        let msg = format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"key","data":{{"down":{down},"key":{{"type":"qcode","data":"{qcode}"}}}}}}]}}}}"#
        );
        client.send(&msg)?;
        client
            .read_result()
            .with_context(|| format!("input-send-event {qcode} down={down}"))?;
    }

    Ok(())
}

/// `exec:` migration URI that saves the outgoing state to `state_path`
/// (`exec:cat > <path>`). QEMU runs an `exec:` command through `/bin/sh -c`,
/// so the path is shell-quoted: whitespace and shell metacharacters in it
/// reach `cat` as one literal argument.
///
/// # Errors
///
/// Fails when `state_path` is not UTF-8, since the URI is a string.
pub fn exec_save_uri(state_path: &Path) -> Result<String>
{
    Ok(format!("exec:cat > {}", shell_quote(path_str(state_path)?)))
}

/// `exec:` migration URI that restores incoming state from `state_path`
/// (`exec:cat <path>`, for `-incoming`), shell-quoted as [`exec_save_uri`]
/// quotes it.
///
/// # Errors
///
/// Fails when `state_path` is not UTF-8, since the URI is a string.
pub fn exec_restore_uri(state_path: &Path) -> Result<String>
{
    Ok(format!("exec:cat {}", shell_quote(path_str(state_path)?)))
}

/// Migrate the guest's state to `state_path` (QEMU's save-to-file recipe:
/// `migrate` with the [`exec_save_uri`] URI) and block until the migration
/// reports `completed`, or fail after `timeout`. Any path is accepted: the
/// URI is shell-quoted and then JSON-escaped into the command.
///
/// The source VM is left in QEMU's `postmigrate` runstate; the caller
/// [`quit`]s it before restoring the file elsewhere (the raw disk image
/// stays write-locked until the process exits).
pub fn migrate_to_file(socket: &Path, state_path: &Path, timeout: Duration) -> Result<()>
{
    let msg = migrate_command(state_path)?;
    let mut client = Client::connect(socket)?;
    client.send(&msg)?;
    client.read_result().context("migrate command")?;

    let start = Instant::now();
    loop
    {
        client.send(r#"{"execute":"query-migrate"}"#)?;
        let status = client.read_result().context("query-migrate")?;
        if status.contains("\"completed\"")
        {
            return Ok(());
        }
        if status.contains("\"failed\"") || status.contains("\"cancelled\"")
        {
            bail!("migration failed: {}", status.trim());
        }
        if start.elapsed() >= timeout
        {
            bail!(
                "migration not completed within {}s: {}",
                timeout.as_secs(),
                status.trim()
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// Stop the guest's vCPUs, then save `size` bytes of its physical memory
/// from `base` to `path` (`stop`, then `pmemsave`), and return once QEMU has
/// written the file. The guest is left stopped; the caller [`quit`]s it.
pub fn save_memory(socket: &Path, base: u64, size: u64, path: &Path) -> Result<()>
{
    let msg = pmemsave_command(base, size, path)?;
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"stop"}"#)?;
    client.read_result().context("stop")?;
    // QEMU answers once the whole file is written.
    client
        .reader
        .get_ref()
        .set_read_timeout(Some(PMEMSAVE_TIMEOUT))
        .context("setting QMP read timeout")?;
    client.send(&msg)?;
    client.read_result().context("pmemsave")?;
    Ok(())
}

/// How long `pmemsave` may take to write the guest's memory.
const PMEMSAVE_TIMEOUT: Duration = Duration::from_mins(2);

/// The QMP `pmemsave` command saving `size` bytes of guest physical memory
/// from `base` to `path`, the path JSON-escaped into the command's string
/// argument.
fn pmemsave_command(base: u64, size: u64, path: &Path) -> Result<String>
{
    Ok(format!(
        r#"{{"execute":"pmemsave","arguments":{{"val":{base},"size":{size},"filename":{}}}}}"#,
        json_string(path_str(path)?)
    ))
}

/// Connect, then wait up to `timeout` for QEMU's `SHUTDOWN` event and
/// return its `reason` (`guest-reset` for a guest reset under
/// `-no-reboot`, `guest-shutdown` for a guest power-off). Connect before
/// the guest can shut down: an event QEMU emits with no client connected is
/// lost.
pub fn wait_shutdown(socket: &Path, timeout: Duration) -> Result<String>
{
    Client::connect(socket)?.wait_shutdown(timeout)
}

/// Connect, then wait up to `timeout` for QEMU's `SHUTDOWN` event, as
/// [`wait_shutdown`] does: its `reason`, or `None` when QEMU closed the
/// connection without one, as a QEMU that is killed does. Fails when the
/// connection or the handshake fails, or no event comes within `timeout`.
pub fn watch_shutdown(socket: &Path, timeout: Duration) -> Result<Option<String>>
{
    Client::connect(socket)?.watch_shutdown(timeout)
}

/// Press the guest's power button (`system_powerdown`, the ACPI fixed
/// power-button event on q35), then wait up to `timeout` for QEMU's
/// `SHUTDOWN` event on the same connection and return its `reason`, as
/// [`wait_shutdown`] does.
pub fn powerdown(socket: &Path, timeout: Duration) -> Result<String>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"system_powerdown"}"#)?;
    client.read_result().context("system_powerdown")?;
    client.wait_shutdown(timeout)
}

/// Press the guest's power button as [`powerdown`] does, and wait for nothing.
pub fn press_power_button(socket: &Path) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"system_powerdown"}"#)?;
    client.read_result().context("system_powerdown")?;
    Ok(())
}

/// Run the human monitor's `command`, for what QMP has no command of its own,
/// and return its trimmed answer: empty from a command that has nothing to say.
pub fn monitor(socket: &Path, command: &str) -> Result<String>
{
    let mut client = Client::connect(socket)?;
    client.send(&format!(
        r#"{{"execute":"human-monitor-command","arguments":{{"command-line":{}}}}}"#,
        json_string(command)
    ))?;
    let reply = client.read_result().context("human-monitor-command")?;
    let answer = string_field(&reply, "return").unwrap_or_default();
    // The line ends arrive escaped.
    Ok(answer
        .replace("\\r", "")
        .replace("\\n", " ")
        .trim()
        .to_owned())
}

/// Wake the sleeping guest: wait up to `timeout` for it to be asleep, then
/// send `system_wakeup`. The wait closes the race between a guest that says it
/// is about to sleep and QEMU, which refuses a wake while the guest runs.
///
/// # Errors
/// Fails when the machine takes no wake request from the host, as riscv64's
/// `virt` does not, when the guest is not asleep within `timeout`, and on a QMP
/// error.
pub fn wake(socket: &Path, timeout: Duration) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"query-current-machine"}"#)?;
    let machine = client.read_result().context("query-current-machine")?;
    if !flag_field(&machine, "wakeup-suspend-support")
    {
        bail!(
            "the machine takes no wake request from the host: only an interrupt its guest armed, \
             such as the RTC's alarm, wakes it"
        );
    }
    let start = Instant::now();
    loop
    {
        client.send(r#"{"execute":"query-status"}"#)?;
        let reply = client.read_result().context("query-status")?;
        let status = string_field(&reply, "status").unwrap_or("unknown");
        if status == "suspended"
        {
            break;
        }
        if start.elapsed() >= timeout
        {
            bail!(
                "the guest is not asleep after {}s: QEMU reports it {status}",
                timeout.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    client.send(r#"{"execute":"system_wakeup"}"#)?;
    client.read_result().context("system_wakeup")?;
    Ok(())
}

/// The `reason` of the QMP line `line` when it is the `SHUTDOWN` event;
/// `"unknown"` for a `SHUTDOWN` event without one; `None` for any other
/// line.
fn shutdown_reason(line: &str) -> Option<&str>
{
    (string_field(line, "event")? == "SHUTDOWN")
        .then(|| string_field(line, "reason").unwrap_or("unknown"))
}

/// The string value of the first `"key"` of the QMP line `line`, read up to
/// its closing quote (the values read hold no escaped quote); `None` when
/// it has none.
pub(crate) fn string_field<'a>(line: &'a str, key: &str) -> Option<&'a str>
{
    let (_, rest) = line.split_once(&format!("\"{key}\""))?;
    let rest = rest
        .trim_start()
        .strip_prefix(':')?
        .trim_start()
        .strip_prefix('"')?;
    rest.split_once('"').map(|(v, _)| v)
}

/// Whether the first `"key"` of the QMP line `line` is `true`; false when it has
/// none.
fn flag_field(line: &str, key: &str) -> bool
{
    line.split_once(&format!("\"{key}\""))
        .and_then(|(_, rest)| rest.trim_start().strip_prefix(':'))
        .is_some_and(|rest| rest.trim_start().starts_with("true"))
}

/// The unsigned integer value of the first `"key"` of the QMP text `text`;
/// `None` when it has none or its value is not one.
pub(crate) fn number_field(text: &str, key: &str) -> Option<u64>
{
    let (_, rest) = text.split_once(&format!("\"{key}\""))?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest.get(..end)?.parse().ok()
}

/// The reply line of `x-query-virtio`: the QOM path and name of each virtio
/// device of the machine.
pub fn x_query_virtio(socket: &Path) -> Result<String>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"x-query-virtio"}"#)?;
    client.read_result().context("x-query-virtio")
}

/// The reply lines of `x-query-virtio-queue-status` and then
/// `x-query-virtio-queue-element` (the element at the device's next
/// available index, with the driver's available index as the device reads
/// it) of queue `queue` of the virtio device at QOM path `path`, on one
/// connection. The status is queried first: reading the element refreshes
/// the device's shadow of the available index. Fails when the connection or
/// the status query fails; a failed element query is its own error.
pub fn x_query_virtio_queue(
    socket: &Path,
    path: &str,
    queue: u16,
) -> Result<(String, Result<String>)>
{
    let mut client = Client::connect(socket)?;
    let arguments = format!(r#"{{"path":{},"queue":{queue}}}"#, json_string(path));
    client.send(&format!(
        r#"{{"execute":"x-query-virtio-queue-status","arguments":{arguments}}}"#
    ))?;
    let status = client
        .read_result()
        .with_context(|| format!("x-query-virtio-queue-status {path} queue {queue}"))?;
    client.send(&format!(
        r#"{{"execute":"x-query-virtio-queue-element","arguments":{arguments}}}"#
    ))?;
    let element = client
        .read_result()
        .with_context(|| format!("x-query-virtio-queue-element {path} queue {queue}"));
    Ok((status, element))
}

/// Hot-add the device `driver`, its id `id`, on the bus `bus` (a port's id),
/// with the further properties `properties`, each a name and a value.
pub fn device_add(
    socket: &Path,
    driver: &str,
    id: &str,
    bus: &str,
    properties: &[(&str, Property<'_>)],
) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(&device_add_message(driver, id, bus, properties))?;
    client
        .read_result()
        .with_context(|| format!("device_add {driver} on {bus}"))?;
    Ok(())
}

/// A property value [`device_add`] sets on the device it adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Property<'a>
{
    /// A number, such as a DMA mask.
    Number(u64),
    /// A string, such as the block node a `drive` property names.
    Text(&'a str),
    /// A boolean, such as `iommu_platform`.
    Flag(bool),
}

/// Add a raw-format block node named `node` over the image file `path`
/// (QMP `blockdev-add`), which a device [`device_add`] adds then names
/// in its `drive` property. The node drops the guest's flushes, as every disk
/// a launch attaches does ([`crate::qemu::DISK_CACHE_NO_FLUSH`]).
pub fn blockdev_add_raw(socket: &Path, node: &str, path: &Path) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(&blockdev_add_raw_message(node, path_str(path)?))?;
    client
        .read_result()
        .with_context(|| format!("blockdev-add {node}"))?;
    Ok(())
}

/// The `blockdev-add` command of [`blockdev_add_raw`].
fn blockdev_add_raw_message(node: &str, path: &str) -> String
{
    format!(
        r#"{{"execute":"blockdev-add","arguments":{{"driver":"raw","node-name":{},"cache":{{{}:true}},"file":{{"driver":"file","filename":{}}}}}}}"#,
        json_string(node),
        json_string(crate::qemu::DISK_CACHE_NO_FLUSH),
        json_string(path)
    )
}

/// The `device_add` command of [`device_add`].
fn device_add_message(
    driver: &str,
    id: &str,
    bus: &str,
    properties: &[(&str, Property<'_>)],
) -> String
{
    let mut arguments = format!(
        r#""driver":{},"id":{},"bus":{}"#,
        json_string(driver),
        json_string(id),
        json_string(bus)
    );
    for (name, value) in properties
    {
        // Writing to a `String` cannot fail.
        let _ = match value
        {
            Property::Number(n) => write!(arguments, ",{}:{n}", json_string(name)),
            Property::Text(s) => write!(arguments, ",{}:{}", json_string(name), json_string(s)),
            Property::Flag(b) => write!(arguments, ",{}:{b}", json_string(name)),
        };
    }
    format!(r#"{{"execute":"device_add","arguments":{{{arguments}}}}}"#)
}

/// The `device_del` command of the device `id`.
fn device_del_message(id: &str) -> String
{
    format!(
        r#"{{"execute":"device_del","arguments":{{"id":{}}}}}"#,
        json_string(id)
    )
}

/// Ask QEMU to unplug the device `id` (`device_del`) and read its answer,
/// without waiting for the device's `DEVICE_DELETED` event: a guest that
/// loses its boot disk shuts down, and may power off before it powers the
/// slot off.
pub fn device_del_request(socket: &Path, id: &str) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(&device_del_message(id))?;
    client
        .read_result()
        .with_context(|| format!("device_del {id}"))?;
    Ok(())
}

/// Ask QEMU to unplug the device `id` (`device_del`), then wait up to
/// `timeout` for its `DEVICE_DELETED` event. A device behind a native
/// hotplug port is unplugged only once the guest powers the slot off, so the
/// command returns at once and the event comes after; the one connection
/// sends the command and reads the event, so the event cannot be lost.
pub fn device_del(socket: &Path, id: &str, timeout: Duration) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(&device_del_message(id))?;
    let start = Instant::now();
    let mut answered = false;
    loop
    {
        let left = timeout
            .checked_sub(start.elapsed())
            .filter(|left| !left.is_zero())
            .with_context(|| {
                format!(
                    "no DEVICE_DELETED event for {id} within {}s",
                    timeout.as_secs()
                )
            })?;
        client
            .reader
            .get_ref()
            .set_read_timeout(Some(left))
            .context("setting QMP read timeout")?;
        let line = read_line(&mut client.reader).context("waiting for the DEVICE_DELETED event")?;
        if !answered && line.contains("\"error\"")
        {
            bail!("device_del {id}: QMP error: {}", line.trim());
        }
        answered |= line.contains("\"return\"");
        if device_deleted(&line, id)
        {
            if !answered
            {
                bail!("device_del {id}: DEVICE_DELETED came before the command's answer");
            }
            return Ok(());
        }
    }
}

/// Whether the QMP line `line` is the `DEVICE_DELETED` event of the device
/// `id`; QEMU also sends the event for objects the device holds, which name
/// no `device`.
fn device_deleted(line: &str, id: &str) -> bool
{
    string_field(line, "event") == Some("DEVICE_DELETED")
        && string_field(line, "device") == Some(id)
}

/// Reset the guest as a warm reset does (`system_reset`): QEMU restarts it
/// on the same serial stream and keeps RAM, which holds when QEMU runs without
/// `-no-reboot`.
pub fn system_reset(socket: &Path) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"system_reset"}"#)?;
    client.read_result().context("system_reset")?;
    Ok(())
}

/// Limit the drive `drive` to `bps` bytes a second in total (`block_set_io_throttle`);
/// 0 lifts the limit, and QEMU then restarts the requests the limit held.
/// Every other limit of the drive is cleared.
pub fn block_set_io_throttle(socket: &Path, drive: &str, bps: u64) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(&io_throttle_message(drive, bps))?;
    client
        .read_result()
        .with_context(|| format!("block_set_io_throttle {drive} bps={bps}"))?;
    Ok(())
}

/// The QMP `block_set_io_throttle` command limiting `drive` to `bps` bytes
/// a second in total and clearing the read, write and operation limits.
fn io_throttle_message(drive: &str, bps: u64) -> String
{
    format!(
        r#"{{"execute":"block_set_io_throttle","arguments":{{"device":{},"bps":{bps},"bps_rd":0,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}}}"#,
        json_string(drive)
    )
}

/// The reply line of `query-pci`: the PCI devices of the machine, each with
/// its ids and its BARs' addresses.
pub fn query_pci(socket: &Path) -> Result<String>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"query-pci"}"#)?;
    client.read_result().context("query-pci")
}

/// Ask QEMU to exit. The response read is best-effort: QEMU may close the
/// socket before or instead of acknowledging.
pub fn quit(socket: &Path) -> Result<()>
{
    let mut client = Client::connect(socket)?;
    client.send(r#"{"execute":"quit"}"#)?;
    let _ = client.read_result();
    Ok(())
}

fn connect_with_retry(socket: &Path) -> Result<UnixStream>
{
    // The guest prints READY deep into boot, long after QEMU created the
    // socket; the short retry only covers scheduling skew.
    let mut last = String::new();
    for _ in 0..50
    {
        match UnixStream::connect(socket)
        {
            Ok(s) => return Ok(s),
            Err(e) =>
            {
                last = e.to_string();
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    bail!(
        "connecting to QMP socket {} failed: {last}",
        socket.display()
    )
}

fn read_line(reader: &mut BufReader<UnixStream>) -> Result<String>
{
    let mut line = String::new();
    let n = reader.read_line(&mut line).context("reading QMP line")?;
    if n == 0
    {
        bail!("QMP connection closed");
    }
    Ok(line)
}

/// The QMP `migrate` command saving the state to `state_path`: the
/// [`exec_save_uri`] URI, JSON-escaped into the command's string argument.
fn migrate_command(state_path: &Path) -> Result<String>
{
    let uri = exec_save_uri(state_path)?;
    Ok(format!(
        r#"{{"execute":"migrate","arguments":{{"uri":{}}}}}"#,
        json_string(&uri)
    ))
}

fn path_str(path: &Path) -> Result<&str>
{
    path.to_str()
        .with_context(|| format!("path {} is not UTF-8", path.display()))
}

/// Quote `s` as one POSIX shell word: wrapped in single quotes, inside
/// which nothing is special but the single quote itself, written `'\''`
/// (close, escaped quote, reopen).
fn shell_quote(s: &str) -> String
{
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `s` as a JSON string literal, quotes included: `"` and `\` are
/// backslash-escaped and control characters written as `\u00XX`.
fn json_string(s: &str) -> String
{
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for c in s.chars()
    {
        match c
        {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            c if c < ' ' =>
            {
                // Writing to a `String` cannot fail.
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests
{
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::socket_dir::SocketDir;

    /// Run `client` against a QMP server that answers each command after the
    /// handshake with the next of `replies`; what `client` returned, and the
    /// commands it sent.
    fn served<T>(replies: &[&str], client: impl FnOnce(&Path) -> T) -> (T, Vec<String>)
    {
        let dir = SocketDir::create().unwrap();
        let socket = dir.socket("t.qmp").unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        thread::scope(|scope| {
            let server = scope.spawn(move || {
                let (mut out, _) = listener.accept().unwrap();
                let mut commands = BufReader::new(out.try_clone().unwrap()).lines();
                out.write_all(b"{\"QMP\": {}}\n").unwrap();
                commands.next().unwrap().unwrap();
                out.write_all(b"{\"return\": {}}\n").unwrap();
                let mut sent = Vec::new();
                for reply in replies
                {
                    let Some(Ok(command)) = commands.next()
                    else
                    {
                        break;
                    };
                    sent.push(string_field(&command, "execute").unwrap().to_owned());
                    out.write_all(format!("{reply}\n").as_bytes()).unwrap();
                }
                sent
            });
            let returned = client(&socket);
            (returned, server.join().unwrap())
        })
    }

    const WAKES: &str = r#"{"return": {"wakeup-suspend-support": true}}"#;
    const RUNNING: &str = r#"{"return": {"running": true, "status": "running"}}"#;
    const SUSPENDED: &str = r#"{"return": {"running": false, "status": "suspended"}}"#;

    // Defect caught: a wake sent before the guest is asleep, which QEMU
    // refuses, so a request that races the guest's entry is lost.
    #[test]
    fn a_wake_waits_for_the_guest_to_be_asleep()
    {
        let (woken, sent) = served(
            &[WAKES, RUNNING, SUSPENDED, r#"{"return": {}}"#],
            |socket| wake(socket, Duration::from_secs(30)),
        );
        woken.unwrap();
        assert_eq!(
            sent,
            [
                "query-current-machine",
                "query-status",
                "query-status",
                "system_wakeup"
            ]
        );
    }

    // Defect caught: a wake reported as done of a guest that is awake, or of a
    // machine the host cannot wake.
    #[test]
    fn a_wake_that_cannot_happen_is_refused_and_not_sent()
    {
        let (refused, sent) = served(&[WAKES, RUNNING], |socket| wake(socket, Duration::ZERO));
        assert!(format!("{:#}", refused.unwrap_err()).contains("QEMU reports it running"));
        assert_eq!(sent, ["query-current-machine", "query-status"]);

        let (refused, sent) = served(
            &[r#"{"return": {"wakeup-suspend-support": false}}"#],
            |socket| wake(socket, Duration::ZERO),
        );
        assert!(format!("{:#}", refused.unwrap_err()).contains("no wake request"));
        assert_eq!(sent, ["query-current-machine"]);
    }

    #[test]
    fn exec_uris_pass_a_path_with_shell_metacharacters_as_one_word()
    {
        // Unquoted, the space splits the path, `;` ends the command, and
        // `$x` expands; the single quote must close, escape, and reopen.
        let path = Path::new("/w s/it's;$x");
        assert_eq!(
            exec_save_uri(path).unwrap(),
            r"exec:cat > '/w s/it'\''s;$x'"
        );
        assert_eq!(
            exec_restore_uri(path).unwrap(),
            r"exec:cat '/w s/it'\''s;$x'"
        );
    }

    #[test]
    fn device_add_names_the_driver_id_bus_and_properties()
    {
        assert_eq!(
            device_add_message(
                "edu",
                "hp\"0",
                "port",
                &[("dma_mask", Property::Number(0xFFFF_FFFF))]
            ),
            r#"{"execute":"device_add","arguments":{"driver":"edu","id":"hp\"0","bus":"port","dma_mask":4294967295}}"#
        );
        assert_eq!(
            device_add_message(
                "virtio-blk-pci",
                "d",
                "p",
                &[
                    ("drive", Property::Text("n\"1")),
                    ("iommu_platform", Property::Flag(true))
                ]
            ),
            r#"{"execute":"device_add","arguments":{"driver":"virtio-blk-pci","id":"d","bus":"p","drive":"n\"1","iommu_platform":true}}"#
        );
        assert_eq!(
            device_add_message("edu", "a", "b", &[]),
            r#"{"execute":"device_add","arguments":{"driver":"edu","id":"a","bus":"b"}}"#
        );
        assert_eq!(
            device_add_message(
                "virtio-blk-pci",
                "d",
                "p",
                &[
                    ("drive", Property::Text("n\"1")),
                    ("iommu_platform", Property::Flag(true)),
                    ("logical_block_size", Property::Number(512)),
                ]
            ),
            r#"{"execute":"device_add","arguments":{"driver":"virtio-blk-pci","id":"d","bus":"p","drive":"n\"1","iommu_platform":true,"logical_block_size":512}}"#
        );
    }

    #[test]
    fn io_throttle_limits_the_total_rate_and_clears_the_others()
    {
        assert_eq!(
            io_throttle_message("hd0", 1),
            r#"{"execute":"block_set_io_throttle","arguments":{"device":"hd0","bps":1,"bps_rd":0,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}"#
        );
        assert_eq!(
            io_throttle_message("h\"d", 0),
            r#"{"execute":"block_set_io_throttle","arguments":{"device":"h\"d","bps":0,"bps_rd":0,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}"#
        );
    }

    #[test]
    fn device_del_names_the_device()
    {
        assert_eq!(
            device_del_message("hp\"0"),
            r#"{"execute":"device_del","arguments":{"id":"hp\"0"}}"#
        );
    }

    #[test]
    fn blockdev_add_names_a_raw_node_over_the_file()
    {
        assert_eq!(
            blockdev_add_raw_message("disk", "/t/a\"b.img"),
            r#"{"execute":"blockdev-add","arguments":{"driver":"raw","node-name":"disk","cache":{"no-flush":true},"file":{"driver":"file","filename":"/t/a\"b.img"}}}"#
        );
    }

    #[test]
    fn migrate_command_json_escapes_the_uri()
    {
        // An unescaped `"` would end the JSON string early and an unescaped
        // `\` would start an escape sequence, so QEMU would reject or
        // misread the command.
        let cmd = migrate_command(Path::new("/w/\"q\"\\b\n")).unwrap();
        assert_eq!(
            cmd,
            r#"{"execute":"migrate","arguments":{"uri":"exec:cat > '/w/\"q\"\\b\u000a'"}}"#
        );
    }

    #[test]
    fn pmemsave_command_json_escapes_the_path()
    {
        let cmd = pmemsave_command(0x8000_0000, 512 << 20, Path::new("/w/\"m\".bin")).unwrap();
        assert_eq!(
            cmd,
            r#"{"execute":"pmemsave","arguments":{"val":2147483648,"size":536870912,"filename":"/w/\"m\".bin"}}"#
        );
    }

    #[test]
    fn number_field_reads_the_first_key_and_refuses_a_value_that_is_no_number()
    {
        let status = r#"{"return": {"inuse": 1, "last-avail-idx": 12, "used-idx":11, "name": "virtio-blk"}}"#;
        assert_eq!(number_field(status, "inuse"), Some(1));
        assert_eq!(number_field(status, "used-idx"), Some(11));
        assert_eq!(number_field(status, "name"), None);
        assert_eq!(number_field(status, "shadow-avail-idx"), None);
    }

    #[test]
    fn shutdown_reason_reads_the_shutdown_event_only()
    {
        let reset = r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "SHUTDOWN", "data": {"guest": true, "reason": "guest-reset"}}"#;
        assert_eq!(shutdown_reason(reset), Some("guest-reset"));
        let off = r#"{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}"#;
        assert_eq!(shutdown_reason(off), Some("guest-shutdown"));
        assert_eq!(
            shutdown_reason(r#"{"event": "SHUTDOWN", "data": {"guest": true}}"#),
            Some("unknown")
        );
        assert_eq!(
            shutdown_reason(
                r#"{"event": "RESET", "data": {"guest": true, "reason": "guest-reset"}}"#
            ),
            None
        );
        assert_eq!(shutdown_reason(r#"{"return": {}}"#), None);
    }

    #[test]
    fn device_deleted_reads_the_event_of_the_named_device_only()
    {
        let deleted = r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "DEVICE_DELETED", "data": {"device": "hotplug-edu", "path": "/machine/peripheral/hotplug-edu"}}"#;
        assert!(device_deleted(deleted, "hotplug-edu"));
        assert!(!device_deleted(deleted, "hotplug"));
        // An object the device held: no device named.
        let held = r#"{"event": "DEVICE_DELETED", "data": {"path": "/machine/peripheral/hotplug-edu/bus master[0]"}}"#;
        assert!(!device_deleted(held, "hotplug-edu"));
        assert!(!device_deleted(r#"{"return": {}}"#, "hotplug-edu"));
        assert!(!device_deleted(
            r#"{"event": "SHUTDOWN", "data": {"device": "hotplug-edu"}}"#,
            "hotplug-edu"
        ));
    }

    /// A peer that reads commands as QEMU's QMP parser does: it acts on a
    /// command once its JSON object closes and then, as after `quit`, has
    /// closed the connection, so any later write fails.
    #[derive(Default)]
    struct QuittingPeer
    {
        received: Vec<u8>,
        depth: u32,
        closed: bool,
    }

    impl Write for QuittingPeer
    {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize>
        {
            if self.closed
            {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            for &byte in buf
            {
                self.received.push(byte);
                match byte
                {
                    b'{' => self.depth = self.depth.saturating_add(1),
                    b'}' =>
                    {
                        self.depth = self.depth.saturating_sub(1);
                        self.closed |= self.depth == 0;
                    }
                    _ =>
                    {}
                }
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()>
        {
            Ok(())
        }
    }

    // Defect caught: the command and its newline written apart, so QEMU
    // runs `quit` on the closing brace, exits, and the newline's write
    // fails with EPIPE: the vmgenid case failed so after a completed
    // migration.
    #[test]
    fn a_command_and_its_newline_go_in_one_write()
    {
        let mut peer = QuittingPeer::default();
        send_line(&mut peer, r#"{"execute":"quit"}"#).unwrap();
        assert_eq!(peer.received, b"{\"execute\":\"quit\"}\n");
        assert!(peer.closed);
    }

    #[test]
    fn non_utf8_state_path_is_rejected()
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"/w/\xff.bin"));
        exec_save_uri(path).unwrap_err();
        exec_restore_uri(path).unwrap_err();
        pmemsave_command(0, 1, path).unwrap_err();
    }
}
