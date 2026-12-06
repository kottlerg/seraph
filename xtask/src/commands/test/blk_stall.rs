// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/blk_stall.rs

//! Block-stall test: the virtio-blk driver reports a request that stays in
//! flight, and finds a completion whose interrupt never arrives
//! (services/drivers/virtio/blk/README.md § Slow requests). Boots the default
//! boot set headless, with a QMP socket, QEMU's gdbstub on a unix socket and
//! QEMU's stdin on the guest UART, waits for the terminal's READY marker and
//! the shell's prompt, then runs two rounds in the one boot, each typing the
//! name of a program no boot runs, so procmgr's reads of its binary reach the
//! disk: a binary spans many pages, so whichever page of it an earlier read
//! cached beside another file, the rest are read from the disk. A small file
//! may share its page with a file read before it, and its read then reaches
//! no disk at all.
//!
//! 1. **Device round**: a device that completes late. QMP
//!    `block_set_io_throttle` limits the boot disk to one byte a second, so a
//!    read of the binary stalls in QEMU. The driver must log the request as in
//!    flight ([`IN_FLIGHT`]); once the host lifts the limit, it must log the
//!    request as slow, with cause `device` and a time of at least
//!    [`STALLED_MS`].
//! 2. **Interrupt round**: an interrupt that does not arrive. The host masks
//!    vector 0 of the disk's MSI-X table through the gdbstub, so QEMU holds the
//!    completion's message pending, and the driver must find the completed
//!    request by its once-a-second check of the used ring and log it as slow
//!    with cause `interrupt`. The host then unmasks the vector, and the shell
//!    must show its prompt again.
//!
//! The verdict is computed here from the serial log. A `request lost` line,
//! which the driver logs when it resets and faults a request it gave up on, or
//! QEMU's exit, fails the case at any point.
//!
//! A pure runner like the `terminal` case: it neither builds nor stages, and
//! boots the images as the last pack left them.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Context as _, Result, bail};

use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::guest::{QemuStderr, explain_exit};
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu, RiscvZkr,
    X86Paging, X86ShadowStack, build_qemu_argv, validate_sysroot_for_launch,
};
use crate::qemu_gdb::Stub;
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Marker the guest `terminal` prints once it holds every driver cap. Kept in
/// sync with `programs/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// The shell's prompt, rendered to serial via the terminal. It is written
/// with no newline after it, so the case looks for it in the unfinished line
/// too, and it can come before [`READY_MARKER`]'s line, which passes through
/// logd's journal while the prompt goes to the serial driver directly.
const PROMPT: &str = "$ ";

/// The drive the throttle is set on: the boot disk's name in QEMU's command
/// line (`xtask/src/qemu.rs`).
const DRIVE: &str = "hd0";

/// A throttle of one byte a second: every request after the first stalls
/// until the limit is lifted.
const STALL_BPS: u64 = 1;

/// The throttle's rate that lifts the limit.
const NO_LIMIT: u64 = 0;

/// The command of the device round: runs `/programs/fb-charset`, a program
/// of every image that no boot runs, so procmgr's reads of its binary reach
/// the disk.
const DEVICE_COMMAND: &str = "fb-charset";

/// The command of the interrupt round: runs `/programs/hello`, another
/// program of every image that no boot runs, none of whose binary the device
/// round read.
const INTERRUPT_COMMAND: &str = "hello";

/// The driver's line for a request still in flight 5 s after its submission.
/// Kept in sync with `services/drivers/virtio/blk` (`STALLED_REQUEST`).
const IN_FLIGHT: &str = "request in flight: ";

/// The driver's line for a request that took a second or more. Kept in sync
/// with `services/drivers/virtio/blk` (`SlowCause`).
const SLOW_REQUEST: &str = "slow request: ";

/// The line the driver logs for a request it gave up on, reset the device
/// for and faulted. Seeing it at any point fails the case.
const REQUEST_LOST: &str = "request lost";

/// The cause field's value of a request the device completed late.
const CAUSE_DEVICE: &str = "device";

/// The cause field's value of a completion whose interrupt did not come.
const CAUSE_INTERRUPT: &str = "interrupt";

/// The least time, in milliseconds, of the slow request of the device round:
/// the host holds the request until the driver has logged it as in flight,
/// 5 s after its submission.
const STALLED_MS: u64 = 5000;

/// Offset of an MSI-X table entry's Vector Control word, whose bit 0 masks the
/// vector. QEMU's modern virtio-pci places the table at offset 0 of BAR 1, one
/// 16-byte entry per vector.
const VECTOR_CONTROL: u64 = 12;

/// The BAR that holds the MSI-X table.
const TABLE_BAR: i64 = 1;

/// The Vector Control word that masks the vector, little-endian.
const MASKED: [u8; 4] = [1, 0, 0, 0];

/// The Vector Control word that unmasks the vector, little-endian.
const UNMASKED: [u8; 4] = [0, 0, 0, 0];

/// The PCI vendor id of virtio.
const VIRTIO_VENDOR: i64 = 0x1af4;

/// The PCI device id of the modern virtio-blk function.
const VIRTIO_BLK_DEVICE: i64 = 0x1042;

/// Budget for boot, up to the READY marker and the shell's prompt.
const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Budget for the driver's in-flight line after the stalled read is typed.
const IN_FLIGHT_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for the slow-request line of the device round after the limit is
/// lifted.
const DEVICE_SLOW_TIMEOUT: Duration = Duration::from_secs(30);

/// Budget for the slow-request line of the interrupt round, after its read is
/// typed.
const INTERRUPT_SLOW_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for the shell's prompt after a round's read has completed.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Budget for the gdbstub's answer to each request.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    // The interrupt round masks the boot disk's vector, which it finds as the
    // machine's one virtio-blk function.
    if crate::disk::current_layout(ctx)?
        .second_image(ctx)
        .is_some()
    {
        bail!(
            "the images are in the split-data layout; the blk-stall case boots the single-disk              layout (cargo xtask mkdisk --arch {})",
            args.arch
        );
    }
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    boot(ctx, args)
}

/// Boot the images and run the rounds (see the module documentation).
fn boot(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;

    let disk_path = ctx.disk_image();
    // Removed on every return, after QEMU is reaped below.
    let sockets = SocketDir::create()?;
    let qmp_path = sockets.socket("blk-stall.qmp")?;
    let gdb_path = sockets.socket("blk-stall.gdb")?;

    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: None,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: firmware.smm,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Unix(&gdb_path),
        qmp_socket: Some(&qmp_path),
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;

    step("Launching QEMU for the block-stall test (throttled disk, masked MSI-X vector)");
    let mut child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let mut stderr = QemuStderr::take(&mut child);

    let mut stdout = child.stdout.take().context("QEMU stdout unavailable")?;
    // QEMU stdin feeds the guest UART receive path (`-serial stdio` is
    // bidirectional); the rounds type their commands here.
    let qemu_stdin = child.stdin.take().context("QEMU stdin unavailable")?;

    // Read serial on a worker thread so the main thread can enforce each
    // budget via recv_timeout (std pipes have no read deadline). The shell's
    // prompt has no newline after it, so the thread passes what it reads, not
    // whole lines.
    let (tx, rx) = mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf)
        {
            let Some(bytes) = buf.get(..n).filter(|bytes| !bytes.is_empty())
            else
            {
                break;
            };
            if tx
                .send(String::from_utf8_lossy(bytes).into_owned())
                .is_err()
            {
                break;
            }
        }
    });

    let mut serial = Serial {
        rx,
        stdin: qemu_stdin,
        partial: String::new(),
        prompted: false,
    };
    let driven = drive(&mut serial, &qmp_path, &gdb_path)
        .map_err(|e| explain_exit(e, &mut child, stderr.as_mut()));

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();

    driven?;
    step("block-stall test: PASS (late device completion, lost interrupt)");
    Ok(())
}

/// Run the boot's rounds on the guest whose serial stream is `serial`.
fn drive(serial: &mut Serial, qmp_path: &Path, gdb_path: &Path) -> Result<()>
{
    let mut ready = false;
    let mut prompt = false;
    serial
        .wait(BOOT_TIMEOUT, |text, complete| {
            ready |= complete && text.contains(READY_MARKER);
            prompt |= text.contains(PROMPT);
            ready && prompt
        })
        .with_context(|| {
            format!(
                "waiting for the terminal's \"{READY_MARKER}\" line and the shell's prompt \
                 (READY={ready}, prompt={prompt})"
            )
        })?;

    // Round 1: a device that completes late.
    qmp::block_set_io_throttle(qmp_path, DRIVE, STALL_BPS).context("throttling the boot disk")?;
    serial.type_line(DEVICE_COMMAND)?;
    serial
        .wait(IN_FLIGHT_TIMEOUT, |text, complete| {
            complete && text.contains(IN_FLIGHT)
        })
        .with_context(|| {
            format!(
                "waiting for a \"{IN_FLIGHT}\" line of the driver while the disk is throttled \
                 to {STALL_BPS} byte/s"
            )
        })?;
    qmp::block_set_io_throttle(qmp_path, DRIVE, NO_LIMIT).context("lifting the disk's throttle")?;
    let mut seen = Vec::new();
    serial
        .wait(DEVICE_SLOW_TIMEOUT, |text, complete| {
            if !complete || !text.contains(SLOW_REQUEST)
            {
                return false;
            }
            seen.push(text.to_owned());
            device_slow_line(text)
        })
        .with_context(|| {
            format!(
                "waiting for a \"{SLOW_REQUEST}\" line with cause={CAUSE_DEVICE} and \
                 time >= {STALLED_MS} after the limit was lifted; slow lines seen: {seen:?}"
            )
        })?;
    step("block-stall test: the stalled request was logged in flight and as a device stall");
    serial
        .wait_prompt(PROMPT_TIMEOUT)
        .context("waiting for the shell's prompt after the device round's read")?;

    // Round 2: an interrupt that never arrives.
    let table = blk_table_address(&qmp::query_pci(qmp_path)?)?;
    set_vector_mask(gdb_path, table, MASKED).context("masking MSI-X vector 0")?;
    let masked = round_interrupt(serial);
    // Unmask whatever the outcome, so QEMU delivers the held message.
    let unmasked = set_vector_mask(gdb_path, table, UNMASKED).context("unmasking MSI-X vector 0");
    masked?;
    unmasked?;
    serial.wait_prompt(PROMPT_TIMEOUT).with_context(|| {
        format!(
            "waiting for the shell's prompt after \"{INTERRUPT_COMMAND}\" once vector 0 was \
             unmasked"
        )
    })
}

/// The interrupt round's read and wait, while the vector is masked.
fn round_interrupt(serial: &mut Serial) -> Result<()>
{
    serial.type_line(INTERRUPT_COMMAND)?;
    let mut seen = Vec::new();
    serial
        .wait(INTERRUPT_SLOW_TIMEOUT, |text, complete| {
            if !complete || !text.contains(SLOW_REQUEST)
            {
                return false;
            }
            seen.push(text.to_owned());
            interrupt_slow_line(text)
        })
        .with_context(|| {
            format!(
                "waiting for a \"{SLOW_REQUEST}\" line with cause={CAUSE_INTERRUPT} while \
                 vector 0 is masked; slow lines seen: {seen:?}"
            )
        })?;
    step("block-stall test: the driver found a completion whose interrupt was held");
    Ok(())
}

/// Write `value`, a Vector Control word, to entry 0 of the MSI-X table at
/// `table` through the gdbstub. Connecting stops the VM; the writes are
/// physical, so they reach the device's MMIO; detaching resumes the VM and
/// leaves the stub open to another connection.
fn set_vector_mask(gdb_path: &Path, table: u64, value: [u8; 4]) -> Result<()>
{
    let mut stub = Stub::connect(gdb_path, ANSWER_TIMEOUT)?;
    stub.request(b"?")?;
    stub.expect_ok(b"Qqemu.PhyMemMode:1")?;
    stub.write_memory(table.saturating_add(VECTOR_CONTROL), &value)?;
    stub.expect_ok(b"D")
}

/// The guest's serial stream, and the line to its receive path.
struct Serial
{
    /// What the guest wrote to serial, in the pieces it was read in.
    rx: mpsc::Receiver<String>,
    /// The guest's serial receive line.
    stdin: ChildStdin,
    /// The unfinished line.
    partial: String,
    /// Whether the shell's prompt came since the last command was typed.
    prompted: bool,
}

impl Serial
{
    /// Type `command` and Enter at the shell. The unfinished line, the prompt
    /// the shell has waited at, is dropped first, so a prompt seen after it is
    /// the next one.
    fn type_line(&mut self, command: &str) -> Result<()>
    {
        self.partial.clear();
        self.prompted = false;
        step(&format!("block-stall test: typing \"{command}\""));
        self.stdin
            .write_all(format!("{command}\r").as_bytes())
            .and_then(|()| self.stdin.flush())
            .with_context(|| format!("typing \"{command}\" on the serial line"))
    }

    /// Take serial until `found` accepts a line, or `bound` passes. `found`
    /// sees each finished line with `true`, and the unfinished one with
    /// `false` each time more of it arrives. A [`REQUEST_LOST`] line fails the
    /// wait, and so does the end of the stream, QEMU's exit.
    fn wait(&mut self, bound: Duration, mut found: impl FnMut(&str, bool) -> bool) -> Result<()>
    {
        let start = Instant::now();
        loop
        {
            if self.scan(&mut found)?
            {
                return Ok(());
            }
            self.receive(start, bound)?;
        }
    }

    /// Take serial until the shell's prompt has come since the last command
    /// was typed, or `bound` passes.
    fn wait_prompt(&mut self, bound: Duration) -> Result<()>
    {
        let start = Instant::now();
        loop
        {
            self.scan(&mut |_, _| false)?;
            if self.prompted
            {
                return Ok(());
            }
            self.receive(start, bound)?;
        }
    }

    /// Present the finished lines held, and then the unfinished one, to
    /// `found`; return whether it accepted one. A line is dropped once
    /// presented.
    fn scan(&mut self, found: &mut impl FnMut(&str, bool) -> bool) -> Result<bool>
    {
        while let Some(end) = self.partial.find('\n')
        {
            let line: String = self.partial.drain(..=end).collect();
            let line = line.trim_end_matches(['\r', '\n']);
            if line.contains(REQUEST_LOST)
            {
                bail!("the driver logged \"{REQUEST_LOST}\": {line}");
            }
            self.prompted |= line.contains(PROMPT);
            if found(line, true)
            {
                return Ok(true);
            }
        }
        self.prompted |= self.partial.contains(PROMPT);
        Ok(found(&self.partial, false))
    }

    /// Take the next piece of serial, waiting until `start` + `bound` for it.
    fn receive(&mut self, start: Instant, bound: Duration) -> Result<()>
    {
        let left = bound.saturating_sub(start.elapsed());
        match self.rx.recv_timeout(left)
        {
            Ok(piece) =>
            {
                print!("{piece}");
                self.partial.push_str(&piece);
                Ok(())
            }
            Err(RecvTimeoutError::Timeout) => bail!("not seen within {}s", bound.as_secs()),
            Err(RecvTimeoutError::Disconnected) =>
            {
                bail!("QEMU's serial stream ended: QEMU exited early")
            }
        }
    }
}

/// The value of the field `key` of the driver's line `line`, which writes
/// each as `key=value` between spaces.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str>
{
    line.split(' ')
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
}

/// The cause and the time in milliseconds of the driver's slow-request line
/// `line`; `None` for a line that is not one or lacks either.
fn slow_request(line: &str) -> Option<(&str, u64)>
{
    let (_, fields) = line.split_once(SLOW_REQUEST)?;
    let cause = field(fields, "cause")?;
    let time = field(fields, "time")?.parse().ok()?;
    Some((cause, time))
}

/// Whether `line` is a slow-request line of a device that completed late: its
/// cause is `device` and its time at least [`STALLED_MS`].
fn device_slow_line(line: &str) -> bool
{
    slow_request(line).is_some_and(|(cause, time)| cause == CAUSE_DEVICE && time >= STALLED_MS)
}

/// Whether `line` is a slow-request line of a completion whose interrupt did
/// not come: its cause is `interrupt`.
fn interrupt_slow_line(line: &str) -> bool
{
    slow_request(line).is_some_and(|(cause, _)| cause == CAUSE_INTERRUPT)
}

/// The guest-physical address of BAR 1, the MSI-X table's, of the virtio-blk
/// function (vendor 0x1af4, device 0x1042) in the QMP `query-pci` reply
/// `reply`.
///
/// # Errors
///
/// Fails when the reply is not JSON, holds no virtio-blk function, holds more
/// than one (the case needs the single-disk layout, `cargo xtask mkdisk --arch
/// A`), or the function has no BAR 1 memory region the guest has placed.
fn blk_table_address(reply: &str) -> Result<u64>
{
    let value = json::parse(reply)
        .map_err(|e| crate::error::err!("the query-pci reply is not JSON: {e}"))?;
    let mut found = Vec::new();
    collect_blk(&value, &mut found);
    let [function] = found.as_slice()
    else
    {
        if found.is_empty()
        {
            bail!("the machine has no virtio-blk function (1af4:1042) in its query-pci reply");
        }
        bail!(
            "the machine has {} virtio-blk functions; the case needs the single-disk layout \
             (cargo xtask mkdisk --arch A)",
            found.len()
        );
    };
    let region = function
        .get("regions")
        .and_then(json::Value::as_array)
        .and_then(|regions| {
            regions.iter().find(|region| {
                region.get("bar").and_then(json::Value::as_i64) == Some(TABLE_BAR)
                    && region.get("type").and_then(json::Value::as_str) == Some("memory")
            })
        })
        .with_context(|| {
            format!("the virtio-blk function has no memory region at BAR {TABLE_BAR}")
        })?;
    let address = region
        .get("address")
        .and_then(json::Value::as_i64)
        .context("the BAR's region has no address")?;
    u64::try_from(address)
        .ok()
        .filter(|&address| address != 0)
        .with_context(|| format!("the guest has not placed BAR {TABLE_BAR} (address {address})"))
}

/// Add to `out` every PCI function in `value` with the virtio-blk ids,
/// searching its arrays and objects, so a function behind a bridge is found.
fn collect_blk<'a>(value: &'a json::Value, out: &mut Vec<&'a json::Value>)
{
    match value
    {
        json::Value::Array(items) =>
        {
            for item in items
            {
                collect_blk(item, out);
            }
        }
        json::Value::Object(map) =>
        {
            let id = |key: &str| {
                map.get("id")
                    .and_then(|id| id.get(key))
                    .and_then(json::Value::as_i64)
            };
            if id("vendor") == Some(VIRTIO_VENDOR) && id("device") == Some(VIRTIO_BLK_DEVICE)
            {
                out.push(value);
            }
            for item in map.values()
            {
                collect_blk(item, out);
            }
        }
        json::Value::Null
        | json::Value::Bool(_)
        | json::Value::Number(_)
        | json::Value::String(_) =>
        {}
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A `query-pci` reply in the shape QEMU 11 writes it for a q35 machine
    /// with a keyboard, an rng, one virtio-blk disk per address of `blk` (BAR 1
    /// of each) and a bridge.
    fn reply(blk: &[i64]) -> String
    {
        let function = |slot: usize, vendor: u32, device: u32, regions: &str| {
            format!(
                r#"{{"irq_pin": 1, "bus": 0, "qdev_id": "", "slot": {slot}, "class_info": {{"class": 256, "desc": "x"}}, "id": {{"device": {device}, "subsystem-vendor": 6900, "vendor": {vendor}, "subsystem": 4352}}, "function": 0, "regions": [{regions}]}}"#
            )
        };
        let region = |bar: u32, kind: &str, address: i64| {
            format!(
                r#"{{"prefetch": false, "mem_type_64": false, "bar": {bar}, "size": 4096, "address": {address}, "type": "{kind}"}}"#
            )
        };
        let mut devices = vec![
            function(0, 0x8086, 0x29c0, ""),
            function(
                2,
                0x1af4,
                0x1052,
                &format!(
                    "{}, {}",
                    region(1, "memory", 0xfebd_0000),
                    region(4, "memory", 0x8000_0000)
                ),
            ),
            function(
                3,
                0x1af4,
                0x1044,
                &format!(
                    "{}, {}",
                    region(1, "memory", 0xfebd_1000),
                    region(4, "memory", 0x8000_4000)
                ),
            ),
        ];
        for (i, &address) in blk.iter().enumerate()
        {
            devices.push(function(
                4 + i,
                0x1af4,
                0x1042,
                &format!(
                    "{}, {}, {}",
                    region(0, "io", 0xc000),
                    region(1, "memory", address),
                    region(4, "memory", 0x8000_8000)
                ),
            ));
        }
        let bridge = r#"{"irq_pin": 0, "bus": 0, "qdev_id": "", "slot": 30, "class_info": {"class": 1540, "desc": "PCI bridge"}, "id": {"device": 4416, "subsystem-vendor": 0, "vendor": 6966, "subsystem": 0}, "function": 0, "regions": [], "pci_bridge": {"bus": {"number": 1, "secondary": 1, "subordinate": 1}, "devices": []}}"#;
        format!(
            r#"{{"return": [{{"bus": 0, "devices": [{}, {bridge}]}}]}}"#,
            devices.join(", ")
        )
    }

    // Defect caught: the keyboard's or the rng's BAR 1, which the same
    // reply holds, read as the disk's.
    #[test]
    fn the_table_is_bar_1_of_the_virtio_blk_function_among_other_virtio_functions()
    {
        assert_eq!(
            blk_table_address(&reply(&[0xfebd_2000])).unwrap(),
            0xfebd_2000
        );
    }

    #[test]
    fn a_function_behind_a_bridge_is_found()
    {
        let behind = r#"{"return": [{"bus": 0, "devices": [{"id": {"device": 4416, "vendor": 6966}, "regions": [], "pci_bridge": {"devices": [{"id": {"device": 4162, "vendor": 6900}, "regions": [{"bar": 1, "type": "memory", "address": 4276092928, "size": 4096}]}]}}]}]}"#;
        assert_eq!(blk_table_address(behind).unwrap(), 4_276_092_928);
    }

    #[test]
    fn no_virtio_blk_function_is_an_error()
    {
        let err = blk_table_address(&reply(&[])).unwrap_err();
        assert!(err.to_string().contains("no virtio-blk function"), "{err}");
    }

    #[test]
    fn two_virtio_blk_functions_are_an_error_naming_the_single_disk_layout()
    {
        let err = blk_table_address(&reply(&[0xfebd_2000, 0xfebd_3000])).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("2 virtio-blk functions"), "{text}");
        assert!(text.contains("cargo xtask mkdisk --arch A"), "{text}");
    }

    #[test]
    fn an_unplaced_bar_is_an_error()
    {
        let err = blk_table_address(&reply(&[-1])).unwrap_err();
        assert!(err.to_string().contains("not placed"), "{err}");
    }

    #[test]
    fn a_reply_that_is_not_json_is_an_error()
    {
        blk_table_address("{\"return\": [").unwrap_err();
    }

    const DEVICE: &str = "[virtio-blk] slow request: read blocks=8 sector=2048 badge=0x2a time=5400 ms completion=interrupt waits=2 cause=device empty_at=5399 ms relay_at=5399 ms max_gap=5399 ms";

    #[test]
    fn a_device_cause_at_five_seconds_or_more_is_accepted()
    {
        assert!(device_slow_line(DEVICE));
        assert!(device_slow_line(&DEVICE.replace("time=5400", "time=5000")));
        assert!(!device_slow_line(&DEVICE.replace("time=5400", "time=4999")));
        assert!(!device_slow_line(
            &DEVICE.replace("cause=device", "cause=interrupt")
        ));
        assert!(!device_slow_line(
            &DEVICE.replace("cause=device", "cause=wake")
        ));
        assert!(!interrupt_slow_line(DEVICE));
    }

    #[test]
    fn an_interrupt_cause_is_matched_at_any_time()
    {
        let line = DEVICE
            .replace("cause=device", "cause=interrupt")
            .replace("time=5400", "time=1100");
        assert!(interrupt_slow_line(&line));
        assert!(!device_slow_line(&line));
    }

    #[test]
    fn a_line_without_the_fields_is_refused()
    {
        let bare = "[virtio-blk] slow request: read blocks=8 sector=2048";
        assert!(!device_slow_line(bare));
        assert!(!interrupt_slow_line(bare));
        assert!(!device_slow_line("time=9000 ms cause=device"));
        assert!(!device_slow_line(
            "[virtio-blk] slow request: time=x cause=device"
        ));
        assert!(!interrupt_slow_line(
            "[virtio-blk] request in flight: cause=interrupt"
        ));
    }
}
