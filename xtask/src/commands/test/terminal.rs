// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/terminal.rs

//! Terminal interactive test (#111, #291). Launches QEMU (headless) with a QMP
//! control socket and the debug port, with the GDB stub staged on the
//! virtio-input driver. Waits for the guest `terminal` to print its READY
//! marker on the serial log, then runs five rounds in one boot:
//!
//! 1. **Keyboard round** — inject a known key sequence through the virtio-input
//!    driver over QMP, assert the terminal's local echo and the child's relayed
//!    output appear on the serial stream.
//! 2. **Serial RX round** — on a cleared transcript, write the same sequence to
//!    the guest UART receive path (QEMU's `-serial stdio` is bidirectional, so
//!    host stdin reaches the guest serial RX), assert the same echo + child
//!    round-trip. This proves the serial-input source (#291).
//! 3. **App round** — on the serial receive path, one line at a time, the
//!    shell launches `hello`, a base app's command, through the session's
//!    view service, refuses `absent`, which `/commands` does not hold, and
//!    lists the commands with their apps' identities (`commands`); each line is
//!    written once the one before has shown its output, and after `hello`, a
//!    child, once the shell's prompt has come after it too, so the line reaches
//!    the shell and not the child.
//! 4. **Input restart round** — the host kills the virtio-input driver
//!    through the GDB stub (`debug_stub::kill_held`), devmgr restarts it at the
//!    class's next ordinal, and the terminal must log that it holds the new
//!    instance; on a cleared transcript the keyboard sequence is injected again,
//!    and the round asserts the echo and the relayed child output, which only
//!    a terminal reading the new instance shows
//!    (services/devmgr/docs/responsibilities.md § Driver Restart).
//! 5. **Serial restart round** — the host kills the serial driver through
//!    QEMU's gdbstub at a hardware breakpoint in its code (`breakpoint_kill`),
//!    devmgr restarts it at the class's next ordinal, and the terminal must log
//!    that it holds the new instance; the sequence written to the guest UART
//!    again then shows the echo and the relayed child output only when the
//!    terminal has opened the new instance's receive side
//!    (`services/drivers/serial/README.md` § Messages).
//!
//! The stub holds every thread of the input driver when it attaches, so the
//! host connects at once and detaches, which releases it, and attaches again
//! for the kill.
//!
//! The verdict is computed here, not emitted by the guest: the terminal cannot
//! know the expected sequence, so the host scans the post-READY serial
//! transcript. The child is the shell, the entry `shell` of the base app
//! `seraph.shell` that leads the console session; the injected `help`
//! exercises a built-in whose output and the shell's `$ ` prompt are asserted
//! on serial.
//!
//! Once the rounds pass, the case checks init-logd's window of the boot's
//! serial log (`whole_lines::check_init_logd_window`): the terminal writes
//! the UART through the serial driver, and none of its bytes may reach it while
//! init-logd still writes it directly (docs/console-model.md § Ownership
//! across the boot lifecycle).
//!
//! A pure runner: it does not build, and stages only the GDB stub, which it
//! removes again, repacking the disk images in the layout they had.
//! `terminal.svc` ships in the default boot set, so a plain `cargo xtask build`
//! and `mkdisk` suffice; the CI cell re-stages to drop other harness recipes
//! before this boot.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Context as _, Result, bail};

use crate::arch::Arch;
use crate::breakpoint_kill;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::debug_stub;
use crate::disk::DiskLayout;
use crate::guest::{QemuStderr, explain_exit};
use crate::qemu::QemuDisplay;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuLaunchSpec, RiscvMmu, RiscvZicfiss, RiscvZkr,
    SecondDisk, X86Paging, X86ShadowStack, build_qemu_argv, validate_sysroot_for_launch,
};
use crate::qemu_gdb::Stub;
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Marker the guest `terminal` prints once it holds every driver cap and the
/// keyboard thread is running. Kept in sync with `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// Injected key events as `(qcode, down)`: types `help`, then a stray `x`
/// dropped by Backspace, then Enter. After the line discipline the child
/// receives `help\n`. This covers the keysym decode (lowercase letters,
/// Return), single-line backspace (the `x` is erased before send), and CR→LF,
/// end-to-end through the real driver and the terminal.
const EVENTS: &[(&str, bool)] = &[
    ("h", true),
    ("h", false),
    ("e", true),
    ("e", false),
    ("l", true),
    ("l", false),
    ("p", true),
    ("p", false),
    ("x", true),
    ("x", false),
    ("backspace", true),
    ("backspace", false),
    ("ret", true),
    ("ret", false),
];

/// Child output marker. Its presence proves the full loop: keyboard input
/// reached the shell (the typed `help`), single-line backspace dropped the `x`
/// before send, CR→LF delivered the line, the shell ran the `help` built-in,
/// and its stdout was relayed back to serial. The shell writes the help block
/// in one `write_all`, so this first line lands contiguously.
const CHILD_LINE: &str = "shell built-ins:";

/// Local-echo proof ([`echo_shown`]): each typed key-down is echoed to serial
/// as its own write, so the characters appear (interleaving-tolerant) as this
/// subsequence — including the `x` typed before the backspace, and the
/// backspace the terminal erases it with, which no log line holds. Kept in
/// sync with `discipline` of `services/terminal/src/main.rs`.
const ECHO_SUBSEQUENCE: &str = "helpx\x08";

/// The shell's prompt, rendered to serial via the terminal. Acceptance for
/// #112 requires it appears once the shell is the terminal session's leader.
const PROMPT: &str = "$ ";

/// Serial RX round (#291): bytes written to the guest UART via QEMU's
/// bidirectional `-serial stdio`. Mirrors the keyboard sequence — `help`, a
/// stray `x` erased by DEL (`0x7f`), then Enter (CR) — so the same
/// `ECHO_SUBSEQUENCE` / `CHILD_LINE` / `PROMPT` markers apply. The terminal's
/// line discipline erases the `x` before sending and translates CR→LF.
const SERIAL_INPUT: &[u8] = b"helpx\x7f\r";

/// The app round's turns: each line written to the guest UART, the serial
/// output that shows the shell ran it, and whether the line starts a child,
/// so the next line waits for the shell's prompt after the output: the
/// prompt shows the shell has reaped the child and reads its own input
/// again, and both travel on the shell's stdout, in order. A turn that starts
/// no child ends on its output alone, since its line comes on the shell's
/// stderr and the prompt on its stdout, in either order. `hello` is the
/// command of the base app `seraph.hello`, which prints its greeting;
/// `absent` names no command; `commands` lists each command with its app's
/// identity, under the image's root. Its turn waits for the listing's first
/// line, `cat`'s, which the terminal's first write holds whole: the shell
/// writes the listing at once, the terminal relays at most 512 bytes of it a
/// write (`services/terminal/src/output.rs`), and a log line can fall
/// between two writes.
const APP_TURNS: &[(&[u8], &str, bool)] = &[
    (b"hello\r", "hello from seraph userspace", true),
    (b"absent\r", "shell: command not found: absent", false),
    (
        b"commands\r",
        "cat: seraph.commands cat, system root",
        false,
    ),
];

/// The virtio-input driver's process name, which the GDB stub is staged on:
/// its install path, which devmgr creates it with as its `argv[0]`.
const INPUT_DRIVER: &str = "/system/services/drivers/virtio-input";

/// The terminal's line once it holds the input driver devmgr restarted at the
/// class's next ordinal. Kept in sync with `shared/device-tracker`.
const INPUT_REPLACED: &str = "[terminal] input driver at ordinal 1";

/// The serial driver: its process name (its install path, which devmgr creates
/// it with as its `argv[0]`), its binary under the sysroot, and the function the
/// kill breaks on, which the driver runs on every kick of its transmitter, the
/// terminal's reads among them, and out of line in both profiles. Kept in sync
/// with `services/drivers/serial/src/main.rs`.
const SERIAL_DRIVER_NAME: &str = "/system/services/drivers/serial";
const SERIAL_DRIVER_BINARY: &str = "system/services/drivers/serial";
const SERIAL_DRIVER_FUNCTION: &str = "<serial::Transmitter>::service";

/// The terminal's line once it holds the serial driver devmgr restarted at the
/// class's next ordinal. Kept in sync with `shared/device-tracker`.
const SERIAL_REPLACED: &str = "[terminal] serial driver at ordinal 1";

/// Budget for the stub's answer to the host's first request: the stub
/// answers once its look for the target at its start has ended
/// (`services/gdbstub/src/main.rs`).
const FIRST_ANSWER_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget for any later answer of the stub.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// Overall wall-clock budget for boot, the five rounds, and the two restarts.
const TIMEOUT: Duration = Duration::from_mins(5);

/// Where the test stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Round
{
    /// Waiting for the READY marker.
    Boot,
    Keyboard,
    SerialRx,
    /// The turn of [`APP_TURNS`] at the index is written; waiting for its
    /// output.
    Apps(usize),
    /// The input driver is killed; waiting for the terminal to hold the
    /// restarted one.
    Killed,
    /// The keyboard sequence again, after the restart.
    Restarted,
    /// The serial driver is killed; waiting for the terminal to hold the
    /// restarted one.
    SerialKilled,
    /// The serial sequence again, after the restart.
    SerialRestarted,
    Passed,
}

impl Round
{
    /// The round's name in a failure.
    fn name(self) -> &'static str
    {
        match self
        {
            Self::Boot => "boot (READY marker never seen)",
            Self::Keyboard => "keyboard round",
            Self::SerialRx => "serial round",
            Self::Apps(_) => "app round",
            Self::Killed => "input restart (the terminal never held the restarted driver)",
            Self::Restarted => "input restart round",
            Self::SerialKilled => "serial restart (the terminal never held the restarted driver)",
            Self::SerialRestarted => "serial restart round",
            Self::Passed => "none",
        }
    }
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let layout = debug_stub::stage(ctx, args.arch, INPUT_DRIVER)?;
    let tested = boot(ctx, args, layout);
    let unstaged = debug_stub::unstage(ctx, args.arch, layout);
    tested?;
    unstaged
}

/// Boot the staged images of `layout`, with `disk-data.img` as the second
/// disk when it holds the data partition, and run the rounds (see the module
/// documentation).
fn boot(ctx: &Context, args: &CaseArgs, layout: DiskLayout) -> Result<()>
{
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;

    let disk_path = ctx.disk_image();
    let data_image = layout.second_image(ctx);
    // Removed on every return, after QEMU is reaped below.
    let sockets = SocketDir::create()?;
    let sock_path = sockets.socket("terminal.qmp")?;
    let gdb_sock = sockets.socket("terminal.gdb")?;
    let serial_driver =
        breakpoint_kill::resolve_installed(ctx, SERIAL_DRIVER_BINARY, SERIAL_DRIVER_FUNCTION)?;
    let debug_port = crate::util::debug_port_or_free(None)?;

    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: data_image
            .as_deref()
            .map(SecondDisk::of_image)
            .transpose()?,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: firmware.smm,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Unix(&gdb_sock),
        qmp_socket: Some(&sock_path),
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        riscv_zicfiss: RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: Some(debug_port),
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;

    step("Launching QEMU for the terminal interactive test (QMP key + serial RX injection)");
    let mut child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let mut stderr = QemuStderr::take(&mut child);

    let stdout = child.stdout.take().context("QEMU stdout unavailable")?;
    // QEMU stdin feeds the guest UART receive path (`-serial stdio` is
    // bidirectional); the serial round writes the input sequence here.
    let qemu_stdin = child.stdin.take().context("QEMU stdin unavailable")?;

    // Read serial on a worker thread so the main thread can enforce the overall
    // timeout via recv_timeout (std pipes have no read deadline).
    let (tx, rx) = mpsc::channel::<Serial>();
    let reader = thread::spawn(move || read_serial(stdout, &tx));

    let mut test = Test {
        arch: args.arch,
        qmp: &sock_path,
        debug_port,
        gdb_sock: &gdb_sock,
        serial_driver: &serial_driver,
        qemu_stdin,
        round: Round::Boot,
        transcript: String::new(),
        log: String::new(),
        early_prompt: false,
        turn_shown: false,
        stub: None,
    };
    let driven = test
        .drive(&rx)
        .and_then(|()| test.passed())
        .and_then(|()| {
            crate::whole_lines::check_init_logd_window(&test.log)
                .map(|_| ())
                .context("terminal interactive test: init-logd's window holds a torn line")
        })
        .and_then(|()| {
            crate::whole_lines::check_serial_clients_release(&test.log).context(
                "terminal interactive test: the terminal launched without the log sink's signal",
            )
        })
        .map_err(|e| explain_exit(e, &mut child, stderr.as_mut()));

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();

    driven?;
    step(
        "terminal interactive test: PASS (keyboard + serial input, apps, input and serial restart)",
    );
    Ok(())
}

/// One boot's test: its inputs, and where it stands.
struct Test<'a>
{
    arch: Arch,
    /// The QMP socket the keys are injected through.
    qmp: &'a Path,
    /// The host port the debug port is attached on.
    debug_port: u16,
    /// QEMU's gdbstub socket, which the serial driver is killed through.
    gdb_sock: &'a Path,
    /// The serial driver's function the kill breaks on.
    serial_driver: &'a breakpoint_kill::Function,
    /// The guest's serial receive line.
    qemu_stdin: ChildStdin,
    round: Round,
    /// The serial lines since the current round started.
    transcript: String,
    /// Every serial line of the boot.
    log: String,
    /// Whether the shell's first prompt reached the serial stream before the
    /// terminal's [`READY_MARKER`] line, which passes through logd's journal
    /// while the prompt goes to the serial driver directly, so it can come
    /// first; the keyboard round counts it as its prompt.
    early_prompt: bool,
    /// The connection to the GDB stub, once it has attached.
    stub: Option<Stub>,
    /// Whether the current app round's turn, one that starts a child, has
    /// shown its output; its next prompt then ends the turn.
    turn_shown: bool,
}

impl Test<'_>
{
    /// Whether the rounds passed; the error names the round that did not
    /// and what its transcript shows.
    fn passed(&self) -> Result<()>
    {
        if self.round == Round::Passed
        {
            return Ok(());
        }
        let saw_child = self.transcript.contains(CHILD_LINE);
        let saw_prompt = self.saw_prompt();
        let saw_echo = echo_shown(&self.transcript);
        if let Round::Apps(turn) = self.round
        {
            bail!(
                "terminal interactive test: incomplete within {}s (failed at {}: {})",
                TIMEOUT.as_secs(),
                self.round.name(),
                turn_failure(
                    turn,
                    if self.turn_shown
                    {
                        Missing::Prompt
                    }
                    else
                    {
                        Missing::Output
                    }
                )
            );
        }
        bail!(
            "terminal interactive test: incomplete within {}s (failed at {}; \
             prompt={saw_prompt}, child output={saw_child}, local echo={saw_echo})",
            TIMEOUT.as_secs(),
            self.round.name()
        )
    }

    /// Take serial lines from `rx` until the rounds pass, the stream ends, or
    /// [`TIMEOUT`] passes. An error is a failed injection or stub request.
    fn drive(&mut self, rx: &mpsc::Receiver<Serial>) -> Result<()>
    {
        let start = Instant::now();
        let attached = format!("{}{INPUT_DRIVER}", debug_stub::ATTACHED_MARKER);
        while self.round != Round::Passed
        {
            let remaining = TIMEOUT.saturating_sub(start.elapsed());
            let line = match rx.recv_timeout(remaining)
            {
                Ok(Serial::Line(line)) => line,
                Ok(Serial::Prompt) =>
                {
                    self.prompted()?;
                    continue;
                }
                Err(_) => return Ok(()),
            };
            println!("{line}");
            if self.stub.is_none() && line.contains(&attached)
            {
                self.release_driver()?;
            }
            self.transcript.push_str(&line);
            self.transcript.push('\n');
            self.log.push_str(&line);
            self.log.push('\n');
            self.advance(&line)?;
        }
        Ok(())
    }

    /// Connect to the stub, which has attached to the input driver and
    /// holds its threads, and detach, which releases them; the stub attaches
    /// again at the next `qSupported`.
    fn release_driver(&mut self) -> Result<()>
    {
        let mut stub = Stub::connect_tcp(
            &format!("127.0.0.1:{}", self.debug_port),
            FIRST_ANSWER_TIMEOUT,
        )?;
        stub.request(b"qSupported")?;
        stub.set_answer_timeout(ANSWER_TIMEOUT)?;
        stub.detach()?;
        self.stub = Some(stub);
        Ok(())
    }

    /// Act on `line`, the latest, for the current round.
    fn advance(&mut self, line: &str) -> Result<()>
    {
        let round_done = self.sequence_shown() && self.saw_prompt();
        match self.round
        {
            Round::Boot if line.contains(READY_MARKER) =>
            {
                self.early_prompt = self.transcript.contains(PROMPT);
                self.next(Round::Keyboard);
                qmp::inject_events(self.qmp, EVENTS).context("QMP key injection failed")?;
            }
            Round::Keyboard if round_done =>
            {
                // On a fresh transcript, the same sequence on the guest UART.
                self.next(Round::SerialRx);
                self.write_serial(SERIAL_INPUT)?;
            }
            Round::SerialRx if round_done => self.app_turn(0)?,
            Round::Apps(turn) =>
            {
                if let Some(&(_, want, starts_child)) = APP_TURNS.get(turn)
                    && self.transcript.contains(want)
                {
                    if starts_child
                    {
                        self.turn_shown = true;
                    }
                    else
                    {
                        self.end_turn(turn)?;
                    }
                }
            }
            Round::Killed if line.contains(INPUT_REPLACED) =>
            {
                self.next(Round::Restarted);
                qmp::inject_events(self.qmp, EVENTS).context("QMP key injection failed")?;
            }
            Round::Restarted if self.sequence_shown() => self.kill_serial_driver()?,
            Round::SerialKilled if line.contains(SERIAL_REPLACED) =>
            {
                self.next(Round::SerialRestarted);
                self.write_serial(SERIAL_INPUT)?;
            }
            Round::SerialRestarted if self.sequence_shown() => self.round = Round::Passed,
            Round::Boot
            | Round::Keyboard
            | Round::SerialRx
            | Round::Killed
            | Round::Restarted
            | Round::SerialKilled
            | Round::SerialRestarted
            | Round::Passed =>
            {}
        }
        Ok(())
    }

    /// Whether the round's transcript shows the sequence's echo and the
    /// child's output, all a restart round waits for: the shell's prompt came
    /// before its transcript was cleared, and the next one waits on a line no
    /// later output ends.
    fn sequence_shown(&self) -> bool
    {
        self.transcript.contains(CHILD_LINE) && echo_shown(&self.transcript)
    }

    /// Write `input` to the guest UART.
    fn write_serial(&mut self, input: &[u8]) -> Result<()>
    {
        self.qemu_stdin
            .write_all(input)
            .and_then(|()| self.qemu_stdin.flush())
            .context("serial RX injection failed")
    }

    /// Kill the serial driver at [`SERIAL_DRIVER_FUNCTION`], which it runs on
    /// each of the terminal's reads, so no trigger is needed.
    fn kill_serial_driver(&mut self) -> Result<()>
    {
        let lines: Vec<&str> = self.log.lines().collect();
        let bias = breakpoint_kill::spawn_bias(&lines, SERIAL_DRIVER_NAME).with_context(|| {
            format!("no procmgr bias line for {SERIAL_DRIVER_NAME} on the serial stream")
        })?;
        let killed = breakpoint_kill::kill_at_breakpoint(
            self.arch,
            self.gdb_sock,
            bias,
            self.serial_driver,
            breakpoint_kill::Take::Any,
            || (),
        )?;
        step(&format!(
            "terminal interactive test: moved the serial driver at {:#x} to 0",
            killed.pc
        ));
        self.next(Round::SerialKilled);
        Ok(())
    }

    /// Act on the shell's prompt, which ends no line: in the app round, a
    /// prompt after the output of a turn that starts a child means the shell
    /// has reaped the child and reads its own input again, so the next line
    /// reaches the shell and not the child.
    fn prompted(&mut self) -> Result<()>
    {
        if let Round::Apps(turn) = self.round
            && self.turn_shown
        {
            return self.end_turn(turn);
        }
        Ok(())
    }

    /// End the app round's turn `turn`: write the next turn, or after the
    /// last, kill the input driver.
    fn end_turn(&mut self, turn: usize) -> Result<()>
    {
        if turn.saturating_add(1) < APP_TURNS.len()
        {
            return self.app_turn(turn.saturating_add(1));
        }
        let stub = self
            .stub
            .as_mut()
            .context("the GDB stub never attached to the input driver")?;
        // The stub attaches again, holding the driver, for the kill.
        stub.request(b"qSupported")?;
        let (pc, _) = debug_stub::kill_held(stub, self.arch, INPUT_DRIVER)?;
        step(&format!(
            "terminal interactive test: moved the input driver's main thread from {pc:#x} to 0"
        ));
        self.next(Round::Killed);
        Ok(())
    }

    /// Start the app round's turn `turn` of [`APP_TURNS`] on a cleared
    /// transcript: write its line to the guest UART.
    fn app_turn(&mut self, turn: usize) -> Result<()>
    {
        let (input, ..) = APP_TURNS
            .get(turn)
            .context("the app round has no such turn")?;
        self.next(Round::Apps(turn));
        self.turn_shown = false;
        self.write_serial(input)
    }

    /// Whether the current round has seen the shell's prompt: in its
    /// transcript, or, in the keyboard round, before the terminal's
    /// [`READY_MARKER`] ([`Self::early_prompt`]).
    fn saw_prompt(&self) -> bool
    {
        self.transcript.contains(PROMPT) || (self.round == Round::Keyboard && self.early_prompt)
    }

    /// Start `round` on a cleared transcript, so its assertions cannot be
    /// met by the output of an earlier one.
    fn next(&mut self, round: Round)
    {
        self.round = round;
        self.transcript.clear();
    }
}

/// What a turn of the app round still waited for when it ran out of time.
#[derive(Clone, Copy)]
enum Missing
{
    /// The command's output.
    Output,
    /// The shell's prompt after that output.
    Prompt,
}

/// Why the app round's turn `turn`, which still waited for `missing`, did
/// not end.
fn turn_failure(turn: usize, missing: Missing) -> String
{
    let (input, want, _) = APP_TURNS.get(turn).copied().unwrap_or((b"", "", false));
    let input = String::from_utf8_lossy(input);
    match missing
    {
        Missing::Output => format!("wrote {input:?}, never saw {want:?}"),
        Missing::Prompt =>
        {
            format!("wrote {input:?}, saw {want:?}, and the shell's prompt never came after it")
        }
    }
}

/// What the serial reader hands the test.
enum Serial
{
    /// A whole line, its line end removed.
    Line(String),
    /// The shell's prompt, which ends no line, opening the line that follows
    /// or ending the unfinished one.
    Prompt,
}

/// Read QEMU's serial `stdout` into `tx`: each whole line, and
/// [`Serial::Prompt`] once for a line that starts with the shell's [`PROMPT`],
/// before the line itself when one read brings both (a log line can follow
/// the prompt at once), or for an unfinished one that ends in it, since the
/// prompt ends no line and a line reader would hold it until the next output.
/// Ends with the stream or the receiver.
fn read_serial(mut stdout: impl Read, tx: &mpsc::Sender<Serial>)
{
    let mut pending: Vec<u8> = Vec::new();
    let mut prompted = false;
    let mut chunk = [0u8; 4096];
    loop
    {
        let read = match stdout.read(&mut chunk)
        {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        pending.extend_from_slice(chunk.get(..read).unwrap_or_default());
        while let Some(end) = pending.iter().position(|&byte| byte == b'\n')
        {
            let mut line: Vec<u8> = pending.drain(..=end).collect();
            line.pop();
            if line.last() == Some(&b'\r')
            {
                line.pop();
            }
            let opened = !prompted && line.starts_with(PROMPT.as_bytes());
            prompted = false;
            if opened && tx.send(Serial::Prompt).is_err()
            {
                return;
            }
            if tx
                .send(Serial::Line(String::from_utf8_lossy(&line).into_owned()))
                .is_err()
            {
                return;
            }
        }
        if !prompted
            && (pending.starts_with(PROMPT.as_bytes()) || pending.ends_with(PROMPT.as_bytes()))
        {
            prompted = true;
            if tx.send(Serial::Prompt).is_err()
            {
                return;
            }
        }
    }
}

/// Whether `transcript` shows the terminal's echo of the typed sequence. Only
/// what precedes the child's output counts: the terminal echoes each key
/// before it sends the line, and the `help` text itself holds the typed
/// letters in order.
fn echo_shown(transcript: &str) -> bool
{
    let typed = transcript
        .split_once(CHILD_LINE)
        .map_or(transcript, |(before, _)| before);
    is_subsequence(typed, ECHO_SUBSEQUENCE)
}

/// Whether `needle`'s characters appear in `haystack` in order, not
/// necessarily contiguously — tolerates logd output interleaving with the
/// terminal's per-keypress single-byte echoes on the shared serial stream.
fn is_subsequence(haystack: &str, needle: &str) -> bool
{
    let mut hay = haystack.chars();
    'outer: for nc in needle.chars()
    {
        for hc in hay.by_ref()
        {
            if hc == nc
            {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

#[cfg(test)]
mod tests
{
    use std::collections::VecDeque;
    use std::io::Read;
    use std::sync::mpsc;

    use super::{APP_TURNS, CHILD_LINE, Missing, Serial, echo_shown, read_serial, turn_failure};

    /// A reader that hands out one chunk per read, as a pipe does.
    struct Chunks(VecDeque<&'static [u8]>);

    impl Read for Chunks
    {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>
        {
            let Some(chunk) = self.0.pop_front()
            else
            {
                return Ok(0);
            };
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    /// What `read_serial` hands over for `chunks`, a prompt as `<prompt>`.
    fn events(chunks: &[&'static [u8]]) -> Vec<String>
    {
        let (tx, rx) = mpsc::channel();
        read_serial(Chunks(chunks.iter().copied().collect()), &tx);
        drop(tx);
        rx.iter()
            .map(|event| match event
            {
                Serial::Line(line) => line,
                Serial::Prompt => "<prompt>".to_owned(),
            })
            .collect()
    }

    // Defect caught: the app round writing its next line on the command's
    // output alone, before the shell's prompt shows it has reaped the
    // command, so the line goes to the command's stdin; a reader of whole
    // lines never sees the prompt, which ends no line, until later output.
    #[test]
    fn the_reader_hands_the_prompt_that_ends_no_line()
    {
        assert_eq!(
            events(&[b"boot\r\nhello from seraph userspace\n$ "]),
            ["boot", "hello from seraph userspace", "<prompt>"]
        );
        // The prompt is handed once, and its line again when it ends.
        assert_eq!(
            events(&[b"$ ", b"ab", b"sent\n", b"$ "]),
            ["<prompt>", "$ absent", "<prompt>"]
        );
        // Output that ends in the prompt's text inside a line is no prompt.
        assert_eq!(events(&[b"cost: $ 5\n"]), ["cost: $ 5"]);
    }

    // Defect caught: a prompt that a log line follows in the same read, whole
    // or not, never handed, so the turn waits for a prompt the shell does not
    // print again.
    #[test]
    fn the_reader_hands_a_prompt_that_other_output_follows()
    {
        assert_eq!(
            events(&[b"hello from seraph userspace\n$ [1.0] log line\n"]),
            [
                "hello from seraph userspace",
                "<prompt>",
                "$ [1.0] log line"
            ]
        );
        assert_eq!(
            events(&[b"$ [1.0] log", b" line\nnext\n"]),
            ["<prompt>", "$ [1.0] log line", "next"]
        );
    }

    // Defect caught: the echo looked for in the whole transcript, where the
    // shell's own help text holds the typed letters in order, or a log line
    // before it does, so a terminal that echoes nothing passes every round.
    #[test]
    fn the_echo_is_the_terminal_s_and_not_the_child_s_output()
    {
        let child = format!(
            "{CHILD_LINE}\nhelp            show this help\nexit            exit the shell\n"
        );
        assert!(!echo_shown(&child));
        assert!(!echo_shown(&format!(
            "[1.0] [svcmgr] shell: help, exit\n{child}"
        )));
        // An echo of the letters whose backspace never came.
        assert!(!echo_shown(&format!("$ helpx\n{child}")));
        assert!(echo_shown(&format!("$ helpx\x08 \x08\n{child}")));
        // Log lines fall between the echoed bytes.
        assert!(echo_shown(&format!(
            "$ he[1.0] log line\nlp[1.1] another\nx\x08 \x08\n{child}"
        )));
        // An echo after the output is not the round's.
        assert!(!echo_shown(&format!("{child}helpx\x08 \x08\n")));
        // The echo alone, before the output came.
        assert!(echo_shown("$ helpx\x08 \x08\n"));
    }

    // Defect caught: a shell that never prompts after a child's output
    // reported as output that never came.
    #[test]
    fn a_turn_s_failure_says_whether_its_output_came()
    {
        assert!(turn_failure(0, Missing::Output).contains("never saw \"hello from"));
        let shown = turn_failure(0, Missing::Prompt);
        assert!(!shown.contains("never saw"), "{shown}");
        assert!(shown.contains("prompt never came"), "{shown}");
    }

    // Defect caught: the `commands` turn waiting for a line of the listing
    // that is not its first, which the terminal can split across two writes
    // with a log line between them.
    #[test]
    fn the_commands_turn_waits_for_the_listing_s_first_line()
    {
        let first = crate::apps::base::BASE_APPS
            .iter()
            .flat_map(|app| {
                app.entries
                    .iter()
                    .map(move |entry| (entry.name, app.identifier))
            })
            .min()
            .map(|(name, app)| format!("{name}: {app} {name}, system root"))
            .unwrap();
        let (_, want, _) = APP_TURNS
            .iter()
            .find(|(input, ..)| *input == b"commands\r")
            .unwrap();
        assert_eq!(*want, first);
    }
}
