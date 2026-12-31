// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/shutdown/core_death.rs

//! Core-death power-off test (#262): the death of a core service (memmgr,
//! procmgr, svcmgr), or the permanent death of a critical one (devmgr, vfsd,
//! logd), powers the system off (docs/supervision.md § Core Set and System
//! Death).
//!
//! Each target is killed by a terminal fault made from outside the guest, so
//! no service carries a test hook: the host moves one of the target's
//! threads to program counter 0, an address no process maps, and resumes it.
//! The thread's instruction fetch faults, and the fault is terminal. Two
//! routes reach the thread:
//!
//! - **The GDB stub service** (svcmgr, devmgr, vfsd, logd, which procmgr
//!   creates): the stub is staged naming the target, as `run --debug-target`
//!   stages it (`crate::debug_stub`), and attaches to it during the boot; the
//!   host connects over the debug port, moves the main thread, and detaches,
//!   which gives the target its crash bindings back. logd is killed at the
//!   stub's first attach, which can fall before logd asks svcmgr for its
//!   bootstrap round, and as it restarts, it is killed again, through the
//!   stub's attach to each new instance, until svcmgr's restart budget is
//!   spent. A first kill before logd's release of init-logd leaves init-logd
//!   serving the log endpoint, so the first restart must take the handover:
//!   the test waits for init-logd's last line before the second kill.
//! - **QEMU's own gdbstub** (memmgr and procmgr, which init creates with raw
//!   syscalls, so no debugger can attach to them): once the default boot is
//!   up, the host sets a hardware breakpoint on a function of the target's
//!   binary, at the image bias init logs for it plus the function's address
//!   in the symbol table, and has the terminal's shell run `hello`, the
//!   command of the base app `seraph.hello`, over the serial line, whose
//!   launch and reap run the function. On the stop
//!   it checks that the code at the stopped program counter is the
//!   function's, since another process can map the same address, moves that
//!   CPU's program counter, removes the breakpoint, and resumes the VM.
//!   memmgr's kill takes only a stop whose stack pointer lies in memmgr's
//!   receive-thread zone, which holds the stack of every receive thread but
//!   the main one's (services/memmgr/docs/memory-pool.md § Receive threads),
//!   so it kills a receive thread other than the main one: its boot has at
//!   least 2 CPUs, and the shell runs the program again until such a stop.
//!
//! Two causes wedge memmgr instead of killing it: QEMU's gdbstub stops a
//! memmgr thread in `memmgr::admit`, which runs under memmgr's ledger lock, as
//! for memmgr's kill, but takes any memmgr thread's stop, the main one's
//! included, so a boot of 1 CPU has one. `memmgr-loop` writes a jump to itself
//! at the stopped program counter, so the thread runs in place for ever holding
//! the lock; `memmgr-deadlock` draws a ticket of the lock's exclusive side that
//! no thread holds, so every later exclusive taker spins for ever, in the
//! lock's own code. memmgr stays alive and serves nothing until the kernel's
//! run limit on its threads ends one (`services/memmgr/src/main.rs`,
//! `RUN_LIMIT_TICKS`), whose end is its death; such a boot passes only when the
//! power-off comes no sooner than [`WEDGE_FLOOR`] after the wedge, so an
//! immediate fault does not pass for the run limit.
//!
//! A boot passes when, after the kill, QEMU's `SHUTDOWN` event gives reason
//! `guest-shutdown` and QEMU exits on its own. A boot whose kill fails says
//! what QEMU did ([`qemu_outcome`]). One boot per target; the
//! stub's recipe is always removed again and the disk images repacked in the
//! layout they had.
//!
//! A pure runner: requires a populated sysroot from `cargo xtask build` with
//! the default boot set (terminal and shell) and a packed `disk.img`.

use std::io::Write as _;
use std::path::Path;
use std::process::{ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::arch::Arch;
use crate::breakpoint_kill;
use crate::commands::run::classified::HANDOVER_MARKER;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::debug_stub;
use crate::disk::DiskLayout;
use crate::error::{Context as _, Result, bail};
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, SecondDisk, X86Paging, X86ShadowStack, build_qemu_argv,
};
use crate::qemu_gdb::{Stub, field_hex};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// The terminal's line once the default boot is up. Kept in sync with
/// `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// What the host types at the shell: a command whose launch runs procmgr's
/// create from its app and memmgr's allocation, and whose exit runs
/// procmgr's reap.
const SERIAL_INPUT: &[u8] = b"hello\r";

/// The `SHUTDOWN` event's reason for a guest power-off.
const POWER_OFF_REASON: &str = "guest-shutdown";

/// Budget for the boot to reach the point of the kill.
const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Budget from the kill to QEMU's exit.
const POWER_OFF_TIMEOUT: Duration = Duration::from_mins(2);

/// How long the guest's serial lines are still shown, and QEMU's end
/// awaited, after the kill failed: for the stub's own lines on its refusal,
/// and for what QEMU did when it ended under the kill.
const FAILURE_ECHO: Duration = Duration::from_secs(8);

/// Budget for QEMU's exit once its serial stream has ended.
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Budget for one reply of the GDB stub service.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// How the host reaches a target's thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route
{
    /// The GDB stub service, attached to the process of this name; the main
    /// thread is moved at the point the second field names, the host first
    /// asking for it once the boot shows the line the third names.
    Stub(&'static str, KillPoint, Contact),
    /// QEMU's gdbstub, with a hardware breakpoint on a function of the
    /// target's binary; the thread that runs it is moved.
    Hardware(Breakpoint),
}

/// When a target the stub holds is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KillPoint
{
    /// Once the stub has attached. svcmgr's: the stub stops every thread of
    /// its target, and the boot waits on svcmgr's launches to come up.
    Attach,
    /// Once the boot is up and svcmgr has reconciled its recipes: the death
    /// of a supervised service.
    SystemUp,
    /// As [`KillPoint::Attach`], then again after each restart svcmgr makes,
    /// until its restart budget is spent and the death is permanent. The
    /// first kill can fall before the target asks svcmgr for its bootstrap
    /// round, a death svcmgr routes as any other
    /// (`services/svcmgr/docs/restart-protocol.md` § Death detection).
    RestartsSpent,
}

/// The line the boot shows before the host first asks the stub for its
/// target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contact
{
    /// The stub's attach marker, naming the target.
    Attached,
    /// svcmgr's line launching the target. The log sink's: the stub's lines
    /// reach the serial line through it, so a stub that attaches once the
    /// sink has taken the log over from init holds the process that would
    /// carry its marker, and the marker is lost.
    Launched,
}

/// The start of svcmgr's line as it launches a service. Kept in sync with
/// `services/svcmgr/src/definitions/reconcile.rs`.
const LAUNCHING_MARKER: &str = "[svcmgr] launching ";

/// Budget for the stub's answer to the host's first request: the stub
/// answers once its look for the target at its start has ended, which takes
/// up to 60 s with no such process yet (`services/gdbstub/src/main.rs`).
const FIRST_ANSWER_TIMEOUT: Duration = Duration::from_mins(2);

/// The start of svcmgr's line once it has restarted a service. Kept in sync
/// with `services/svcmgr/src/restart.rs`.
const RESTARTED_MARKER: &str = "service restarted: ";

/// The end of svcmgr's line when a service it launched from its recipe dies
/// before its bootstrap request, after `[svcmgr] <name>`. Kept in sync with
/// `services/svcmgr/src/definitions/reconcile.rs`.
const BOOT_DEATH_MARKER: &str = " died in bootstrap";

/// The pause after a kill before the stub is asked to attach again, so its
/// walk does not find the dying instance.
const REAP_PAUSE: Duration = Duration::from_secs(2);

/// pwrmgr's line once its power-off on a core death is armed: it observes the
/// core-death queue, holds the architecture's immediate power-off, and is
/// pinned, so the power-off after the kill runs with its allocation guard
/// armed and takes no page fault on memmgr. Kept in sync with
/// `services/pwrmgr/src/main.rs`.
const ARMED_MARKER: &str = "pwrmgr] core-death power-off armed";

/// svcmgr's line once its reconciliation has recorded every service. Kept in
/// sync with `services/svcmgr/src/main.rs`.
const RECONCILED_MARKER: &str = "service(s) after reconciliation";

/// A core or critical service the case kills: the `shutdown` causes that are
/// a death (`crate::cli::ShutdownCause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target
{
    Memmgr,
    MemmgrLoop,
    MemmgrDeadlock,
    Procmgr,
    ProcmgrReaper,
    Svcmgr,
    Devmgr,
    Vfsd,
    Logd,
}

/// A function of an init-created service, by which a hardware breakpoint
/// stops one of its threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Breakpoint
{
    /// The binary, relative to the sysroot.
    binary: &'static str,
    /// The start of init's line naming the binary's image bias. Kept in sync
    /// with `services/init/src/bootstrap.rs`.
    bias_line: &'static str,
    /// The function's demangled path, without its hash.
    function: &'static str,
    /// The stops in the function that are the kill's.
    take: breakpoint_kill::Take,
    /// What is done to the thread stopped.
    deed: Deed,
}

/// What a hardware route does to the thread it stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deed
{
    /// Kill it ([`breakpoint_kill::Act::Kill`]).
    Kill,
    /// Wedge it in a loop with no exit ([`breakpoint_kill::Act::Spin`]).
    Spin,
    /// Draw a ticket no taker holds from the ticket lock at the start of the
    /// static of this demangled path in the binary
    /// ([`breakpoint_kill::Act::DrawTicket`]).
    DrawTicket(&'static str),
}

impl Deed
{
    /// The action on the stopped CPU; `lock` is the run-time address of a
    /// `DrawTicket`'s lock.
    fn act(self, lock: Option<u64>) -> Result<breakpoint_kill::Act>
    {
        Ok(match (self, lock)
        {
            (Self::Kill, _) => breakpoint_kill::Act::Kill,
            (Self::Spin, _) => breakpoint_kill::Act::Spin,
            (Self::DrawTicket(_), Some(at)) => breakpoint_kill::Act::DrawTicket { at },
            (Self::DrawTicket(path), None) => bail!("{path} was not resolved"),
        })
    }

    /// The progress line once it is done to CPU `cpu` stopped at `pc`.
    fn done(self, cpu: u64, pc: u64) -> String
    {
        match self
        {
            Self::Kill => format!("core-death test: moved CPU {cpu} at {pc:#x} to 0"),
            Self::Spin => format!("core-death test: wedged CPU {cpu} in a loop at {pc:#x}"),
            Self::DrawTicket(path) => format!(
                "core-death test: drew a ticket of {path} that no thread holds, CPU {cpu} at {pc:#x}"
            ),
        }
    }
}

impl Route
{
    /// The least time from the kill or the wedge to the power-off that
    /// passes: [`WEDGE_FLOOR`] for a wedge, none for a kill.
    fn floor(self) -> Duration
    {
        match self
        {
            Route::Hardware(Breakpoint {
                deed: Deed::Spin | Deed::DrawTicket(_),
                ..
            }) => WEDGE_FLOOR,
            Route::Hardware(_) | Route::Stub(..) => Duration::ZERO,
        }
    }
}

/// The link address of the lock a `DrawTicket` route draws a ticket of, read
/// from its binary's symbols; `None` for any other route.
fn ticket_lock(ctx: &Context, route: Route) -> Result<Option<u64>>
{
    match route
    {
        Route::Hardware(Breakpoint {
            binary,
            deed: Deed::DrawTicket(path),
            ..
        }) => breakpoint_kill::resolve_installed_static(ctx, binary, path).map(Some),
        Route::Hardware(_) | Route::Stub(..) => Ok(None),
    }
}

/// memmgr's ledger lock, whose exclusive side's ticket dispenser lies at its
/// address (`services/memmgr/free-pool/src/lock.rs`, `TicketLock`). Kept in
/// sync with `services/memmgr/src/main.rs`.
const MEMMGR_LEDGER_LOCK: &str = "memmgr::LEDGER";

/// memmgr's run limit, `RUN_LIMIT_TICKS` timer ticks of 1 ms. Kept in sync
/// with `services/memmgr/src/main.rs`.
const MEMMGR_RUN_LIMIT: Duration = Duration::from_secs(5);

/// The least time from a wedge of memmgr to the power-off that shows the run
/// limit ended it: the limit, less a second for what the wedged thread had
/// already counted since its last blocking syscall and for the guest's clock
/// running apart from the host's.
const WEDGE_FLOOR: Duration = MEMMGR_RUN_LIMIT.saturating_sub(Duration::from_secs(1));

/// memmgr's receive-thread zone, `[THREAD_ZONE_VA, THREAD_ZONE_END)` in
/// memmgr's address space, which holds the stacks of its receive threads
/// but the main one's. Kept in sync with `services/memmgr/src/main.rs`.
const MEMMGR_RECEIVE_STACKS: breakpoint_kill::Take = breakpoint_kill::Take::StackIn {
    start: 0x0000_0001_4000_0000,
    end: 0x0000_0001_8000_0000,
};

/// Times the shell is asked to run the program when the kill passes over
/// some stops ([`breakpoint_kill::Take::StackIn`]), each spawn's requests
/// reaching any of memmgr's receive threads.
const RETYPES: u32 = 8;

/// The pause between two of those.
const RETYPE_PAUSE: Duration = Duration::from_secs(2);

/// The route to `target`'s thread.
fn route(target: Target) -> Route
{
    const MEMMGR_BIAS: &str = "[init] memmgr image bias=";
    const PROCMGR_BIAS: &str = "[init] procmgr image bias=";
    match target
    {
        // A receive thread other than the main one, in the admission of an
        // allocation the spawn charges, which only receive threads run. A
        // function the release build keeps out of line, as it does not
        // `memmgr::select`.
        Target::Memmgr => Route::Hardware(Breakpoint {
            binary: "system/services/memmgr",
            bias_line: MEMMGR_BIAS,
            function: "memmgr::admit",
            take: MEMMGR_RECEIVE_STACKS,
            deed: Deed::Kill,
        }),
        // Any memmgr thread in the admission, with the ledger lock held: the
        // wedge needs no particular thread, and a boot of 1 CPU has the main
        // one alone.
        Target::MemmgrLoop => Route::Hardware(Breakpoint {
            binary: "system/services/memmgr",
            bias_line: MEMMGR_BIAS,
            function: "memmgr::admit",
            take: breakpoint_kill::Take::Any,
            deed: Deed::Spin,
        }),
        Target::MemmgrDeadlock => Route::Hardware(Breakpoint {
            binary: "system/services/memmgr",
            bias_line: MEMMGR_BIAS,
            function: "memmgr::admit",
            take: breakpoint_kill::Take::Any,
            deed: Deed::DrawTicket(MEMMGR_LEDGER_LOCK),
        }),
        // A request worker (the main thread is one), in the launch's create
        // from the command's app.
        Target::Procmgr => Route::Hardware(Breakpoint {
            binary: "system/services/procmgr",
            bias_line: PROCMGR_BIAS,
            function: "procmgr::app_create::handle_create_from_app",
            take: breakpoint_kill::Take::Any,
            deed: Deed::Kill,
        }),
        // The reaper thread, never the main thread, in the program's reap.
        Target::ProcmgrReaper => Route::Hardware(Breakpoint {
            binary: "system/services/procmgr",
            bias_line: PROCMGR_BIAS,
            function: "procmgr::endings::reap_dead",
            take: breakpoint_kill::Take::Any,
            deed: Deed::Kill,
        }),
        Target::Svcmgr => Route::Stub("svcmgr", KillPoint::Attach, Contact::Attached),
        Target::Devmgr => Route::Stub("devmgr", KillPoint::SystemUp, Contact::Attached),
        Target::Vfsd => Route::Stub("vfsd", KillPoint::SystemUp, Contact::Attached),
        Target::Logd => Route::Stub("logd", KillPoint::RestartsSpent, Contact::Launched),
    }
}

/// One boot: kill `target` and judge the power-off. The caller has checked the
/// sysroot and admitted the boot.
pub(super) fn run(ctx: &Context, args: &CaseArgs, target: Target) -> Result<()>
{
    if let Route::Hardware(bp) = route(target)
        && bp.take != breakpoint_kill::Take::Any
        && args.cpus < 2
    {
        bail!(
            "the {target:?} kill takes a receive thread other than the main one: boot at least 2 CPUs (--cpus)"
        );
    }
    match route(target)
    {
        route @ Route::Stub(name, ..) =>
        {
            let layout = debug_stub::stage(ctx, args.arch, name)?;
            let result = boot(ctx, args, layout, route);
            let unstaged = debug_stub::unstage(ctx, args.arch, layout)
                .context("restoring the disk images without the stub");
            result.and(unstaged)
        }
        route @ Route::Hardware(_) => boot(ctx, args, crate::disk::current_layout(ctx)?, route),
    }
}

fn boot(ctx: &Context, args: &CaseArgs, layout: DiskLayout, route: Route) -> Result<()>
{
    let function = match route
    {
        Route::Hardware(bp) => Some(breakpoint_kill::resolve_installed(
            ctx,
            bp.binary,
            bp.function,
        )?),
        Route::Stub(..) => None,
    };
    let lock = ticket_lock(ctx, route)?;
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let qmp_sock = sockets.socket("core-death.qmp")?;
    let gdb_sock = sockets.socket("core-death.gdb")?;
    let debug_port = match route
    {
        Route::Stub(..) => Some(crate::util::debug_port_or_free(None)?),
        Route::Hardware(_) => None,
    };
    let (mut guest, stdin) = launch(
        ctx,
        args,
        layout,
        &qmp_sock,
        match route
        {
            Route::Hardware(_) => GdbMode::Unix(&gdb_sock),
            Route::Stub(..) => GdbMode::Off,
        },
        debug_port,
    )?;

    // Connected before the guest can shut down: an event QEMU emits with no
    // client connected is lost.
    let (tx, rx) = mpsc::channel();
    let qmp_thread = {
        let sock = qmp_sock.clone();
        thread::spawn(move || {
            let reason = qmp::wait_shutdown(&sock, BOOT_TIMEOUT.saturating_add(POWER_OFF_TIMEOUT));
            let _ = tx.send((reason, Instant::now()));
        })
    };

    let killed = match (route, function, debug_port, stdin)
    {
        (Route::Stub(name, point, contact), _, Some(port), stdin) =>
        {
            let _stdin = stdin;
            kill_through_stub(&mut guest, args.arch, port, name, point, contact)
        }
        (Route::Hardware(bp), Some(function), _, Some(stdin)) => guest
            .collect_until(READY_MARKER, BOOT_TIMEOUT)
            .context("the boot")
            .and_then(|lines| {
                // memmgr and procmgr are core members: their death is
                // pwrmgr's alone, and the kill waits until pwrmgr has armed
                // the power-off that needs neither.
                if !lines.iter().any(|l| l.contains(ARMED_MARKER))
                {
                    guest
                        .collect_until(ARMED_MARKER, BOOT_TIMEOUT)
                        .context("pwrmgr's core-death power-off armed")?;
                }
                let bias = lines
                    .iter()
                    .find_map(|l| field_hex(l, bp.bias_line))
                    .with_context(|| {
                        format!("no `{}` line before the READY marker", bp.bias_line)
                    })?;
                let times = match bp.take
                {
                    breakpoint_kill::Take::Any => 1,
                    breakpoint_kill::Take::StackIn { .. } => RETYPES,
                };
                let killed = breakpoint_kill::act_at_breakpoint(
                    args.arch,
                    &gdb_sock,
                    bias,
                    &function,
                    bp.take,
                    bp.deed.act(lock.map(|at| bias.wrapping_add(at)))?,
                    move || type_input(stdin, times),
                )?;
                step(&bp.deed.done(killed.cpu, killed.pc));
                // QEMU's stdin closes here, ending the serial line's input:
                // the typed bytes are already in the pipe, and nothing is
                // typed after the kill.
                drop(killed.triggered);
                Ok(killed.resumed)
            }),
        _ => Err(crate::error::err!("the route's launch is incomplete")),
    };
    let killed = killed.map_err(|e| with_qemu_outcome(e, &mut guest, &rx));
    let verdict = killed.and_then(|killed_at| {
        let ended_at = guest.wait_until_end(POWER_OFF_TIMEOUT).then(Instant::now);
        let (reason, shutdown_at) = rx
            .recv_timeout(EXIT_TIMEOUT)
            .context("QMP gave no SHUTDOWN event")?;
        judge(&reason?, shutdown_at, killed_at, route.floor(), ended_at)
    });
    let exited = verdict.and_then(|()| guest.wait_exit(EXIT_TIMEOUT));
    let _ = qmp_thread.join();
    exited
}

/// Launch QEMU on the images of `layout`, with its QMP socket at `qmp_sock`,
/// its gdbstub as `gdb` says, and the debug port on `debug_port` when one is
/// given. Returns the guest and QEMU's stdin, the guest's serial receive line
/// (`-serial stdio`).
fn launch(
    ctx: &Context,
    args: &CaseArgs,
    layout: DiskLayout,
    qmp_sock: &Path,
    gdb: GdbMode<'_>,
    debug_port: Option<u16>,
) -> Result<(Guest, Option<ChildStdin>)>
{
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;
    let disk_path = ctx.disk_image();
    let data_image = layout.second_image(ctx);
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
        gdb,
        qmp_socket: Some(qmp_sock),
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
        debug_port,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    let mut child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let stdin = child.stdin.take();
    Ok((Guest::from_child(child)?.holding(vars), stdin))
}

/// The verdict on a boot whose `SHUTDOWN` event gave `reason` at
/// `shutdown_at`, whose kill or wedge resumed the target at `killed_at`, and
/// whose serial stream ended at `ended_at` (`None`: not within the power-off
/// budget): a power-off at least `floor` after the kill passes.
pub(super) fn judge(
    reason: &str,
    shutdown_at: Instant,
    killed_at: Instant,
    floor: Duration,
    ended_at: Option<Instant>,
) -> Result<()>
{
    if shutdown_at < killed_at
    {
        bail!("QEMU shut down before the kill");
    }
    let after = shutdown_at.saturating_duration_since(killed_at);
    if after < floor
    {
        bail!(
            "QEMU shut down {}ms after the wedge, before memmgr's run limit could end it ({}ms at the least)",
            after.as_millis(),
            floor.as_millis()
        );
    }
    if reason != POWER_OFF_REASON
    {
        bail!("QEMU's SHUTDOWN event gave reason {reason:?}, not {POWER_OFF_REASON:?}");
    }
    if ended_at.is_none()
    {
        bail!(
            "QEMU did not exit within {}s of the kill",
            POWER_OFF_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

/// `err`, the failure of a boot's kill, with what QEMU did added
/// ([`qemu_outcome`]); `shutdown` receives the QMP watch's result.
fn with_qemu_outcome(
    err: crate::error::Error,
    guest: &mut Guest,
    shutdown: &mpsc::Receiver<(Result<String>, Instant)>,
) -> crate::error::Error
{
    // Give the stub's lines on a refusal time to reach the terminal before
    // QEMU is killed; they reach the serial line when its log sink is not the
    // target it holds. With logd held its lines are dropped, and the answer's
    // `E` number carries the cause. A QEMU that ended under the kill has
    // ended its serial stream: what it did is given.
    let ended = guest.wait_until_end(FAILURE_ECHO);
    let grace = if ended { EXIT_TIMEOUT } else { Duration::ZERO };
    let status = match guest.exit_within(grace)
    {
        Ok(status) => status,
        Err(wait) => return err.context(format!("{wait:#}")),
    };
    let reason = shutdown
        .recv_timeout(grace)
        .ok()
        .map(|(reason, _)| reason.map_err(|q| format!("{q:#}")));
    err.context(qemu_outcome(status, reason))
}

/// What QEMU had done when its boot failed before the kill, [`FAILURE_ECHO`]
/// later: `status`, its exit status when it had exited; `shutdown`, the
/// `SHUTDOWN` event's reason, or why QMP gave none (`Err`), `None` when
/// QMP's watch had not returned.
fn qemu_outcome(status: Option<ExitStatus>, shutdown: Option<Result<String, String>>) -> String
{
    let qemu = match status
    {
        Some(status) => format!("QEMU exited ({status})"),
        None => format!(
            "QEMU still ran {}s after the failure",
            FAILURE_ECHO.as_secs()
        ),
    };
    let event = match shutdown
    {
        Some(Ok(reason)) => format!("QMP's SHUTDOWN event gave reason {reason:?}"),
        Some(Err(why)) => format!("QMP gave no SHUTDOWN event ({why})"),
        None => "QMP had given no SHUTDOWN event".to_owned(),
    };
    format!("{qemu}; {event}")
}

/// Once the GDB stub service has attached to `name`, connect to it over the
/// debug port on `port`, move the target's main thread to program counter 0
/// at `point`, and detach. Returns the moment before the last detach, which
/// resumes the thread: the power-off its death causes can come before the
/// detach returns.
fn kill_through_stub(
    guest: &mut Guest,
    arch: Arch,
    port: u16,
    name: &str,
    point: KillPoint,
    contact: Contact,
) -> Result<Instant>
{
    let seen = match contact
    {
        Contact::Attached => guest
            .collect_until(
                &format!("{}{name}", debug_stub::ATTACHED_MARKER),
                BOOT_TIMEOUT,
            )
            .context("the stub's attach")?,
        Contact::Launched => guest
            .collect_until(&format!("{LAUNCHING_MARKER}{name}"), BOOT_TIMEOUT)
            .with_context(|| format!("{name}'s launch"))?,
    };
    let mut stub = Stub::connect_tcp(&format!("127.0.0.1:{port}"), FIRST_ANSWER_TIMEOUT)?;
    // The bytes wait in the port until the stub reads them, after its look
    // for the target at its start; a stub that found none looks again here.
    stub.request(b"qSupported")?;
    stub.set_answer_timeout(ANSWER_TIMEOUT)?;
    if point == KillPoint::SystemUp
    {
        // The attach holds every thread of the target, and the boot waits on
        // devmgr and vfsd: released until the system is up, the target is
        // held again by the next `qSupported`, which finds the stub detached.
        stub.detach()?;
        let awaited: Vec<&str> = [READY_MARKER, RECONCILED_MARKER]
            .into_iter()
            .filter(|m| !seen.iter().any(|l| l.contains(m)))
            .collect();
        guest
            .wait_for_markers(&awaited, BOOT_TIMEOUT)
            .context("the boot")?;
        stub.request(b"qSupported")?;
    }
    let kills = match point
    {
        KillPoint::RestartsSpent => restart_budget::RESTART_BURST.saturating_add(1),
        KillPoint::Attach | KillPoint::SystemUp => 1,
    };
    let mut resumed = None;
    for kill in 1..=kills
    {
        if kill > 1
        {
            // The restart's line is written by the new logd once it runs.
            let lines = guest
                .collect_until(&format!("{RESTARTED_MARKER}{name}"), BOOT_TIMEOUT)
                .with_context(|| {
                    format!("{name}'s restart after kill {}", kill.saturating_sub(1))
                })?;
            // logd, the only target killed more than once, is the log sink:
            // until an instance's release reaches init-logd, init-logd serves
            // the log endpoint and writes the UART directly, whether the first
            // kill fell before that instance's bootstrap request or after it.
            // The restarted instance must take the handover from it, as the
            // first launch would have, or both write the UART and their lines
            // interleave byte by byte.
            let died_early = format!("[svcmgr] {name}{BOOT_DEATH_MARKER}");
            if kill == 2
                && !seen
                    .iter()
                    .chain(&lines)
                    .any(|l| l.contains(HANDOVER_MARKER))
            {
                guest
                    .collect_until(HANDOVER_MARKER, BOOT_TIMEOUT)
                    .with_context(|| {
                        format!("the handover to {name}'s restart after its first instance died")
                    })?;
                let when = if lines.iter().any(|l| l.contains(&died_early))
                {
                    "before"
                }
                else
                {
                    "after"
                };
                step(&format!(
                    "core-death test: {name}'s first instance died {when} its bootstrap request, \
                     before its release; its restart took the handover"
                ));
            }
            stub.request(b"qSupported")?;
        }
        let (pc, at) = debug_stub::kill_held(&mut stub, arch, name)
            .with_context(|| format!("kill {kill} of {kills}"))?;
        resumed = Some(at);
        step(&format!(
            "core-death test: kill {kill} of {kills}: moved {name}'s main thread from {pc:#x} to 0"
        ));
        if kill < kills
        {
            thread::sleep(REAP_PAUSE);
        }
    }
    resumed.context("no kill was made")
}

/// Type [`SERIAL_INPUT`] `times` times, the first once the VM has had time
/// to resume and each next [`RETYPE_PAUSE`] later; returns the handle, kept
/// open. Another request can reach the function first, and the kill's
/// power-off can end QEMU before the input is typed, closing its stdin: the
/// input is then not needed, and the failure is only noted.
fn type_input(mut stdin: ChildStdin, times: u32) -> Option<ChildStdin>
{
    thread::sleep(Duration::from_secs(1));
    for typed in 0..times
    {
        if typed > 0
        {
            thread::sleep(RETYPE_PAUSE);
        }
        if let Err(e) = stdin.write_all(SERIAL_INPUT).and_then(|()| stdin.flush())
        {
            step(&format!("core-death test: the input was not typed ({e})"));
            return None;
        }
    }
    Some(stdin)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a reset, a power-off before the kill, or a guest that
    // never stopped, judged a pass.
    #[test]
    fn only_a_power_off_after_the_kill_passes()
    {
        let killed = Instant::now();
        let later = killed.checked_add(Duration::from_secs(1)).unwrap();
        let zero = Duration::ZERO;
        judge(POWER_OFF_REASON, later, killed, zero, Some(later)).unwrap();
        judge("guest-reset", later, killed, zero, Some(later)).unwrap_err();
        judge(POWER_OFF_REASON, killed, later, zero, Some(later)).unwrap_err();
        judge(POWER_OFF_REASON, later, killed, zero, None).unwrap_err();
    }

    // Defect caught: a boot that failed before its kill reported without
    // what QEMU did: its exit status, or that it still ran, and the
    // SHUTDOWN event's reason, or QMP's word that it gave none.
    #[test]
    fn a_failure_before_the_kill_says_what_qemu_did()
    {
        use std::os::unix::process::ExitStatusExt as _;
        let exited = qemu_outcome(
            Some(ExitStatus::from_raw(0)),
            Some(Ok("guest-reset".to_owned())),
        );
        assert_eq!(
            exited,
            "QEMU exited (exit status: 0); QMP's SHUTDOWN event gave reason \"guest-reset\""
        );
        let killed = qemu_outcome(
            Some(ExitStatus::from_raw(9)),
            Some(Err("the connection closed".to_owned())),
        );
        assert!(killed.contains("signal: 9"), "{killed}");
        assert!(
            killed.ends_with("QMP gave no SHUTDOWN event (the connection closed)"),
            "{killed}"
        );
        let running = qemu_outcome(None, None);
        assert!(running.starts_with("QEMU still ran"), "{running}");
        assert!(
            running.ends_with("QMP had given no SHUTDOWN event"),
            "{running}"
        );
    }

    // Defect caught: a wedge whose power-off came at once, from a fault the
    // wedge itself made rather than from memmgr's run limit, judged a pass.
    #[test]
    fn a_wedge_passes_only_once_the_run_limit_could_end_it()
    {
        let wedged = Instant::now();
        let soon = wedged.checked_add(Duration::from_secs(1)).unwrap();
        let ended = wedged.checked_add(MEMMGR_RUN_LIMIT).unwrap();
        judge(POWER_OFF_REASON, soon, wedged, WEDGE_FLOOR, Some(soon)).unwrap_err();
        judge(POWER_OFF_REASON, ended, wedged, WEDGE_FLOOR, Some(ended)).unwrap();
        assert!(WEDGE_FLOOR > Duration::ZERO && WEDGE_FLOOR < MEMMGR_RUN_LIMIT);
    }

    // Defect caught: a target reached by a route that cannot attach to it
    // (init creates memmgr and procmgr with raw syscalls, so no process list
    // names them), or the reaper's kill landing on the main thread.
    #[test]
    fn init_created_services_are_reached_through_qemu()
    {
        for target in [
            Target::Memmgr,
            Target::MemmgrLoop,
            Target::MemmgrDeadlock,
            Target::Procmgr,
            Target::ProcmgrReaper,
        ]
        {
            assert!(matches!(route(target), Route::Hardware(_)), "{target:?}");
        }
        // svcmgr is killed held, since the boot waits on it; devmgr and vfsd
        // once the system is up, and logd once it has taken its bootstrap
        // round. Defect caught too: the stub's attach to logd, the log sink,
        // awaited by its marker, which logd itself carries, so a stub holding
        // logd never shows it.
        for (target, name, point, contact) in [
            (
                Target::Svcmgr,
                "svcmgr",
                KillPoint::Attach,
                Contact::Attached,
            ),
            (
                Target::Devmgr,
                "devmgr",
                KillPoint::SystemUp,
                Contact::Attached,
            ),
            (Target::Vfsd, "vfsd", KillPoint::SystemUp, Contact::Attached),
            (
                Target::Logd,
                "logd",
                KillPoint::RestartsSpent,
                Contact::Launched,
            ),
        ]
        {
            assert_eq!(route(target), Route::Stub(name, point, contact));
        }
        let Route::Hardware(reaper) = route(Target::ProcmgrReaper)
        else
        {
            unreachable!()
        };
        assert_eq!(reaper.function, "procmgr::endings::reap_dead");
        // Defect caught: memmgr's kill landing on its main thread, which
        // the death of any receive thread must not need.
        let Route::Hardware(memmgr) = route(Target::Memmgr)
        else
        {
            unreachable!()
        };
        assert_eq!(memmgr.take, MEMMGR_RECEIVE_STACKS);
        assert_eq!(memmgr.deed, Deed::Kill);
        // Defect caught: a wedge that kills instead, a deadlock that draws a
        // ticket of another static than the ledger lock, or a wedge that
        // takes only receive threads, which a boot of 1 CPU does not have.
        for (target, deed) in [
            (Target::MemmgrLoop, Deed::Spin),
            (Target::MemmgrDeadlock, Deed::DrawTicket(MEMMGR_LEDGER_LOCK)),
        ]
        {
            let Route::Hardware(bp) = route(target)
            else
            {
                unreachable!()
            };
            assert_eq!(
                (bp.function, bp.take, bp.deed),
                ("memmgr::admit", breakpoint_kill::Take::Any, deed)
            );
        }
    }
}
