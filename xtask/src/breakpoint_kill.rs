// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/breakpoint_kill.rs

//! The kill or the wedge of a guest process from outside the guest at a
//! hardware breakpoint, through QEMU's gdbstub: the CPU that runs a function
//! of the process's binary is stopped there and acted on ([`Act`]). A kill
//! moves it to program counter 0, an address no process maps, so the process
//! takes a fault no handler resolves: the `shutdown` case's death boots kill
//! memmgr and procmgr so, and the `debug-port` case's boots the debug port's
//! driver, which declares itself undebuggable and so is out of every in-guest
//! debugger's reach. A wedge leaves the process alive and serving nothing: the
//! `shutdown` case's `memmgr-loop` and `memmgr-deadlock` causes wedge memmgr
//! so, and its `wake-devmgr` cause devmgr. The same stop also times what the
//! host does to the machine rather than to the process ([`run_at_breakpoint`]):
//! the `power-button` cause presses the button while devmgr takes the last step
//! before a sleep.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use object::{Object as _, ObjectSection as _, ObjectSymbol as _, SymbolKind};

use crate::arch::Arch;
use crate::context::Context;
use crate::debug_stub;
use crate::error::{Context as _, Result, bail};
use crate::qemu_gdb::{Stub, field_hex, function_path, le_hex, spin_instruction, stop_thread};
use crate::symbolize::store::Store;

/// Budget for one reply of QEMU's gdbstub, and for the breakpoint's hit.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
const HIT_TIMEOUT: Duration = Duration::from_mins(1);

/// Stops at the breakpoint's address whose code is not the target's (another
/// process running at the same address) before the kill gives up.
const FOREIGN_HITS_MAX: u32 = 8;

/// Stops in the target's code by a thread the kill does not take ([`Take`])
/// before the kill gives up.
const PASSED_HITS_MAX: u32 = 256;

/// The gdbstub thread of the CPU of index 0: QEMU numbers its threads by CPU
/// index from 1.
const FIRST_CPU_THREAD: u64 = 1;

/// The stops in the target's code that are the kill's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take
{
    /// Every stop.
    Any,
    /// A stop whose stack pointer lies in `[start, end)`: one of the threads
    /// whose stacks the target keeps there (memmgr's receive threads but its
    /// main one). Any other stop is passed over, the breakpoint kept for the
    /// next.
    StackIn
    {
        start: u64, end: u64
    },
}

impl Take
{
    /// Whether a stop with stack pointer `sp` is the kill's.
    #[must_use]
    pub fn take(self, sp: u64) -> bool
    {
        match self
        {
            Self::Any => true,
            Self::StackIn { start, end } => (start..end).contains(&sp),
        }
    }
}

/// What the host does to the CPU it stops in the target's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act
{
    /// Move its program counter to 0: a kill.
    Kill,
    /// Write a jump to itself at its program counter ([`spin_instruction`]),
    /// so the thread runs in place without end, holding what it holds: a
    /// loop with no exit.
    Spin,
    /// Add one to the 32-bit word at the guest address `at` of the stopped
    /// CPU's address space, a ticket lock's dispenser: the lock then serves a
    /// ticket no taker holds once its holder releases it, so every later
    /// taker spins without end, as when a holder never releases.
    DrawTicket
    {
        at: u64
    },
}

/// The register number of the stack pointer in `arch`'s register block.
fn sp_regnum(arch: Arch) -> Result<usize>
{
    let name = match arch
    {
        Arch::X86_64 => "rsp",
        Arch::Riscv64 => "sp",
    };
    debug_stub::rsp_arch(arch)
        .registers()
        .iter()
        .position(|r| r.name == name)
        .with_context(|| format!("no {name} register in the {arch:?} register block"))
}

/// Bytes of code compared at the stop.
pub const CODE_CHECK_BYTES: usize = 16;

/// The start of procmgr's line naming a process's image bias, which ends
/// with the process's name in parentheses. Kept in sync with
/// `services/procmgr/src/main.rs`.
const SPAWN_BIAS: &str = "spawn image bias=";

/// A breakpoint's function, resolved in its binary.
#[derive(Debug)]
pub struct Function
{
    /// The function's link address.
    pub address: u64,
    /// Its first [`CODE_CHECK_BYTES`] bytes.
    pub code: Vec<u8>,
}

/// What [`act_at_breakpoint`] did: the program counter of the stop it acted
/// on, the CPU whose it was (QEMU's index, from 0), the moment before the
/// detach that resumed the VM, and the trigger's result.
pub struct Killed<T>
{
    pub pc: u64,
    pub cpu: u64,
    pub resumed: Instant,
    pub triggered: T,
}

/// The function whose demangled path is `path` in the binary installed at
/// `installed` under the sysroot. The installed image is stripped: its
/// symbols, and its code, are read from the symbols store's file of its build
/// id.
pub fn resolve_installed(ctx: &Context, installed: &str, path: &str) -> Result<Function>
{
    let file = Store::at(ctx.symbols_dir()).symbols_path(&ctx.sysroot.join(installed))?;
    let data = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
    resolve(&data, path).with_context(|| format!("finding {path} in {}", file.display()))
}

/// The image bias of the process named `name` from procmgr's
/// `spawn image bias=0x… (<name>)` lines among `lines`, the first such line.
pub fn spawn_bias<S: AsRef<str>>(lines: &[S], name: &str) -> Option<u64>
{
    let suffix = format!(" ({name})");
    lines
        .iter()
        .map(AsRef::as_ref)
        .filter(|l| l.trim_end().ends_with(&suffix))
        .find_map(|l| field_hex(l, SPAWN_BIAS))
}

/// Over QEMU's gdbstub at `sock`, break on `function` at `bias`, run
/// `trigger` on a thread of its own once the VM runs again, and move the
/// CPU stopped in the function's code, by a stop `take` takes, to program
/// counter 0 ([`act_at_breakpoint`] with [`Act::Kill`]).
pub fn kill_at_breakpoint<T: Send + 'static>(
    arch: Arch,
    sock: &Path,
    bias: u64,
    function: &Function,
    take: Take,
    trigger: impl FnOnce() -> T + Send + 'static,
) -> Result<Killed<T>>
{
    act_at_breakpoint(arch, sock, bias, function, take, Act::Kill, trigger)
}

/// Over QEMU's gdbstub at `sock`, break on `function` at `bias`, run
/// `trigger` on a thread of its own once the VM runs again, and do `act` to
/// the CPU stopped in the function's code, by a stop `take` takes.
/// The trigger is joined after the detach that resumes the VM; a function the
/// target runs unasked needs none.
pub fn act_at_breakpoint<T: Send + 'static>(
    arch: Arch,
    sock: &Path,
    bias: u64,
    function: &Function,
    take: Take,
    act: Act,
    trigger: impl FnOnce() -> T + Send + 'static,
) -> Result<Killed<T>>
{
    let pc_reg = debug_stub::rsp_arch(arch).pc_regnum();
    at_breakpoint(arch, sock, bias, function, take, trigger, |stub, pc| {
        act_on(stub, arch, act, pc, pc_reg).with_context(|| format!("acting ({act:?})"))
    })
}

/// Over QEMU's gdbstub at `sock`, break on `function` at `bias`, run `during`
/// while the CPU that reached it, and the whole VM with it, is stopped there,
/// and let the VM go on as it was.
pub fn run_at_breakpoint(
    arch: Arch,
    sock: &Path,
    bias: u64,
    function: &Function,
    during: impl FnOnce() -> Result<()>,
) -> Result<()>
{
    at_breakpoint(
        arch,
        sock,
        bias,
        function,
        Take::Any,
        || (),
        |_, _| during(),
    )
    .map(|_| ())
}

/// The breakpoint both functions above share: `act` is given the stopped CPU,
/// selected, and its program counter.
fn at_breakpoint<T: Send + 'static>(
    arch: Arch,
    sock: &Path,
    bias: u64,
    function: &Function,
    take: Take,
    trigger: impl FnOnce() -> T + Send + 'static,
    act: impl FnOnce(&mut Stub, u64) -> Result<()>,
) -> Result<Killed<T>>
{
    let pc_reg = debug_stub::rsp_arch(arch).pc_regnum();
    let sp_reg = sp_regnum(arch)?;
    let at = bias.wrapping_add(function.address);
    let kind = breakpoint_kind(arch);
    // Connecting stops the VM.
    let mut stub = Stub::connect(sock, ANSWER_TIMEOUT)?;
    stub.request(b"?")
        .context("asking the stopped VM's state")?;
    stub.expect_ok(format!("Z1,{at:x},{kind:x}").as_bytes())
        .with_context(|| format!("setting the breakpoint at {at:#x}"))?;
    // Run once the VM runs again, while the continue below waits.
    let trigger = thread::spawn(trigger);
    let mut foreign: u32 = 0;
    let mut passed: u32 = 0;
    let (moved, cpu) = loop
    {
        let stop = foreign.saturating_add(passed).saturating_add(1);
        stub.set_answer_timeout(HIT_TIMEOUT)?;
        let reply = stub
            .request(b"c")
            .with_context(|| format!("continuing the VM to stop {stop} at {at:#x}"))?;
        stub.set_answer_timeout(ANSWER_TIMEOUT)?;
        let thread = stop_thread(&reply).with_context(|| {
            format!(
                "continuing the VM to stop {stop} at {at:#x}: a reply naming no stopped CPU: {}",
                String::from_utf8_lossy(&reply)
            )
        })?;
        let (pc, code) = read_stop(&mut stub, thread, pc_reg)
            .with_context(|| format!("reading stop {stop}'s CPU, thread {thread}"))?;
        if pc == at && code == function.code
        {
            if take.take(
                stub.read_register(sp_reg)
                    .with_context(|| format!("reading stop {stop}'s stack pointer"))?,
            )
            {
                act(&mut stub, pc).with_context(|| format!("at stop {stop}, {pc:#x}"))?;
                break (pc, thread.saturating_sub(FIRST_CPU_THREAD));
            }
            passed = passed.saturating_add(1);
            if passed >= PASSED_HITS_MAX
            {
                bail!(
                    "{PASSED_HITS_MAX} stops in the target's code were by threads the kill passes over"
                );
            }
        }
        else
        {
            foreign = foreign.saturating_add(1);
            if foreign >= FOREIGN_HITS_MAX
            {
                bail!("{FOREIGN_HITS_MAX} stops at {at:#x} ran other code than the target's");
            }
        }
        step_over(&mut stub, thread, at, kind)
            .with_context(|| format!("stepping stop {stop}'s CPU past the breakpoint"))?;
    };
    stub.expect_ok(format!("z1,{at:x},{kind:x}").as_bytes())
        .context("removing the breakpoint")?;
    // The detach is complete once its `OK` arrives, whether or not QEMU,
    // the VM resumed, has exited before the acknowledgement is written: the
    // death the act causes can power the guest off at once. For the same
    // reason the moment of the resume is taken before the detach is sent,
    // which no power-off can precede.
    let resumed = Instant::now();
    stub.detach().context("detaching, which resumes the VM")?;
    let triggered = trigger
        .join()
        .map_err(|_| crate::error::Error::msg("the trigger's thread panicked"))?;
    Ok(Killed {
        pc: moved,
        cpu,
        resumed,
        triggered,
    })
}

/// Select gdbstub thread `thread`, a stopped CPU, and read its program
/// counter, register `pc_reg`, and the [`CODE_CHECK_BYTES`] bytes of code
/// there.
fn read_stop(stub: &mut Stub, thread: u64, pc_reg: usize) -> Result<(u64, Vec<u8>)>
{
    stub.expect_ok(format!("Hg{thread:x}").as_bytes())?;
    // Reading the whole register block has QEMU fetch the CPU's state
    // from the accelerator and write it back on resume (the `wedge` case).
    stub.request(b"g")?;
    let pc = stub.read_register(pc_reg)?;
    let code = stub.read_memory(pc, CODE_CHECK_BYTES)?;
    Ok((pc, code))
}

/// Do `act` to the selected CPU, stopped at `pc`; `pc_reg` is the program
/// counter's register number.
fn act_on(stub: &mut Stub, arch: Arch, act: Act, pc: u64, pc_reg: usize) -> Result<()>
{
    match act
    {
        Act::Kill => stub.expect_ok(format!("P{pc_reg:x}={}", le_hex(0)).as_bytes()),
        Act::Spin => stub.write_memory(pc, spin_instruction(arch)),
        Act::DrawTicket { at } =>
        {
            let word: [u8; 4] = stub
                .read_memory(at, 4)?
                .try_into()
                .map_err(|_| crate::error::err!("a short read at {at:#x}"))?;
            let drawn = u32::from_le_bytes(word).wrapping_add(1);
            stub.write_memory(at, &drawn.to_le_bytes())
        }
    }
}

/// Resume the CPU of gdbstub thread `thread`, stopped at the breakpoint at
/// `at`, past it: remove the breakpoint, step that CPU one instruction, and
/// set the breakpoint again, so the next continue does not stop at once on
/// the same instruction.
fn step_over(stub: &mut Stub, thread: u64, at: u64, kind: u32) -> Result<()>
{
    stub.expect_ok(format!("z1,{at:x},{kind:x}").as_bytes())?;
    stub.expect_ok(format!("Hc{thread:x}").as_bytes())?;
    let reply = stub.request(b"s")?;
    if stop_thread(&reply).is_none()
    {
        bail!(
            "a step answered with no stop: {}",
            String::from_utf8_lossy(&reply)
        );
    }
    stub.expect_ok(format!("Z1,{at:x},{kind:x}").as_bytes())
}

/// The `kind` of a hardware breakpoint: the instruction's length, which
/// QEMU does not need for a hardware breakpoint but GDB sends.
fn breakpoint_kind(arch: Arch) -> u32
{
    match arch
    {
        Arch::X86_64 => 1,
        Arch::Riscv64 => 4,
    }
}

/// The link address of the static whose demangled path is `path` in the
/// binary installed at `installed` under the sysroot, read from the symbols
/// store's file of its build id as [`resolve_installed`] reads a function.
pub fn resolve_installed_static(ctx: &Context, installed: &str, path: &str) -> Result<u64>
{
    let file = Store::at(ctx.symbols_dir()).symbols_path(&ctx.sysroot.join(installed))?;
    let data = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
    let elf = object::File::parse(&*data).context("parsing the ELF")?;
    symbol_address(&elf, path, SymbolKind::Data)
        .with_context(|| format!("finding {path} in {}", file.display()))
}

/// Find the function whose demangled path is `path` in the ELF `data`: its
/// link address and its first code bytes.
pub fn resolve(data: &[u8], path: &str) -> Result<Function>
{
    let file = object::File::parse(data).context("parsing the ELF")?;
    let address = symbol_address(&file, path, SymbolKind::Text)?;
    let code = file
        .sections()
        .find_map(|s| {
            s.data_range(address, CODE_CHECK_BYTES as u64)
                .ok()
                .flatten()
        })
        .with_context(|| format!("no section holds {path}'s code"))?
        .to_vec();
    Ok(Function { address, code })
}

/// The link address of the defined symbol of kind `kind` whose demangled path
/// is `path` in `file`.
fn symbol_address(file: &object::File<'_>, path: &str, kind: SymbolKind) -> Result<u64>
{
    let mut found = None;
    for sym in file.symbols()
    {
        if sym.kind() != kind || !sym.is_definition() || sym.size() == 0
        {
            continue;
        }
        let Ok(raw) = sym.name()
        else
        {
            continue;
        };
        if function_path(&crate::symbolize::demangle(raw)) != path
        {
            continue;
        }
        if found
            .replace(sym.address())
            .is_some_and(|a| a != sym.address())
        {
            bail!("two symbols named {path}");
        }
    }
    found.with_context(|| format!("no symbol {path} (is it inlined?)"))
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A gdbstub on `listener` that answers the state query and the
    /// breakpoint and then, to the continue, replies `W00` and closes its
    /// socket: a QEMU that ends while the kill waits for its stop.
    fn ending_stub(listener: std::os::unix::net::UnixListener) -> thread::JoinHandle<()>
    {
        use std::io::{Read as _, Write as _};
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut reader = gdb_rsp::frame::PacketReader::<{ gdb_rsp::PACKET_SIZE }>::new();
            let mut byte = [0u8; 1];
            while s.read(&mut byte).unwrap() == 1
            {
                let Some(gdb_rsp::frame::Event::Packet(body)) = reader.push(byte[0])
                else
                {
                    continue;
                };
                let reply: &[u8] = match body.first()
                {
                    Some(b'?') => b"S05",
                    Some(b'Z') => b"OK",
                    _ => b"W00",
                };
                s.write_all(b"+").unwrap();
                s.write_all(&crate::qemu_gdb::frame(reply).unwrap())
                    .unwrap();
                if reply == b"W00"
                {
                    return;
                }
            }
        })
    }

    // Defect caught: a VM that ends while the kill waits for the
    // breakpoint's stop reported with no word of the step: the error names
    // the continue and the gdbstub's last reply, whether the socket closed
    // before the reply's acknowledgement or after it.
    #[test]
    fn a_vm_that_ends_before_the_stop_is_reported_at_the_continue()
    {
        let dir = crate::socket_dir::SocketDir::create().unwrap();
        let sock = dir.socket("ending.gdb").unwrap();
        let stub = ending_stub(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        let function = Function {
            address: 0x1000,
            code: vec![0; CODE_CHECK_BYTES],
        };
        let Err(err) = act_at_breakpoint(
            Arch::X86_64,
            &sock,
            0,
            &function,
            Take::Any,
            Act::Kill,
            || (),
        )
        else
        {
            panic!("the kill passed on a VM that ended");
        };
        let report = format!("{err:#}");
        assert!(
            report.starts_with("continuing the VM to stop 1 at 0x1000"),
            "{report}"
        );
        assert!(report.contains("W00"), "{report}");
        stub.join().unwrap();
    }

    /// A gdbstub on `listener` whose CPU 0 stops at 0x1000, on code of
    /// zeros, and that, on the detach, sends the instant it read it on
    /// `detached`, shuts its reading down, so the detach's acknowledgement
    /// meets a closed socket, replies `OK` and closes: a QEMU that the
    /// target's death powers off and ends as soon as the VM resumes.
    fn ending_on_detach(
        listener: std::os::unix::net::UnixListener,
        detached: std::sync::mpsc::Sender<Instant>,
    ) -> thread::JoinHandle<()>
    {
        use std::io::{Read as _, Write as _};
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut reader = gdb_rsp::frame::PacketReader::<{ gdb_rsp::PACKET_SIZE }>::new();
            let mut byte = [0u8; 1];
            while s.read(&mut byte).unwrap() == 1
            {
                let Some(gdb_rsp::frame::Event::Packet(body)) = reader.push(byte[0])
                else
                {
                    continue;
                };
                let reply = match body.first()
                {
                    Some(b'?') => "S05".to_owned(),
                    Some(b'c') => "T05thread:01;".to_owned(),
                    Some(b'g') => "00".to_owned(),
                    Some(b'p') => le_hex(0x1000),
                    Some(b'm') => "00".repeat(CODE_CHECK_BYTES),
                    Some(b'D') =>
                    {
                        detached.send(Instant::now()).unwrap();
                        s.shutdown(std::net::Shutdown::Read).unwrap();
                        "OK".to_owned()
                    }
                    _ => "OK".to_owned(),
                };
                s.write_all(b"+").unwrap();
                s.write_all(&crate::qemu_gdb::frame(reply.as_bytes()).unwrap())
                    .unwrap();
                if body.first() == Some(&b'D')
                {
                    return;
                }
            }
        })
    }

    // Defect caught: a kill whose detach was answered `OK` failed because
    // QEMU, ended by the death the resume caused, had closed its socket
    // before the reply's acknowledgement (the `shutdown` case's
    // `procmgr-reaper` cause); and the moment of the resume taken after the
    // detach returned, later than a power-off the death caused, which the
    // case judges a shutdown before the kill.
    #[test]
    fn a_kill_whose_vm_ends_at_the_detach_resumed_before_it()
    {
        let dir = crate::socket_dir::SocketDir::create().unwrap();
        let sock = dir.socket("ending.gdb").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let stub = ending_on_detach(std::os::unix::net::UnixListener::bind(&sock).unwrap(), tx);
        let function = Function {
            address: 0x1000,
            code: vec![0; CODE_CHECK_BYTES],
        };
        let killed = act_at_breakpoint(
            Arch::X86_64,
            &sock,
            0,
            &function,
            Take::Any,
            Act::Kill,
            || (),
        )
        .unwrap();
        assert_eq!((killed.pc, killed.cpu), (0x1000, 0));
        let detached = rx.recv().unwrap();
        assert!(killed.resumed <= detached);
        stub.join().unwrap();
    }

    // Defect caught: a kill that must miss memmgr's main thread taking a
    // stop whose stack lies outside the receive threads' zone, or missing
    // one inside it.
    #[test]
    fn only_a_stop_on_a_stack_in_the_range_is_taken_when_it_must_be()
    {
        let take = Take::StackIn {
            start: 0x1000,
            end: 0x2000,
        };
        assert!(Take::Any.take(0));
        assert!(!take.take(0xfff));
        assert!(take.take(0x1000));
        assert!(take.take(0x1fff));
        assert!(!take.take(0x2000));
    }

    // Defect caught: the stack pointer read from another register than
    // `rsp` or `sp`, so the kill judges a stop by an unrelated value.
    #[test]
    fn the_stack_pointer_is_found_in_each_register_block()
    {
        assert_eq!(sp_regnum(Arch::X86_64).unwrap(), 7);
        assert_eq!(sp_regnum(Arch::Riscv64).unwrap(), 2);
    }

    /// A static the test below finds in the test binary.
    #[used]
    static PROBE: [u8; 8] = [0x5A; 8];

    // Defect caught: the deadlock cause's lock address read from a function's
    // symbol, or a static named by another path; a function named as a static.
    #[test]
    fn a_static_is_resolved_by_its_path_and_kind()
    {
        let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let file = object::File::parse(&*exe).unwrap();
        let at = symbol_address(
            &file,
            "xtask::breakpoint_kill::tests::PROBE",
            SymbolKind::Data,
        )
        .unwrap();
        let bytes = file
            .sections()
            .find_map(|s| s.data_range(at, 8).ok().flatten())
            .unwrap();
        assert_eq!(bytes, PROBE);
        symbol_address(&file, "xtask::breakpoint_kill::resolve", SymbolKind::Data).unwrap_err();
        symbol_address(
            &file,
            "xtask::breakpoint_kill::tests::PROBE",
            SymbolKind::Text,
        )
        .unwrap_err();
    }

    // Defect caught: a breakpoint set on another function than the one
    // named, or on a symbol the host's own binary resolves.
    #[test]
    fn a_function_is_resolved_by_its_path_with_its_code()
    {
        let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let f = resolve(&exe, "xtask::breakpoint_kill::resolve").unwrap();
        assert_eq!(f.code.len(), CODE_CHECK_BYTES);
        resolve(&exe, "xtask::breakpoint_kill::no_such_function").unwrap_err();
    }

    // Defect caught: another process's bias taken for the named one's, or
    // a name that only starts the process's name matched.
    #[test]
    fn a_spawn_bias_is_read_from_the_line_naming_its_process()
    {
        let lines = [
            "[1.0] [procmgr] spawn image bias=0x1000 (/system/services/drivers/virtio-input)",
            "[1.1] [procmgr] spawn image bias=0x2000 (/system/services/drivers/virtio-console)",
            "[1.2] [procmgr] spawn image bias=0x3000 (/system/services/drivers/virtio-console)",
        ];
        assert_eq!(
            spawn_bias(&lines, "/system/services/drivers/virtio-console"),
            Some(0x2000)
        );
        assert_eq!(spawn_bias(&lines, "virtio-console"), None);
        assert_eq!(
            spawn_bias(&lines, "/system/services/drivers/virtio-rng"),
            None
        );
    }
}
