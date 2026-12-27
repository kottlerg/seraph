// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/core-file/src/layout.rs

//! The core file's layout: the ELF header, one `PT_NOTE`, one `PT_LOAD` per
//! page run, and which runs' bytes the per-core byte budget holds.
//!
//! The file is the header, the program headers and the notes, padded to a
//! page, then the bytes of each kept run in program-header order. A run left
//! out, by the budget or because the kernel refuses to copy its pages
//! (`PAGE_RUN_NO_COPY`), keeps its `PT_LOAD` with no file bytes, so the core
//! still shows the mapping. Of a process with more runs than the budget has
//! room for program headers, the core records only some ([`plan`]).

use alloc::vec::Vec;

use syscall_abi::{PAGE_RUN_EXECUTE, PAGE_RUN_NO_COPY, PAGE_RUN_READ, PAGE_RUN_WRITE, PAGE_SIZE};

use crate::{Machine, pad_to, put_u16, put_u32, put_u64};

/// Bytes of the ELF header.
const EHDR_BYTES: u64 = 64;
/// Bytes of one program header.
const PHDR_BYTES: u64 = 56;
/// `ET_CORE`.
const ET_CORE: u16 = 4;
/// `EM_X86_64`, `EM_RISCV`.
const EM_X86_64: u16 = 62;
const EM_RISCV: u16 = 243;
/// `PT_LOAD`, `PT_NOTE`.
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
/// `PF_X`, `PF_W`, `PF_R`.
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// Most `PT_LOAD` headers a core carries: `e_phnum` is 16 bits, and the
/// `PN_XNUM` extension is not written, so with the `PT_NOTE` they number at
/// most `0xfffe`, one below `PN_XNUM`. Runs past it are not recorded.
pub const MAX_LOADS: usize = 0xfffd;

/// One run of mapped pages with one protection, as `SYS_THREAD_LIST_PAGES`
/// reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run
{
    /// The first page's address.
    pub va: u64,
    /// Pages in the run.
    pub pages: u64,
    /// `PAGE_RUN_*` bits.
    pub prot: u64,
}

impl Run
{
    /// The run's bytes; saturating, as no run reaches 2^64 bytes.
    fn bytes(&self) -> u64
    {
        self.pages.saturating_mul(PAGE_SIZE)
    }

    /// Whether the run's bytes can be copied and `left` holds them.
    fn fits(&self, left: u64) -> bool
    {
        self.prot & PAGE_RUN_NO_COPY == 0 && self.bytes() <= left
    }

    /// Whether `addr` lies in the run.
    fn holds(&self, addr: u64) -> bool
    {
        addr.checked_sub(self.va)
            .is_some_and(|into| into < self.bytes())
    }
}

/// One `PT_LOAD` the file carries, and where its bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load
{
    /// The run.
    pub run: Run,
    /// Which of the runs the core was laid out from it is.
    pub index: usize,
    /// Where its bytes start in the file.
    pub offset: u64,
    /// Bytes of it the file holds: the run's, or 0 when it is left out.
    pub file_bytes: u64,
}

/// A core's layout.
#[derive(Debug, PartialEq, Eq)]
pub struct Core
{
    /// The file's first bytes: the ELF header, the program headers, the
    /// notes, padded to a page.
    pub head: Vec<u8>,
    /// The `PT_LOAD`s, in the runs' order: one for each run, or for each the
    /// budget holds a header of ([`plan`]).
    pub loads: Vec<Load>,
    /// The file's size.
    pub size: u64,
}

/// Why a core cannot be laid out within the budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError
{
    /// The header and the notes, with their program header, alone exceed the
    /// budget.
    HeadOverBudget,
    /// The heap refused the layout's memory.
    Memory,
}

/// Most `PT_LOAD` headers a core of `budget` bytes can hold beside its ELF
/// header and its `PT_NOTE`'s, with no notes: [`plan`] records no more runs
/// than this, and fewer by what its notes take.
#[must_use]
pub fn loads_within(budget: u64) -> usize
{
    loads_beside(budget, 0).unwrap_or(0)
}

/// Most `PT_LOAD` headers a head within `budget` bytes holds beside `notes`
/// bytes of notes ([`head_size`]), up to [`MAX_LOADS`]; `None` when the head
/// exceeds the budget with none.
fn loads_beside(budget: u64, notes: usize) -> Option<usize>
{
    let whole = budget.checked_div(PAGE_SIZE)?.saturating_mul(PAGE_SIZE);
    let fixed = EHDR_BYTES
        .saturating_add(PHDR_BYTES)
        .saturating_add(u64::try_from(notes).unwrap_or(u64::MAX));
    let headers = whole.checked_sub(fixed)? / PHDR_BYTES;
    Some(usize::try_from(headers).map_or(MAX_LOADS, |n| n.min(MAX_LOADS)))
}

/// The runs of a process's mapped pages, in address order: each, up to about
/// [`MAX_LOADS`] of them, from the lowest address up, and past those only the
/// ones that hold an address of `first`, each from the page of that address
/// up, so a core of a process with more runs still holds what [`plan`] keeps
/// first. `call(start, most, out)` lists from the page `start`: it appends at
/// most `most` runs to `out` and returns where the listing goes on, as
/// `SYS_THREAD_LIST_PAGES` does. The runs two calls split are joined.
///
/// # Errors
///
/// What `call` returns, from the calls that list from the lowest address up.
/// One refused for an address of `first` past them (one outside the user
/// range, say) leaves that address's run out.
pub fn list<E>(
    first: &[u64],
    mut call: impl FnMut(u64, usize, &mut Vec<Run>) -> Result<u64, E>,
) -> Result<Vec<Run>, E>
{
    let mut runs: Vec<Run> = Vec::new();
    let mut listed = Vec::new();
    let mut start = 0;
    while runs.len() < MAX_LOADS
    {
        listed.clear();
        let resume = call(start, usize::MAX, &mut listed)?;
        if listed.is_empty() && resume == start
        {
            return Ok(runs);
        }
        for run in &listed
        {
            match runs.last_mut()
            {
                Some(last)
                    if last.prot == run.prot && last.va.saturating_add(last.bytes()) == run.va =>
                {
                    last.pages = last.pages.saturating_add(run.pages);
                }
                _ => runs.push(*run),
            }
        }
        start = resume;
    }
    let mut pages: Vec<u64> = first
        .iter()
        .map(|addr| addr & !(PAGE_SIZE - 1))
        .filter(|&page| page >= start)
        .collect();
    pages.sort_unstable();
    for page in pages
    {
        if runs.last().is_some_and(|run| run.holds(page))
        {
            continue;
        }
        listed.clear();
        if call(page, 1, &mut listed).is_ok()
            && let Some(run) = listed.first().filter(|run| run.holds(page))
        {
            runs.push(*run);
        }
    }
    Ok(runs)
}

/// Lay out the core of `runs` (in address order) with `notes` on `machine`,
/// within `budget` bytes. The runs holding an address of `first` (the fault's
/// instruction pointer, each thread's stack pointer) are kept first, in that
/// order, then the others in address order; each run is kept whole when it
/// fits what the budget leaves, and left out otherwise, its header recorded all
/// the same. Of more runs than the budget holds headers of beside the notes,
/// or than [`MAX_LOADS`], only some are recorded ([`recorded`]).
///
/// # Errors
///
/// [`LayoutError::HeadOverBudget`] when the notes alone exceed `budget` with
/// the headers no core goes without; [`LayoutError::Memory`] when the heap
/// refuses the layout's own memory, which is asked for once the notes are
/// known to fit.
pub fn plan(
    machine: Machine,
    notes: &[u8],
    runs: &[Run],
    first: &[u64],
    budget: u64,
) -> Result<Core, LayoutError>
{
    let most = loads_beside(budget, notes.len()).ok_or(LayoutError::HeadOverBudget)?;
    let mut anchors = Vec::new();
    anchors
        .try_reserve_exact(first.len())
        .map_err(|_| LayoutError::Memory)?;
    for &addr in first
    {
        if let Some(index) = runs.iter().position(|run| run.holds(addr))
            && !anchors.contains(&index)
        {
            anchors.push(index);
        }
    }
    let marks = recorded(notes, runs, &anchors, budget, most)?;
    let count = marks.iter().filter(|m| **m != Mark::Unrecorded).count();
    let head_bytes = head_size(notes, count);
    let marks = keep(marks, runs, &anchors, budget.saturating_sub(head_bytes));

    let mut loads = Vec::new();
    loads
        .try_reserve_exact(count)
        .map_err(|_| LayoutError::Memory)?;
    let mut offset = head_bytes;
    let marked = runs.iter().zip(marks).enumerate();
    for (index, (run, mark)) in marked.filter(|(_, (_, m))| *m != Mark::Unrecorded)
    {
        let file_bytes = if mark == Mark::Kept { run.bytes() } else { 0 };
        loads.push(Load {
            run: *run,
            index,
            offset,
            file_bytes,
        });
        offset = offset.saturating_add(file_bytes);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(usize::try_from(head_bytes).map_err(|_| LayoutError::Memory)?)
        .map_err(|_| LayoutError::Memory)?;
    head(machine, notes, &loads, &mut out);
    Ok(Core {
        head: out,
        loads,
        size: offset,
    })
}

/// What a core holds of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark
{
    /// Nothing: the budget has no room for its header.
    Unrecorded,
    /// Its header alone.
    Header,
    /// Its header and its bytes.
    Kept,
}

/// Which of `runs` a core within `budget` bytes records, each marked
/// [`Mark::Header`]: every one when they number at most `most`, the headers
/// the budget holds beside `notes`. Of more, the headers would take the whole
/// budget and leave no byte of any page, so the core records the `anchors`
/// (indices into `runs`, each once), sets aside the bytes of each of them
/// that fits, in their order, and records the others in address order as far
/// as the rest of the budget holds their headers.
///
/// # Errors
/// [`LayoutError::Memory`] when the heap refuses the marks.
fn recorded(
    notes: &[u8],
    runs: &[Run],
    anchors: &[usize],
    budget: u64,
    most: usize,
) -> Result<Vec<Mark>, LayoutError>
{
    let all = runs.len() <= most;
    let mut marks = Vec::new();
    marks
        .try_reserve_exact(runs.len())
        .map_err(|_| LayoutError::Memory)?;
    marks.resize(
        runs.len(),
        if all { Mark::Header } else { Mark::Unrecorded },
    );
    if all
    {
        return Ok(marks);
    }
    let anchors = anchors.get(..most).unwrap_or(anchors);
    let mut left = budget.saturating_sub(head_size(notes, anchors.len()));
    let mut aside = 0u64;
    for &index in anchors
    {
        if let (Some(run), Some(mark)) = (runs.get(index), marks.get_mut(index))
        {
            *mark = Mark::Header;
            if run.fits(left)
            {
                left = left.saturating_sub(run.bytes());
                aside = aside.saturating_add(run.bytes());
            }
        }
    }
    let count = loads_beside(budget.saturating_sub(aside), notes.len()).unwrap_or(0);
    for mark in marks
        .iter_mut()
        .filter(|m| **m == Mark::Unrecorded)
        .take(count.saturating_sub(anchors.len()))
    {
        *mark = Mark::Header;
    }
    Ok(marks)
}

/// `marks` with each recorded run whose bytes `left` holds kept, the
/// `anchors` first, in their order, then the others in address order.
fn keep(mut marks: Vec<Mark>, runs: &[Run], anchors: &[usize], mut left: u64) -> Vec<Mark>
{
    for index in anchors.iter().copied().chain(0..runs.len())
    {
        if let (Some(run), Some(mark @ Mark::Header)) = (runs.get(index), marks.get_mut(index))
            && run.fits(left)
        {
            *mark = Mark::Kept;
            left = left.saturating_sub(run.bytes());
        }
    }
    marks
}

/// Bytes of the head for `runs` loads and `notes`: the headers and the notes,
/// rounded up to a page.
fn head_size(notes: &[u8], runs: usize) -> u64
{
    let phdrs = u64::try_from(runs).unwrap_or(u64::MAX).saturating_add(1);
    let raw = EHDR_BYTES
        .saturating_add(phdrs.saturating_mul(PHDR_BYTES))
        .saturating_add(u64::try_from(notes.len()).unwrap_or(u64::MAX));
    raw.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE)
}

/// Write the head's bytes to `out`, empty and with room for
/// [`head_size`]: the ELF header, the `PT_NOTE` header, a `PT_LOAD` header
/// per load, the notes, and zeros to the page.
fn head(machine: Machine, notes: &[u8], loads: &[Load], out: &mut Vec<u8>)
{
    let phnum = u16::try_from(loads.len().saturating_add(1)).unwrap_or(u16::MAX);
    out.extend_from_slice(b"\x7fELF");
    // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE, then padding.
    out.extend_from_slice(&[2, 1, 1, 0]);
    out.resize(16, 0);
    put_u16(out, ET_CORE);
    put_u16(
        out,
        match machine
        {
            Machine::X86_64 => EM_X86_64,
            Machine::Riscv64 => EM_RISCV,
        },
    );
    put_u32(out, 1);
    // e_entry, e_phoff, e_shoff.
    put_u64(out, 0);
    put_u64(out, EHDR_BYTES);
    put_u64(out, 0);
    // e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx.
    put_u32(out, 0);
    put_u16(out, 64);
    put_u16(out, 56);
    put_u16(out, phnum);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u16(out, 0);

    let notes_offset = EHDR_BYTES.saturating_add(u64::from(phnum).saturating_mul(PHDR_BYTES));
    let notes_bytes = u64::try_from(notes.len()).unwrap_or(u64::MAX);
    phdr(
        out,
        PT_NOTE,
        0,
        notes_offset,
        0,
        notes_bytes,
        notes_bytes,
        4,
    );
    for load in loads
    {
        phdr(
            out,
            PT_LOAD,
            flags(load.run.prot),
            load.offset,
            load.run.va,
            load.file_bytes,
            load.run.bytes(),
            PAGE_SIZE,
        );
    }
    out.extend_from_slice(notes);
    pad_to(out, usize::try_from(PAGE_SIZE).unwrap_or(1));
}

/// Append one program header.
#[expect(
    clippy::too_many_arguments,
    reason = "the eight fields of Elf64_Phdr, written in order"
)]
fn phdr(
    out: &mut Vec<u8>,
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    file_bytes: u64,
    mem_bytes: u64,
    align: u64,
)
{
    put_u32(out, kind);
    put_u32(out, flags);
    put_u64(out, offset);
    put_u64(out, vaddr);
    put_u64(out, 0);
    put_u64(out, file_bytes);
    put_u64(out, mem_bytes);
    put_u64(out, align);
}

/// `p_flags` from a run's `PAGE_RUN_*` bits.
fn flags(prot: u64) -> u32
{
    let mut out = 0;
    if prot & PAGE_RUN_READ != 0
    {
        out |= PF_R;
    }
    if prot & PAGE_RUN_WRITE != 0
    {
        out |= PF_W;
    }
    if prot & PAGE_RUN_EXECUTE != 0
    {
        out |= PF_X;
    }
    out
}

#[cfg(test)]
mod tests
{
    use super::*;

    const PAGE: u64 = PAGE_SIZE;
    const RW: u64 = PAGE_RUN_READ | PAGE_RUN_WRITE;
    const RX: u64 = PAGE_RUN_READ | PAGE_RUN_EXECUTE;

    fn run(va: u64, pages: u64, prot: u64) -> Run
    {
        Run { va, pages, prot }
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16
    {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32
    {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64
    {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn the_head_describes_the_notes_and_each_run_with_its_protection()
    {
        let notes = [0x5au8; 20];
        let runs = [
            run(0x1000, 2, RX),
            run(0x8000, 1, RW),
            run(0xf000, 1, RW | PAGE_RUN_NO_COPY),
        ];
        let core = plan(Machine::Riscv64, &notes, &runs, &[], u64::MAX).unwrap();
        let head = &core.head;
        assert_eq!(head.len() as u64, PAGE);
        assert_eq!(&head[..4], b"\x7fELF");
        assert_eq!((u16_at(head, 16), u16_at(head, 18)), (ET_CORE, EM_RISCV));
        assert_eq!(u16_at(head, 56), 4, "a PT_NOTE and three PT_LOADs");
        // PT_NOTE, then the notes right after the program headers.
        let note_at = 64 + 4 * 56;
        assert_eq!(u32_at(head, 64), PT_NOTE);
        assert_eq!((u64_at(head, 72), u64_at(head, 96)), (note_at as u64, 20));
        assert_eq!(head[note_at..note_at + 20], notes);
        // Each PT_LOAD: flags, offset, vaddr, filesz, memsz.
        let load = |i: usize| {
            let at = 64 + 56 * (i + 1);
            (
                u32_at(head, at + 4),
                u64_at(head, at + 8),
                u64_at(head, at + 16),
                u64_at(head, at + 32),
                u64_at(head, at + 40),
            )
        };
        assert_eq!(load(0), (PF_R | PF_X, PAGE, 0x1000, 2 * PAGE, 2 * PAGE));
        assert_eq!(load(1), (PF_R | PF_W, 3 * PAGE, 0x8000, PAGE, PAGE));
        // A run the kernel will not copy is recorded with no bytes.
        assert_eq!(load(2), (PF_R | PF_W, 4 * PAGE, 0xf000, 0, PAGE));
        assert_eq!(core.size, 4 * PAGE);
    }

    #[test]
    fn the_budget_keeps_the_runs_at_the_given_addresses_first_then_what_fits()
    {
        let runs = [
            run(0x1000, 4, RW),
            run(0x10000, 1, RX),
            run(0x20000, 2, RW),
            run(0x30000, 1, RW),
        ];
        // Head (one page) plus four pages: the stack run at 0x20000 is kept
        // first, the 4-page run no longer fits, the two 1-page runs do.
        let core = plan(Machine::X86_64, &[], &runs, &[0x20ff8], 5 * PAGE).unwrap();
        let kept: Vec<u64> = core.loads.iter().map(|l| l.file_bytes / PAGE).collect();
        assert_eq!(kept, [0, 1, 2, 1]);
        assert!(core.size <= 5 * PAGE);
        // The file bytes follow the head in program-header order.
        let offsets: Vec<u64> = core.loads.iter().map(|l| l.offset / PAGE).collect();
        assert_eq!(offsets, [1, 1, 2, 4]);
    }

    #[test]
    fn a_head_over_the_budget_is_refused()
    {
        let runs = [run(0x1000, 1, RW)];
        assert_eq!(
            plan(Machine::X86_64, &[0; 64], &runs, &[], PAGE - 1),
            Err(LayoutError::HeadOverBudget)
        );
        // The notes leave no room for the ELF header and their own.
        let runs = [run(0x1000, 1, RW); 3];
        assert_eq!(
            plan(Machine::X86_64, &[0; 4096 - 119], &runs, &[], PAGE),
            Err(LayoutError::HeadOverBudget)
        );
        // Exactly the head: every run recorded, none with bytes.
        let core = plan(Machine::X86_64, &[0; 64], &runs, &[], PAGE).unwrap();
        assert_eq!(core.loads[0].file_bytes, 0);
    }

    #[test]
    fn runs_past_the_program_header_limit_are_not_recorded()
    {
        let runs: Vec<Run> = (0..MAX_LOADS as u64 + 3)
            .map(|i| run(i * 2 * PAGE, 1, RW | PAGE_RUN_NO_COPY))
            .collect();
        let core = plan(Machine::X86_64, &[], &runs, &[], u64::MAX).unwrap();
        assert_eq!(core.loads.len(), MAX_LOADS);
        assert_eq!(u16_at(&core.head, 56), 0xfffe);
        // The run of the fault takes a place whatever its address.
        let last = runs.len() - 1;
        let core = plan(Machine::X86_64, &[], &runs, &[runs[last].va], u64::MAX).unwrap();
        assert_eq!(core.loads.len(), MAX_LOADS);
        assert_eq!(core.loads.last().unwrap().index, last);
    }

    #[test]
    fn no_more_loads_than_the_budgets_headers_hold_are_laid_out()
    {
        let budget = 2 * PAGE;
        let most = loads_within(budget);
        let runs: Vec<Run> = (0..=most as u64)
            .map(|i| run(i * 2 * PAGE, 1, RW))
            .collect();
        let core = plan(Machine::X86_64, &[], &runs[..most], &[], budget).unwrap();
        assert_eq!(core.loads.len(), most);
        let core = plan(Machine::X86_64, &[], &runs, &[], budget).unwrap();
        assert_eq!(core.loads.len(), most);
        assert_eq!(core.size, budget);
        // The notes take the room of headers, and no run is refused for it.
        let core = plan(Machine::X86_64, &[0; 57], &runs, &[], budget).unwrap();
        assert_eq!(core.loads.len(), most - 1);
        assert_eq!(loads_within(0), 0);
        assert_eq!(loads_within(PAGE - 1), 0);
        assert_eq!(loads_within(u64::MAX), MAX_LOADS);
    }

    // Defect caught: the listing stopped at `MAX_LOADS` runs from the lowest
    // address up, so the core of a process with more lacked the fault's stack
    // and instruction, which lie above them.
    #[test]
    fn a_listing_past_the_most_runs_goes_on_to_the_faults_runs()
    {
        const TOP: u64 = 1 << 38;
        let space: Vec<Run> = (0..MAX_LOADS as u64 + 5000)
            .map(|i| run(i * 8 * PAGE, if i % 2 == 0 { 1 } else { 3 }, RW))
            .collect();
        // As the kernel lists: at most `most` runs and 100 a call, a run the
        // start lies in cut there, and every 100th run split between calls.
        let call = |start: u64, most: usize, out: &mut Vec<Run>| -> Result<u64, ()> {
            if start > TOP
            {
                return Err(());
            }
            let from = space.partition_point(|r| r.va + r.pages * PAGE <= start);
            let most = most.min(100);
            for r in space.iter().skip(from).take(most)
            {
                let va = r.va.max(start);
                out.push(run(va, r.pages - (va - r.va) / PAGE, RW));
            }
            let Some(last) = out.last_mut().filter(|_| from + most < space.len())
            else
            {
                return Ok(TOP);
            };
            if most > 1 && last.pages > 1
            {
                last.pages -= 1;
            }
            Ok(last.va + last.pages * PAGE)
        };
        let stack = space[MAX_LOADS + 4000];
        let text = space[MAX_LOADS + 2000];
        let first = [
            text.va + 16,
            stack.va + PAGE + 8,
            stack.va + 2 * PAGE,
            space[7].va,
            // Mapped nowhere, and outside the user range.
            text.va + 5 * PAGE,
            u64::MAX,
        ];
        let runs = list(&first, call).unwrap();
        assert!(runs.len() >= MAX_LOADS + 2 && runs.len() <= MAX_LOADS + 102);
        assert_eq!(runs[..1000], space[..1000], "the runs two calls split join");
        assert!(runs.is_sorted_by_key(|r| r.va));
        assert_eq!(runs[runs.len() - 2], text);
        assert_eq!(runs[runs.len() - 1], run(stack.va + PAGE, 2, RW));
        let core = plan(Machine::X86_64, &[0; 64], &runs, &first, 512 * PAGE).unwrap();
        let kept = |addr: u64| {
            core.loads
                .iter()
                .any(|l| l.run.holds(addr) && l.file_bytes > 0)
        };
        assert!(first[..4].iter().all(|&addr| kept(addr)));
        // A space with fewer is listed whole, to its end.
        let few = &space[..300];
        let mut calls = 0;
        let whole = list(&[u64::MAX], |start, _, out| {
            calls += 1;
            out.extend(few.iter().filter(|r| r.va >= start));
            Ok::<u64, ()>(TOP)
        });
        assert_eq!((whole.unwrap().as_slice(), calls), (few, 2));
        assert_eq!(list(&[], |_, _, _| Err::<u64, u8>(3)), Err(3));
    }

    // Defect caught: a process with more runs than the budget holds headers of
    // got no core, its refusal naming the notes; or one whose every page byte
    // the headers took, the fault's own stack among them.
    #[test]
    fn more_runs_than_the_budget_holds_headers_of_keep_the_faults_runs()
    {
        let budget = 4 * PAGE;
        let runs: Vec<Run> = (0..1000)
            .map(|i| run(i * 4 * PAGE, if i == 700 { 3 } else { 1 }, RW))
            .collect();
        // The stack, a run too large beside it, the instruction pointer, and
        // the stack again.
        let first = [runs[999].va + 8, runs[700].va, runs[500].va, runs[999].va];
        let core = plan(Machine::X86_64, &[0; 64], &runs, &first, budget).unwrap();
        assert!(core.size <= budget, "{}", core.size);
        let kept: Vec<usize> = core
            .loads
            .iter()
            .filter(|l| l.file_bytes > 0)
            .map(|l| l.index)
            .collect();
        assert_eq!(kept, [500, 999]);
        // Two pages of bytes, so two of headers: 143 beside the notes.
        assert_eq!(core.loads.len(), (2 * 4096 - 64 - 56 - 64) / 56);
        assert!(core.loads.iter().any(|l| l.index == 700));
        assert!(core.loads.iter().all(|l| l.run == runs[l.index]));
        assert!(core.loads.is_sorted_by_key(|l| l.run.va));
        assert_eq!(core.loads[139].index, 139, "the others in address order");
        assert_eq!(core.loads[140].index, 500);
        // The bytes follow the head in program-header order.
        assert_eq!(core.head.len() as u64, 2 * PAGE);
        let at: Vec<u64> = core
            .loads
            .iter()
            .filter(|l| l.file_bytes > 0)
            .map(|l| l.offset / PAGE)
            .collect();
        assert_eq!(at, [2, 3]);
    }
}
