// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/shadow_stack_check.rs

//! The riscv64 kernel's shadow-stack check: every function of the linked
//! image returns through a return address the shadow stack has verified, or
//! through one that never left its register
//! (core/kernel/docs/return-address-integrity.md).
//!
//! The check reads the machine code, so it trusts nothing of how the compiler
//! was told to emit the instructions. It decodes each function and follows
//! every path through it with the state of `ra` and of what the function
//! has pushed. A path that leaves the function by a return or a tail call
//! must have the caller's return address in `ra`, never overwritten since
//! the entry or checked by `sspopchk` since, and nothing of its own left on
//! the shadow stack. A function whose paths all end in a trap return or in a
//! call that never returns has no such path and is not judged.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use crate::error::{Context as _, Result, bail};
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, SectionFlags, SymbolKind};

/// The register number of `ra`.
const RA: u32 = 1;

/// The most entries one function keeps on the shadow stack. More means a
/// path that pushes in a loop.
const MAX_PUSHED: usize = 4;

/// What an instruction does to the control flow, to `ra` and to the shadow
/// stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op
{
    /// Continues with the next instruction and writes no integer register.
    Plain,
    /// Writes the register; a write to `x0` changes nothing.
    Write(u32),
    /// Writes a sum of two registers to the register.
    Sum(u32),
    /// `auipc rd, imm`: `rd` holds the address.
    Auipc
    {
        rd: u32, value: u64
    },
    /// Goes to the address or continues.
    Branch(u64),
    /// Goes to the address.
    Jump(u64),
    /// Goes to the address and leaves the next instruction's in `ra`.
    Call(u64),
    /// `jalr rd, offset(rs1)`.
    JumpRegister
    {
        rd: u32, rs1: u32, offset: i64
    },
    /// `sspush` of the register.
    Push(u32),
    /// `sspopchk` of the register.
    PopCheck(u32),
    /// Ends the path: a trap return, or an instruction that always traps.
    Stop,
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Insn
{
    address: u64,
    len: u64,
    op: Op,
}

/// `count` bits of `word` from bit `low`.
const fn bits(word: u32, low: u32, count: u32) -> u32
{
    (word >> low) & !(u32::MAX << count)
}

/// The signed offset `word` spreads over `fields`: for each, the bit it
/// starts at in the instruction, its width, and the bit it starts at in the
/// offset. The first field holds the sign.
fn spread(word: u32, fields: &[(u32, u32, u32)]) -> i64
{
    let value = fields.iter().fold(0, |value, &(from, count, to)| {
        value | (bits(word, from, count) << to)
    });
    let unused = fields.first().map_or(0, |&(_, count, to)| {
        u32::BITS.saturating_sub(to.saturating_add(count))
    });
    i64::from((value << unused).cast_signed() >> unused)
}

/// Whether the floating-point or vector instruction `word` writes its `rd`
/// as an integer register: a comparison, a conversion to an integer, and a
/// move or classification out of a float; a `vsetvl` form, and the `vmv.x.s`
/// group.
fn writes_integer(word: u32) -> bool
{
    match (bits(word, 0, 7), bits(word, 12, 3))
    {
        (0x53, _) => matches!(bits(word, 27, 5), 0x14 | 0x18 | 0x1c),
        (0x57, 7) => true,
        (0x57, 2) => bits(word, 26, 6) == 0x10,
        _ => false,
    }
}

/// Decode the 32-bit instruction `word` at `address`; `None` for an
/// opcode the kernel's instruction set does not hold.
fn decode_word(word: u32, address: u64) -> Option<Op>
{
    let rd = bits(word, 7, 5);
    let rs1 = bits(word, 15, 5);
    let funct3 = bits(word, 12, 3);
    let writes = Op::Write(rd);
    let target = |fields| address.wrapping_add_signed(spread(word, fields));
    Some(match bits(word, 0, 7)
    {
        // add.
        0x33 if funct3 == 0 && bits(word, 25, 7) == 0 => Op::Sum(rd),
        // LOAD, OP-IMM, OP-IMM-32, AMO, OP, LUI, OP-32.
        0x03 | 0x13 | 0x1b | 0x2f | 0x33 | 0x37 | 0x3b => writes,
        0x53 | 0x57 if writes_integer(word) => writes,
        // MISC-MEM, STORE, and the floating-point and vector instructions
        // that write no integer register.
        0x0f | 0x23 | 0x07 | 0x27 | 0x53 | 0x57 => Op::Plain,
        0x17 => Op::Auipc {
            rd,
            value: target(&[(12, 20, 12)]),
        },
        0x63 => Op::Branch(target(&[(31, 1, 12), (7, 1, 11), (25, 6, 5), (8, 4, 1)])),
        0x6f =>
        {
            let target = target(&[(31, 1, 20), (12, 8, 12), (20, 1, 11), (21, 10, 1)]);
            match rd
            {
                0 => Op::Jump(target),
                RA => Op::Call(target),
                _ => return None,
            }
        }
        0x67 if funct3 == 0 => Op::JumpRegister {
            rd,
            rs1,
            offset: spread(word, &[(20, 12, 0)]),
        },
        0x73 => match (word, funct3)
        {
            // sret, mret, and the `unimp` LLVM ends a trap with.
            (0x1020_0073 | 0x3020_0073 | 0xc000_1073, _) => Op::Stop,
            // ecall, ebreak, wfi, the fences; they write no register.
            (_, 0) => Op::Plain,
            // mop.rr.7 to x0 with rs1 = x0: sspush rs2.
            (_, 4) if word & 0xfe0f_ffff == 0xce00_4073 => Op::Push(bits(word, 20, 5)),
            // mop.r.28 to x0: sspopchk rs1.
            (_, 4) if word & 0xfff0_7fff == 0xcdc0_4073 => Op::PopCheck(rs1),
            _ => writes,
        },
        _ => return None,
    })
}

/// Decode the 16-bit instruction `half` at `address`.
fn decode_half(half: u16, address: u64) -> Option<Op>
{
    let word = u32::from(half);
    let rd = bits(word, 7, 5);
    let writes = Op::Write(rd);
    let no_immediate = bits(word, 12, 1) == 0 && bits(word, 2, 5) == 0;
    let target = |fields| address.wrapping_add_signed(spread(word, fields));
    Some(match (bits(word, 0, 2), bits(word, 13, 3))
    {
        _ if half == 0 => Op::Stop,
        // c.mop.n: c.mop.1 is c.sspush x1, c.mop.5 is c.sspopchk x5, and the
        // others write nothing.
        (1, 3) if no_immediate => match rd
        {
            RA => Op::Push(RA),
            5 => Op::PopCheck(5),
            _ => Op::Plain,
        },
        (1, 5) => Op::Jump(target(&[
            (12, 1, 11),
            (8, 1, 10),
            (9, 2, 8),
            (6, 1, 7),
            (7, 1, 6),
            (2, 1, 5),
            (11, 1, 4),
            (3, 3, 1),
        ])),
        (1, 6 | 7) => Op::Branch(target(&[
            (12, 1, 8),
            (5, 2, 6),
            (2, 1, 5),
            (10, 2, 3),
            (3, 2, 1),
        ])),
        (2, 4) => match (bits(word, 12, 1), rd, bits(word, 2, 5))
        {
            // c.ebreak.
            (1, 0, 0) => Op::Plain,
            (link, rs1, 0) if rs1 != 0 => Op::JumpRegister {
                rd: link,
                rs1,
                offset: 0,
            },
            (_, _, 0) => return None,
            // c.add, then c.mv.
            (1, ..) => Op::Sum(rd),
            _ => writes,
        },
        // The floating-point loads.
        (0 | 2, 1) => Op::Plain,
        (1 | 2, 0..=3) => writes,
        // c.addi4spn, the loads, and c.lbu, c.lhu and c.lh name x8 to x15 in
        // three bits, as the arithmetic of quadrant 1 does.
        (0, 0 | 2 | 3) => Op::Write(bits(word, 2, 3) | 8),
        (0, 4) if bits(word, 11, 1) == 0 => Op::Write(bits(word, 2, 3) | 8),
        (1, 4) => Op::Write(bits(word, 7, 3) | 8),
        // The stores.
        (0 | 2, _) => Op::Plain,
        _ => return None,
    })
}

/// A function of the image: its name and its decoded code.
struct Function
{
    name: String,
    start: u64,
    end: u64,
    insns: Vec<Insn>,
}

impl Function
{
    /// Decode `code`, the bytes at `start`.
    ///
    /// # Errors
    ///
    /// Fails on an instruction the decoder does not know, whose effect on
    /// `ra` it cannot state.
    fn decode(name: String, start: u64, code: &[u8]) -> Result<Self>
    {
        let mut insns = Vec::new();
        let mut address = start;
        let mut rest = code;
        while let Some((half, tail)) = rest.split_first_chunk::<2>()
        {
            let half = u16::from_le_bytes(*half);
            let (len, op, next) = if half & 3 == 3
            {
                let Some((upper, tail)) = tail.split_first_chunk::<2>()
                else
                {
                    bail!("{name}: an instruction at {address:#x} is cut off");
                };
                let word = u32::from(half) | (u32::from(u16::from_le_bytes(*upper)) << 16);
                (4, decode_word(word, address), tail)
            }
            else
            {
                (2, decode_half(half, address), tail)
            };
            let op = op.with_context(|| {
                format!("{name}: the instruction at {address:#x} is none the check decodes")
            })?;
            insns.push(Insn { address, len, op });
            address = address.wrapping_add(len);
            rest = next;
        }
        Ok(Self {
            name,
            start,
            end: address,
            insns,
        })
    }

    fn index_of(&self, address: u64) -> Option<usize>
    {
        self.insns
            .binary_search_by_key(&address, |insn| insn.address)
            .ok()
    }

    /// The address `jalr` at `index` goes to when the instruction before it
    /// is the `auipc` of its register.
    fn direct_target(&self, index: usize, rs1: u32, offset: i64) -> Option<u64>
    {
        if let Op::Auipc { rd, value } = self.insns.get(index.checked_sub(1)?)?.op
            && rd == rs1
        {
            return Some(value.wrapping_add_signed(offset));
        }
        None
    }

    /// Whether the jump through `register` at `index` takes its target from a
    /// jump table: the last write to the register before it is a sum, of the
    /// table's address and the entry read from it. A tail call through a
    /// pointer jumps to what a load or a move left in the register, and one
    /// whose register nothing before it in the block writes is taken for a
    /// tail call too, which is the stricter reading.
    fn jumps_through_table(&self, index: usize, register: u32) -> bool
    {
        self.insns
            .get(..index)
            .unwrap_or_default()
            .iter()
            .rev()
            .find_map(|insn| match insn.op
            {
                Op::Sum(rd) if rd == register => Some(true),
                Op::Write(rd) | Op::Auipc { rd, .. } if rd == register => Some(false),
                Op::Jump(_) | Op::Call(_) | Op::JumpRegister { .. } | Op::Stop => Some(false),
                Op::Plain
                | Op::Write(_)
                | Op::Sum(_)
                | Op::Auipc { .. }
                | Op::Branch(_)
                | Op::Push(_)
                | Op::PopCheck(_) => None,
            })
            .unwrap_or(false)
    }
}

/// What `ra` holds on a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Ra
{
    /// The caller's return address: never written, or checked since.
    Caller,
    /// Anything else, a return address read back from memory among it.
    Other,
}

/// The state of a path: `ra`, and for each entry the function has on the
/// shadow stack whether it is the caller's return address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State
{
    ra: Ra,
    pushed: Vec<bool>,
}

/// What the walk of one function found.
#[derive(Default)]
struct Walk
{
    /// Whether a path leaves the function by a return or a tail call.
    returns: bool,
    /// The defects of a function that returns, as the address each was seen at
    /// and what it is.
    defects: BTreeSet<(u64, &'static str)>,
    /// The places the walk could not follow, defects whether or not a path
    /// was seen to return.
    unfollowed: BTreeSet<(u64, &'static str)>,
}

/// A walk in progress.
struct Walker<'a>
{
    function: &'a Function,
    /// Whether the function at an address never returns.
    no_return: &'a dyn Fn(u64) -> bool,
    /// The paths still to follow: the next instruction of each, and its state.
    work: Vec<(usize, State)>,
    /// The states of the jumps through a table met.
    table_states: Vec<State>,
    out: Walk,
}

/// Follow every path of `function`. `no_return` answers whether the
/// function at an address never returns.
fn walk(function: &Function, no_return: &dyn Fn(u64) -> bool) -> Walk
{
    let entry = State {
        ra: Ra::Caller,
        pushed: Vec::new(),
    };
    let mut walker = Walker {
        function,
        no_return,
        work: vec![(0, entry)],
        table_states: Vec::new(),
        out: Walk::default(),
    };
    let mut seen: HashSet<(usize, State)> = HashSet::new();
    loop
    {
        while let Some((index, state)) = walker.work.pop()
        {
            if seen.insert((index, state.clone()))
            {
                walker.step(index, state);
            }
        }
        // Code no direct branch reaches is a jump table's targets: walk the
        // first of it in the state of each jump through a table. A trap that nothing
        // reaches guards the end of a call that never returns.
        let reached: HashSet<usize> = seen.iter().map(|&(index, _)| index).collect();
        let Some((next, insn)) = function
            .insns
            .iter()
            .enumerate()
            .find(|(index, insn)| insn.op != Op::Stop && !reached.contains(index))
        else
        {
            return walker.out;
        };
        if walker.table_states.is_empty()
        {
            walker
                .out
                .unfollowed
                .insert((insn.address, "no path reaches this code"));
            return walker.out;
        }
        walker.work.extend(
            walker
                .table_states
                .iter()
                .map(|state| (next, state.clone())),
        );
    }
}

impl Walker<'_>
{
    /// Take the path at instruction `index` one step in `state`.
    fn step(&mut self, index: usize, mut state: State)
    {
        let Some(&Insn { address, op, .. }) = self.function.insns.get(index)
        else
        {
            self.out
                .unfollowed
                .insert((self.function.end, "a path runs off its end"));
            return;
        };
        let next = index.saturating_add(1);
        match op
        {
            Op::Stop =>
            {}
            Op::Plain => self.work.push((next, state)),
            Op::Write(rd) | Op::Sum(rd) | Op::Auipc { rd, .. } =>
            {
                if rd == RA
                {
                    state.ra = Ra::Other;
                }
                self.work.push((next, state));
            }
            Op::Branch(target) =>
            {
                self.work.push((next, state.clone()));
                self.go(address, target, state);
            }
            Op::Jump(target) => self.go(address, target, state),
            Op::Call(target) => self.call(next, Some(target), state),
            Op::JumpRegister {
                rd: RA,
                rs1,
                offset,
            } => self.call(next, self.function.direct_target(index, rs1, offset), state),
            Op::JumpRegister { rd: 0, rs1: RA, .. } => self.leave(address, &state),
            Op::JumpRegister { rd: 0, rs1, offset } =>
            {
                if let Some(target) = self.function.direct_target(index, rs1, offset)
                {
                    self.go(address, target, state);
                }
                else if !self.function.jumps_through_table(index, rs1)
                {
                    self.leave(address, &state);
                }
                else if !self.table_states.contains(&state)
                {
                    self.table_states.push(state);
                }
            }
            Op::JumpRegister { .. } =>
            {
                self.out
                    .unfollowed
                    .insert((address, "a call links through a register other than ra"));
            }
            Op::Push(register) =>
            {
                if state.pushed.len() == MAX_PUSHED
                {
                    self.out
                        .unfollowed
                        .insert((address, "a path pushes in a loop"));
                    return;
                }
                state.pushed.push(register == RA && state.ra == Ra::Caller);
                self.work.push((next, state));
            }
            Op::PopCheck(register) =>
            {
                let caller = state.pushed.pop().unwrap_or_else(|| {
                    self.out
                        .defects
                        .insert((address, "a check without a push before it"));
                    false
                });
                if register == RA
                {
                    state.ra = if caller { Ra::Caller } else { Ra::Other };
                }
                self.work.push((next, state));
            }
        }
    }

    /// A call: the callee leaves the next instruction's address in `ra`.
    fn call(&mut self, next: usize, target: Option<u64>, mut state: State)
    {
        if !target.is_some_and(self.no_return)
        {
            state.ra = Ra::Other;
            self.work.push((next, state));
        }
    }

    /// A jump to `target`: a tail call when it lies outside the function.
    fn go(&mut self, from: u64, target: u64, state: State)
    {
        if (self.function.start..self.function.end).contains(&target)
        {
            if let Some(index) = self.function.index_of(target)
            {
                self.work.push((index, state));
            }
            else
            {
                self.out
                    .unfollowed
                    .insert((from, "a jump into the middle of an instruction"));
            }
        }
        else if !(self.no_return)(target)
        {
            self.leave(from, &state);
        }
    }

    /// The function gives control back to its caller, or to one that will.
    fn leave(&mut self, from: u64, state: &State)
    {
        self.out.returns = true;
        if state.ra != Ra::Caller
        {
            self.out
                .defects
                .insert((from, "it leaves through a return address nothing checked"));
        }
        if !state.pushed.is_empty()
        {
            self.out.defects.insert((
                from,
                "it leaves with an entry of its own on the shadow stack",
            ));
        }
    }
}

/// The defects of `functions`, one line each, in address order.
fn defects(functions: &[Function]) -> Vec<String>
{
    // Which functions return: none until a path of one shows it, repeated
    // until a pass finds no more, since a call to one that does opens the
    // path behind it.
    let mut returns: BTreeMap<u64, bool> = functions.iter().map(|f| (f.start, false)).collect();
    loop
    {
        let walks: Vec<Walk> = functions
            .iter()
            .map(|f| walk(f, &|target| returns.get(&target) == Some(&false)))
            .collect();
        let mut changed = false;
        for (function, result) in functions.iter().zip(&walks)
        {
            if let Some(known) = returns.get_mut(&function.start)
            {
                changed |= result.returns && !*known;
                *known |= result.returns;
            }
        }
        if !changed
        {
            return functions
                .iter()
                .zip(&walks)
                .flat_map(|(function, result)| {
                    result
                        .unfollowed
                        .iter()
                        .chain(result.defects.iter().filter(|_| result.returns))
                        .map(|(address, what)| format!("{address:#x} {}: {what}", function.name))
                })
                .collect();
        }
    }
}

/// Every function of the image `data`, decoded.
///
/// # Errors
///
/// Fails when `data` is not an ELF image, when executable bytes other than
/// padding belong to no function symbol, or as [`Function::decode`] does.
fn functions(data: &[u8]) -> Result<Vec<Function>>
{
    let file = object::File::parse(data).context("not an ELF image")?;
    let mut out = Vec::new();
    for section in file.sections().filter(|section| {
        matches!(section.flags(), SectionFlags::Elf { sh_flags }
            if sh_flags & u64::from(object::elf::SHF_EXECINSTR) != 0)
    })
    {
        let code = section.data()?;
        let base = section.address();
        let mut symbols: BTreeMap<u64, (u64, &str)> = BTreeMap::new();
        for symbol in file.symbols().filter(|symbol| {
            symbol.kind() == SymbolKind::Text && symbol.section_index() == Some(section.index())
        })
        {
            let entry = symbols
                .entry(symbol.address())
                .or_insert((symbol.size(), symbol.name()?));
            entry.0 = entry.0.max(symbol.size());
        }
        let slice = |from: u64, to: u64| -> Result<&[u8]> {
            let start = usize::try_from(from.wrapping_sub(base))?;
            let end = usize::try_from(to.wrapping_sub(base))?;
            code.get(start..end)
                .with_context(|| format!("no code at {from:#x}..{to:#x}"))
        };
        let mut at = base;
        for (&start, &(size, name)) in &symbols
        {
            let name = crate::symbolize::demangle(name);
            if start < at
            {
                bail!("{name} at {start:#x} overlaps the function before it");
            }
            check_padding(at, slice(at, start)?)?;
            at = start.saturating_add(size);
            out.push(Function::decode(name, start, slice(start, at)?)?);
        }
        check_padding(at, slice(at, base.saturating_add(section.size()))?)?;
    }
    Ok(out)
}

/// Fail when `gap`, the bytes at `address` no function symbol covers, holds
/// anything but zeros and no-ops.
fn check_padding(address: u64, gap: &[u8]) -> Result<()>
{
    for (index, half) in gap.chunks(2).enumerate()
    {
        // Zero, c.nop, and the halves of nop.
        if !matches!(half, [0 | 1 | 0x13] | [0 | 1 | 0x13, 0])
        {
            bail!(
                "the code at {:#x} belongs to no function symbol, so nothing checks it",
                address.saturating_add(u64::try_from(index.saturating_mul(2))?)
            );
        }
    }
    Ok(())
}

/// Fail when a function of the riscv64 kernel image at `image` returns
/// through a return address the shadow stack has not verified, naming each.
///
/// # Errors
///
/// Fails when the image cannot be read or decoded, or when a function fails
/// the check.
pub fn check_riscv64_kernel(image: &Path) -> Result<()>
{
    let data = std::fs::read(image).with_context(|| format!("reading {}", image.display()))?;
    let functions = functions(&data).with_context(|| format!("decoding {}", image.display()))?;
    let defects = defects(&functions);
    if defects.is_empty()
    {
        return Ok(());
    }
    bail!(
        "{} defect(s) in the shadow-stack use of the riscv64 kernel \
         (core/kernel/docs/return-address-integrity.md):\n  {}",
        defects.len(),
        defects.join("\n  ")
    )
}

#[cfg(test)]
mod tests
{
    use super::*;

    const SSPUSH_RA: u32 = 0xce10_4073;
    const SSPOPCHK_RA: u32 = 0xcdc0_c073;
    const RET: u32 = 0x0000_8067;
    const SRET: u32 = 0x1020_0073;
    /// `sd ra, 8(sp)` and `ld ra, 8(sp)`.
    const SAVE: u32 = 0x0011_3423;
    const RELOAD: u32 = 0x0081_3083;
    const NOP: u32 = 0x0000_0013;
    const UNIMP: u32 = 0xc000_1073;
    /// `add a5, a5, a4` and `jr a5`, a jump through a table.
    const TABLE: [u32; 2] = [0x00e7_87b3, 0x0007_8067];
    /// `ld t1, 24(a5)` and `jr t1`, a tail call through a pointer.
    const VIRTUAL: [u32; 2] = [0x0187_b303, 0x0003_0067];

    /// Where the function under test starts, and a function that returns and
    /// one that never does for it to call.
    const START: u64 = 0xffff_ffff_8000_1000;
    const RETURNS: u64 = START + 0x800;
    const DIVERGES: u64 = START + 0x900;

    /// The bits of `offset` that `fields` names (as [`spread`] reads them),
    /// placed in an instruction.
    fn placed(offset: i32, fields: &[(u32, u32, u32)]) -> u32
    {
        fields.iter().fold(0, |word, &(from, count, to)| {
            word | (bits(offset.cast_unsigned(), to, count) << from)
        })
    }

    /// `jal rd, offset`.
    fn jal(rd: u32, offset: i32) -> u32
    {
        placed(
            offset,
            &[(31, 1, 20), (12, 8, 12), (20, 1, 11), (21, 10, 1)],
        ) | (rd << 7)
            | 0x6f
    }

    /// `beqz a0, offset`.
    fn beqz(offset: i32) -> u32
    {
        placed(offset, &[(31, 1, 12), (7, 1, 11), (25, 6, 5), (8, 4, 1)]) | (10 << 15) | 0x63
    }

    /// `jal rd` from word `index` of the function under test to `target`.
    fn far(rd: u32, index: u64, target: u64) -> u32
    {
        jal(rd, i32::try_from(target - (START + index * 4)).unwrap())
    }

    fn function(start: u64, words: &[u32]) -> Function
    {
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        Function::decode(format!("f{start:x}"), start, &code).unwrap()
    }

    /// What the check says of a function of `words`, beside [`RETURNS`] and
    /// [`DIVERGES`].
    fn judge(words: &[u32]) -> Vec<String>
    {
        defects(&[
            function(START, words),
            function(RETURNS, &[NOP, RET]),
            function(DIVERGES, &[jal(0, 0)]),
        ])
    }

    fn passes(words: &[u32])
    {
        assert_eq!(judge(words), Vec::<String>::new());
    }

    fn fails(words: &[u32], what: &str)
    {
        let found = judge(words);
        assert!(found.iter().any(|d| d.contains(what)), "{found:?}");
    }

    // Defect caught: a function that returns through an address read back
    // from memory with no push, no check, or a write after the check, built
    // into the kernel unprotected.
    #[test]
    fn a_return_address_from_memory_must_have_been_checked()
    {
        let call = far(1, 2, RETURNS);
        passes(&[SSPUSH_RA, SAVE, call, RELOAD, SSPOPCHK_RA, RET]);
        // A leaf keeps the address in its register.
        passes(&[NOP, RET]);
        let unchecked = "a return address nothing checked";
        fails(&[NOP, SAVE, call, RELOAD, RET], unchecked);
        fails(&[SSPUSH_RA, SAVE, call, RELOAD, RET], unchecked);
        fails(
            &[SSPUSH_RA, SAVE, call, RELOAD, SSPOPCHK_RA, RELOAD, RET],
            unchecked,
        );
        // The push came after the address was already lost.
        fails(
            &[SAVE, RELOAD, SSPUSH_RA, RELOAD, SSPOPCHK_RA, RET],
            unchecked,
        );
        fails(&[SSPUSH_RA, NOP, RET], "an entry of its own");
        fails(&[SSPOPCHK_RA, RET], "a check without a push");
    }

    // Defect caught: a path without the check hidden by another path that has
    // it, which counting the two instructions does not see.
    #[test]
    fn every_path_is_judged()
    {
        let call = far(1, 2, RETURNS);
        let words = |second_check| {
            [
                SSPUSH_RA,
                SAVE,
                call,
                beqz(16),
                RELOAD,
                SSPOPCHK_RA,
                RET,
                RELOAD,
                second_check,
                RET,
            ]
        };
        passes(&words(SSPOPCHK_RA));
        fails(&words(NOP), "0xffffffff80001024");
    }

    // Defect caught: the block behind a call that never returns judged in the
    // state of that call, so a sound function fails; or a call that does
    // return taken for one that does not, so what follows goes unjudged.
    #[test]
    fn a_path_ends_at_a_call_that_never_returns()
    {
        let words = |callee| [beqz(16), SSPUSH_RA, SAVE, far(1, 3, callee), NOP, RET];
        passes(&words(DIVERGES));
        fails(&words(RETURNS), "an entry of its own");
    }

    // Defect caught: a tail call that hands its callee an unchecked address,
    // which the callee then returns through.
    #[test]
    fn a_tail_call_owes_what_a_return_does()
    {
        let call = far(1, 2, RETURNS);
        let tail = |index| far(0, index, RETURNS);
        passes(&[SSPUSH_RA, SAVE, call, RELOAD, SSPOPCHK_RA, tail(5)]);
        fails(
            &[SSPUSH_RA, SAVE, call, RELOAD, tail(4)],
            "a return address nothing checked",
        );
        // `auipc t1, 0` with `jr 0x7ec(t1)`, the form a far one takes.
        let far_tail = [0x0000_0317, 0x7ec3_0067];
        passes(&[
            SSPUSH_RA,
            SAVE,
            call,
            RELOAD,
            SSPOPCHK_RA,
            far_tail[0],
            far_tail[1],
        ]);
        fails(
            &[SSPUSH_RA, SAVE, call, RELOAD, NOP, far_tail[0], far_tail[1]],
            "a return address nothing checked",
        );
    }

    // Defect caught: the targets of a jump table, which no direct branch
    // names, left unjudged.
    #[test]
    fn a_jump_tables_targets_are_judged()
    {
        let words = |check| {
            [
                SSPUSH_RA,
                SAVE,
                TABLE[0],
                TABLE[1],
                RELOAD,
                SSPOPCHK_RA,
                RET,
                RELOAD,
                check,
                RET,
            ]
        };
        passes(&words(SSPOPCHK_RA));
        fails(&words(NOP), "a return address nothing checked");
        fails(&[RET, NOP, RET], "no path reaches this code");
    }

    // Defect caught: a tail call through a pointer, a trait object's method
    // among them, taken for a jump table and let off the check.
    #[test]
    fn a_tail_call_through_a_pointer_owes_what_a_return_does()
    {
        let words = |check| {
            let call = far(1, 2, RETURNS);
            [SSPUSH_RA, SAVE, call, VIRTUAL[0], RELOAD, check, VIRTUAL[1]]
        };
        passes(&words(SSPOPCHK_RA));
        fails(&words(NOP), "a return address nothing checked");
        // The pointer came in as an argument.
        passes(&[VIRTUAL[1]]);
        fails(&[RELOAD, VIRTUAL[1]], "a return address nothing checked");
    }

    // Defect caught: a trap path, which leaves by `sret` and pushes and checks
    // under one condition tested twice, held to the rule of a function that
    // returns; or one that also returns let off it.
    #[test]
    fn a_function_that_never_returns_is_not_judged()
    {
        passes(&[beqz(8), SSPUSH_RA, NOP, beqz(8), SSPOPCHK_RA, SRET]);
        fails(
            &[beqz(8), SSPUSH_RA, NOP, beqz(8), SSPOPCHK_RA, RET],
            "a check without a push",
        );
    }

    // Defect caught: a trap that guards a call that never returns taken for
    // code the walk missed.
    #[test]
    fn a_guard_trap_needs_no_path()
    {
        passes(&[far(1, 0, DIVERGES), UNIMP]);
        fails(
            &[far(1, 0, DIVERGES), NOP, UNIMP],
            "no path reaches this code",
        );
    }

    // Defect caught: a function called through `t0`, whose effect on `ra` the
    // walk does not see, passed over.
    #[test]
    fn a_link_through_another_register_is_refused()
    {
        // `jalr t0, 0(a5)`.
        fails(&[0x0007_82e7, NOP, RET], "a register other than ra");
    }

    // Defect caught: a compressed form read as an instruction that leaves
    // `ra` alone, or a branch sent to the wrong place.
    #[test]
    fn compressed_instructions_are_decoded()
    {
        for (half, op) in [
            (0x6081, Op::Push(1)),
            (0x6281, Op::PopCheck(5)),
            // c.jr ra, c.jalr a5, c.ldsp ra, c.mv ra, c.li ra, c.mv a0.
            (
                0x8082,
                Op::JumpRegister {
                    rd: 0,
                    rs1: 1,
                    offset: 0,
                },
            ),
            (
                0x9782,
                Op::JumpRegister {
                    rd: 1,
                    rs1: 15,
                    offset: 0,
                },
            ),
            (0x60a2, Op::Write(1)),
            (0x80aa, Op::Write(1)),
            (0x4085, Op::Write(1)),
            (0x852e, Op::Write(10)),
            // c.add t1, a0; c.ld a4, 8(a5); c.sub a5, a4; c.sd a4, 8(a5).
            (0x932a, Op::Sum(6)),
            (0x6798, Op::Write(14)),
            (0x8f99, Op::Write(15)),
            (0xe798, Op::Plain),
            // c.sdsp ra, c.nop, c.ebreak.
            (0xe406, Op::Plain),
            (0x0001, Op::Write(0)),
            (0x9002, Op::Plain),
            (0x0000, Op::Stop),
            // c.j .-2, c.j .+16, c.beqz a0 .+8, c.bnez a0 .-4.
            (0xbffd, Op::Jump(START - 2)),
            (0xa801, Op::Jump(START + 16)),
            (0xc501, Op::Branch(START + 8)),
            (0xfd75, Op::Branch(START - 4)),
        ]
        {
            assert_eq!(decode_half(half, START), Some(op), "{half:#06x}");
        }
    }

    // Defect caught: an instruction the decoder does not know passed over as
    // harmless, or code outside every function left out of the check.
    #[test]
    fn unknown_code_is_refused()
    {
        // An opcode the architecture leaves to custom extensions.
        let word: u32 = 0x0000_000b;
        let err = Function::decode("f".into(), START, &word.to_le_bytes())
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("none the check decodes"), "{err}");

        check_padding(START, &[0, 0, 0x01, 0, 0x13, 0, 0, 0]).unwrap();
        let err = check_padding(START, &[0, 0, 0x82, 0x80])
            .unwrap_err()
            .to_string();
        assert!(err.contains("0xffffffff80001002"), "{err}");
    }
}
