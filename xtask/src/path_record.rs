// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/path_record.rs

//! The path-account plugin's record of a traced boot
//! (xtask/path-account-plugin/README.md), read back: its counter reads, a
//! benchmark program's measured windows among them, the result lines those
//! windows make up, and the instructions each window retired.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use bench::Summary;
use seraph_path_account_plugin::class::Arch as GuestArch;
use seraph_path_account_plugin::record::{Event, parse};

use crate::benchmark::Key;
use crate::error::{Context as _, Result, bail, ensure};

/// One user-mode counter read, and the segment of the boot it ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Read
{
    pub pc: u64,
    pub value: u64,
    /// The histogram of the instructions run since the previous read.
    pub hist: u64,
    /// The addresses of the attempts in that segment that did not retire:
    /// instructions a trap interrupted, a counter read's executions before
    /// the one that retired among them.
    pub unretired: Vec<u64>,
}

/// A record, read.
#[derive(Debug)]
pub struct Record
{
    pub arch: GuestArch,
    hists: HashMap<u64, Vec<(u64, u64)>>,
    pub reads: Vec<Read>,
}

impl Record
{
    /// Read a record. A last line without its newline is left out: the
    /// plugin writes whole lines and flushes after each read, so such a line
    /// is one QEMU was killed in the middle of writing, after the last read.
    ///
    /// # Errors
    /// The header is missing or not first, a line is malformed, a read names
    /// a histogram not yet written, or a histogram identifier repeats.
    pub fn parse(text: &str) -> Result<Self>
    {
        let whole = text
            .rfind('\n')
            .and_then(|end| text.get(..=end))
            .unwrap_or("");
        let mut lines = whole.lines().enumerate();
        let Some(Ok(Event::Header { arch })) = lines.next().map(|(_, l)| parse(l))
        else
        {
            bail!("not a path-account record: its first line is not the header");
        };
        let mut hists = HashMap::new();
        let mut reads = Vec::new();
        let mut unretired = Vec::new();
        for (index, line) in lines
        {
            let at = || format!("record line {}", index.saturating_add(1));
            let event = parse(line)
                .map_err(crate::error::Error::msg)
                .with_context(at)?;
            match event
            {
                Event::Header { .. } => bail!("{}: a second header", at()),
                Event::Hist { id, entries } =>
                {
                    ensure!(
                        hists.insert(id, entries).is_none(),
                        "{}: histogram {id} written twice",
                        at()
                    );
                }
                Event::Read { pc, hist, value } =>
                {
                    ensure!(
                        hists.contains_key(&hist),
                        "{}: a read names histogram {hist}, not written before it",
                        at()
                    );
                    reads.push(Read {
                        pc,
                        value,
                        hist,
                        unretired: std::mem::take(&mut unretired),
                    });
                }
                Event::Attempt { pc } => unretired.push(pc),
            }
        }
        Ok(Self { arch, hists, reads })
    }

    /// The instructions retired from read `open` (itself included) to read
    /// `close` (excluded), by address: the segments the reads after `open`
    /// up to `close` ended, less each attempt in them that did not retire.
    ///
    /// # Errors
    /// An index past the reads, `close` not after `open`, or an attempt at an
    /// address its segments did not run.
    pub fn retired(&self, open: usize, close: usize) -> Result<BTreeMap<u64, u64>>
    {
        ensure!(open < close, "a window from read {open} to read {close}");
        let reads = self
            .reads
            .get(open.saturating_add(1)..=close)
            .context("a window past the record's reads")?;
        let mut by_pc: BTreeMap<u64, u64> = BTreeMap::new();
        for read in reads
        {
            let entries = self
                .hists
                .get(&read.hist)
                .context("a read's histogram is missing")?;
            for &(pc, count) in entries
            {
                let n = by_pc.entry(pc).or_insert(0);
                *n = n.saturating_add(count);
            }
        }
        for pc in reads.iter().flat_map(|r| &r.unretired)
        {
            let Some(n) = by_pc.get_mut(pc).filter(|n| **n > 0)
            else
            {
                bail!("an attempt at {pc:#x} that the window did not run");
            };
            *n = n.saturating_sub(1);
        }
        by_pc.retain(|_, n| *n > 0);
        Ok(by_pc)
    }

    /// The first read made after the instruction at `pc` first ran, as an
    /// index: the read that ended the segment it first ran in. `None` when no
    /// segment ran it.
    pub fn first_read_after(&self, pc: u64) -> Option<usize>
    {
        self.reads.iter().position(|read| {
            self.hists
                .get(&read.hist)
                .is_some_and(|entries| entries.iter().any(|&(at, count)| at == pc && count > 0))
        })
    }
}

/// One measured window: an opening and a closing read of a program, as
/// indices into the record's reads, the addresses of the two reads (the
/// window's site: the measurement loop that read them), their values, and
/// the sample those make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window
{
    pub open: usize,
    pub close: usize,
    pub site: (u64, u64),
    pub values: (u64, u64),
    pub sample: u64,
}

impl Window
{
    /// The window from read `open` to read `close`, each an index, an
    /// address and a value.
    ///
    /// # Errors
    /// The closing value is below the opening one.
    fn between(open: (usize, u64, u64), close: (usize, u64, u64)) -> Result<Self>
    {
        let sample = close.2.checked_sub(open.2).with_context(|| {
            format!(
                "the counter ran backwards from read {} to read {}",
                open.0, close.0
            )
        })?;
        Ok(Self {
            open: open.0,
            close: close.0,
            site: (open.1, close.1),
            values: (open.2, close.2),
            sample,
        })
    }
}

/// The windows of a program: its reads (those `in_program` takes) in order,
/// paired as the benchmarks read them, an opening read then a closing one.
/// With `end`, the reads from that index on are no benchmark's and make no
/// window; without it, a last read without its pair (the boot ended inside a
/// window) is left out.
///
/// # Errors
/// A pair whose closing value is below its opening one, or, with `end`, a
/// last read before it without its pair.
pub fn windows(
    record: &Record,
    end: Option<usize>,
    in_program: impl Fn(u64) -> bool,
) -> Result<Vec<Window>>
{
    let ours: Vec<usize> = record
        .reads
        .iter()
        .take(end.unwrap_or(usize::MAX))
        .enumerate()
        .filter(|(_, r)| in_program(r.pc))
        .map(|(i, _)| i)
        .collect();
    let (pairs, unpaired) = ours.as_chunks::<2>();
    if let (Some(end), Some(last)) = (end, unpaired.first())
    {
        bail!("read {last}, the program's last before read {end}, opens a window none closes");
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[open, close] in pairs
    {
        let (Some(a), Some(b)) = (record.reads.get(open), record.reads.get(close))
        else
        {
            bail!("a read index past the record");
        };
        out.push(Window::between(
            (open, a.pc, a.value),
            (close, b.pc, b.value),
        )?);
    }
    Ok(out)
}

/// One result line of a program, as [`rows`] divides the windows among
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line
{
    pub key: Key,
    pub summary: Summary,
    /// The line's threshold (`bench::THRESHOLD_KEY`), when it keeps only the
    /// windows of its loop whose sample exceeds it.
    pub threshold: Option<u64>,
    /// Whether the line's windows are checked against the elapsed clock (it
    /// carries `bench::CLOCK_STOPPED_KEY`): each is four counter reads, and
    /// its sample lies between the inner two.
    pub clocked: bool,
}

/// One result line of a program and the windows that made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row
{
    pub key: Key,
    pub summary: Summary,
    /// The warm-up windows before the row's samples, which the benchmark
    /// read and did not keep; of a threshold line, the windows past its
    /// threshold before them.
    pub warm_up: usize,
    /// The windows of its samples, in order: the program's own, or, for a
    /// leg of a chain, the span of that leg in each round.
    pub windows: Vec<Window>,
}

/// Windows of a program that one division step gives to its lines.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Group
{
    /// A run of windows of one site: a loop that reads the counter at the
    /// same two addresses on every iteration.
    Loop(Range<usize>),
    /// `rounds` rounds of `period` windows each, every round opened and
    /// closed at the same two addresses ([`chain_at`]): a loop that reads the counter
    /// `2 * period` times per iteration and reports every leg between two
    /// consecutive reads, then the total from the first read to the last.
    Chain(Chain),
}

/// Where a chain of windows lies: from window `start`, `rounds` rounds of
/// `period` windows each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chain
{
    start: usize,
    period: usize,
    rounds: usize,
}

/// The most windows one round of a chain holds. `ktest.fault_round_trip`'s
/// legs make two (four reads per round trip).
const MAX_CHAIN_PERIOD: usize = 4;

/// The line a division of the windows got furthest to and why it failed
/// there.
#[derive(Default)]
struct Miss
{
    line: usize,
    why: String,
}

/// Divide a program's windows among its result lines, in order.
///
/// A benchmark measures in a loop that reads the counter at the same two
/// addresses on every iteration, and runs a fixed number of warm-up
/// iterations, read as its samples are but not kept, before the `n` samples
/// of each line. The windows therefore fall into runs of one site, each the
/// windows of one or more consecutive lines (`ubench.ipc_rt`'s four lines
/// share one loop). A run of `T` windows taken by `k` lines of `n_1..n_k`
/// samples gives each line `(T - Σn) / k` warm-up windows, then its samples.
/// The division is the one in which every line's samples summarize to the
/// line's own summary, trying for each run the most lines first.
///
/// A benchmark that times the legs of one round trip reads the counter more
/// than twice per iteration (`ktest.fault_round_trip placement=same`: the
/// child's read, the handler's two, the child's again), so its windows fall
/// into rounds opened and closed at the same two sites, a chain
/// ([`Group::Chain`]), and its
/// lines are every leg between two consecutive reads of a round, then the
/// total from the round's first read to its last. Each leg's line takes the
/// last `n` rounds' spans of that leg, the rounds before them its warm-up.
/// Windows that read as a chain and divide no way as one are divided as runs
/// of one window each.
///
/// A line with a threshold ([`Line::threshold`]) keeps only the windows of
/// its loop that something outside the loop lengthened past the threshold (a
/// tick of the timer): it takes a run of one site alone, and its samples are
/// the last `n` windows of the run whose sample exceeds the threshold, the
/// run's other windows untimed.
///
/// A line whose windows are checked against the elapsed clock
/// ([`Line::clocked`]) reads the counter four times per window, at the same
/// four addresses in every one: its windows are a chain of rounds of two, of
/// which the line reports the span between the inner two reads alone
/// ([`clocked_windows`]). Those spans are divided among consecutive such lines
/// as a loop's windows are; such a line takes windows of no other form.
///
/// # Errors
/// No division of the windows into the lines' samples summarizes to every
/// line: the pairing of the reads is not the program's, or a benchmark does
/// not keep the last `n` windows of its loop.
pub fn rows(lines: &[Line], windows: &[Window]) -> Result<Vec<Row>>
{
    let groups = groups(windows);
    let runs = groups
        .iter()
        .filter(|g| matches!(g, Group::Loop(_)))
        .count();
    let mut out = Vec::with_capacity(lines.len());
    let mut miss = Miss::default();
    if divide(lines, 0, windows, &groups, &mut out, &mut miss)?
    {
        return Ok(out);
    }
    let at = lines
        .get(miss.line)
        .map_or_else(|| "the lines".to_owned(), |line| line.key.to_string());
    bail!(
        "{at}: no division of the program's {} windows ({} runs of one site, {} chains) among \
         its {} lines summarizes to every line: {}",
        windows.len(),
        runs,
        groups.len().saturating_sub(runs),
        lines.len(),
        miss.why
    )
}

impl Miss
{
    /// Note that line `line` failed for `why`, unless a division got further.
    fn note(&mut self, line: usize, why: impl FnOnce() -> String)
    {
        if line >= self.line
        {
            *self = Self { line, why: why() };
        }
    }
}

/// Give the first of `groups` to the most of `lines` (the program's lines
/// from index `first`) whose samples it holds, then the rest in turn.
fn divide(
    lines: &[Line],
    first: usize,
    windows: &[Window],
    groups: &[Group],
    out: &mut Vec<Row>,
    miss: &mut Miss,
) -> Result<bool>
{
    let Some((group, rest)) = groups.split_first()
    else
    {
        if lines.is_empty()
        {
            return Ok(true);
        }
        miss.note(first, || "no windows are left for it".to_owned());
        return Ok(false);
    };
    let clocked = lines.first().is_some_and(|line| line.clocked);
    let run = match group
    {
        &Group::Chain(chain) if clocked =>
        {
            let Some(inner) = clocked_windows(windows, chain)?
            else
            {
                miss.note(first, || {
                    format!(
                        "the chain of windows from {} is not of rounds of the same four reads",
                        chain.start
                    )
                });
                return Ok(false);
            };
            return divide_loop(lines, first, windows, &inner, rest, out, miss);
        }
        Group::Loop(run) if clocked =>
        {
            miss.note(first, || {
                format!(
                    "the run of windows {}..{} reads the counter twice per window, not four times",
                    run.start, run.end
                )
            });
            return Ok(false);
        }
        Group::Loop(run) => run,
        &Group::Chain(chain) => return divide_chain(lines, first, windows, chain, rest, out, miss),
    };
    if let Some(threshold) = lines.first().and_then(|line| line.threshold)
    {
        return divide_threshold(lines, first, windows, (run, threshold), rest, out, miss);
    }
    let run = windows.get(run.clone()).context("a run past the windows")?;
    divide_loop(lines, first, windows, run, rest, out, miss)
}

/// Give `run`, the windows of one loop, to the most of `lines` whose samples
/// it holds with an equal warm-up each, then `rest`, groups of `windows`, to
/// the lines after them.
fn divide_loop(
    lines: &[Line],
    first: usize,
    windows: &[Window],
    run: &[Window],
    rest: &[Group],
    out: &mut Vec<Row>,
    miss: &mut Miss,
) -> Result<bool>
{
    let from = run.first().map_or(0, |w| w.open);
    let clocked = lines.first().is_some_and(|line| line.clocked);
    // The line counts whose samples fit the run with an equal warm-up each,
    // and that warm-up.
    let mut fits = Vec::new();
    let mut need = 0usize;
    for (taken, line) in (1usize..).zip(
        lines
            .iter()
            .take_while(|l| l.threshold.is_none() && l.clocked == clocked),
    )
    {
        need = need
            .checked_add(usize::try_from(line.summary.n)?)
            .context("a sample count out of range")?;
        let Some(spare) = run.len().checked_sub(need)
        else
        {
            break;
        };
        if spare.is_multiple_of(taken)
        {
            fits.push((taken, spare.checked_div(taken).unwrap_or(0)));
        }
    }
    if fits.is_empty()
    {
        miss.note(first, || {
            format!(
                "the run of {} windows from read {from} holds too few for its samples",
                run.len()
            )
        });
    }
    for &(taken, warm_up) in fits.iter().rev()
    {
        let mark = out.len();
        let mut next = 0usize;
        let mut kept = true;
        for (line, Line { key, summary, .. }) in (first..).zip(lines.iter().take(taken))
        {
            let start = next
                .checked_add(warm_up)
                .context("a window index out of range")?;
            let end = start
                .checked_add(usize::try_from(summary.n)?)
                .context("a window index out of range")?;
            let taken = run.get(start..end).context("a run past its windows")?;
            let mut samples: Vec<u64> = taken.iter().map(|w| w.sample).collect();
            let got = bench::summarize(&mut samples);
            if got.as_ref() != Some(summary)
            {
                miss.note(line, || {
                    format!(
                        "after {warm_up} warm-up windows, windows {start}..{end} of the run from \
                         read {from} summarize to {got:?}, not to the line's {summary:?}"
                    )
                });
                kept = false;
                break;
            }
            out.push(Row {
                key: key.clone(),
                summary: *summary,
                warm_up,
                windows: taken.to_vec(),
            });
            next = end;
        }
        if kept
            && divide(
                lines.get(taken..).unwrap_or_default(),
                first.saturating_add(taken),
                windows,
                rest,
                out,
                miss,
            )?
        {
            return Ok(true);
        }
        out.truncate(mark);
    }
    Ok(false)
}

/// Give the run of windows `run` to the first of `lines`, a line with the
/// threshold `threshold`: the last `n` windows of the run whose sample
/// exceeds the threshold, then `rest` to the lines after it.
fn divide_threshold(
    lines: &[Line],
    first: usize,
    windows: &[Window],
    (run, threshold): (&Range<usize>, u64),
    rest: &[Group],
    out: &mut Vec<Row>,
    miss: &mut Miss,
) -> Result<bool>
{
    let Some((Line { key, summary, .. }, after)) = lines.split_first()
    else
    {
        return Ok(false);
    };
    let past: Vec<Window> = windows
        .get(run.clone())
        .context("a run past the windows")?
        .iter()
        .filter(|w| w.sample > threshold)
        .copied()
        .collect();
    let n = usize::try_from(summary.n)?;
    let Some(warm_up) = past.len().checked_sub(n)
    else
    {
        miss.note(first, || {
            format!(
                "the run of windows {}..{} holds {} windows past the line's threshold {threshold}, \
                 fewer than its {n} samples",
                run.start,
                run.end,
                past.len()
            )
        });
        return Ok(false);
    };
    let taken = past.get(warm_up..).unwrap_or_default();
    let mut samples: Vec<u64> = taken.iter().map(|w| w.sample).collect();
    let got = bench::summarize(&mut samples);
    if got.as_ref() != Some(summary)
    {
        miss.note(first, || {
            format!(
                "the last {n} windows of the run {}..{} past the threshold {threshold} summarize to \
                 {got:?}, not to the line's {summary:?}",
                run.start, run.end
            )
        });
        return Ok(false);
    }
    let mark = out.len();
    out.push(Row {
        key: key.clone(),
        summary: *summary,
        warm_up,
        windows: taken.to_vec(),
    });
    if divide(after, first.saturating_add(1), windows, rest, out, miss)?
    {
        return Ok(true);
    }
    out.truncate(mark);
    Ok(false)
}

/// The groups a program's windows fall into, in order: each run of one
/// site, and each chain of two or more rounds where the windows are runs of
/// one window.
fn groups(windows: &[Window]) -> Vec<Group>
{
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(first) = windows.get(at)
    {
        let end = (at..windows.len())
            .find(|&i| windows.get(i).is_none_or(|w| w.site != first.site))
            .unwrap_or(windows.len());
        if end > at.saturating_add(1)
        {
            out.push(Group::Loop(at..end));
            at = end;
        }
        else if let Some((period, rounds)) = chain_at(windows, at)
        {
            out.push(Group::Chain(Chain {
                start: at,
                period,
                rounds,
            }));
            at = at.saturating_add(period.saturating_mul(rounds));
        }
        else
        {
            out.push(Group::Loop(at..end));
            at = end;
        }
    }
    out
}

/// The shortest chain starting at window `at`: its period and its rounds, at
/// least two; `None` when none starts there. A round is `period` windows
/// that are not all of one site, and the rounds after it repeat its first
/// read's address and its last read's: the reads that open and close an
/// iteration of the benchmark's loop. The reads between them may differ from
/// round to round, as a handler's first round trip takes another path than
/// the rest.
fn chain_at(windows: &[Window], at: usize) -> Option<(usize, usize)>
{
    (2..=MAX_CHAIN_PERIOD).find_map(|period| {
        let round = windows.get(at..at.checked_add(period)?)?;
        let (first, last) = (round.first()?, round.last()?);
        if round.iter().all(|w| w.site == first.site)
        {
            return None;
        }
        let rounds = windows
            .get(at..)?
            .chunks_exact(period)
            .take_while(|w| {
                w.first().is_some_and(|o| o.site.0 == first.site.0)
                    && w.last().is_some_and(|c| c.site.1 == last.site.1)
            })
            .count();
        (rounds >= 2).then_some((period, rounds))
    })
}

/// The spans of every leg of a chain of `rounds` rounds of `period`
/// windows from window `start`, by leg: the `2 * period - 1` spans between
/// consecutive reads of a round, then the total from its first read to its
/// last, each a [`Window`] per round.
///
/// `None` when the counter ran backwards across a span, which no leg a
/// benchmark reports does: the windows are no chain.
///
/// # Errors
/// The chain runs past the windows.
fn chain_legs(windows: &[Window], chain: Chain) -> Result<Option<Vec<Vec<Window>>>>
{
    let Chain {
        start,
        period,
        rounds,
    } = chain;
    let reads_per_round = period
        .checked_mul(2)
        .context("a chain period out of range")?;
    let mut legs: Vec<Vec<Window>> = vec![Vec::with_capacity(rounds); reads_per_round];
    for round in 0..rounds
    {
        let from = round
            .checked_mul(period)
            .and_then(|r| r.checked_add(start))
            .context("a window index out of range")?;
        let round_windows = from
            .checked_add(period)
            .and_then(|to| windows.get(from..to))
            .context("a chain past the windows")?;
        let reads: Vec<(usize, u64, u64)> = round_windows
            .iter()
            .flat_map(|w| {
                [
                    (w.open, w.site.0, w.values.0),
                    (w.close, w.site.1, w.values.1),
                ]
            })
            .collect();
        let spans = reads
            .windows(2)
            .filter_map(|pair| match *pair
            {
                [open, close] => Some((open, close)),
                _ => None,
            })
            .chain(reads.first().copied().zip(reads.last().copied()));
        for (leg, (open, close)) in legs.iter_mut().zip(spans)
        {
            let Ok(window) = Window::between(open, close)
            else
            {
                return Ok(None);
            };
            leg.push(window);
        }
    }
    Ok(Some(legs))
}

/// The windows between the inner two reads of each round of `chain`, when
/// every round is the same four reads: a counter read on either side of each
/// clock read around the measured region (`bench::ClockedSpan`). `None` when a
/// round reads the counter more often or at another address, or the counter
/// ran backwards within one.
///
/// # Errors
/// The chain runs past the windows.
fn clocked_windows(windows: &[Window], chain: Chain) -> Result<Option<Vec<Window>>>
{
    let round = chain
        .start
        .checked_add(chain.period)
        .and_then(|end| windows.get(chain.start..end))
        .context("a chain past the windows")?;
    let sites = round.iter().map(|w| w.site).collect::<Vec<_>>();
    let same = windows
        .get(chain.start..)
        .unwrap_or_default()
        .chunks_exact(chain.period.max(1))
        .take(chain.rounds)
        .all(|round| round.iter().map(|w| w.site).eq(sites.iter().copied()));
    if chain.period != 2 || !same
    {
        return Ok(None);
    }
    Ok(chain_legs(windows, chain)?.and_then(|legs| legs.into_iter().nth(1)))
}

/// Give a chain ([`Group::Chain`]) to the next `2 * period` of `lines`, one
/// leg each, then `rest` to the lines after them; failing that, divide the
/// chain's windows as runs of one window each.
fn divide_chain(
    lines: &[Line],
    first: usize,
    windows: &[Window],
    chain: Chain,
    rest: &[Group],
    out: &mut Vec<Row>,
    miss: &mut Miss,
) -> Result<bool>
{
    let Chain {
        start,
        period,
        rounds,
    } = chain;
    let legs = chain_legs(windows, chain)?.unwrap_or_default();
    let mark = out.len();
    let mut kept = !legs.is_empty() && legs.len() <= lines.len();
    if legs.is_empty()
    {
        miss.note(first, || {
            format!("the chain of windows from {start} has a read before an earlier one's value")
        });
    }
    else if !kept
    {
        miss.note(first, || {
            format!(
                "the chain of windows from {start} has {} legs, past the lines left",
                legs.len()
            )
        });
    }
    for (line, (Line { key, summary, .. }, leg)) in (first..).zip(lines.iter().zip(&legs))
    {
        if !kept
        {
            break;
        }
        let n = usize::try_from(summary.n)?;
        let Some(warm_up) = leg.len().checked_sub(n)
        else
        {
            miss.note(line, || {
                format!("the chain of windows from {start} holds too few rounds")
            });
            kept = false;
            break;
        };
        let taken = leg.get(warm_up..).context("a chain leg past its rounds")?;
        let mut samples: Vec<u64> = taken.iter().map(|w| w.sample).collect();
        let got = bench::summarize(&mut samples);
        if got.as_ref() != Some(summary)
        {
            miss.note(line, || {
                format!(
                    "the chain of windows from {start}: leg {} of its last {n} rounds \
                     summarizes to {got:?}, not to the line's {summary:?}",
                    line.saturating_sub(first)
                )
            });
            kept = false;
            break;
        }
        out.push(Row {
            key: key.clone(),
            summary: *summary,
            warm_up,
            windows: taken.to_vec(),
        });
    }
    if kept
        && divide(
            lines.get(legs.len()..).unwrap_or_default(),
            first.saturating_add(legs.len()),
            windows,
            rest,
            out,
            miss,
        )?
    {
        return Ok(true);
    }
    out.truncate(mark);
    let end = start.saturating_add(period.saturating_mul(rounds));
    let singles: Vec<Group> = (start..end)
        .map(|i| Group::Loop(i..i.saturating_add(1)))
        .chain(rest.iter().cloned())
        .collect();
    divide(lines, first, windows, &singles, out, miss)
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn key(name: &str) -> Key
    {
        Key {
            bench: format!("ubench.{name}"),
            variant: String::new(),
            cpus: 1,
        }
    }

    const RECORD: &str = "seraph-path-account 1 x86_64
H 0 100:5
R 1000 0 10
H 1 1000:1 1002:3 ffffffff80000000:2
A 1002
R 1000 1 15
H 2 1000:1 1002:3
R 1000 2 19
R 2000 2 50
R 1000 2 23
";

    #[test]
    fn a_record_reads_into_its_reads_and_windows()
    {
        let record = Record::parse(RECORD).unwrap();
        assert_eq!(record.arch, GuestArch::X86_64);
        assert_eq!(record.reads.len(), 5);
        assert_eq!(record.reads[1].unretired, [0x1002]);
        let w = windows(&record, None, |pc| pc == 0x1000).unwrap();
        assert_eq!(
            w,
            [
                Window {
                    open: 0,
                    close: 1,
                    site: (0x1000, 0x1000),
                    values: (10, 15),
                    sample: 5
                },
                Window {
                    open: 2,
                    close: 4,
                    site: (0x1000, 0x1000),
                    values: (19, 23),
                    sample: 4
                },
            ]
        );
    }

    #[test]
    fn a_window_retires_its_segments_less_their_unretired_attempts()
    {
        let record = Record::parse(RECORD).unwrap();
        let one = record.retired(0, 1).unwrap();
        assert_eq!(
            one,
            BTreeMap::from([(0x1000, 1), (0x1002, 2), (0xffff_ffff_8000_0000, 2)])
        );
        assert_eq!(one.values().sum::<u64>(), 5);
        // A window across another program's read sums both segments.
        let two = record.retired(2, 4).unwrap();
        assert_eq!(two, BTreeMap::from([(0x1000, 2), (0x1002, 6)]));
        record.retired(1, 1).unwrap_err();
        record.retired(3, 9).unwrap_err();
    }

    #[test]
    fn a_read_run_twice_counts_its_attempt_in_the_window_it_opens()
    {
        // The read at 1000 opening the window ran twice; its attempt follows
        // it and the window retires it once.
        let record = Record::parse(
            "seraph-path-account 1 x86_64
H 0 100:5
R 1000 0 10
A 1000
H 1 1000:2 1002:3
R 1000 1 14
",
        )
        .unwrap();
        assert_eq!(
            record.retired(0, 1).unwrap(),
            BTreeMap::from([(0x1000, 1), (0x1002, 3)])
        );
    }

    #[test]
    fn malformed_records_are_refused()
    {
        Record::parse("R 1000 0 10\n").unwrap_err();
        Record::parse("seraph-path-account 1 x86_64\nR 1000 0 10\n").unwrap_err();
        Record::parse("seraph-path-account 1 x86_64\nH 0\nH 0\n").unwrap_err();
        Record::parse("seraph-path-account 1 x86_64\nseraph-path-account 1 x86_64\n").unwrap_err();
        // A partly written last line is left out.
        let cut = Record::parse("seraph-path-account 1 x86_64\nH 0 10:1\nR 1 0 1\nH 1 1").unwrap();
        assert_eq!(cut.reads.len(), 1);
        let unrun =
            Record::parse("seraph-path-account 1 x86_64\nH 0 10:1\nR 1 0 1\nA 20\nR 1 0 2\n")
                .unwrap();
        unrun.retired(0, 1).unwrap_err();
    }

    #[test]
    fn a_backwards_counter_is_refused()
    {
        let record =
            Record::parse("seraph-path-account 1 x86_64\nH 0\nR 1 0 9\nR 1 0 3\n").unwrap();
        windows(&record, None, |_| true).unwrap_err();
    }

    // Defect caught: a program that reads the counter after its last result
    // line (ktest's Tier I), whose windows no line takes, so no division held
    // and no row of ktest was accounted.
    #[test]
    fn the_reads_after_the_benchmarks_end_make_no_window()
    {
        // Two windows of a benchmark, then the function at 5000 runs and two
        // windows more, read at another site.
        let record = Record::parse(
            "seraph-path-account 1 x86_64
H 0 100:5
R 1000 0 10
H 1 1000:1 1002:4
R 1008 1 15
R 1000 0 20
R 1008 1 25
H 2 1008:1 5000:1 5004:7
R 6000 2 34
R 6000 1 39
H 3 5000:1
R 6000 3 40
R 6000 1 45
",
        )
        .unwrap();
        let end = record.first_read_after(0x5000);
        assert_eq!(end, Some(4));
        let lines = [line("a", &[5, 5])];
        rows(&lines, &windows(&record, None, |_| true).unwrap()).unwrap_err();
        let ws = windows(&record, end, |_| true).unwrap();
        assert_eq!(rows(&lines, &ws).unwrap()[0].windows, ws);
        // Windows before the end that no line takes are still refused.
        rows(&[], &ws).unwrap_err();
        // So is a read before it that opens a window none closes.
        windows(&record, Some(3), |_| true).unwrap_err();
        assert_eq!(record.first_read_after(0x7000), None);
    }

    fn window(site: u64, sample: u64) -> Window
    {
        Window {
            open: 0,
            close: 1,
            site: (site, site + 8),
            values: (0, sample),
            sample,
        }
    }

    fn summary(samples: &[u64]) -> Summary
    {
        bench::summarize(&mut samples.to_vec()).unwrap()
    }

    fn line(name: &str, samples: &[u64]) -> Line
    {
        Line {
            key: key(name),
            summary: summary(samples),
            threshold: None,
            clocked: false,
        }
    }

    fn clocked_line(name: &str, samples: &[u64]) -> Line
    {
        Line {
            clocked: true,
            ..line(name, samples)
        }
    }

    /// The windows of a loop that reads the counter at sites `site` to
    /// `site + 3`, outer, inner, inner, outer, in each of its windows, whose
    /// inner spans are `samples` and whose clock reads take 7 cycles each.
    fn clocked_at(site: u64, samples: &[u64]) -> Vec<Window>
    {
        let mut at = 0;
        let mut reads = Vec::new();
        for sample in samples
        {
            for (offset, span) in [0, 7, *sample, 7].into_iter().enumerate()
            {
                at += span;
                reads.push((reads.len(), site + offset as u64, at));
            }
        }
        let (pairs, _) = reads.as_chunks::<2>();
        pairs
            .iter()
            .map(|&[open, close]| Window::between(open, close).unwrap())
            .collect()
    }

    fn threshold_line(name: &str, samples: &[u64], threshold: u64) -> Line
    {
        Line {
            threshold: Some(threshold),
            ..line(name, samples)
        }
    }

    fn at(site: u64, samples: &[u64]) -> Vec<Window>
    {
        samples.iter().map(|&s| window(site, s)).collect()
    }

    #[test]
    fn rows_take_their_windows_in_turn()
    {
        let ws = [at(1, &[5, 6, 5]), at(2, &[9, 9])].concat();
        let lines = [line("a", &[5, 6, 5]), line("b", &[9, 9])];
        let got = rows(&lines, &ws).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got.first().unwrap().windows, ws[0..3]);
        assert_eq!(got[1].windows, ws[3..5]);
    }

    #[test]
    fn rows_of_one_loop_skip_an_equal_warm_up_each()
    {
        // Two lines of one site, two warm-up windows before each line's
        // samples, then a line of its own site with none.
        let ws = [at(1, &[90, 80, 5, 6, 5, 70, 60, 7, 8]), at(2, &[9, 9])].concat();
        let lines = [
            line("a", &[5, 6, 5]),
            line("b", &[7, 8]),
            line("c", &[9, 9]),
        ];
        let got = rows(&lines, &ws).unwrap();
        let spans: Vec<(usize, &[Window])> = got
            .iter()
            .map(|r| (r.warm_up, r.windows.as_slice()))
            .collect();
        assert_eq!(spans, [(2, &ws[2..5]), (2, &ws[7..9]), (0, &ws[9..11])]);
    }

    /// The windows of `rounds`, each the four reads of one round trip
    /// (values from a counter starting at 0, the reads at sites 1 to 4, the
    /// first round's middle two at 12 and 13, as a first round trip's handler
    /// reads on another path), as `windows` pairs them: the first two reads,
    /// then the last two.
    fn chain(rounds: &[[u64; 4]]) -> Vec<Window>
    {
        let mut ws = Vec::new();
        let mut at = 0u64;
        let mut index = 0usize;
        for (round, legs) in rounds.iter().enumerate()
        {
            let mut reads = Vec::new();
            for (site, leg) in (1u64..).zip([0].iter().chain(&legs[..3]))
            {
                let site = if round == 0 && (site == 2 || site == 3)
                {
                    site + 10
                }
                else
                {
                    site
                };
                at += leg;
                reads.push((index, site, at));
                index += 1;
            }
            ws.push(Window::between(reads[0], reads[1]).unwrap());
            ws.push(Window::between(reads[2], reads[3]).unwrap());
            at += legs[3];
        }
        ws
    }

    // Defect caught: a benchmark whose loop reads the counter four times per
    // iteration (fault_round_trip's legs) divided as runs of one site, each
    // one window long, so no division held and no row of it was accounted.
    #[test]
    fn a_chain_of_reads_gives_each_leg_and_the_total_its_row()
    {
        // One warm-up round trip, then three; then a loop line of its own site.
        let trips = [
            [50, 60, 70, 9],
            [5, 10, 20, 9],
            [6, 11, 21, 9],
            [5, 12, 20, 9],
        ];
        let ws = [chain(&trips), at(9, &[3, 3])].concat();
        let lines = [
            line("f leg=delivery", &[5, 6, 5]),
            line("f leg=handler", &[10, 11, 12]),
            line("f leg=resume", &[20, 21, 20]),
            line("f leg=total", &[35, 38, 37]),
            line("g", &[3, 3]),
        ];
        let got = rows(&lines, &ws).unwrap();
        let spans: Vec<(usize, Vec<u64>)> = got
            .iter()
            .map(|r| (r.warm_up, r.windows.iter().map(|w| w.sample).collect()))
            .collect();
        assert_eq!(
            spans,
            [
                (1, vec![5, 6, 5]),
                (1, vec![10, 11, 12]),
                (1, vec![20, 21, 20]),
                (1, vec![35, 38, 37]),
                (0, vec![3, 3]),
            ]
        );
        // The handler leg spans the first window's closing read to the
        // second's opening one, the total the round's first read to its last.
        let handler = &got[1].windows[0];
        assert_eq!((handler.open, handler.close), (5, 6));
        let total = &got[3].windows[0];
        assert_eq!((total.open, total.close), (4, 7));
    }

    // Defect caught: windows that only look like a chain (two loops of one
    // window each, alternating) refused instead of divided as runs.
    #[test]
    fn windows_that_divide_as_no_chain_divide_as_runs()
    {
        let ws = chain(&[[4, 1, 7, 1], [4, 1, 7, 1]]);
        let lines = [
            line("a", &[4]),
            line("b", &[7]),
            line("c", &[4]),
            line("d", &[7]),
        ];
        let got = rows(&lines, &ws).unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got[3].windows[0].sample, 7);
    }

    // Defect caught: a benchmark that keeps only the windows a tick fell in
    // (ktest.timer_tick) divided as a loop whose samples are its last n
    // windows, so no division held and no row of ktest was accounted.
    #[test]
    fn a_threshold_line_takes_the_last_windows_of_its_run_past_the_threshold()
    {
        // Calibration windows (one a tick lengthened), then the measured
        // windows, three of them past the threshold; then a loop line.
        let ws = [
            at(1, &[4, 90, 4, 5, 4, 80, 4, 4, 70, 5, 75]),
            at(2, &[9, 9]),
        ]
        .concat();
        let lines = [threshold_line("t", &[80, 70, 75], 32), line("g", &[9, 9])];
        let got = rows(&lines, &ws).unwrap();
        let spans: Vec<(usize, Vec<u64>)> = got
            .iter()
            .map(|r| (r.warm_up, r.windows.iter().map(|w| w.sample).collect()))
            .collect();
        assert_eq!(spans, [(1, vec![80, 70, 75]), (0, vec![9, 9])]);
    }

    // Defect guarded: a row whose windows are checked against the clock, which
    // reads the counter on both sides of each clock read, divided by the pairs
    // of its reads, so that no division held and no row of ubench was accounted.
    #[test]
    fn clocked_lines_take_the_inner_span_of_each_of_their_windows()
    {
        // A plain loop, two clocked lines of one loop with two warm-up windows
        // each, a clocked line of its own, then a plain loop again.
        let ws = [
            at(20, &[3, 4]),
            clocked_at(1, &[90, 80, 5, 6, 5, 70, 60, 8, 7, 8]),
            clocked_at(30, &[40, 11, 12]),
            at(40, &[9, 9]),
        ]
        .concat();
        let lines = [
            line("a", &[3, 4]),
            clocked_line("b", &[5, 6, 5]),
            clocked_line("c", &[8, 7, 8]),
            clocked_line("d", &[11, 12]),
            line("e", &[9, 9]),
        ];
        let got = rows(&lines, &ws).unwrap();
        let spans: Vec<(usize, Vec<u64>)> = got
            .iter()
            .map(|r| (r.warm_up, r.windows.iter().map(|w| w.sample).collect()))
            .collect();
        assert_eq!(
            spans,
            [
                (0, vec![3, 4]),
                (2, vec![5, 6, 5]),
                (2, vec![8, 7, 8]),
                (1, vec![11, 12]),
                (0, vec![9, 9]),
            ]
        );
        // The window opens at the round's second read and closes at its third:
        // the third round's reads are 8 to 11.
        let sample = &got[1].windows[0];
        assert_eq!((sample.open, sample.close), (9, 10));
        assert_eq!(sample.site, (2, 3));
    }

    #[test]
    fn a_clocked_line_takes_no_other_form_and_no_other_line_takes_it()
    {
        // A clocked line over plain windows, and a plain line over clocked ones.
        rows(&[clocked_line("a", &[5, 6])], &at(1, &[5, 6])).unwrap_err();
        rows(&[line("a", &[5, 6])], &clocked_at(1, &[5, 6])).unwrap_err();
        // A round whose inner reads are at other addresses.
        let mut ws = clocked_at(1, &[5, 6, 5]);
        ws[2].site.1 = 50;
        rows(&[clocked_line("a", &[5, 6, 5])], &ws).unwrap_err();
        // A sample the line does not report.
        rows(&[clocked_line("a", &[5, 7])], &clocked_at(1, &[5, 6])).unwrap_err();
    }

    #[test]
    fn clocked_windows_cut_short_are_refused()
    {
        let lines = [clocked_line("a", &[5, 6, 5]), line("b", &[9, 9])];
        let whole = clocked_at(1, &[5, 6, 5]);
        rows(&lines, &[whole.clone(), at(20, &[9, 9])].concat()).unwrap();
        // The last round without its closing two reads.
        rows(&lines, &[&whole[..5], &at(20, &[9, 9])].concat()).unwrap_err();
        // The first round without its opening two.
        rows(&lines, &[&whole[1..], &at(20, &[9, 9])].concat()).unwrap_err();
    }

    #[test]
    fn a_threshold_line_with_too_few_windows_past_its_threshold_is_refused()
    {
        // Two windows past the threshold for a line of three samples.
        let ws = at(1, &[4, 80, 4, 4, 70, 5]);
        rows(&[threshold_line("t", &[80, 70, 75], 32)], &ws).unwrap_err();
        // Three past it, but not the line's samples.
        let ws = at(1, &[4, 80, 4, 71, 70, 5]);
        rows(&[threshold_line("t", &[80, 70, 75], 32)], &ws).unwrap_err();
    }

    #[test]
    fn rows_whose_windows_do_not_summarize_to_the_line_are_refused()
    {
        // One window short.
        let ws = [at(1, &[5, 6, 5]), at(2, &[9])].concat();
        let lines = [line("a", &[5, 6, 5]), line("b", &[9, 9])];
        rows(&lines, &ws).unwrap_err();
        // Misaligned: the line's samples are not the run's last windows.
        let ws = at(1, &[6, 5, 9, 1]);
        let lines = [line("a", &[6, 5, 9])];
        rows(&lines, &ws).unwrap_err();
        // A run that no line takes.
        let ws = [at(1, &[5, 6, 5]), at(2, &[9, 9])].concat();
        let lines = [line("a", &[5, 6, 5])];
        rows(&lines, &ws).unwrap_err();
    }
}
