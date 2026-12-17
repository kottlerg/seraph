// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/stall_record.rs

//! The stall record: what the host sees of a virtio-blk request the guest's
//! driver logs as still in flight 5 s after its submission
//! (services/drivers/virtio/blk/README.md § Slow requests).
//!
//! The driver checks its used ring at least once a second whatever signals
//! it, so its in-flight line already says the device had published no
//! completion: the request is QEMU's. The guest cannot see further, and the
//! record names the layer that holds it, from three sources read at the line:
//!
//! - the queue state of each `virtio-blk` device (QMP
//!   `x-query-virtio-queue-status` and `x-query-virtio-queue-element` on queue
//!   0): requests the device took and has not completed (`inuse`), the
//!   driver's available index as the device reads it now, the device's own
//!   (`last-avail-idx`), and its used index;
//! - the name, scheduler state and wait channel of each thread of the QEMU
//!   process (`/proc/<pid>/task`): a block-layer worker blocked in the host
//!   kernel shows its wait;
//! - the host's I/O pressure (`/proc/pressure/io`) and its dirty and
//!   writeback page counts (`/proc/meminfo`).
//!
//! [`Reading`] states what the queue state means. `cargo xtask run` takes the
//! record from its live scan of a run's log ([`Watch`]) and keeps it beside
//! the run's kept log; the `blk-stall` case takes it of the request its
//! throttle holds, a block-layer stall by construction, and requires
//! [`Reading::Held`]. Taking a record never changes a run's outcome: a query
//! that fails is recorded as failed.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use crate::qmp;

/// The virtio-blk driver's label and the text of its line for a request
/// still in flight 5 s after its submission, which [`is_in_flight_line`]
/// matches under the label of any instance of the driver's name
/// (`[virtio-blk]`, `[virtio-blk#2]`): a second disk's driver, or a
/// restarted one, is a later instance (`services/logd/docs/sinks.md`
/// § Display names). Kept in sync with `services/drivers/virtio/blk`
/// (`log_in_flight`).
const IN_FLIGHT_LABEL: &str = "[virtio-blk";
const IN_FLIGHT_TEXT: &str = "] request in flight: ";

/// The name QEMU's `x-query-virtio` gives a virtio-blk device.
const VIRTIO_BLK: &str = "virtio-blk";

/// The device's request queue, the only queue the driver uses.
const REQUEST_QUEUE: u16 = 0;

/// Suffix of the stall record kept beside a run's log: `<name>.log` has
/// `<name>.stall.txt`.
pub const RECORD_SUFFIX: &str = ".stall.txt";

/// The queue state of one virtio-blk device, as QEMU reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueState
{
    /// The device's QOM path.
    pub path: String,
    /// Requests the device took from the ring and has not completed.
    pub inuse: u64,
    /// The device's next available-ring index to take; `None` when QEMU
    /// does not report it.
    pub last_avail: Option<u64>,
    /// The driver's available index as the device reads it at the query;
    /// `None` when the element query failed.
    pub avail: Option<u64>,
    /// The device's used index.
    pub used: u64,
}

/// What the queue state says of the request the driver waits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading
{
    /// The device took the request and has not completed it: QEMU's block
    /// layer holds it, waiting on the host.
    Held,
    /// The ring holds a request the device has not taken: the device missed
    /// the driver's notification, or read the ring wrong.
    NotTaken,
    /// The device holds no request and the ring holds none it has not taken:
    /// the request completed between the driver's check and the record.
    Completed,
    /// The queue state is missing or reads as none of the above.
    Unknown,
}

impl Reading
{
    /// The reading's line in a record and a run's note.
    pub fn describe(self) -> &'static str
    {
        match self
        {
            Self::Held =>
            {
                "held: the device took the request and has not completed it, so QEMU's block \
                 layer holds it (see the threads' waits and the host's I/O below)"
            }
            Self::NotTaken =>
            {
                "not taken: the ring holds a request the device has not taken, so the device \
                 missed its notification or read the ring wrong"
            }
            Self::Completed =>
            {
                "completed: the device holds no request and the ring holds none it has not \
                 taken, so the request completed after the driver's check"
            }
            Self::Unknown => "unknown: the queue state is missing or reads as no known case",
        }
    }
}

impl QueueState
{
    /// The reading of this device's queue state.
    pub fn reading(&self) -> Reading
    {
        if self.inuse > 0
        {
            return Reading::Held;
        }
        match (self.last_avail, self.avail)
        {
            (Some(last), Some(avail)) if avail != last => Reading::NotTaken,
            (Some(last), Some(_)) if last == self.used => Reading::Completed,
            _ => Reading::Unknown,
        }
    }
}

/// The reading of a machine's virtio-blk devices: a device that holds a
/// request names the layer, then one whose ring holds a request it has not
/// taken; the request completed only when every device reads so.
pub fn overall(queues: &[QueueState]) -> Reading
{
    let readings: Vec<Reading> = queues.iter().map(QueueState::reading).collect();
    [Reading::Held, Reading::NotTaken, Reading::Unknown]
        .into_iter()
        .find(|r| readings.contains(r))
        .unwrap_or(
            if readings.is_empty()
            {
                Reading::Unknown
            }
            else
            {
                Reading::Completed
            },
        )
}

/// One thread of the QEMU process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostThread
{
    pub tid: String,
    pub name: String,
    /// The scheduler state letter (`R`, `S`, `D`, ...).
    pub state: char,
    /// The kernel function the thread waits in, `0` when it waits in none.
    pub wchan: String,
}

/// What the host showed when the record was taken.
#[derive(Debug)]
pub struct Record
{
    /// The driver's in-flight line, as the log holds it.
    pub line: String,
    /// Each virtio-blk device's queue state, or why the query failed.
    pub queues: Result<Vec<QueueState>, String>,
    pub threads: Vec<HostThread>,
    /// `/proc/pressure/io`'s lines; `None` when the host has no such file.
    pub io_pressure: Option<String>,
    /// `/proc/meminfo`'s `Dirty` and `Writeback` lines.
    pub memory: Vec<String>,
}

impl Record
{
    /// The record's reading: [`overall`] of its queue states,
    /// [`Reading::Unknown`] when their query failed.
    pub fn reading(&self) -> Reading
    {
        self.queues
            .as_ref()
            .map_or(Reading::Unknown, |q| overall(q))
    }

    /// The record as the text kept beside a run's log.
    pub fn render(&self) -> String
    {
        let mut out = vec![
            "virtio-blk stall record".to_owned(),
            format!("guest: {}", self.line.trim()),
            format!("reading: {}", self.reading().describe()),
        ];
        match &self.queues
        {
            Ok(queues) if queues.is_empty() => out.push("queue: no virtio-blk device".to_owned()),
            Ok(queues) => out.extend(queues.iter().map(queue_line)),
            Err(err) => out.push(format!("queue: query failed: {err}")),
        }
        out.extend(self.threads.iter().map(|t| {
            format!(
                "thread: tid={} name={} state={} wchan={}",
                t.tid, t.name, t.state, t.wchan
            )
        }));
        match &self.io_pressure
        {
            Some(text) => out.extend(text.lines().map(|l| format!("host: io {}", l.trim()))),
            None => out.push("host: io pressure not available".to_owned()),
        }
        out.extend(self.memory.iter().map(|l| format!("host: {l}")));
        let mut text = out.join("\n");
        text.push('\n');
        text
    }
}

/// A queue state's line in a record.
fn queue_line(q: &QueueState) -> String
{
    let opt = |v: Option<u64>| v.map_or_else(|| "none".to_owned(), |v| v.to_string());
    format!(
        "queue: path={} inuse={} last-avail-idx={} avail-idx={} used-idx={} reading={:?}",
        q.path,
        q.inuse,
        opt(q.last_avail),
        opt(q.avail),
        q.used,
        q.reading()
    )
}

/// Where a record is taken: the QEMU process and a QMP socket no other
/// client holds.
#[derive(Clone, Debug)]
pub struct Probe
{
    pub qemu_pid: u32,
    pub socket: PathBuf,
}

/// Take the record of the stall the driver's line `line` reports.
pub fn take(probe: &Probe, line: &str) -> Record
{
    // The host's state first: the QMP queries wait on QEMU's main loop,
    // which may be the layer that stalls, and must not delay it.
    let threads = qemu_threads(probe.qemu_pid);
    let io_pressure = std::fs::read_to_string("/proc/pressure/io").ok();
    let memory = std::fs::read_to_string("/proc/meminfo")
        .map_or_else(|_| Vec::new(), |text| memory_lines(&text));
    Record {
        line: line.to_owned(),
        queues: queue_states(&probe.socket).map_err(|e| format!("{e:#}")),
        threads,
        io_pressure,
        memory,
    }
}

/// Each virtio-blk device's queue state, over QMP at `socket`.
fn queue_states(socket: &Path) -> crate::error::Result<Vec<QueueState>>
{
    let devices = qmp::x_query_virtio(socket)?;
    let mut found = Vec::new();
    for path in device_paths(&devices, VIRTIO_BLK)
    {
        let (status, element) = qmp::x_query_virtio_queue(socket, &path, REQUEST_QUEUE)?;
        let state = queue_state(&path, &status, element.as_deref().ok())
            .ok_or_else(|| crate::error::Error::msg(format!("unread queue status: {status}")))?;
        found.push(state);
    }
    Ok(found)
}

/// The QOM path of each device `x-query-virtio`'s reply `reply` names
/// `name`.
fn device_paths(reply: &str, name: &str) -> Vec<String>
{
    reply
        .split('}')
        .filter(|entry| qmp::string_field(entry, "name") == Some(name))
        .filter_map(|entry| qmp::string_field(entry, "path").map(str::to_owned))
        .collect()
}

/// The queue state of the device at `path` from its
/// `x-query-virtio-queue-status` reply `status` and its
/// `x-query-virtio-queue-element` reply `element`, `None` when the element
/// query failed; `None` when `status` lacks a field every reply carries.
fn queue_state(path: &str, status: &str, element: Option<&str>) -> Option<QueueState>
{
    let avail = element
        .and_then(|e| e.split_once("\"avail\""))
        .and_then(|(_, rest)| qmp::number_field(rest, "idx"));
    Some(QueueState {
        path: path.to_owned(),
        inuse: qmp::number_field(status, "inuse")?,
        last_avail: qmp::number_field(status, "last-avail-idx"),
        avail,
        used: qmp::number_field(status, "used-idx")?,
    })
}

/// Each thread of process `pid`, as `/proc/<pid>/task` shows it; empty when
/// the process is gone.
fn qemu_threads(pid: u32) -> Vec<HostThread>
{
    let task = PathBuf::from(format!("/proc/{pid}/task"));
    let Ok(entries) = std::fs::read_dir(&task)
    else
    {
        return Vec::new();
    };
    let mut threads: Vec<HostThread> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let dir = entry.path();
            let tid = entry.file_name().to_string_lossy().into_owned();
            let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
            let (name, state) = stat_name_state(&stat)?;
            let wchan = std::fs::read_to_string(dir.join("wchan"))
                .map_or_else(|_| "unreadable".to_owned(), |w| w.trim().to_owned());
            Some(HostThread {
                tid,
                name,
                state,
                wchan,
            })
        })
        .collect();
    threads.sort_by(|a, b| a.tid.cmp(&b.tid));
    threads
}

/// The name and state letter of a `/proc/<pid>/task/<tid>/stat` line: the
/// name lies between the first `(` and the last `)`, since it may hold
/// either, and the state follows the last.
fn stat_name_state(stat: &str) -> Option<(String, char)>
{
    let (_, rest) = stat.split_once('(')?;
    let (name, after) = rest.rsplit_once(')')?;
    let state = after.trim_start().chars().next()?;
    Some((name.to_owned(), state))
}

/// The `Dirty` and `Writeback` lines of `/proc/meminfo`'s text `text`,
/// whitespace collapsed.
fn memory_lines(text: &str) -> Vec<String>
{
    text.lines()
        .filter(|l| l.starts_with("Dirty:") || l.starts_with("Writeback:"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// A live scan of a run's log for the driver's in-flight line, which takes
/// the record on a thread of its own at the first, so the scan never waits
/// on it. Reads only what the log gained since the last poll.
pub struct Watch
{
    log: PathBuf,
    offset: u64,
    /// The last, unterminated line read so far.
    carry: Vec<u8>,
    /// Where to take the record; `None` once it is being taken.
    probe: Option<Probe>,
    /// The thread's name.
    name: String,
    taken: Option<JoinHandle<Record>>,
}

impl Watch
{
    /// A watch of the log at `log` that takes its record at `probe` on a
    /// thread named `name`.
    pub fn new(log: &Path, probe: Probe, name: String) -> Self
    {
        Self {
            log: log.to_owned(),
            offset: 0,
            carry: Vec::new(),
            probe: Some(probe),
            name,
            taken: None,
        }
    }

    /// Read what the log gained and, at the first in-flight line, start
    /// taking the record. Best-effort: a read that fails is tried again at
    /// the next poll.
    pub fn poll(&mut self)
    {
        if self.probe.is_none()
        {
            return;
        }
        let Some(appended) = self.read_appended()
        else
        {
            return;
        };
        let Some(line) = first_in_flight_line(&mut self.carry, &appended)
        else
        {
            return;
        };
        let Some(probe) = self.probe.take()
        else
        {
            return;
        };
        match thread::Builder::new()
            .name(self.name.clone())
            .spawn(move || take(&probe, &line))
        {
            Ok(handle) => self.taken = Some(handle),
            Err(err) => eprintln!("{}: taking the stall record: {err}", self.name),
        }
    }

    /// The bytes the log gained since the last read, `None` when it gained
    /// none or cannot be read.
    fn read_appended(&mut self) -> Option<Vec<u8>>
    {
        let len = std::fs::metadata(&self.log).ok()?.len();
        if len <= self.offset
        {
            return None;
        }
        let mut file = File::open(&self.log).ok()?;
        file.seek(SeekFrom::Start(self.offset)).ok()?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).ok()?;
        let read = u64::try_from(buf.len()).ok()?;
        self.offset = self.offset.saturating_add(read);
        Some(buf)
    }

    /// The record, once its thread has ended; `None` when the log held no
    /// in-flight line or the thread panicked.
    pub fn finish(self) -> Option<Record>
    {
        self.taken?.join().ok()
    }
}

/// Whether `line` is a virtio-blk driver's in-flight line, under the label
/// of any instance of its name.
fn is_in_flight_line(line: &str) -> bool
{
    line.match_indices(IN_FLIGHT_LABEL).any(|(at, _)| {
        let rest = line
            .get(at..)
            .and_then(|from| from.strip_prefix(IN_FLIGHT_LABEL))
            .unwrap_or_default();
        let rest = match rest.strip_prefix('#')
        {
            // A number of at least one digit.
            Some(n) if n.starts_with(|c: char| c.is_ascii_digit()) =>
            {
                n.trim_start_matches(|c: char| c.is_ascii_digit())
            }
            Some(_) => return false,
            None => rest,
        };
        rest.starts_with(IN_FLIGHT_TEXT)
    })
}

/// The first complete in-flight line ([`is_in_flight_line`]) in `carry` followed by
/// `appended`. The unterminated last line stays in `carry` for the next
/// call; every line before it is dropped.
fn first_in_flight_line(carry: &mut Vec<u8>, appended: &[u8]) -> Option<String>
{
    carry.extend_from_slice(appended);
    let end = carry.iter().rposition(|&b| b == b'\n')?;
    let rest = carry.split_off(end.saturating_add(1));
    let complete = std::mem::replace(carry, rest);
    String::from_utf8_lossy(&complete)
        .lines()
        .find(|l| is_in_flight_line(l))
        .map(|l| l.trim_end_matches('\r').to_owned())
}

/// The path of the stall record beside `log`.
pub fn record_path(log: &Path) -> PathBuf
{
    let stem = log
        .file_name()
        .and_then(|name| name.to_str())
        .map_or("", |name| name.strip_suffix(".log").unwrap_or(name));
    log.with_file_name(format!("{stem}{RECORD_SUFFIX}"))
}

#[cfg(test)]
mod tests
{
    use super::*;

    const LINE: &str = "[   87.143363] WARN   [virtio-blk] request in flight: write blocks=2 sector=212452 \
         badge=0x1000000000000002 time=5000 ms";

    fn state(inuse: u64, last_avail: Option<u64>, avail: Option<u64>, used: u64) -> QueueState
    {
        QueueState {
            path: "/machine/peripheral-anon/device[1]/virtio-backend".to_owned(),
            inuse,
            last_avail,
            avail,
            used,
        }
    }

    #[test]
    fn a_request_the_device_took_reads_held_whatever_the_indices_say()
    {
        assert_eq!(state(1, Some(7), Some(7), 6).reading(), Reading::Held);
        assert_eq!(state(1, None, None, 6).reading(), Reading::Held);
    }

    #[test]
    fn an_available_request_the_device_has_not_taken_reads_not_taken()
    {
        assert_eq!(state(0, Some(6), Some(7), 6).reading(), Reading::NotTaken);
    }

    #[test]
    fn an_idle_queue_reads_completed_and_a_missing_index_unknown()
    {
        assert_eq!(state(0, Some(7), Some(7), 7).reading(), Reading::Completed);
        assert_eq!(state(0, Some(7), None, 7).reading(), Reading::Unknown);
        assert_eq!(state(0, Some(7), Some(7), 6).reading(), Reading::Unknown);
    }

    #[test]
    fn the_overall_reading_names_a_holding_device_before_an_idle_one()
    {
        let idle = state(0, Some(3), Some(3), 3);
        assert_eq!(
            overall(&[idle.clone(), state(1, Some(4), Some(4), 3)]),
            Reading::Held
        );
        assert_eq!(
            overall(&[idle.clone(), state(0, Some(3), Some(4), 3)]),
            Reading::NotTaken
        );
        assert_eq!(overall(&[idle.clone(), idle]), Reading::Completed);
        assert_eq!(overall(&[]), Reading::Unknown);
    }

    #[test]
    fn device_paths_are_those_of_the_named_devices()
    {
        let reply = r#"{"return": [{"path": "/machine/peripheral-anon/device[3]/virtio-backend", "name": "virtio-rng"}, {"path": "/machine/peripheral-anon/device[1]/virtio-backend", "name": "virtio-blk"}]}"#;
        assert_eq!(
            device_paths(reply, VIRTIO_BLK),
            vec!["/machine/peripheral-anon/device[1]/virtio-backend".to_owned()]
        );
    }

    #[test]
    fn a_queue_state_is_read_from_the_status_and_the_avail_index_of_the_element()
    {
        let status = r#"{"return": {"name": "virtio-blk", "queue-index": 0, "inuse": 1, "vring-num": 4, "vring-num-default": 256, "vring-align": 4096, "vring-desc": 1, "vring-avail": 2, "vring-used": 3, "last-avail-idx": 12, "shadow-avail-idx": 12, "used-idx": 11, "signalled-used": 11, "signalled-used-valid": true}}"#;
        let element = r#"{"return": {"index": 2, "name": "virtio-blk", "descs": [{"addr": 1, "len": 16, "flags": ["next"]}], "avail": {"flags": 0, "idx": 12, "ring": 2}, "used": {"flags": 0, "idx": 11}}}"#;
        let path = "/machine/peripheral-anon/device[1]/virtio-backend";
        assert_eq!(
            queue_state(path, status, Some(element)),
            Some(QueueState {
                path: path.to_owned(),
                inuse: 1,
                last_avail: Some(12),
                avail: Some(12),
                used: 11,
            })
        );
        assert_eq!(queue_state(path, status, None).and_then(|q| q.avail), None);
        assert_eq!(queue_state(path, r#"{"return": {"inuse": 1}}"#, None), None);
    }

    #[test]
    fn a_thread_name_holding_parentheses_and_spaces_keeps_its_state()
    {
        assert_eq!(
            stat_name_state("4242 (qemu (worker) 1) D 1 2 3"),
            Some(("qemu (worker) 1".to_owned(), 'D'))
        );
        assert_eq!(stat_name_state("4242 qemu D"), None);
    }

    #[test]
    fn memory_lines_keep_dirty_and_writeback_alone()
    {
        let meminfo =
            "MemFree:  100 kB\nDirty:      2048 kB\nWriteback:    16 kB\nWritebackTmp: 0 kB\n";
        assert_eq!(
            memory_lines(meminfo),
            vec!["Dirty: 2048 kB", "Writeback: 16 kB"]
        );
    }

    #[test]
    fn an_in_flight_line_matches_under_any_instance_label_of_the_driver()
    {
        assert!(is_in_flight_line(LINE));
        assert!(is_in_flight_line(
            &LINE.replace("[virtio-blk]", "[virtio-blk#2]")
        ));
        assert!(!is_in_flight_line(
            &LINE.replace("[virtio-blk]", "[virtio-blk#]")
        ));
        assert!(!is_in_flight_line(
            &LINE.replace("[virtio-blk]", "[virtio-blkx]")
        ));
        assert!(!is_in_flight_line(
            "[   87.1] WARN   [virtio-blk] slow request: write blocks=2"
        ));
    }

    #[test]
    fn an_in_flight_line_split_across_reads_is_found_once_complete()
    {
        let mut carry = Vec::new();
        let (head, tail) = LINE.split_at(40);
        let first = format!("[   82.1] INFO   [logd] reclaim\r\n{head}");
        assert_eq!(first_in_flight_line(&mut carry, first.as_bytes()), None);
        assert_eq!(carry, head.as_bytes());
        let second = format!("{tail}\r\n[   92.1] WARN   [vfsd] root fs");
        assert_eq!(
            first_in_flight_line(&mut carry, second.as_bytes()),
            Some(LINE.to_owned())
        );
        assert_eq!(carry, b"[   92.1] WARN   [vfsd] root fs");
    }

    #[test]
    fn a_record_whose_query_failed_reads_unknown_and_says_why()
    {
        let record = Record {
            line: LINE.to_owned(),
            queues: Err("connecting to QMP socket failed".to_owned()),
            threads: vec![HostThread {
                tid: "4243".to_owned(),
                name: "worker".to_owned(),
                state: 'D',
                wchan: "balance_dirty_pages".to_owned(),
            }],
            io_pressure: Some("some avg10=12.00 avg60=3.00 avg300=1.00 total=1\n".to_owned()),
            memory: vec!["Dirty: 2048 kB".to_owned()],
        };
        assert_eq!(record.reading(), Reading::Unknown);
        let text = record.render();
        for want in [
            "queue: query failed: connecting to QMP socket failed",
            "thread: tid=4243 name=worker state=D wchan=balance_dirty_pages",
            "host: io some avg10=12.00",
            "host: Dirty: 2048 kB",
        ]
        {
            assert!(text.contains(want), "{want:?} not in {text}");
        }
    }

    #[test]
    fn a_record_sits_beside_its_log()
    {
        assert_eq!(
            record_path(Path::new("/s/riscv64-4cpu-1.log")),
            PathBuf::from("/s/riscv64-4cpu-1.stall.txt")
        );
    }
}
