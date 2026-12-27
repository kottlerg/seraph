# shared/log-follow

The reader's side of logd's query interface, shared by the programs that follow the log: the slot
table that names each entry's sender, the ascending walk of the history with the gaps it finds,
and the follower's kernel objects.

---

## Overview

A program that follows logd's journal from outside logd (an external sink,
[services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) § External sinks) reads it
through the query interface
([services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) § Queries and
§ Subscriptions). Every exchange with logd goes through a `Call`, the IPC call on
the authority the program holds, so the crate's logic runs on the host against replies a test
builds. A reply is judged before it is read: a page or a sink's entry carries no capability, and a
subscription's reply exactly its token and its words (`ipc::log_query::Subscribed::take`). Any other
is `Error::Malformed`, and each capability it delivered is deleted.

- `Slots` holds the slots `QUERY_SLOTS` reported, by slot serial, which a history entry names its
  sender by. `resolve` reads the whole table again when it lacks an entry's serial or holds the
  slot at a name generation below the entry's; each read replaces the table held, so a reader that
  runs for the whole boot holds no more slots than logd does. A serial still absent is the unnamed
  sender's, and is remembered as absent until the next read, since logd never reuses a serial
  within an instance and drops a slot with its entries. Each slot carries its state, its owner
  (`logd_codec::origin::OwnerKey`), and, for a slot of a session's origin, the session's profile
  name, both read with `QUERY_ORIGIN` once per session reference on each read of the table; an
  origin logd no longer keeps reads as `UNKNOWN_PROFILE` (`?`) and no owner, so its sender renders
  as `[?:name]` and its `origin` field as `?`. A slot of reference 0 is the system's, one marked
  `unowned` is of no origin, and a previous slot's previous origin gives its owner and no profile
  ([services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) § Session origin).
- `read_up` walks the history oldest first from a cursor, with the instance's epoch, each page's
  request made by the caller (a filter of its own, or none). It hands each entry to the caller's
  `Page` with its slot and the number of `seq`s missing between it and the entry before it, or the
  cursor for the first: on an unfiltered walk on an authority that reads the whole history
  (`logd.query`, `logd.follow`), the entries the history evicted before the reader reached them; on
  a session's `logd.read`, also those its read scope hides, which are no loss. A page is written,
  and the cursor moved past it, only once it is the instance's: `QUERY_SLOTS` carries no epoch, so a
  page whose senders read the table again is confirmed by asking its request again with the epoch. A
  walk that fails resumes after the last page it wrote.
- `Follower` holds the Notification logd signals, the event queue the subscription token's
  sole-reference observer posts to, and the wait set of the two. `subscribe` ends the
  subscription held and makes a new one; `wait` returns on a signal, or once the current
  subscription's token has fallen to the follower's reference. `Error::ends_instance` says
  whether a failed call means the logd instance has ended: a read refused `QUERY_STALE`, or a
  call logd's death interrupted. The follower makes the syscalls and funds the objects through
  `std::os::seraph`, so it compiles only for seraph (`src/follower.rs`, under
  `cfg(target_os = "seraph")`).

### Host tests

The walk and the table are host-tested against `fake::Logd`, logd's side of the query and
sink-control labels answered with logd's own page builders (`logd_codec::query`), and of
`QUERY_ORIGIN` and `QUERY_SLOT_IDENTITY`: a walk across page
boundaries, the gap counts at the start, inside a page and across pages, the confirmation of a page
whose senders read the table, the resumption of a failed walk, and the table read again once per
unknown serial or newer generation, each read replacing the table held, and a session slot's
profile and owner read once per reference, a previous slot's owner and no profile. The `fake`
feature gives the same fake to the host tests of the crates that follow the log; no image build
enables it. The crate depends on `shared/ipc`, `services/logd/codec` (for `OwnerKey` and, under
`fake`, the page builders), `abi/syscall` and, on seraph, `shared/syscall`.

---

## Source Layout

```
shared/log-follow/
├── Cargo.toml
├── README.md
├── clippy.toml                 # The root's frame threshold: a std crate
└── src/
    ├── lib.rs                  # Call, Error, Slots, the ascending walk and its Page
    ├── follower.rs             # Follower: subscription, signal and end wait (seraph only)
    └── fake.rs                 # A fake logd for host tests (feature `fake`)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) | The query labels, the slot table, and subscriptions |
| [services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) | External sinks: what a follower reads and how it resolves a sender |
| [apps/log/README.md](../../apps/log/README.md) | `log`, which shows and follows the history |

---

## Summarized By

None
