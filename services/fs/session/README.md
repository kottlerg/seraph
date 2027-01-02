# services/fs/session

The sessions, opens and lent pages of a filesystem driver, all in pages each session's client
pays for: the part of the fs-driver protocol every driver serves the same way.

---

## Overview

A filesystem driver serves `FS_SESSION`, `FS_OPEN`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY` and
`FS_CLOSE` ([fs-driver-protocol.md](../docs/fs-driver-protocol.md) § Label 18 to § Label 23)
around state that does not depend on its filesystem: a session per client, charged to a memmgr
node the client names; an open per `FS_OPEN`, made in a session; the page each `FS_READ_MEMORY`
lends, a copy of the file's bytes; and the end of a session,
with its opens and pages, once its client holds no copy of its liveness cap. This crate keeps
that state and makes the calls it needs. The driver keeps its storage, its node table, its
service loop, its driver lock and the reply of each request.

The crate owns:

- The records: `pool::SessionPool` keeps every session, open and lent-page record in pages the
  driver maps, a session's pages charged to its client's node; its id index lies in pages of a
  second source the driver gives it (`paged::PageSource`).
- The charged pages: `charged::request_page` asks memmgr for a one-page grant charged through a node
  handle (`REQUEST_CHARGE_NODE`): a session's client's charge-only handle for its records and lent
  pages, or the full handle of the driver's own node for the driver's tables, whose copies memmgr
  then leaves to their holders at the driver's death rather than revoking them.
  `charged::PageWindow` maps it into a window of the driver's address space, and
  `charged::release_page` gives it back (`RELEASE_MEMORY_CAPS`).
- The table: `sessions::Sessions` puts the pool behind the operations a driver calls under one
  lock, and makes the cap calls each takes (the liveness inquiry, the revocation of a client's cap
  on a lent page and of a session's liveness copies).
- The bounds: `tally::Tally` counts the sessions and the capability slots each client holds, and
  `share::admits` is the rule that divides them (§ Bounds on a client).
- The ends: `ends::Ends`, the process's one reaper thread, to which the revokes a request or a
  sweep does not finish go (§ Ends).
- The request steps: `request` holds `FS_SESSION` after the driver's node check, the session and the
  record of an `FS_OPEN`, the page an `FS_READ_MEMORY` lends (`request::lend_page`), the liveness
  Notification, and the mint of the session and open caps on the endpoint the driver passes.
- The lent pages (`lent`): each a one-page grant charged through the session's handle, mapped in
  the window beside the session's record pages, zeroed but for the bytes the driver copies in, and
  lent by a map-only capability; at most `PAGES_PER_OPEN` (16) an open. A driver that asks for it
  (`Sessions::keeping`) has each session keep one released page for its next read, or for its next
  record page, given back at the session's end and by `Sessions::release_kept`, which the driver
  calls under memory pressure.
- The per-session endpoints: `endpoints::Endpoints` keeps the endpoints vfsd adds for its
  sessions (`FS_ADD_SESSION_ENDPOINT`, [fs-driver-protocol.md](../docs/fs-driver-protocol.md)
  § Per-session endpoints) under vfsd's keys, at most `MAX_SESSION_ENDPOINTS` (1024), in wait
  sets of `ENDPOINTS_PER_SET` (64); a session records the tag of the endpoint it was started on
  (`endpoints::tag_of`, zero for the service endpoint), and `Sessions::end_sessions_on` ends
  every session of an ended endpoint.
- The end of a donation: `donation` registers the donation-end Notification with memmgr and runs
  the thread that waits on it, which marks a sweep pending on each service loop of the driver
  (`sweep::SweepMark`) and wakes it with a `LOOP_WAKE` call (`sweep::mark_and_wake`); a driver of
  several endpoints registers once for all of them. The sweep schedule (`sweep::SweepSchedule`)
  sweeps on `FS_SESSION` too.

No filesystem notion is in the crate: an open's state words are the driver's own, which the crate
stores and hands back, and a lent page holds what the driver's closure copies in.

---

## The driver's part

A driver implements `Driver`, and gives the crate these as data:

- `Driver::fund_headroom(endpoint)`: make free the `CSpace` slots one request on that endpoint
  takes; `false` is answered `TOO_MANY_OPEN` before the request takes anything. A driver whose
  `CSpace` cannot grow may refuse a session's endpoint while it keeps the last slots for its service
  endpoint, as the fat driver does.
- An open's `OPEN_STATE_WORDS` state words, zero at a new open, read with `Sessions::state` and
  written with `Sessions::write_state`: where the open's reads stand, in the driver's form (the fat
  driver's next sequential offset and cluster-chain cursor).
- The index's `PageSource` (the fat driver's pages charged to its store node outside the
  reserve), and the two windows: one for session pages, one for the source.
- The limits of its shares (`tally::Limits`) and its last endpoint tag, in the `Tally` it starts the
  reaper with (§ Bounds on a client).
- The reaper (`ends::start`), started before the driver serves and shared, with its tally, by every
  table of the process (`charged::Held`).
- What else a session's requests cost the driver, charged through the session's own charge-only
  handle, which `Sessions::charge_handle` reads by the session's id; the view service's app trees
  read it to learn that a session is live before they call a store for it.
- The bytes of a lent page: `request::lend_page` takes a closure that copies them into the zeroed
  page, runs with the sessions locked, and returns where they lie, or that the file has none there.
- The node check before `FS_SESSION` and `FS_OPEN`, and the reply: each step returns the `fs_errors`
  code it refused with and has deleted every cap it took.

The driver serves one request at a time, under its driver lock, and only the thread that holds
the lock ends a session, so a session's charge-only handle outlives a memmgr call made with
the sessions unlocked. The call that takes a lent page from memmgr is one: memmgr calls no server
while it serves a request, so the driver lock waits on memmgr alone. Another thread of a driver can
close opens meanwhile without that lock (`Sessions::close_nodes_where`, as the view service does
when a job's `/scratch` ends), and a page of records leaves its session with its last record.

---

## Bounds on a client

The pages of a session are its client's, charged to its node. What a driver pays for a session
itself is a `Notification` object and the capability slots: 3 for the session (its charge-only
handle, the parent of its liveness cap, its first page), and one for each further page of its
records and each page lent or kept. `tally::Tally` counts both against the client, which is the
endpoint the request came in on, by its tag. A request past a bound is refused `TOO_MANY_OPEN`
before it asks memmgr for a page.

There are two shares of sessions and two of slots: one the service endpoint's alone, and one the
session endpoints divide. The same counts bound what else the driver pays by the session: its id
index, at most 256 bytes for each slot a page of records takes, and the reaper's queue, at most one
entry for each slot. Each share holds a session for 32 pages of the machine's RAM and a slot for 8,
with a floor of 256 MiB (`Limits::for_ram`). The service endpoint may hold all of its share. A
session endpoint takes of a share `S` by one rule (`share::admits`):

- up to its **first part**, `S / 256`, while `S` has room;
- past it, while it then holds no more than is free above `S / 2`. So it holds at most `S / 4`
  alone, and less as others take more.

Clients past their first part thus leave half of `S` free whenever they take, and that half holds
128 first parts. What a client can count on:

| Other session endpoints that hold any of `S` | A client is sure of |
|---|---|
| at most 128 | its first part, whatever the others took and in whatever order |
| more than 128, up to the 1023 a driver can serve beside it | nothing: it takes what is free |

vfsd makes an endpoint for a session, so one principal's endpoints are its sessions, at most 64 for
an operator badge (`SESSIONS_PER_BADGE`, [docs/limits.md](../../../docs/limits.md)), which leave at
least `S / 4` free. Two such principals leave the next client its first part; three are past the
guarantee.

A first part has to hold what a session of a few programs takes on the smallest machine: at 256 MiB
it is 8 sessions and 32 slots, where a session with one page lent takes 4 slots. A part for each of
the `MAX_SESSION_ENDPOINTS` (1024) endpoints would be one session and 4 slots there, one program
that reads one page at a time.

What a client holds is counted until the capability is gone, not until the reply: one the reaper has
still to end counts meanwhile, and a page that will not unmap counts until the driver exits. An
endpoint's tag keeps the counts of what an ended endpoint left, so a new endpoint takes such a slot
of the table only when no other is free (`Endpoints::add`).

The view service knows a client only as one of its two endpoints, tmpfs and apps, so each of these
is one client of the rule there, and no bound of the driver's divides the clients within it.

---

## Ends

A client derives what it likes from its capability on a lent page and from its copy of a liveness
cap, and one `SYS_CAP_REVOKE` ends a bounded part of that
([syscalls.md](../../../core/kernel/docs/syscalls.md) § `SYS_CAP_REVOKE`), so how long such a
capability takes to end is its client's choice. The thread that serves every client makes no such
revoke to its end. One request, or one sweep, makes at most `ends::FIRST_CALLS` calls to end
capabilities, one each: the pages an open can hold and one session's liveness cap. What a call left,
or it had no call for, goes to the process's reaper thread
([`shared/cap-reaper`](../../../shared/cap-reaper/README.md)), which gives a page back to memmgr
once its capability is gone.

- **The level.** A filesystem driver runs above the fair class, so its reaper makes the capability
  syscalls at `RELEASE_PRIORITY` (20), the top of that class: a service below the driver waits for
  one call of the revoke, and a client of the fair class shares the CPU with the rest of the tree's
  end ([shared/cap-reaper/README.md](../../../shared/cap-reaper/README.md#the-level) § The level).
  It gives a page back at the driver's level. The view service runs in the fair class, and its
  reaper at the view service's level.
- **What is done at the reply.** The record is gone, so the cookie, the open or the session names
  nothing, and the page is unmapped from the driver. A client that derived nothing has its page's
  charge back too; one that derived more than a call covers has it back once the reaper is through,
  and until then the page stays on its node.
- **Room.** Each end's place in the reaper's queue is promised before the capability it is for is
  handed out, so handing over neither fails nor allocates. A request the queue has no room for is
  refused `OUT_OF_MEMORY` and leaves every other session as it was.
- **The driver's exit** ends the reaper with what it had left. memmgr then revokes the copies of a
  lent page; a copy of a liveness cap stays until its holder deletes it
  ([fs-driver-protocol.md](../docs/fs-driver-protocol.md#driver-exit) § Driver exit).
- **A page that will not unmap** is not handed over: it gets the one call and stays mapped, and
  charged, until the driver exits.

`ends::EndCaps` and `ends::Backing` are what the table asks of the kernel and of memmgr, so the
count of calls and what is handed over are host-tested.

---

## States and invariants

A session is live from `start_session` until it ends: by a sweep or an `FS_CLOSE` that finds no
copy of its liveness cap outside the driver, by `FS_UNMOUNT`, or by the driver's undo of an
`FS_SESSION` reply that was not delivered. An open is live from `open_in_session` until
`FS_CLOSE`, the close of its node's opens, or its session's end. A lent page is lent from
`lend_page` until `FS_RELEASE_MEMORY` or its open's end; then it is kept or given back.

- **Ids.** Every session and open takes the next value of one counter of `KIND_ID_BITS` bits, never
  reused: an ended record's id resolves to nothing, so a cap that names it finds nothing. A session
  id never resolves as an open, nor an open id as a session. A spent counter refuses every new
  record.
- **Slots.** A record takes zeroed free slots in the lowest page of its session that has them,
  and a slot a live record holds is never handed out: a live record's words change only by its
  own writes. A new open's state words are zero.
- **Pages.** A session's first page holds its session record and is held for the session's life;
  a later page leaves the session, handed back to the driver for release, when its last record
  does. A page memmgr refused or the window could not map leaves no record. A step that had the
  sessions unlocked looks for room again before it records, so a close meanwhile costs it another
  page and never a refusal; a read finds the room and records the page it lends in one hold of the
  sessions' lock.
- **Lent pages.** An open holds at most `PAGES_PER_OPEN`. A lent page holds zeros but for the bytes
  the driver copied in. Each is released once: the client's caps on it are revoked, and it is kept
  for the session's next read only when that one call ended them all, the kernel counts the driver's
  mapping alone and the session keeps none; otherwise it is unmapped, its caps ended (§ Ends), and
  it is given back to memmgr. So no page a client may still see is written again.
- **Session end.** It releases every open of the session and every page they are lent, gives the
  kept page back, ends its liveness cap with every copy (§ Ends), deletes its charge-only handle,
  and gives back every page; it touches no other session. Only a session whose client holds no copy
  of its liveness cap is swept.
- **Endpoints.** A slot is *joining* from `Endpoints::add` until the driver has put its receive
  side in its wait set, and only then *open*: `get`, what the set's receive thread reads, finds
  an open slot alone. A key names at most one slot, and a slot no tag of the service endpoint. An
  add past `MAX_SESSION_ENDPOINTS` is refused, and an end frees the slot for the next add, which
  passes over a slot the driver says still counts what its last endpoint left, or takes it last. A
  session keeps the tag it was started with until it ends, and the end of an endpoint ends the
  sessions with its tag alone.
- **Bounded work.** A request or a sweep makes at most `ends::FIRST_CALLS` calls to end
  capabilities, whatever their clients derived (§ Ends). A sweep reads each live session once, and a
  scheduled sweep falls due only once the sessions started since the last reach the larger of
  `SWEEP_FLOOR` and those the last sweep left, so a sweep's work is spread over as many `FS_SESSION`
  requests. The id index keeps at most two heads per live record and at least `MIN_HEADS`, so a
  lookup walks a short chain; a refused index page lengthens the chains and loses no record.

---

## Host tests

The pool, its paged index and the sweep schedule are pure and tested on the host
(`cargo xtask test`); each invariant above is established by these tests. Beside them, the
model-based property in `src/pool_model.rs` drives seeded random sequences of every pool call a
driver may make against a reference model and checks every invariant of the pool after each
call, under an index source that gives every page, one that refuses every doubling, one that
refuses every page, and an id counter that runs out:

| Invariant | Tests (`src/pool.rs` unless named) |
|---|---|
| An id is never reused, and resolves only by its kind | `an_id_never_resolves_again_once_its_record_goes`, `a_session_resolves_by_its_id_with_its_fields`, `a_spent_counter_refuses_sessions_and_opens_and_places_nothing` |
| No slot is reused while a record holds it; live words survive churn | `live_records_keep_their_words_through_churn_across_pages`, `an_open_keeps_its_fields_and_its_state_words`, and the property |
| A reused slot starts zeroed | `a_reused_slot_starts_an_open_with_zero_state_and_no_held_page`, and the property |
| A session's first page lives with it; a later page returns when it empties | `the_first_page_is_held_while_its_session_lives`, `a_full_session_asks_for_a_page_and_a_later_page_returns_when_it_empties`, `a_held_page_in_a_later_page_returns_that_page_when_unheld`, and the property |
| A refused page leaves no record and takes no id | `a_session_on_an_unmapped_page_is_refused_and_takes_no_id` |
| Lent pages are bounded and given back once; a session keeps one page at most | `held_pages_are_kept_bounded_and_given_back`, `a_session_keeps_one_page_and_gives_it_back_once`, and the property |
| A read records its page only in room it has just found, and takes the kept page zeroed | `a_read_asks_for_room_again_after_a_close_took_it`, `a_read_takes_the_kept_page_zeroed_and_only_when_it_records_it`, and the property |
| A session end returns everything and spares the others | `a_session_end_returns_every_record_and_page_and_spares_the_others`, `the_session_list_unlinks_from_its_middle` |
| The close of a node reaches every session | `the_opens_of_a_node_go_from_every_session_with_their_pages` |
| The index stays bounded and loses nothing | `the_index_grows_with_its_records_and_shrinks_after_them`, `a_refused_index_page_lengthens_the_chains_and_loses_no_record`, `links_refuse_headers_and_out_of_range_places`, and the property |
| Sweeps fall due on their schedule | `src/sweep.rs`: `a_sweep_falls_due_after_the_floor_while_few_sessions_live`, `a_sweep_that_leaves_many_live_sessions_waits_for_as_many_more` |
| A request or a sweep gives at most `FIRST_CALLS` ends a call and hands the rest over; a page is unmapped before its caps are ended | `src/sessions.rs`: `every_path_makes_a_requests_calls_at_most_and_hands_over_the_rest`, `a_close_of_a_full_open_ends_it_and_its_session_with_nothing_handed_over`, `a_release_one_call_does_not_end_gives_the_page_up`, `a_page_that_will_not_unmap_is_not_handed_over` |
| A refused place in the reaper's queue refuses its request alone | `src/sessions.rs`: `a_refused_promise_answers_its_request_and_leaves_the_rest` |
| A paged table keeps its records' words and pages | `src/paged.rs`: every test |
| A client at its bound is refused before it takes a page, and no other client is; what ends is counted no more; the counts bound its part of the id index and of the reaper's queue | `src/sessions.rs`: `a_client_at_its_bound_is_refused_and_another_is_not`, `a_clients_slots_bound_its_index_and_its_ends`; `src/tally.rs`: every test |
| A first part is free for the next client while at most 128 hold any, in any order; 64 leave a quarter; one alone holds a quarter; past the guarantee a newcomer can find nothing | `src/share.rs`: `greedy_clients_leave_the_next_its_part_in_any_order`, `a_client_alone_holds_a_quarter`, `nothing_passes_the_share` |
| A slot that still counts what an ended endpoint left is taken last, or not at all | `src/endpoints.rs`: `a_slot_with_something_left_is_taken_last_or_not_at_all` |
| A session keeps its own endpoint tag | `a_session_keeps_its_own_endpoint_tag` |
| An endpoint slot is found only once joined; a key names one slot; the bound refuses the next and an end makes room; no slot tags the service endpoint | `src/endpoints.rs`: `a_slot_is_found_only_once_joined`, `a_key_names_at_most_one_endpoint`, `the_bound_refuses_the_next_and_an_end_makes_room`, `no_slot_tags_the_service_endpoint` |

Which sessions a sweep ends depends on the kernel's answer to `CAP_INFO_SOLE_REFERENCE`, and the
release of a lent page on its revocation and its mapping count: the kernel's part, which svctest's
`fs_opens`, `fs_sessions`, `fs_lent_pages` and `fs_client_bounds` phases exercise through the fat
driver ([docs/testing.md](../../../docs/testing.md) § Coverage tiers). The `test-source` feature
gives the host page source (`paged::test_source::BoxSource`) to the host tests of a driver's own
paged tables (`fatfs-parse`'s node table); no service build enables it.

---

## Source Layout

```
session/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                  # Crate root: the modules, the Driver trait
    ├── page.rs                 # Page, PageStore, Grant: the pages the pure code reaches by number
    ├── paged.rs                # PageSource, PagedWords, PagedU32: tables in granted pages
    ├── pool.rs                 # SessionPool: session, open and lent-page records
    ├── pool_model.rs           # The pool's model-based property (test only)
    ├── sweep.rs                # SweepSchedule: when FS_SESSION sweeps; SweepMark: a donation's end
    ├── endpoints.rs            # Endpoints: the per-session endpoints vfsd adds
    ├── share.rs               # admits: how the session endpoints divide a share
    ├── tally.rs               # Tally: the sessions and slots each client holds, and their bounds
    ├── charged.rs              # PageWindow, Held, request_page, release_page (seraph)
    ├── ends.rs                 # FirstCalls, EndCaps, Backing; Ends: the reaper thread (seraph)
    ├── sessions.rs             # SessionTable, and Sessions: the driver's table and its cap calls
    ├── lent.rs                 # What a lent page is, its bound, the reply that lends it
    ├── request.rs              # FS_SESSION, FS_OPEN and FS_READ_MEMORY steps (seraph)
    └── donation.rs             # Donation-end thread and the loop wake (seraph)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/fs/docs/fs-driver-protocol.md](../docs/fs-driver-protocol.md) | The session, open and lent-page labels |
| [services/fs/fat/docs/storage-layout.md](../fat/docs/storage-layout.md) | The fat driver's use: its store node and read state |
| [services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md) | Charge nodes and `REQUEST_CHARGE_NODE` |
| [shared/cap-reaper/README.md](../../../shared/cap-reaper/README.md) | The reaper: its queue, its room and its turns |
| [docs/limits.md](../../../docs/limits.md) | The pool's, the window's, the sweep's, the reaper's and each client's limits |

---

## Summarized By

[services/fs/README.md](../README.md)
