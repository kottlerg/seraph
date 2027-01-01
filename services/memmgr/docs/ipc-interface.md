# memmgr IPC Interface

IPC interface specification for memmgr: message labels, wire shapes,
capability transfer semantics, and the badge kinds and rights each label
needs.

---

## Endpoint

memmgr listens on a single IPC endpoint. Init holds the Receive-side at
boot and transfers it to memmgr during memmgr's bootstrap-IPC round.
Init then derives a badged SEND cap on memmgr's endpoint and installs
it into procmgr's `ProcessInfo.memmgr_endpoint_cap` so procmgr's heap
bootstrap reaches memmgr on its first call.

For all subsequent processes, procmgr is the chooser: it calls
`REGISTER_PROCESS` (below) before spawning a child, receives a badged
SEND cap on memmgr's endpoint, and installs that cap into the child's
`ProcessInfo.memmgr_endpoint_cap`. The child's std heap-bootstrap path
calls `REQUEST_MEMORY_CAPS` on it with no further setup. See
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md) §"Steady-State Process Creation".

---

## Badge Discipline

Every memmgr-callable message arrives over a badged endpoint cap. The
badge is the process identity memmgr mints at procmgr's `REGISTER_PROCESS`,
or, for procmgr itself, the bootstrap badge init mints and passes in
memmgr's bootstrap round; memmgr uses it to key the per-process tracking
table (see [`memory-pool.md`](memory-pool.md) §"Per-Process Tracking").

The label classes:

- **Procmgr-only** labels (`REGISTER_PROCESS`, `PROCESS_DIED`,
  `DONATE_MEMORY_CAPS`, `DELEGATE_ASPACE`, `MAKE_RESIDENT`,
  `MAKE_PRIVATE`, `CAPTURE_CHUNKS`, `MARK_CHECKPOINT`, `MARK_NO_LEND`,
  `QUERY_RESIDENCY`) are callable only over a client badge carrying
  `PROCESS_AUTHORITY` (right 3), which init mints into procmgr's badge and
  no other badge carries.
- **Universal** labels (`REQUEST_MEMORY_CAPS`, `RELEASE_MEMORY_CAPS`,
  `REGISTER_REGION`, `UNREGISTER_REGION`,
  `QUERY_MEMORY_USAGE`, `REGISTER_PRESSURE`, `EXTEND_REGION`, `SHRINK_REGION`,
  `CREATE_SUB_NODE`, `DISCARD_RANGE`, `SEAL_OBJECT`, `ATTACH_OBJECT`,
  `REGISTER_DONATION_END`, `FILL_REGION`, `OBJECT_READ`, `QUERY_PRESSURE`) are callable over any
  client badge, whatever its rights, those memmgr returned from
  `REGISTER_PROCESS` included, and over no node handle or object handle. `REGISTER_REGION`,
  `UNREGISTER_REGION`, `QUERY_MEMORY_USAGE`, `REGISTER_PRESSURE`,
  `EXTEND_REGION`, `SHRINK_REGION`, `CREATE_SUB_NODE`, `DISCARD_RANGE`,
  `SEAL_OBJECT`, `ATTACH_OBJECT`, `REGISTER_DONATION_END` and `FILL_REGION`
  are attributed to the caller by its own badge.
- **Node** labels (`NODE_SET_MAX`, `NODE_CREATE`, `NODE_QUERY_USAGE`,
  `NODE_REGISTER_LIMIT`, `NODE_RELEASE`, `NODE_SET_RECLAIM`,
  `NODE_CHARGE_HANDLE`) are callable only over a node handle, and act on the
  budget node it names (§ Node Handles); a charge-only handle is served
  `NODE_QUERY_USAGE` and `NODE_CHARGE_HANDLE` alone.
- **Swap** labels (`SWAP_REGISTER`, `SWAP_TAKE`, `SWAP_DONE`, `SWAP_RESTORE`, `SWAP_WANTED`,
  `SWAP_LOST`) are callable only over the swap authority, a `SEND|GRANT` badged with a client badge
  carrying `SWAP_AUTHORITY` (right 1) over identity 0, which init mints on memmgr's endpoint and
  svcmgr publishes seed-only as `memmgr.swap`: the swap service's interface to the disk tier
  (§ Labels 22 to 26, § Label 42).
- The **hold** label (`HOLD_REGISTER`) is callable only over the hold authority, a `SEND|GRANT`
  badged with a client badge carrying `HOLD_AUTHORITY` (right 4) over identity 0, which init mints
  on memmgr's endpoint and svcmgr publishes seed-only as `memmgr.hold`: crashd's registration of the
  endpoint memmgr redirects the faults it has no memory for to (§ Label 41). Its holder receives
  those faults of every process but its own and memmgr, so it can keep any such faulting thread
  waiting, resume it, or forward it.
- The **object** label (`OBJECT_RELEASE`) is callable only over an object
  handle, and acts on the memory object it names (§ Object Handles).
- The **pool-status** label (`QUERY_POOL_STATUS`), the machine's memory shape, is callable only over
  a client badge carrying `POOL_STATUS` (right 2): the badge of a process procmgr registered with
  `REGISTER_POOL_STATUS`, every process outside a session's tree (§ Label 3). A process in a session
  reads the level and the draw room's state from `QUERY_PRESSURE` (§ Label 40).

memmgr decides every message at its request gate
([docs/ipc-design.md](../../../docs/ipc-design.md) § Request Contract) against one table,
`memmgr_labels::TABLE`, before it takes a lock or reads a field. The table has a row for each
label, which names the kind and the rights of the badge, the pattern of
[docs/capability-model.md](../../../docs/capability-model.md) § Kind and rights pattern, and the
counts of data words and of capabilities, those the label's **Request** table below lists. The gate
refuses any other message with `ipc::gate::REQUEST_REFUSED`, `data[0]` the reason, and deletes
every cap it carries; a `FAULT_LABEL` message it refuses is answered `FAULT_REPLY_KILL`. No
request carries a version word.

A client badge (kind 0) carries five rights, `memmgr_labels::PHYS_CLASS` (right 0),
`memmgr_labels::SWAP_AUTHORITY` (right 1), `memmgr_labels::POOL_STATUS` (right 2),
`memmgr_labels::PROCESS_AUTHORITY` (right 3) and `memmgr_labels::HOLD_AUTHORITY` (right 4). A node
handle is a badge of kind `memmgr_labels::NODE_HANDLE` (kind 1) with one right per node label
(`NODE_RIGHT_*`) and `memmgr_labels::NODE_REGISTER`, and an object handle a badge of kind
`memmgr_labels::OBJECT_HANDLE` (kind 2) with no rights. No row is for another kind, and none
requires a right to be absent: the one label a right excludes a caller from, `SEAL_OBJECT` for a
phys-class process, refuses it in its handler with `UNAUTHORIZED` (§ Label 27).

The swap and the hold authorities' badges are client badges, so the gate also admits the universal
labels on them, and memmgr serves them as from a badge that names no process (their identity is 0):
a label that looks up the sender's record refuses it `INVALID_ARGUMENT`, and `QUERY_PRESSURE` and
`OBJECT_READ`, which read no record, serve it as they serve any client. memmgr draws a process badge
as a client badge over 48 random bits of nonzero identity, carrying `PHYS_CLASS` for a phys-class
process and `POOL_STATUS` for a process registered with `REGISTER_POOL_STATUS`, and no other right
(`memmgr_labels::register_rights`), and a node handle's key and an object handle's key over 48
random bits. init mints procmgr's badge on memmgr's endpoint as a client badge carrying
`PROCESS_AUTHORITY` alone over 48 random bits of nonzero identity.

The badge on an ordinary IPC message is the badge of the sender's cap,
and it cannot be forged: badges are minted by `cap_derive_badge` only
under the kernel's derivation rules, and procmgr is the only process
whose badge carries `PROCESS_AUTHORITY`. See
[docs/capability-model.md](../../../docs/capability-model.md) §"Badges".
The fault-message badge carries the same guarantee, as below.

The kernel sends memmgr one message, the **fault message**: when a demand-paged
process's thread takes a page fault, the kernel synthesises an IPC to
memmgr's endpoint with label `FAULT_LABEL` (`u64::MAX - 1`) and `badge`
set to the derivation badge of the Endpoint cap bound by
`SYS_THREAD_SET_FAULT_HANDLER`. The binding is installed by procmgr for a
process's main thread, binding the process's own badged memmgr cap
(`ProcessInfo.pager_endpoint_cap`), and every thread the process creates in its
own address space starts with its creator's bindings (`SYS_CAP_CREATE_THREAD`),
so the badge is the process's memmgr badge. Its row admits a client badge, the
kernel's four data words, or five for a forward or a redirect, and no
capability. No client can send the message: the kernel refuses a call labelled
`FAULT_LABEL`, so memmgr's reply to one always answers a fault-blocked thread,
and the endpoint a `FAULT_REPLY_REDIRECT` names reaches no client. A client may
bind its own threads to this endpoint, but the binder cannot choose the badge
(see [docs/fault-handling.md](../../../docs/fault-handling.md) §"Security"), so
a client holding only its own memmgr cap cannot make memmgr back a fault in
another process's regions: memmgr's attribution of a fault rests on the
derivation-locked badge, not on badge secrecy.

---

## Node Handles

A node handle is the authority to control one budget node
([`memory-pool.md`](memory-pool.md) § Distribution policy): a SEND+GRANT cap
on memmgr's endpoint whose badge is of kind `NODE_HANDLE` over a key of 48 random
bits, carrying `NODE_HANDLE_RIGHTS` (all eight rights), drawn until no process badge or
other key in use matches it. memmgr derives it, and only memmgr, from its own endpoint, so
the set-once badge rule makes the key unforgeable by any holder; the key is a
name, and the cap is the authority. memmgr derives a handle in three places:

- `REGISTER_PROCESS` with `REGISTER_NODE_HANDLE` (§ Label 3): the new
  process's node, which procmgr passes to the creator that asked for it
  with `CREATE_NODE_HANDLE`;
- `NODE_CREATE` (§ Label 15): a sub-node under the handle's node;
- `CREATE_SUB_NODE` (§ Label 19): a sub-node under the caller's own node;
- `NODE_CHARGE_HANDLE` (§ Label 33): a charge-only handle to the handle's
  node.

A holder can derive copies of a handle, which carry the same badge. Every
handle to a node names its handle state, which belongs to one process: the
node's own process, or for a sub-node the owner of the state of the node it
was made under (`NODE_CREATE`), or the caller (`CREATE_SUB_NODE`). The state
goes when that process's `PROCESS_DIED` arrives, or, for a sub-node, on
`NODE_RELEASE`, and memmgr deletes its limit Notification then; the
Notification goes earlier when its registrant dies (§ Label 17). From then on
memmgr refuses every handle carrying its key with `INVALID_ARGUMENT`. A node
outlives its handle state while a process, a node below it or a charge refers
to it, so a process charged to a released sub-node keeps its budget.

A creator that holds a handle can charge a new child to the handle's node by
passing a copy with `CREATE_CHARGE_NODE`
([procmgr IPC interface](../../procmgr/docs/ipc-interface.md#label-1-create_process)),
which procmgr hands to memmgr with `REGISTER_CHARGE_NODE` (§ Label 3).

A charge-only handle is a node handle whose badge carries the key's identity and the
rights `NODE_CHARGE_ONLY` (those of `NODE_QUERY_USAGE` and `NODE_CHARGE_HANDLE` only).
It names the same handle
state, so memmgr refuses it once that state goes, and it carries only the
authority to charge to the node: its holder reads the node's usage with it
(`NODE_QUERY_USAGE`), derives further charge-only handles
(`NODE_CHARGE_HANDLE`), and has a grant of its own charged to the node by
passing a copy with `REQUEST_CHARGE_NODE` (§ Label 1). memmgr's gate refuses it every
other label for the right or the kind, and `REGISTER_PROCESS` takes it as no
charge node, so its holder can neither raise the node's max nor divide, watch,
steer or release the node, nor charge a process to it. A client hands one to a
server so that the memory the server spends on the client is charged to the
client's node: the grant stays on the server's record, with its region id, its
release and its reclaim at the server's death, as any other grant does, save
that the reclaim first revokes every copy of it the server handed out
(§ Label 4); only its charge goes to the node, whose max, and its ancestors',
refuse it with `LIMIT`.

A grant charged to a node keeps its charge there until its holder releases it
or dies, whatever becomes of the node's handle state: the node lives on with
the charge, inside its parent's subtree, so neither `NODE_RELEASE` nor the
death of the state's owner sheds it, and no holder is left with frames charged
to no node. When the handle state goes, memmgr sends the donation-end
Notification (§ Label 34) of each process holding grants charged to the node,
once each, so a server can drop what it kept for the client and release those
grants; from then on no grant is charged to the node.

No process receives a handle to its own node through these paths, so none can
raise the max its creator set; the handles it holds name its children's nodes
and the sub-nodes it made. Nothing is killed through a handle, and no label of
it reclaims a page: a floor and a weight set through one steer only which
pages eviction takes (§ Label 32).

---

## Object Handles

An object handle is the authority to attach one memory object, to read its pages and to release it
([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects): a SEND+GRANT cap on memmgr's
endpoint whose badge is of kind `OBJECT_HANDLE` over a key of 48 random bits,
drawn as a node handle's key is (§ Node Handles). memmgr derives one, in the reply of `SEAL_OBJECT`
(§ Label 27), for the object it seals. A holder can derive copies of it, which carry the same badge,
and pass one to any process, which attaches the object with it (§ Label 28), reads it with it (§
Label 35), or presents it to back its own pages with copies of the object's (§ Label 36). The
object's handle state belongs to its sealer and goes on `OBJECT_RELEASE` (§ Label 29) or the
sealer's `PROCESS_DIED`; from then on memmgr refuses every handle carrying its key with
`INVALID_ARGUMENT`. The object outlives its handle state while a region attaches it.

A process relies on an answer about an object only when the answer comes over its own memmgr
capability, never over a handle another party gave it. A handle so given may be a SEND on that
party's own endpoint, which the process cannot tell from a SEND on memmgr's, since
`SYS_ENDPOINT_BADGE` needs a receive right on the endpoint, and a request sent on it would be
answered by that party in memmgr's place. So every label that answers about an object or acts on
it for the caller, `ATTACH_OBJECT`, `OBJECT_READ` and `FILL_REGION`, is sent on the caller's own
memmgr SEND and carries the handle as `cap[0]`, whose badge memmgr reads with `SYS_ENDPOINT_BADGE`,
refusing a cap that is not a SEND on its endpoint carrying a live object handle. Only
`OBJECT_RELEASE` is sent on the handle itself: its sender is the sealer, which holds the handle
memmgr returned to it on its own capability (§ Label 27).

---

## Messages

All requests use `SYS_IPC_CALL` (synchronous call/reply). The message
label field identifies the operation. Data words and capability slots
carry arguments; the reply carries results. Error codes below are the
`memmgr_errors` constants in `shared/ipc`, and each label's table lists the
refusals of a request the gate admitted. A request it does not admit, for its
label, its badge's kind or rights, its word count or its capability count, is
refused `REQUEST_REFUSED` whatever the label (§ Badge Discipline).

### Label 1: `REQUEST_MEMORY_CAPS`

Allocate one or more Memory capabilities covering `want_pages` pages, or,
for a best-effort partial grant, fewer. Privilege: universal.

**Request:**

| Field | Value |
|---|---|
| label | 1 |
| data[0] | `want_pages` (u32, low half of word) \| `flags` (u32, high half) |
| cap[0] | With `REQUEST_CHARGE_NODE`: a copy of a node handle, full or charge-only (§ Node Handles); memmgr reads its badge with `SYS_ENDPOINT_BADGE` and deletes it on every path, as it deletes a `cap[0]` sent without the flag |

`flags` bits:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `REQUIRE_CONTIGUOUS` | Reply MUST contain exactly one Memory cap covering all `want_pages`, or fail |
| 1 | `REQUEST_CHARGE_NODE` | Charge the grant to the node of the node handle in `cap[0]` instead of the caller's own node |

`flags` bits not listed above are reserved and MUST be zero.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | `returned_cap_count` (u32) |
| data[1 + i] | `page_count_for_cap_i` (u32) for each returned cap, `i ∈ [0, count)` |
| data[1 + count + i] | `region_id_for_cap_i` (u64) — opaque id of the grant of the contiguous page run described by `page_count_for_cap_i`, `i ∈ [0, count)` |
| cap[0..returned_cap_count] | Memory capabilities carrying every right of their pool frames but `RIGHTS_MEM_PHYS`, which only a phys-class caller's keep (pool frames carry WRITE, EXECUTE, RETYPE, and PHYS, see [`memory-pool.md`](memory-pool.md) §"Pool Ingest") |

With `REQUIRE_CONTIGUOUS` the reply always carries exactly one cap with
`page_count_for_cap_0 == want_pages`. A best-effort reply has
`sum(page_count_for_cap_i) <= want_pages`: when no single run covers the
request, memmgr takes the largest runs, at most `MSG_CAP_SLOTS_MAX` of them,
and when those fall short while the pool's free pages still cover
`want_pages`, the reply is a partial grant. The caller MUST compare the sum
with `want_pages` and request the remainder (see
[`memory-pool.md`](memory-pool.md) §"Allocation").

One reply grants at most `GRANT_REPLY_PAGES`, 2^18 pages (1 GiB): a
best-effort request for more is served as one for 2^18 pages, a partial grant
the caller completes as above, and a `REQUIRE_CONTIGUOUS` request for more
fails `OUT_OF_MEMORY_CONTIGUOUS`. The bound is on memmgr's zero of the grant
before the reply ([`memory-pool.md`](memory-pool.md#concurrency)
§ Concurrency, A grant's zero; [docs/limits.md](../../../docs/limits.md#memmgr)
§ memmgr).

The `region_id_for_cap_i` field is the name `RELEASE_MEMORY_CAPS` takes for the
i-th returned cap's run. It is a per-process sequence number from 1: memmgr
gives each grant to a process the next id of that process's record and never
reissues one while the record lives, so an id names one grant of its caller and
carries no address, no count of other processes' grants, and nothing about
memmgr's layout. The reply carries no physical address, and the returned caps
lack `RIGHTS_MEM_PHYS`, so `CAP_INFO_MEMORY_PHYS_BASE` refuses them, except to a
phys-class caller (devmgr and the IOMMU drivers, [Label
3](#label-3-register_process)), whose caps keep the right. A DMA-issuing driver
programs the device addresses devmgr returns when it maps a cap for the driver's
device (see
[docs/device-management.md](../../../docs/device-management.md#dma-authorisation)
§ DMA Authorisation); the surfaces that still carry physical addresses are
classified in
[core/kernel/docs/cross-boundary-disclosure.md](../../../core/kernel/docs/cross-boundary-disclosure.md)
§ Physical-address surfaces.

There is no fixed ceiling on `returned_cap_count` other than the IPC
reply-side cap-slot limit (see [`docs/ipc-design.md`](../../../docs/ipc-design.md)).
Best-effort replies may use the full reply-side capacity.

memmgr admits the whole of what the reply can grant, `want_pages` cut to `GRANT_REPLY_PAGES`
(above), against the budget node the grant is charged to, the
caller's own or, with `REQUEST_CHARGE_NODE`, the handle's, before it selects a run, and charges
the node each page it grants ([`memory-pool.md`](memory-pool.md) § Distribution policy). A request
over the max of the node or of an ancestor fails `LIMIT`, whatever part of it the pool could serve;
one that would leave fewer free pages outside `promised` ([`memory-pool.md`](memory-pool.md)
§ Commit) than the growth floor (the system reserve and, while chunks are swapped, the restore
headroom; `memory-pool.md` § Distribution policy), charged to a node outside the reserve, or than
none, fails as exhaustion, with code 1 or 2.

A grant charged to a handle's node is the caller's grant: it takes a region id of the caller's,
`RELEASE_MEMORY_CAPS` and the caller's `PROCESS_DIED` return it, and each returns its charge to the
node. Charged through a charge-only handle, it is a page the caller took on the node owner's behalf:
the caller's `PROCESS_DIED` revokes every derivation of it, each copy the caller handed out
included, before it takes the grant back (§ Label 4). A grant charged through a full handle, as one
on the caller's own account, is not revoked. `SEAL_OBJECT` refuses a grant charged to a node
(§ Label 27): an object outlives its sealer and could not return the charge. The charge stays on
the node when the node's handle state goes (§ Node Handles).

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |
| data[0..3] | Only on codes 1 and 2, and only when pool selection fails (not when deriving the caller's copy fails): total free pages, free-run count, and the largest free run in pages |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 1 | `OUT_OF_MEMORY_CONTIGUOUS` | `REQUIRE_CONTIGUOUS` set; `want_pages` is over `GRANT_REPLY_PAGES`, no run satisfies, or the grant, charged to a node outside the system reserve, would take the growth floor |
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | Best-effort: the pool's free pages do not cover `want_pages`, no run could be taken, the grant, charged to a node outside the system reserve, would take the growth floor, or deriving the caller's copy failed |
| 3 | `QUOTA` | Tracking-metadata arena could not grow (system RAM exhausted), the kernel's zero of a selected run failed ([`memory-pool.md`](memory-pool.md#frame-contents) § Frame contents), or the caller's region-id sequence is spent (unreachable: 2^48 − 1 grants, [docs/limits.md](../../../docs/limits.md#memmgr) § memmgr) |
| 4 | `INVALID_ARGUMENT` | `want_pages == 0`, `flags` reserved bits set, badge unknown, or, with `REQUEST_CHARGE_NODE`, `cap[0]` absent, not a node handle, or naming no handle state |
| 8 | `LIMIT` | `want_pages` would take the subtree of the node the grant is charged to, or of an ancestor, over its max |

### Label 2: `RELEASE_MEMORY_CAPS`

Voluntarily return previously-granted Memory caps to the pool mid-life.
Privilege: universal. Called by a long-lived process pruning its working
set — e.g. ruststd releasing a reclaimed thread's Thread-retype slab so a
bounded thread-churn loop holds a bounded pool footprint.

The caller names each region by the region id memmgr reported in the
granting `REQUEST_MEMORY_CAPS` reply, *not* by transferring the cap: a
caller that has retyped the region (e.g. into a Thread) and dropped the
inner cap no longer holds a cap to send back. memmgr keeps the outer cap
as the per-process tracking anchor and uses the region id to find it.

**Request:**

| Field | Value |
|---|---|
| label | 2 |
| data[0] | `count` (u32) |
| data[1+i] | `region_id_i` (u64) — region id of region `i` to release |

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | caller's badge is unknown, or `count` is not the count of region ids sent |

For each region id, memmgr finds the caller's grant that carries it in the
per-process tracking entry, takes it off the entry, and returns its run to the
free pool (coalescing where possible), the tracking node becoming the run's
node. Ids that match no outstanding grant of the caller are ignored — release
is idempotent, so a racing double-release (join plus reaper) is harmless, and
since a record never reissues an id, a late duplicate never takes a later
grant of the same run. Bootstrap arenas and demand-paged chunks carry no id,
so no release names them. The caller MUST have already deleted every capability to
the region and every kernel object retyped from it, and unmapped it from every
address space. A region released while any of them remains is held on memmgr's
deferred list, granted to no one, until all are gone; the release still
succeeds and the region is no longer the caller's. A region the caller lent a
DMA-capable driver for a transfer is such a region: the driver's capability,
and devmgr's capability and its read-only hold of the region for the DMA
mapping, keep it deferred until the transfer completed or the device is
confirmed stopped
([docs/device-management.md](../../../docs/device-management.md#dma-safe-teardown)
§ DMA-Safe Teardown). Every release first
rechecks the deferred list, so a release naming no grant (`count` 0) only
rechecks. See [`memory-pool.md`](memory-pool.md) §"Reclamation".

### Label 3: `REGISTER_PROCESS`

Procmgr informs memmgr of a new process. Memmgr allocates a per-process
tracking entry and the process's budget node, and returns a badged SEND cap
on memmgr's endpoint that procmgr will install in the new process's
`ProcessInfo.memmgr_endpoint_cap`. Privilege: procmgr-only. procmgr also
registers one record that is no process, its image store, on whose SEND it
requests the frames of the image objects it seals and of the app bodies it
retains, so they are charged to a node of their own
([services/procmgr/README.md](../../procmgr/README.md#image-sharing) § Image
Sharing); memmgr treats it as any record.

**Request:**

| Field | Value |
|---|---|
| label | 3 |
| data[0] | Flags: bit 0 `REGISTER_PHYS_CLASS` registers the process phys-class; bit 1 `REGISTER_RESERVE` makes its budget node a reserve node; bit 2 `REGISTER_MAX` gives the node the max in `data[2]`; bit 3 `REGISTER_NODE_HANDLE` returns a handle to the node in `cap[1]`; bit 4 `REGISTER_CHARGE_NODE` puts the node under the node of the handle in `cap[0]`; bit 5 `REGISTER_POOL_STATUS` gives the process's badge `POOL_STATUS` (§ Badge Discipline); other bits reserved, zero |
| data[1] | Memmgr-side badge of the process whose budget node is the new node's parent, or 0 for a top-level node; ignored with `REGISTER_CHARGE_NODE` |
| data[2] | With `REGISTER_MAX`: the node's max in pages, `u64::MAX` for none; ignored otherwise |
| cap[0] | With `REGISTER_CHARGE_NODE`: a node handle (§ Node Handles), which procmgr took from the creator's `CREATE_CHARGE_NODE` request; ownership transfers to memmgr, which deletes it on every path. Absent otherwise; a cap sent without the flag is deleted |

The budget node ([`memory-pool.md`](memory-pool.md) § Distribution policy)
is created under the node of the process `data[1]` names, or with
`REGISTER_CHARGE_NODE` under the node of the handle in `cap[0]`, so a
creator that holds a handle charges its child to that node: two children
charged to one sub-node share its budget. memmgr reads the handle's key with
`SYS_ENDPOINT_BADGE`, which only the holder of Receive on its endpoint can
call, so the cap, not a key a caller names, is the authority. memmgr clamps a
max to what the parent and every ancestor have left, so a node never asks
for more than its chain can grant, and replies with the max the node took.
A parent already `MAX_NODE_DEPTH` (256) nodes deep takes no node below it
([`memory-pool.md`](memory-pool.md#distribution-policy) § Distribution
policy): memmgr refuses the registration with `LIMIT`.
Without `REGISTER_MAX` the node has no max, and only its ancestors and the
system reserve limit it. memmgr refuses a reserve node under a parent outside
the reserve; whether a creator may ask for a reserve child, and what max it
asks, is procmgr's to check before it registers.

memmgr mints a fresh badge for the
new process internally — procmgr does not supply it: a client badge (kind 0) over
48 random bits of nonzero identity, carrying `PHYS_CLASS` for a phys-class process
and `POOL_STATUS` with `REGISTER_POOL_STATUS`, and no other right (§ Badge Discipline).
procmgr sets `REGISTER_POOL_STATUS` for every child outside a session's tree and for none in one:
a child created on a session creator roots a session's tree, and every process it and its
descendants create is in it ([docs/process-lifecycle.md](../../../docs/process-lifecycle.md)
§ Tree Attributes). A phys-class process's grants keep
`RIGHTS_MEM_PHYS` ([Label 1](#label-1-request_memory_caps)); the kernel stamps the badge on the
process's SEND cap, so no process can claim the class. procmgr sets `REGISTER_PHYS_CLASS`
only for a child created with `CREATE_PHYS_ACCESS`, which it accepts only from
an un-badged or phys-class creator: init creates devmgr with it and devmgr the
IOMMU driver (see the
[procmgr IPC interface](../../procmgr/docs/ipc-interface.md#label-1-create_process)).
init mints procmgr's badge on memmgr's endpoint as a client badge carrying `PROCESS_AUTHORITY`
alone and a nonzero identity, and memmgr refuses a bootstrap whose procmgr badge is any other, so
procmgr's own grants lack `RIGHTS_MEM_PHYS` and its badge is no node handle.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | Memmgr-side process badge (procmgr forwards this in `PROCESS_DIED`) |
| data[1] | The max the budget node took, in pages, after the clamp; `u64::MAX` for none |
| cap[0] | Badged SEND cap on memmgr's endpoint, identifying the new process |
| cap[1] | With `REGISTER_NODE_HANDLE`: a node handle to the new process's budget node (§ Node Handles), owned by the new process's record; absent otherwise |

The badge is also encoded in the returned cap, but `SYS_ENDPOINT_BADGE`
reads a cap's badge only for the holder of Receive on its endpoint, which
procmgr is not, so memmgr returns it explicitly in `data[0]` for procmgr
to record alongside the cap and forward in the eventual `PROCESS_DIED`.

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Reserved `data[0]` flag bits set; `data[1]` names no process, or memmgr's or init's own boot record; with `REGISTER_CHARGE_NODE`, `cap[0]` absent, or no node handle whose key names a handle state; or `REGISTER_RESERVE` under a parent outside the reserve |
| 6 | `TOO_MANY_PROCESSES` | The tracking table could not take a new entry (its record node, its budget node or, with `REGISTER_NODE_HANDLE`, its handle state could not be allocated: system RAM exhausted), the badge or key draw failed, or a reply cap could not be derived |
| 8 | `LIMIT` | The parent node is already `MAX_NODE_DEPTH` deep |

### Label 4: `PROCESS_DIED`

Procmgr signals process death. memmgr looks up the per-process tracking entry
by badge, drops the registration of the hold's endpoint when the process made it (§ Label 41),
deletes the process's `REGISTER_PRESSURE` cap, takes back every
Memory cap memmgr has issued to that process, each run merging with its free
neighbours as it joins the pool, and frees the entry, one bounded batch per
call: the reply says whether the entry is left, and procmgr calls again until
it is gone (see [`memory-pool.md`](memory-pool.md) §"Reclamation"). From the
first call on, every other request naming the badge, or a node handle state
the process owns, finds nothing, as once the entry is gone. A frame another process
can still reach, through a capability to it, a kernel object retyped from it,
or a user mapping of it, waits on memmgr's deferred list rather than joining
the free pool, until a later recheck finds it unreachable. A grant the process
took through a charge-only node handle (§ Node Handles) first has every
derivation of its capability revoked, each copy the process handed out
included, so no copy another process holds reaches the frame after it
(`memory-pool.md` § Reclamation). Privilege: procmgr-only.

**Request:**

| Field | Value |
|---|---|
| label | 4 |
| data[0] | Memmgr-side process badge of the dead process |

The badge is the value memmgr returned in `REGISTER_PROCESS` reply
`data[0]`. Procmgr stores it in its per-process record alongside the
badged SEND cap and replays it here on death. Procmgr cap-deletes
its own copy of the dead process's badged SEND cap separately, after
the `PROCESS_DIED` round trip; the cap is **not** transferred in this
IPC. Idempotent on stale badges (already-reaped or never-registered).

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | `TEARDOWN_MORE` (1) while the entry is left with more to take back, the next call going on with it; `TEARDOWN_WAIT` (2) while it is left holding nothing but grants whose zero runs (§ Label 1), or while another call's revoke of one of its charge-only grants runs, the next call to follow a pause; `0` once it is gone and its memory is back |

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|

`PROCESS_DIED` for an unknown badge is not an error — memmgr returns
success with `data[0]` `0`. Reclamation is idempotent. One call holds
memmgr's ledger lock for at most one batch of `TEARDOWN_STEPS` steps and
`TEARDOWN_WINDOWS` mapping-count windows
([docs/limits.md](../../../docs/limits.md) § memmgr), so a process however
large is torn down over several calls, between which memmgr serves every
other request. Before its batch, a call makes at most `TEARDOWN_STEPS`
calls of `SYS_CAP_REVOKE` for the process's charge-only grants, with no lock
held, and stops at the first the kernel cuts short, which the next
`PROCESS_DIED` goes on with after a `TEARDOWN_MORE`; a call that
reaches a grant another call is revoking replies `TEARDOWN_WAIT`. A grant
of the process whose zero was running when it died holds the entry until that
zero ends and the grant's runs are back in the
pool, at most about a second (`GRANT_REPLY_PAGES`, § Label 1), with
`TEARDOWN_WAIT` the reply meanwhile. procmgr repeats the call, and an
interrupted one, until `data[0]` is `0`. After `TEARDOWN_MORE` it first gives
way in the fair class ([procmgr's README](../../procmgr/README.md#process-ends)
§ Process Ends, memmgr's part), so a process however large keeps a service of a
lower level from a CPU for one call at a time, and a fair thread for a slice. It
calls after a pause of
`TEARDOWN_WAIT_PAUSE_MS` (1 ms) after `TEARDOWN_WAIT`, so its reply still
means the memory is back.

**When procmgr sends it.** procmgr sends `PROCESS_DIED` after its teardown of
the process, except for a started process created with
`procmgr_labels::CREATE_DMA_HOLD`, whose `PROCESS_DIED` procmgr sends only when
the creator releases the hold (`procmgr_labels::RELEASE_HOLD`, which procmgr
serves only on the release token of the process's create reply,
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md#label-3-release_hold)
§ Label 3). Until then memmgr keeps the process's record, and every frame on it
stays out of the free pool and counted, as for a live process; a hold that is
never released keeps them so for the rest of the boot. devmgr creates every
DMA-capable driver so and releases the hold only once the driver's device is
confirmed to have stopped its DMA, so memmgr never hands out a frame of the
driver's own record that such a device may still write
([docs/device-management.md](../../../docs/device-management.md#dma-safe-teardown)
§ DMA-Safe Teardown). A frame a client lends the driver for a transfer is on
the client's record, which the hold does not cover. memmgr keeps it out of the
pool, on its deferred list once the client releases it or dies, while the
driver, or devmgr's DMA mapping of it, still holds a capability to it; the
device reaches the frame only through that mapping, and devmgr deletes its
capability only once the device is confirmed stopped or blocked. memmgr
itself treats a held-back `PROCESS_DIED` like any other.

procmgr also never sends `PROCESS_DIED` for a child whose create failed because procmgr could
not unmap a window it copied the child's argv and env through (it replies
`procmgr_errors::ARGV_ENV_STILL_MAPPED`;
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md#label-1-create_process) § Label 1,
**argv and env**). That window may still map the child's frames, so memmgr keeps the child's
record, and every frame on it out of the free pool, for the rest of the boot.

### Label 5: `DONATE_MEMORY_CAPS`

Permanently transfer Memory caps into memmgr's pool. Privilege: procmgr-only.
memmgr does not check a donated cap's provenance, and the RAM Memory caps a
client holds derive from memmgr's own grants, so a client's donation would
alias frames memmgr has already lent out back into the free pool and count
them in `pool_total` twice. Used by procmgr's init reap to hand over
init's reclaimed memory: the usable-RAM caps init did not forward in memmgr's
bootstrap round, the free remainders `MemoryAlloc` abandoned, the page that
carried the spawned services' `SERAPH_LOG` entries when init allocated one, ELF
segments, `InitInfo`, stack, the bootloader/bundle reclaim ranges,
and boot-module ELF sources. See
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md#init-reap) §"Init reap".

**Request:**

| Field | Value |
|---|---|
| label | 5 |
| cap[..] | 1 to 4 Memory caps to donate; each MUST carry WRITE, EXECUTE, RETYPE, and PHYS rights |

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | `accepted_caps` — number of transferred caps memmgr accepted |
| data[1] | `accepted_pages` — total pages across the accepted caps |
| data[2] | `pool_total_pages` — memmgr's owned page count after the donation |

A procmgr donation always succeeds. memmgr validates each cap with `cap_info`; a
cap that is not a Memory cap or lacks a required right is deleted and not
counted. Each accepted cap is owned by memmgr for the rest of its life: it is
added to `pool_total` (see Label 6) at its whole size, read with `cap_info` (a
page count of any width), and placed in the free pool, coalescing where
possible, or on the deferred list while another capability, a kernel object, or
a mapping still reaches it, so procmgr donates init's pages without waiting for
the kernel to end init's mappings of them (see
[`memory-pool.md`](memory-pool.md) §"Pool Ingest"). When no arena node is free
outside the arena's reserve and none can be carved, the run takes the reserved
node; it stays owned and counted but out of circulation only when that reserve
is already spent and the arena cannot grow (see
[`memory-pool.md`](memory-pool.md) §"Free-Pool Data Structure").

### Label 6: `QUERY_POOL_STATUS`

Read-only query of the all-RAM-accounted identity plus the current free,
deferred, largest-run and promised totals and the memory-pressure level. Privilege:
a client badge carrying `POOL_STATUS` (§ Badge Discipline): the machine's memory shape is given to
the processes outside every session's tree alone. Returns aggregate counts only, no caps and no
state change. A process without the right reads the level and the draw room's state from
`QUERY_PRESSURE` (§ Label 40).

**Request:** label 6, no words, no caps.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | `system_ram_bytes` — total installed RAM the kernel computed at boot |
| data[1] | `kernel_reserved_bytes` — the fixed kernel reserve |
| data[2] | `pool_total_bytes` — every page memmgr owns (free runs, in-use arenas, reap donations); monotonic |
| data[3] | `free_bytes` — subset of `pool_total_bytes` in free runs, lent to no process |
| data[4] | `deferred_bytes` — subset of `pool_total_bytes` reclaimed or donated but held out of the free runs while another process can still reach it |
| data[5] | `largest_free_bytes` — the largest single free run, the most one `REQUIRE_CONTIGUOUS` grant can take; 0 when the pool is empty |
| data[6] | `reserve_bytes` — the system reserve: the free pages only a charge to a reserve node may take ([`memory-pool.md`](memory-pool.md) § Distribution policy) |
| data[7] | `pressure` — the memory-pressure level: 0 `PRESSURE_NORMAL`, 1 `PRESSURE_LOW`, 2 `PRESSURE_CRITICAL`, at or below the growth floor ([`memory-pool.md`](memory-pool.md) § Memory pressure) |
| data[8] | `promised_bytes` — what the committed regions can still take from the free runs: their pages that hold no frame yet, and bounds on the page tables and metadata they can need ([`memory-pool.md`](memory-pool.md) § Commit) |
| data[9] | `store_bytes` — subset of `pool_total_bytes` the compressed store holds: the stored pages of every evicted chunk ([`memory-pool.md`](memory-pool.md#eviction) § Eviction) |
| data[10] | `swapped_bytes` — the pages of every evicted chunk, in either tier (compressed in the store, being written, on disk, or lost; a chunk held raw on its own frames for a swap slot counts once written), which their processes' budget nodes stay charged for |
| data[11] | `growth_floor_bytes` — the free pages outside `promised` a charge to a budget node outside the reserve may not take: the system reserve and, while chunks of uncommitted regions are swapped, the restore headroom, `data[6]` plus the lesser of their swapped pages (`data[10]` less those of committed regions) and `data[6]` ([`memory-pool.md`](memory-pool.md#eviction) § Eviction, Restore headroom) |
| data[12] | `disk_bytes` — the pages of every chunk on disk, the subset of `data[10]` only the swap service's slots hold ([`memory-pool.md`](memory-pool.md#disk-tier) § Disk tier) |
| data[13] | `swap_slots_free` — the swap slots registered and not taken; `0` while no swap service is registered (§ Labels 22 to 26), and from a `SWAP_LOST` to the next registration (§ Label 42) |
| data[14] | `evictions` — the evictions memmgr has begun, background or direct, a count (not bytes) that only moves up, wrapping ([`memory-pool.md`](memory-pool.md#eviction) § Eviction) |
| data[15] | `allowance_bytes` — the overcommit allowance, what `promised` may exceed `data[3]` by: a chunk's pages for every free swap slot (`data[13]`), less the pages compression already freed from the chunks evicted and not on disk, plus the pages of the evicted chunks of committed regions; `0` while no swap service is registered ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit) |
| data[16] | `draw_room_bytes` — the free pages a fault on a committed page of a process outside the system reserve may take now: all of `data[3]` while no swap slot is registered, else those above the committed draws' floor, `data[6]` plus the lesser of `data[6]` and the swapped pages of uncommitted regions not lent (`data[10]` less `data[18]` and `data[30]`), at most the growth floor `data[11]` ([`memory-pool.md`](memory-pool.md#eviction) § Eviction, Lent chunks); open at `DEMAND_CHUNK_BYTES` or more, room for any one committed draw ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit); it reads `data[3]` less the run of a cache refill in flight, a part of `data[23]` no selection reaches until the refill ends ([`memory-pool.md`](memory-pool.md#per-cpu-caches) § Per-CPU caches) |
| data[17] | `uncommitted_free_bytes` — the free pages outside `promised`, which every admission but a commitment's reads and the pressure level is computed from: the lesser of `data[3]` plus `data[15]` less `data[8]`, and `data[3]`; `data[3]` less `data[8]` while `data[15]` is `0` ([`memory-pool.md`](memory-pool.md#commit) § Commit, Promised); it reads `data[3]` less the run of a cache refill in flight, a part of `data[23]` no selection reaches until the refill ends ([`memory-pool.md`](memory-pool.md#per-cpu-caches) § Per-CPU caches) |
| data[18] | `committed_swapped_bytes` — the part of `data[8]` the evicted chunks of committed regions hold for their restores: the subset of `data[10]` in committed regions, which `promised` holds again once a chunk holds no frame of its own ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit); the rest of `data[8]` is the commitments' pages never backed or discarded and their page-table and metadata bounds |
| data[19] | `cspace_used_slots` — the used slots of memmgr's own `CSpace` (`CAP_INFO_CSPACE_USED`), a count, not bytes: the caps memmgr holds, its free runs' and grants' among them, so a cap it kept by mistake raises it for good ([`memory-pool.md`](memory-pool.md#cspace-headroom) § CSpace headroom; § Capability Transfer) |
| data[20] | `metadata_bytes` — subset of `pool_total_bytes` memmgr holds as its own metadata, charged to no node as pages, though the arena slots processes' regions and sub-nodes keep are counted on their budget nodes (§ Label 10): its arena's pages, its process index's and its swap slot map's, the zero frames it keeps, its receive threads' runs, and the pages it retyped into its own page tables, `CSpace` growth and eviction worker ([`memory-pool.md`](memory-pool.md#metadata-arena) § Metadata Arena); none goes back to the free runs but a zero frame a refused request took |
| data[21] | `held_bytes` — subset of `pool_total_bytes` the frame records of processes and memory objects hold, each charged to a budget node: grants and page-table donations, the runs backing regions, a copy a make-private drew, and an object's frames, and a grant's runs while memmgr zeroes them, before a record holds them ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency, A grant's zero); a run on the deferred list or in the store is not counted ([`memory-pool.md`](memory-pool.md#per-process-tracking) § Per-Process Tracking) |
| data[22] | `draw_short` — 1 while a committed draw has found too few free pages since the draw room (`data[16]`) last opened, which keeps memmgr evicting for frames until it opens again, and 0 from the turn that ends with it open; read with `data[16]` in the one reply. It is that latch alone: with it 0, memmgr may still evict while `data[3]` is below `data[8]` ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit) |
| data[23] | `cached_bytes` — subset of `data[3]` the receive threads' caches hold: free runs of exactly `DEMAND_CHUNK_PAGES` pages, owned, mapped nowhere and charged to no node, a multiple of `DEMAND_CHUNK_BYTES`; drained into the free runs below `PRESSURE_NORMAL` and before a selection fails ([`memory-pool.md`](memory-pool.md#per-cpu-caches) § Per-CPU caches) |
| data[24] | `ledger_contended` — the exclusive takes of memmgr's ledger lock that found it held, or held shared, a count that only moves up, wrapping ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency) |
| data[25] | `ledger_spins` — the spin iterations those takes made until the lock served them, a count that only moves up, wrapping |
| data[26] | `stripe_contended` — the takes of a per-process stripe lock that found it held, a count that only moves up, wrapping |
| data[27] | `stripe_spins` — the spin iterations those takes made, a count that only moves up, wrapping |
| data[28] | `restores` — the times memmgr made an evicted chunk resident for a fault or a `SWAP_RESTORE`, a count that only moves up, wrapping ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency) |
| data[29] | `restore_held_us` — the microseconds those restores held the ledger lock: a restore's sections that admit it, select and record its runs, and complete or undo it, its fill and map running with the lock released, and a remap's whole; a sum that only moves up, wrapping |
| data[30] | `lent_swapped_bytes` — the part of `data[10]` in the chunks of uncommitted regions lent to the committed draws: evicted for a committed draw that found too few free pages while the restore headroom the committed draws leave was short of `data[6]`; `data[11]` counts them and `data[16]`'s floor does not, and a lent chunk's restore is a committed draw ([`memory-pool.md`](memory-pool.md#eviction) § Eviction, Lent chunks) |
| data[31] | `fault_take_holds` — the exclusive holds of memmgr's ledger lock by a demand fault until its map: the selection and record of its run, the funding of its map, an undo, and the one hold of a fault that maps nothing, with its turn's tail; a count that only moves up, wrapping ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency) |
| data[32] | `fault_take_ticks` — the ticks the holds of `data[31]` lasted, a sum that only moves up, wrapping: ticks of the cycle counter of the CPU that held the lock (`rdtsc` on x86-64, `cycle` on RISC-V), each hold taken and released on one CPU, which a reader converts at a rate it measures; memmgr times every hold, so `data[32]` / `data[31]` is the mean hold |
| data[33] | `fault_end_holds` — the exclusive holds by a demand fault after its map: the unpin of its chunk and its turn's tail; a count that only moves up, wrapping |
| data[34] | `fault_end_ticks` — the ticks the holds of `data[33]` lasted, as `data[32]` |
| data[35] | `refill_holds` — the holds by a cache refill, from its reply's send to its end ([`memory-pool.md`](memory-pool.md#per-cpu-caches) § Per-CPU caches); a count that only moves up, wrapping |
| data[36] | `refill_ticks` — the ticks the holds of `data[35]` lasted, as `data[32]` |
| data[37] | `other_holds` — every other exclusive hold of the ledger lock; a count that only moves up, wrapping |
| data[38] | `other_ticks` — the ticks the holds of `data[37]` lasted, as `data[32]` |
| data[39] | `fault_take_shared_holds` — the shared holds of the ledger lock by a demand fault until its map: the record of its run, from its thread's cache, and its charge; a count that only moves up, wrapping ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency) |
| data[40] | `fault_take_shared_ticks` — the ticks the holds of `data[39]` lasted, as `data[32]` |
| data[41] | `fault_end_shared_holds` — the shared holds by a demand fault after its map: the unpin of its chunk and the read of its turn's tail for work; a count that only moves up, wrapping |
| data[42] | `fault_end_shared_ticks` — the ticks the holds of `data[41]` lasted, as `data[32]` |
| data[43] | `shared_contended` — the shared takes of the ledger lock that found an exclusive take served or holding it, a count that only moves up, wrapping |
| data[44] | `shared_spins` — the spin iterations those takes made until the exclusive hold ended, a count that only moves up, wrapping |
| data[45] | `reserved_bytes` — subset of `data[3]` in the parts of superpage windows' runs that back their reserved chunks: free pages of runs each kept whole for its window, owned, mapped nowhere and charged to no node; released to the free runs below `PRESSURE_NORMAL` and before a selection fails ([`memory-pool.md`](memory-pool.md#superpage-windows) § Superpage windows) |
| data[46] | `windows_reserved` — the superpage windows memmgr has reserved, a count that only moves up, wrapping |
| data[47] | `windows_filled` — the superpage windows a fault took the last reserved chunk of, each then backed whole from its one aligned run ([memory-pool.md](memory-pool.md) § Superpage windows); a count that only moves up, wrapping |
| data[48] | `stranded_bytes` — the pages of the runs memmgr could not file: a run returned to the pool through the arena's reserve, the last resort once no other slot can be had (`Ledger::file_last`), that found the reserve spent and merged with no neighbour. Any return of a run to the pool can come to it, a grant's rollback, a fault's or an eviction's give-back and a part of a released superpage window's run among them: owned, counted in `pool_total_bytes` and in no other account, and out of circulation for good ([`memory-pool.md`](memory-pool.md#metadata-arena) § Metadata Arena; [`memory-pool.md`](memory-pool.md#superpage-windows) § Superpage windows, Demotion); a part of the pages in no account (below), 0 while every run has been filed, and it only moves up |

The all-RAM-accounted identity is `data[0] == data[1] + data[2]`: every page
is either fixed kernel reserve or in memmgr's pool. `pool_total` counts owned
RAM and is invariant across a process's lifetime, so it cannot witness
reclamation. `free_bytes` (`data[3]`) is the byte count currently in free
runs: it falls as `REQUEST_MEMORY_CAPS` lends pages and rises as
`PROCESS_DIED`, `RELEASE_MEMORY_CAPS`, `UNREGISTER_REGION`, `SHRINK_REGION`
and `DISCARD_RANGE` return them. `deferred_bytes` (`data[4]`) is the byte
count those took back, and `DONATE_MEMORY_CAPS` gave, but hold on the
deferred list, because another process can still reach the frames (see
[`memory-pool.md`](memory-pool.md) §"Reclamation"); it falls as
a later recheck moves them to the free runs. A caller asserting that a dead
process's pages were reclaimed polls `data[3] + data[9] - data[10]`, the
free total net of eviction, back to its pre-spawn baseline, and `data[4]`
shows what is held instead: memmgr evicts cold chunks under pressure and
restores each on its next fault ([`memory-pool.md`](memory-pool.md#eviction)
§ Eviction), each moving `data[3]` by the chunk's backed pages less its
store pages, `data[9]` by its store pages and `data[10]` by its backed
pages, so `data[3]` alone returns to its baseline only while nothing is
evicted or restored. `largest_free_bytes`
(`data[5]`) shows how fragmented the free runs are: below
`DEMAND_CHUNK_PAGES` pages while `data[3]` is not zero, a demand fault is
backed from a smaller run (§ Kernel-origin fault message). `reserve_bytes`
(`data[6]`) is `pool_total / 64` pages. `growth_floor_bytes` (`data[11]`) is
the reserve while nothing is swapped: a grant charged to a node outside the
reserve is refused, and a demand fault of a process outside the reserve
declined, once `data[17]` less the request would fall below it, and the level is
`PRESSURE_CRITICAL` at or below it. `pressure` (`data[7]`) is the
level memmgr last signalled to the `REGISTER_PRESSURE` registrants, so a
registrant woken by its bit reads here the level the bit announced, or a later
one. `promised_bytes` (`data[8]`) is held for the committed regions' faults:
a commitment is admitted against `data[3]` (less the run of a cache refill in flight, as
`data[16]` and `data[17]` read it) plus `data[15]` less it, and every
other admission reads `data[17]`, so while `data[15]` is `0` a free page it
counts is refused to every other charge. `store_bytes` (`data[9]`) and `swapped_bytes`
(`data[10]`) rise as memmgr evicts cold chunks under pressure and fall as
faults restore them or their regions go; their ratio is the store's
compression; a chunk on disk leaves `data[9]` and stays in `data[10]`, and
`data[12]` counts it. An eviction is the one way a chunk leaves the resident
state, so a reader that finds `evictions` (`data[14]`) the same before and
after a `MAKE_RESIDENT` walk over a range that completed with no reply
pending (§ Label 21) knows that no chunk of the range was being evicted, held
raw, compressed or being written at the second read, whatever was in flight
at the first; a chunk held raw counts in no other word until it is written.
A chunk on disk or lost can remain: `data[10]` counts both, `data[12]` only a
chunk on disk. While a swap service has registered slots memmgr evicts the
chunks of committed regions too, other than an attachment's (§ Label 28),
each moving `data[8]` by its backed pages
once it holds no frame of its own, and back at its restore, and `data[18]`
with it, so a caller asserting that a commitment was released compares
`data[8] - data[18]`, the promised total net of eviction, beside the free
total net of eviction.

The pages in no account are `data[2]` less `data[3]`, `data[4]`, `data[9]`,
`metadata_bytes` (`data[20]`) and `held_bytes` (`data[21]`): every page of the
pool is free, deferred, in the store, memmgr's metadata, held by a frame record
or a grant memmgr is zeroing, or in no account. memmgr keeps each page it owns
in one of the five accounts, so the pages in no account do not rise while it
loses none; a reader that finds
them above an earlier read once eviction has settled (`data[9]` and `data[10]`
zero) has found pages memmgr lost. `stranded_bytes` (`data[48]`) counts those
of the runs memmgr could not file, which it knows it lost; a rise of the pages
in no account beyond it is a page lost unawares. Each of the five accounts is kept as a
running sum, so the reply costs no walk.
`cached_bytes` (`data[23]`) and `reserved_bytes` (`data[45]`) are part of
`data[3]`, so no identity above moves when a free run enters or leaves a
cache or a reservation. `data[24]` to `data[29]`, and
`data[31]` to `data[44]`, measure memmgr's locks: a reader takes two
replies around a workload and reads the differences, the lock waits against
the faults served, and the restores' hold and the holds of each kind against
the time elapsed. memmgr times every hold, so each hold of a kind costs the
same two counter reads and the means are exact.
`data[3]` to `data[48]` are appended after the identity terms;
readers needing only the identity may ignore them.

### Label 7: `REGISTER_REGION`

A demand-paged process registers an anonymous region it has reserved (but
not backed). A later page fault inside the region that its protection permits
is backed on demand by the fault arm below; a fault outside every registered
region, or one its protection refuses, is declined, preserving segfault
semantics: a user-mode access kills the thread, and a restartable syscall's
kernel copy fails its syscall with `InvalidAddress`
([docs/fault-handling.md](../../../docs/fault-handling.md) § Kernel Copies).
Privilege: universal — attributed to the caller by `recv.badge`.

**Request:**

| Field | Value |
|---|---|
| label | 7 |
| data[0] | `va_base` (page-aligned virtual address) |
| data[1] | `len_bytes` (region length; page-multiple, nonzero) |
| data[2] | `prot` (MAP_* protection bits; W^X enforced) |
| data[3] | flags: bit 0 `REGION_COMMIT`, bit 1 `REGION_NO_EVICT`; 0 for none |

**Reply (success):** `label` 0. No mapping is installed — backing happens
lazily on fault, and only once procmgr has delegated this process's
`AddressSpace` cap via `DELEGATE_ASPACE`.

**Committed regions.** With `REGION_COMMIT`, memmgr admits and charges the
region's whole length before it registers it: its pages and a page-table
reservation to the caller's budget node, and those and a metadata bound to
`promised` (`QUERY_POOL_STATUS` `data[8]`). A fault in a committed region is
then admitted without the budget and RAM tests of an uncommitted one, and
declined only in the cases § Committed fault declines lists.

**Metadata charge.** The region's record takes an arena slot, and a
committed region's commitment one more. memmgr counts them on the caller's
budget node until the region is unregistered, and charges the node a page for
each 64 slots it counts, admitted, with a committed region's charge, before
any slot is taken ([`memory-pool.md`](memory-pool.md#metadata-arena)
§ Metadata Arena). So an uncommitted region too is refused with `LIMIT` or
code 2 when its slots need a page the max or the growth floor does not leave.

Only a committed region grows by `EXTEND_REGION` (§ Label 12) or shrinks by
`SHRINK_REGION` (§ Label 13), an attachment (§ Label 28) excepted; a discard by
`DISCARD_RANGE` (§ Label 20) keeps its commitment, so a refault of a discarded
page is admitted as its first touch was. A refused commitment registers nothing.
A reply that does not reach the caller unregisters the region again, as a grant
whose reply fails is rolled back, so a caller whose call was interrupted makes
it again ([`memory-pool.md`](memory-pool.md) § Commit). The std heap registers
its growth region this way.

**No-evict regions.** With `REGION_NO_EVICT`, memmgr never evicts a page of
the region into its compressed store, so every page a fault backed stays
mapped until the region is unregistered or the page discarded. Without it,
memmgr may evict a cold chunk of an uncommitted region under memory pressure,
or of a committed one while a swap service has registered swap slots, and
restores it on the next fault on it, which only a debugger's
`SYS_THREAD_READ_MEM` can tell apart ([`memory-pool.md`](memory-pool.md#eviction)
§ Eviction).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | The region's charge, a committed region's commitment and the metadata pages its slots add, would leave fewer of the free pages and the overcommit allowance outside `promised` than the growth floor, for a caller outside the system reserve, or than none ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit) |
| 3 | `QUOTA` | Tracking-metadata arena could not grow (system RAM exhausted) |
| 4 | `INVALID_ARGUMENT` | Bad alignment, zero length, W^X violation, unknown prot or flag bit, unknown badge, or overlap |
| 8 | `LIMIT` | The region's charge, a committed region's commitment and the metadata pages its slots add, would take the subtree of the caller's budget node, or of an ancestor, over its max |

Per-process region counts are bounded by the max of the caller's node and
the growth floor, through the metadata charge, and frame counts by the pages
they record; neither by a fixed constant, so `QUOTA` signals genuine RAM
exhaustion, not a per-process ceiling. See [`memory-pool.md`](memory-pool.md)
§"Metadata Arena".

### Label 8: `DELEGATE_ASPACE`

Procmgr delegates a demand-paged child's `AddressSpace` cap to memmgr so
the pager can map backing frames into it on fault. Sent at process
finalize, after the child address space exists (so it cannot ride on the
earlier `REGISTER_PROCESS` handshake). Privilege: procmgr-only.

**Request:**

| Field | Value |
|---|---|
| label | 8 |
| data[0] | `child_memmgr_badge` (from the child's `REGISTER_PROCESS` reply) |
| cap[0] | the child `AddressSpace` cap (MAP rights); ownership transfers to memmgr |

memmgr stores the cap against the child's tracking entry and drops it on
`PROCESS_DIED`.

**Reply (success):** `label` 0.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge |

### Label 9: `UNREGISTER_REGION`

Unregister a region previously registered with `REGISTER_REGION`, reclaiming
every frame memmgr mapped inside it. Privilege: universal — attributed to the
caller by `recv.badge`. Used when a demand-paged anonymous region is torn down
mid-life — e.g. ruststd freeing a joined thread's guarded stack.

**Request:**

| Field | Value |
|---|---|
| label | 9 |
| data[0] | `va_base` (must equal the registered base) |
| data[1] | `len_bytes` (must equal the registered length) |

memmgr takes the region from its top, at most `REGION_SPAN_CHUNKS` (64) demand chunks, 4 MiB, a
call, so a call's hold of memmgr's ledger lock is bounded whatever the region's size
([docs/limits.md](../../../docs/limits.md) § memmgr). Each call tears its span down in one
`mem_unmap_reclaim` call against the caller's delegated `AddressSpace`: the kernel clears the
span's leaf PTEs and returns the intermediate page tables it leaves empty to that address space's
PT growth budget (observable via `CAP_INFO_ASPACE_PT_BUDGET`; see
[docs/capability-model.md](../../../docs/capability-model.md)
§"Address-space and CSpace growth budgets"), in 2 MiB pieces each closed by its own TLB shootdown
(plus one invalidation each time the cleared frames overflow the kernel's frame-map release batch);
a table the span shares with the pages below it is returned by the call that clears the last of
them. memmgr then cuts the span's chunks from the region's chunk table, returning each run on them
to the free pool (see [`memory-pool.md`](memory-pool.md) §"Reclamation"), and lowers the region's
length to the span's base; the call that cuts the last span removes the region and frees its table.
A call that leaves part of the region marks it: the marked region takes no `EXTEND_REGION`,
`SHRINK_REGION` or `DISCARD_RANGE` (each refuses it as no region), and the next call names the same
`[va_base, len)`, which matches the marked region based at `va_base` whatever length it has been cut
to. The caller sends the same request again until the reply's `data[0]` is 0; a repeat after an
interrupted call that memmgr carried out goes on from where it stopped, or, once the region is gone,
is refused with `INVALID_ARGUMENT`. The region occupies its own VA surface, so the span unmap
touches only frames memmgr backed on fault; frames the caller mapped itself (e.g.
`REQUEST_MEMORY_CAPS` grants) live on a disjoint surface and are untouched. The frames return to the
pool as on `PROCESS_DIED`, so the all-RAM-accounted identity is unaffected. Unregistering an
attachment (§ Label 28) detaches it: its own copies of pages return to the pool, its object's frames
stay with the object, and its commitment is released.

**Reply (success):** `label` 0, `data[0]` the region's length left: 0 once the region is
removed, otherwise the length the region keeps, the top of the span the next call takes.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge, or no region matches `[va_base, len)` exactly and no marked region based at `va_base` lies within it |

### Label 10: `QUERY_MEMORY_USAGE`

Read-only query of the caller's own budget node
([`memory-pool.md`](memory-pool.md) § Distribution policy). Privilege:
universal — attributed to the caller by `recv.badge`; it reads no other
process's node, carries no caps and changes no state.

**Request:** label 10, no words, no caps.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | `own_pages` — pages charged to the caller's node |
| data[1] | `max_pages` — the node's max, `u64::MAX` for none |
| data[2] | `subtree_pages` — pages charged to the node and to every node below it |
| data[3] | `resident_pages` — the pages of `own_pages` neither swapped nor charged for metadata |
| data[4] | `swapped_pages` — the pages of `own_pages` memmgr evicted, in either tier (its compressed store or the swap service's slots), which the node stays charged for ([`memory-pool.md`](memory-pool.md#eviction) § Eviction) |
| data[5] | `metadata_pages` — the pages of `own_pages` charged for the arena slots the node's regions and sub-nodes keep, a page for each 64 slots ([`memory-pool.md`](memory-pool.md#metadata-arena) § Metadata Arena); they hold no frame |

The charge counts each grant, demand chunk of an uncommitted region and
page-table donation memmgr accounts to the caller, each committed region's
pages and what is left of its page-table reservation, charged whole when the
region is committed whether or not its pages hold frames (§ Label 7), and each
such run held on the deferred list after the caller released it, until the run
rejoins the free pool, and the metadata pages of `data[5]`. A max below
`subtree_pages` is not an error: a lowered max refuses new charges until the
usage falls below it.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge |

### Label 11: `REGISTER_PRESSURE`

Register the Notification memmgr signals when the memory-pressure level
changes, and when the draw room opens ([`memory-pool.md`](memory-pool.md)
§ Memory pressure), with bits of the caller's choice for each. Privilege:
universal — attributed to the caller by `recv.badge`. The std runtime
registers every process at start (`runtime/ruststd/README.md` § Process
Entry), so a process waits on the signal with no call of its own.

**Request:**

| Field | Value |
|---|---|
| label | 11 |
| data[0] | `bits` — the bits to send on a change of level; nonzero, within the low 32 bits |
| data[1] | `draw_room_bits` — the bits to send on an opening of the draw room, within the low 32 bits; `0` for no signal of it |
| cap[0] | a Notification cap with Notify rights; ownership transfers to memmgr |

memmgr keeps one registration per process: a second replaces the first, and
memmgr deletes the cap the first carried, so a client holds one slot of
memmgr's `CSpace` however often it registers. `PROCESS_DIED` deletes the cap.
After a change of level memmgr sends `bits` on the cap, and after an
opening of the draw room (`QUERY_POOL_STATUS` `data[16]` rising to
`DEMAND_CHUNK_BYTES` or more) `draw_room_bits`, both in one send when both
are due. A change reaches the registrants in a pass over the processes, a
bounded number of them a turn ([`memory-pool.md`](memory-pool.md) § Memory
pressure), so a registrant hears of it within one pass, and changes that come
before the pass reaches it share that one send. The send never blocks: a send
to a Notification ORs the bits in and never waits, and bits not yet taken
coalesce. So with the two masks
apart, a wake that carries `bits` says that the level changed at least once
since the last, perhaps back to where it was, and one that carries
`draw_room_bits` that the draw room opened; the level and whether the draw room is open are read
from `QUERY_PRESSURE` (§ Label 40), which every registrant may send. A send
that fails, for a cap the client revoked, is dropped.

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge, zero `bits`, a bit of `bits` or `draw_room_bits` above the low 32, or a `cap[0]` that is not a Notification with Notify rights; memmgr deletes the cap, and any earlier registration stays |

### Label 12: `EXTEND_REGION`

Grow a committed region (§ Label 7, `REGION_COMMIT`) of the caller in place,
its base kept. Privilege: universal — attributed to the caller by
`recv.badge`. The std heap grows by it.

**Request:**

| Field | Value |
|---|---|
| label | 12 |
| data[0] | `va_base` (the registered base) |
| data[1] | `new_len_bytes` (page-multiple, at least the length) |

memmgr admits and charges the growth as a committed registration of it:
each part of the commitment is computed from the whole length, so a region
grown in steps is charged what one registration of its final length would be,
and the page-table reservation from the largest length the region has had, so
a regrowth after a cut (§ Label 13) adds none up to it
([`memory-pool.md`](memory-pool.md) § Commit). The region's chunk table gains
the directory levels the new length needs. A reply that does not reach the
caller undoes the growth, its page-table reservation included, so a caller
whose call was interrupted makes it again without being charged twice.

**Reply (success):** `label` 0, also for a `new_len_bytes` equal to the
length.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | The growth's charge would leave fewer of the free pages and the overcommit allowance outside `promised` than the growth floor, for a caller outside the system reserve, or than none ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit) |
| 3 | `QUOTA` | Tracking-metadata arena could not grow for the chunk table's new levels |
| 4 | `INVALID_ARGUMENT` | Unknown badge, no committed region other than an attachment (§ Label 28) or a region an `UNREGISTER_REGION` has marked (§ Label 9) based at `va_base`, a length unaligned, smaller, or past the address space, or growth that meets another region |
| 8 | `LIMIT` | The growth's charge would take the subtree of the caller's budget node, or of an ancestor, over its max |

### Label 13: `SHRINK_REGION`

Lower the top of a committed region (§ Label 7, `REGION_COMMIT`) of the
caller, its base kept. Privilege: universal — attributed to the caller by
`recv.badge`.

**Request:**

| Field | Value |
|---|---|
| label | 13 |
| data[0] | `va_base` (the registered base) |
| data[1] | `new_len_bytes` (a nonzero multiple of the 64 KiB demand chunk, at most the length) |

A call lowers the top by at most `REGION_SPAN_CHUNKS` (64) demand chunks, 4 MiB, toward
`new_len_bytes`, as § Label 9 bounds a call. memmgr unmaps the pages past the call's new top from
the caller's delegated `AddressSpace`, then cuts the chunks past it from the region's chunk table,
returning each run on them to the free pool or the deferred list as
`UNREGISTER_REGION` does (§ Label 9), and releases the commitment of the pages
cut: their charge and their part of `promised`. It keeps the page tables of
the pages cut, and with them the region's page-table reservation, until the
region is unregistered ([`memory-pool.md`](memory-pool.md) § Commit). The caller sends the
same request again until the reply's `data[0]` is `new_len_bytes`. A repeat of a cut finds the
region at or past its new length and goes on, so an interrupted call is safe to repeat.

**Reply (success):** `label` 0, `data[0]` the region's length now, `new_len_bytes` once the
cut is done; also for a `new_len_bytes` equal to the length.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge, no committed region other than an attachment (§ Label 28) or a region an `UNREGISTER_REGION` has marked (§ Label 9) based at `va_base`, or a length that is zero, not a chunk multiple, or larger than the length |

### Label 14: `NODE_SET_MAX`

Set the max of the handle's budget node while its processes run
([`memory-pool.md`](memory-pool.md) § Distribution policy). Privilege: node,
over a node handle (§ Node Handles).

**Request:**

| Field | Value |
|---|---|
| label | 14 |
| data[0] | `max_pages` — the max asked for, `u64::MAX` for none |

memmgr clamps the max to the node's subtree usage plus what its parent chain has
left, as `REGISTER_PROCESS` clamps a new node's, so a node grows only into room
its ancestors still have; `u64::MAX` stays unbounded, limited by the chain at
each charge. On a reserve sub-node (§ Label 15) the max only falls: memmgr first
clamps the max asked for to the node's current one, since that max bounds what
its subtree can take of the reserve. A max below the usage is kept: it reclaims
and kills nothing, and refuses new charges until the usage falls below it. A max
at or below the usage signals the node's limit event (§ Label 17).

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | the max the node took, `u64::MAX` for none |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state (released, or its owner gone) |

### Label 15: `NODE_CREATE`

Make a sub-node under the handle's node and return a handle to it. Privilege:
node, over a node handle (§ Node Handles). Processes charged to one sub-node
share its budget; procmgr charges a new process to a sub-node when its creator
passes the sub-node's handle with `CREATE_CHARGE_NODE` (§ Node Handles).

**Request:**

| Field | Value |
|---|---|
| label | 15 |
| data[0] | `max_pages` — the sub-node's max, `u64::MAX` for none |
| data[1] | flags: `SUB_NODE_RESERVE` (bit 0) or none |

The sub-node is outside the reserve unless `data[1]` sets
`SUB_NODE_RESERVE`, which memmgr honours only when the handle's node is a
reserve node and `max_pages` is finite; the sub-node is then a reserve node,
and its max, which `NODE_SET_MAX` may lower but never raise (§ Label 14), bounds
what its subtree can take of the reserve
([memory-pool.md](memory-pool.md#distribution-policy) § Distribution policy,
System reserve). Its max is clamped to what the handle's node and its
ancestors have left once the sub-node's arena slots are charged to the
handle's node, where they stay until the sub-node is freed
([`memory-pool.md`](memory-pool.md#metadata-arena) § Metadata Arena). Its
handle state belongs to the owner of the handle's state, and goes when that
process dies or on `NODE_RELEASE` (§ Label 18). A reply that does not reach the caller drops the
state, so no unnamed sub-node is left behind.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | the max the sub-node took, `u64::MAX` for none |
| cap[0] | a node handle to the sub-node |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `QUOTA` | The node, its handle state or its index entry could not be allocated (system RAM exhausted), the charge of the sub-node's slots would leave fewer free pages than the growth floor, the key draw failed, or the handle could not be derived |
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state, or its owner holds no record; `data[1]` sets a bit other than `SUB_NODE_RESERVE`; or it sets `SUB_NODE_RESERVE` with `max_pages` `u64::MAX` or under a node outside the reserve |
| 8 | `LIMIT` | The charge of the sub-node's slots would take the subtree of the handle's node, or of an ancestor, over its max; or the handle's node is already `MAX_NODE_DEPTH` (256) deep ([memory-pool.md](memory-pool.md#distribution-policy) § Distribution policy) |

### Label 16: `NODE_QUERY_USAGE`

Read-only query of the handle's node. Privilege: node, over a node handle,
full or charge-only (§ Node Handles); it changes no state.

**Request:** label 16, no words, no caps.

**Reply (success):** as `QUERY_MEMORY_USAGE` (§ Label 10), for the handle's
node: `data[0]` `own_pages`, `data[1]` `max_pages` (`u64::MAX` for none),
`data[2]` `subtree_pages`; then `data[3]` the node's floor and `data[4]` its
weight (§ Label 32), and `data[5]` its subtree's evictable resident pages, the
pages the floor is held against ([`memory-pool.md`](memory-pool.md)
§ Distribution policy, Floors and weights), and `data[6]` the pages of
`own_pages` charged for metadata, as `QUERY_MEMORY_USAGE`'s `data[5]`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state |

### Label 17: `NODE_REGISTER_LIMIT`

Register the Notification memmgr signals on the limit event of the handle's
node ([`memory-pool.md`](memory-pool.md) § Distribution policy). Privilege:
node, over a node handle (§ Node Handles).

**Request:**

| Field | Value |
|---|---|
| label | 17 |
| data[0] | `bits` — the bits to send on the limit event; nonzero |
| cap[0] | a Notification cap with Notify rights; ownership transfers to memmgr |
| cap[1] | a copy of the registrant's own SEND on memmgr's endpoint, the cap `ProcessInfo.memmgr_endpoint_cap` names; memmgr reads its badge with `SYS_ENDPOINT_BADGE` and deletes it |

memmgr keeps one registration per handle state, and it belongs to its
registrant, the process `cap[1]` names: a second registration replaces the
first, and memmgr deletes the cap the first carried. The registrant's
`PROCESS_DIED` deletes the cap, so a holder of a node handle that is not the
state's owner cannot leave a Notification in memmgr past its own life, and
the state's end (its owner's `PROCESS_DIED`, or `NODE_RELEASE`) deletes it
too. After each request,
memmgr checks the chain from the node the request charged, or whose max it
set, to the top, and sends `bits` once, without blocking, to each node on it
whose subtree holds its max or more, or whose own max refused the request's
charge, a charge of metadata (§ Label 7, § Label 15) among them. A charge that
brings the subtree to its max, each refused charge, and
a max set at or below the usage each send once; bits not yet taken coalesce,
and a send that fails, for a cap the holder revoked, is dropped. A refusal for
want of free RAM, not of a max, signals no node.

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state, zero `bits`, `cap[0]` not a Notification with Notify rights, or `cap[1]` not a cap on memmgr's endpoint, or a node handle, or its badge names no process; memmgr deletes both caps, and any earlier registration stays |
| 6 | `TOO_MANY_PROCESSES` | The registration's arena slot could not be allocated: system RAM exhausted; memmgr deletes both caps, and any earlier registration stays |

### Label 18: `NODE_RELEASE`

Drop the handle state of a sub-node. Privilege: node, over a node handle
(§ Node Handles).

**Request:** label 18, no words, no caps.

memmgr drops the state and deletes its limit cap; every handle carrying its key,
full or charge-only, is refused from then on. The sub-node itself lives on while
a process, a node below it or a charge refers to it, so a process charged to it
keeps its budget. A grant charged to it through a handle (§ Label 1) keeps its
charge there, inside the owner's subtree, until its holder releases it or dies,
so the release sheds none of it; after the reply, memmgr sends the donation-end
Notification of each process holding such grants (§ Label 34). A
process's own node is refused: its handle state goes with the process.

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state, or it names a process's own node |

### Label 19: `CREATE_SUB_NODE`

Make a sub-node under the caller's own budget node and return a handle to it.
Privilege: universal — attributed to the caller by `recv.badge`. A process
divides its own budget this way; it holds no handle to its own node.

**Request:**

| Field | Value |
|---|---|
| label | 19 |
| data[0] | `max_pages` — the sub-node's max, `u64::MAX` for none |
| data[1] | flags, as `NODE_CREATE`'s |

As `NODE_CREATE` (§ Label 15), with the caller's node as the parent and the
caller as the owner of the sub-node's handle state.

**Reply (success):** as `NODE_CREATE`: `data[0]` the max the sub-node took,
`cap[0]` a node handle to it.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `QUOTA` | As `NODE_CREATE` |
| 4 | `INVALID_ARGUMENT` | Unknown badge, or flags `NODE_CREATE` refuses, the caller's node standing for the handle's |
| 8 | `LIMIT` | As `NODE_CREATE`, for the caller's node |

### Label 20: `DISCARD_RANGE`

Discard pages of a demand region of the caller, committed or not: memmgr takes
back the frames that back them, and the next touch of each faults in a
zero-filled page. Privilege: universal — attributed to the caller by
`recv.badge`.

**Request:**

| Field | Value |
|---|---|
| label | 20 |
| data[0] | `va` (a whole number of 64 KiB demand chunks above the base of the region that holds it) |
| data[1] | `len_bytes` (nonzero; a whole number of chunks, or reaching the region's end) |

memmgr checks the whole range, then discards at most `REGION_SPAN_CHUNKS` (64) demand chunks,
4 MiB, of it from `va` a call, as § Label 9 bounds a call. It unmaps the call's pages from the
caller's delegated `AddressSpace` without reclaiming page tables, then clears their chunks from
the region's chunk table, returning each run on them to the free pool or the deferred list as
`UNREGISTER_REGION` does (§ Label 9). The region keeps its length and its
page tables. In an uncommitted region each run is uncharged from the caller's
budget node as it rejoins the pool. A committed region (§ Label 7) keeps its
commitment: its charge stays, and the pages taken back, with the metadata their
chunks gave back, return to `promised`, so a refault of a discarded page is
admitted as its first touch was, and declined only in the cases § Committed
fault declines lists ([`memory-pool.md`](memory-pool.md#commit) § Commit). The caller sends the
rest of the range, from the reply's `data[0]` to the range's end, until `data[0]` is
`va + len_bytes`; the rest starts on a chunk and keeps the range's end, so it passes the same
check. A range that holds no run changes nothing, so an interrupted call is safe to repeat.

**Reply (success):** `label` 0, `data[0]` the address past the pages the call discarded; also for
a range already discarded.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge, no region holds `va`, the region is an attachment (§ Label 28) or one an `UNREGISTER_REGION` has marked (§ Label 9), or a range that breaks the rule above or leaves the region |

### Label 21: `MAKE_RESIDENT`

Make a range of a process's demand regions resident for a debugger, so a `SYS_THREAD_READ_MEM` that
failed on a page of it succeeds when the reader retries. For each page of the range memmgr does what
a read fault on it does when that read takes no page: it restores each chunk of the range it holds
in its store, compressed or writing, and maps back each it is evicting; and it maps an attachment's
page with no copy of its own to its origin, read-only, as a read fault does
([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects): the object's page, or the zero
frame, with no data page and no new charge, so a debugger reads a process's shared text it has not
run. memmgr reads no swap slot and waits on no swap service, so a chunk on disk it asks the swap
service for: when the registered swap service gave a want Notification (§ Label 22), memmgr posts
the chunk's slot word to it, sends on the Notification, and replies pending (below); the swap
service takes the word (`SWAP_WANTED`, § Label 26), reads the slot and restores the chunk ahead of a
fault (`SWAP_RESTORE`, § Label 25), and the reader asks again. A page of an ordinary region no fault
has backed stays not present, since a read fault there would take a fresh zeroed page: its bytes are
zero and nothing holds them. So does a page of a lost chunk, or of a chunk on disk with no swap
service to ask, which memmgr passes over ([`memory-pool.md`](memory-pool.md#disk-tier) § Disk tier).
Privilege: procmgr only, which sends it for a holder of its debug authority
(`services/procmgr/docs/ipc-interface.md` § `MAKE_RESIDENT`).

**Request:**

| Field | Value |
|---|---|
| label | 21 |
| data[0] | the process's memmgr badge (from its `REGISTER_PROCESS` reply) |
| data[1] | `va` |
| data[2] | `len_bytes` (nonzero) |

Each restore is admitted and made as a fault's on the chunk
([`memory-pool.md`](memory-pool.md#eviction) § Eviction), and counts as an access in the chunk's
age. A process with no delegated address space has nothing evicted, and the request succeeds. An
origin map is made as a read fault's, from the chunk of the page it starts at, over the part of that
chunk no copy backs. memmgr walks only the chunks that have an entry, and each chunk of an
attachment, in address order, and stops after `MAKE_RESIDENT_CHUNKS` (4) chunks made resident, an
origin map counting as one, or `MAKE_RESIDENT_VISITS` (64) chunks and regions visited
([docs/limits.md](../../../docs/limits.md) § memmgr).

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 |
| data[0] | where memmgr stopped: `va + len_bytes` when the whole range is done, else the address to send the request again from, with the rest of the range |
| data[1] | `RESIDENT_PENDING` (1) when memmgr posted a chunk on disk of the range to the swap service: `data[0]` is then the first such chunk's base (or `va`, when that is above it), and the reader asks again from there after a pause, once the swap service has had time to restore it; else `0` |
| data[2] | where the walk stopped: `data[0]` when `data[1]` is `0`, else past every chunk on disk memmgr posted; a reader that will wait no longer asks again from there, passing those chunks over |

memmgr walks on past a chunk it posts, posting each chunk on disk and restoring
each chunk in RAM it meets within its bounds. A word stays posted until the swap
service takes it, at most `SWAP_WANTED_WORDS` (8) at a time, a full list dropping
its oldest word for a new one; a reader whose word was dropped posts it again when
it asks again. `ipc::make_resident` pauses 2 ms (`ipc::PENDING_PAUSE_MS`) after
each pending reply, and after 500 pauses in all (`ipc::PENDING_TRIES`), about a
second, it asks on from `data[2]` with no pause, passing the chunks on disk over;
crashd counts the pauses over a whole dump. A swap service that is down,
restarting, or cannot read the slot leaves those pages not present, and the reader
reads them as such, while the rest of the range is still made resident.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | A chunk could not be restored: its restore was not admitted, or a map failed; the chunks before it are resident |
| 4 | `INVALID_ARGUMENT` | Unknown badge, zero length, or a range past the address space |

### Labels 22 to 26: the swap labels

The swap service's interface to memmgr's disk tier
([`memory-pool.md`](memory-pool.md#disk-tier) § Disk tier). Privilege: the
swap authority only (§ Badge Discipline). memmgr performs no device I/O and waits on
no swap service: each label is a request the swap service makes, and the
redirect of a fault on a chunk on disk is a fault reply (§ Kernel-origin fault
message). `SWAP_REGISTER` gives memmgr its caps to keep; each other label that
carries a cap moves it to memmgr for the call, and memmgr moves it back on every
reply.

#### Label 22: `SWAP_REGISTER`

Register the swap service: its restore endpoint and its slot count. A slot
holds one chunk (`DEMAND_CHUNK_BYTES`).

| Field | Value |
|---|---|
| label | 22 |
| data[0] | the slots the swap service's partition holds; nonzero |
| data[1] | with `caps[1]`, the bits memmgr sends on it, nonzero; ignored otherwise |
| caps[0] | a SEND on the endpoint memmgr redirects each fault on a chunk on disk to, with any rights; memmgr keeps it |
| caps[1] | optional: a Notification with the Notify right memmgr sends `data[1]` on when `MAKE_RESIDENT` or `CAPTURE_CHUNKS` posts a slot word for the swap service (§ Label 21, § Label 26, § Label 31); memmgr keeps it |

Without `caps[1]`, `MAKE_RESIDENT` passes the chunks on disk over, as a lost chunk, and
`CAPTURE_CHUNKS` reports them absent. A registration replaces the one before it, whose caps memmgr
deletes, and ends the write in flight: its chunk is compressed again on its store runs, or raw again
on its runs, or, when a restore or a teardown cancelled the write, its slot is freed. The chunks on
disk stay, and so do the slot words posted for the swap service: memmgr sends on the new
Notification at once when any are posted, so a restarted swap service restores them. The free slots
are free again after a `SWAP_LOST` (§ Label 42). The reply's `data[0]` is the slots memmgr uses: the
count, clamped to the slot map's window ([docs/limits.md](../../../docs/limits.md) § memmgr).

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | Registered; `data[0]` the slots memmgr uses |
| 4 | `INVALID_ARGUMENT` | `caps[0]` no Endpoint cap, or a cap on memmgr's own endpoint; `caps[1]` present and no Notification with the Notify right, or `data[1]` zero with it; the count 0, or below a slot ever taken, one on the free list included; or memmgr's key draw failed at start, so the disk tier is off. memmgr deletes the caps, and any earlier registration stays |

#### Label 23: `SWAP_TAKE`

Take the next compressed or raw chunk for a swap slot, and write the slot's
bytes into the swap service's buffer.

| Field | Value |
|---|---|
| label | 23 |
| caps[0] | a Memory cap of at least `DEMAND_CHUNK_BYTES` with the map and write rights: the swap service's buffer |

memmgr walks its records' regions for a compressed or raw chunk
([`memory-pool.md`](memory-pool.md#eviction) § Eviction, States), a bounded
number of steps a request (`TAKE_STEPS`,
[docs/limits.md](../../../docs/limits.md) § memmgr), from where the last walk
stopped. It copies the chunk's stream, or a raw chunk's backed pages in page
order, into its own buffer, seals it there under its per-boot key and the next
nonce, takes a slot and a disk node, and has the kernel write the slot's bytes
into the buffer from offset 0 (`SYS_MEMORY_WRITE`), the rest of their last
page zeroed: the sealed stream and its 16-byte tag, or a raw chunk's sealed
pages alone, whose tag memmgr keeps.
The chunk is writing until `SWAP_DONE`, and one write is in flight at most: memmgr takes no other
chunk until then.

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | `data[0]` the slot, `data[1]` its byte count, `data[2]` its slot word, the word a fault on the chunk is redirected with (§ Kernel-origin fault message) |
| 3 | `QUOTA` | The arena or the slot map could not grow, or the chunk's store runs, or a raw chunk's runs, could not be mapped |
| 4 | `INVALID_ARGUMENT` | No swap service is registered, the write of an earlier `SWAP_TAKE` is in flight, or `caps[0]` no Memory cap, smaller than a chunk, or one the kernel does not write (`SYS_MEMORY_WRITE`) |
| 9 | `NOTHING_TO_TAKE` | The walk found no compressed or raw chunk within its bound; the next request goes on from where it stopped |
| 10 | `SWAP_FULL` | No slot is free: every registered one is taken, or the partition is lost (§ Label 42) |

#### Label 24: `SWAP_DONE`

End the write of a slot `SWAP_TAKE` named.

| Field | Value |
|---|---|
| label | 24 |
| data[0] | the slot |
| data[1] | `0` when the slot is written, nonzero when it is not |

A written chunk is on disk, its store runs, or a raw chunk's runs, returned to
the free pool; an unwritten one is compressed, or raw, again on them, its slot
freed. A write a restore or a
teardown cancelled while it was in flight frees its slot either way.

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | The write ended |
| 4 | `INVALID_ARGUMENT` | The slot holds no write in flight: never taken, ended already, or ended by a later `SWAP_REGISTER` |

#### Label 25: `SWAP_RESTORE`

Hand memmgr a slot's bytes, read back for a fault redirected to the swap
service or ahead of one.

| Field | Value |
|---|---|
| label | 25 |
| data[0] | the slot word: the redirect's (§ Kernel-origin fault message), or `SWAP_TAKE`'s `data[2]` |
| data[1] | nonzero when a fault the swap service holds waits on the restore, `0` for a restore made ahead of any fault |
| caps[0] | a Memory cap holding the slot's bytes from offset 0 |

The slot word names one use of a slot: the slot, its byte count, and the
generation of the seal it holds (§ Kernel-origin fault message gives its
layout). A word whose slot holds no chunk on disk, or
holds one under another seal, was made for a use that has ended (the chunk
restored by another fault or ahead of one, or torn down, and the slot taken
again since): memmgr replies `RESTORE_STALE` and changes nothing, so a late
or repeated request never reaches a chunk it was not made for. Two uses of a
slot share a word only when `2^20` seals, or a multiple, came between them.
Otherwise memmgr maps the cap read-only, copies the slot's bytes into its own
buffer, and checks the tag there under the nonce of the chunk's last seal, a
raw chunk's against the tag memmgr kept. A
good slot is restored as a fault restores a compressed chunk (§ Kernel-origin
fault message), its slot and disk node freed. A tag failure makes the chunk
lost and frees its slot.

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | The chunk is resident |
| 4 | `INVALID_ARGUMENT` | `caps[0]` no Memory cap, smaller than the slot's bytes, or not mappable: a request the swap service corrects; the fault it holds stays held |
| 11 | `RESTORE_DECLINED` | `data[0]` the fault decline word the swap service forwards the held fault with (`FAULT_REPLY_FORWARD`): code 12 with detail 1 when the tag failed and the chunk is lost, else the code of the restore memmgr could not make, the chunk staying on disk. A restore a held fault waits on (`data[1]`) that is declined for want of memory (code 6, 7, 8 or 11), of a chunk whose process a registered hold covers, is `RESTORE_STALE` instead |
| 12 | `RESTORE_STALE` | The word names no chunk on disk, and nothing changed; or the restore a held fault waits on found no memory with a hold registered, the chunk staying on disk. The swap service resumes the held fault (`FAULT_REPLY_RESUME`): the thread faults again and memmgr serves the fault as the chunk now stands, mapped when another restore made it resident, or as declined for want of memory by this restore, with a hold registered (§ Label 41), the decline left for that fault |

#### Label 26: `SWAP_WANTED`

Take the slot words of the chunks on disk `MAKE_RESIDENT` or `CAPTURE_CHUNKS` posted for
the swap service since the last request (§ Label 21, § Label 31), oldest first, and empty
memmgr's list of them. The swap service reads each slot and hands memmgr its bytes with
`SWAP_RESTORE` (§ Label 25), ahead of a fault; a word whose use of its slot has
ended since (the chunk restored by a fault, or torn down) replies `RESTORE_STALE`
there and changes nothing.

| Field | Value |
|---|---|
| label | 26 |

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | `data[0]` the count of words, at most `SWAP_WANTED_WORDS` (8); the words in `data[1]` on |

### Labels 27 to 29: memory objects

A memory object is an immutable set of frames that any number of processes
map, each charged for what it maps
([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects). Its
sealer receives an object handle (§ Object Handles), with which any process it
is passed to attaches the object.

#### Label 27: `SEAL_OBJECT`

Seal grants of the caller into a memory object. Privilege: universal —
attributed to the caller by `recv.badge` — but a phys-class caller is
refused: a device it programmed may still write the frames.

**Request:**

| Field | Value |
|---|---|
| label | 27 |
| data[0] | `count`, 1 to `SEAL_OBJECT_MAX_GRANTS` (63) |
| data[1..=count] | The region id of each grant, as its grant reply reported it, in the order of the object's pages |
| cap[*] | The grants' Memory caps, handed back as to `RELEASE_MEMORY_CAPS`; memmgr deletes them |

memmgr seals only grants that pass the quiescence check
([`memory-pool.md`](memory-pool.md#reclamation) § Reclamation): no capability
to the frame but memmgr's own, no byte of it retyped, and no address space
mapping a page of it, so no process can write a frame once it is sealed. The
caller unmaps each grant and hands its cap back with the request. A grant that
fails the check, or one charged to a node handle's node (§ Label 1), whose
charge the object, which outlives the caller, could not return, refuses the
seal whole, and the caller keeps its grants. The seal
maps nothing ([`memory-pool.md`](memory-pool.md#memory-objects) § Memory
objects, Seal). A sealed grant is no longer the caller's, and its region id names nothing; its
frames stay charged to the caller's budget node until the object is freed
(§ Label 29). A reply that does not reach the caller undoes the seal, so a
caller whose call was interrupted makes it again.

**Reply (success):** label 0, `data[0]` the object's pages, `cap[0]` an
object handle to it.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `QUOTA` | memmgr's metadata arena could not grow, or the handle could not be derived |
| 4 | `INVALID_ARGUMENT` | Unknown badge, a count out of range or not the count of ids sent, an id that names no grant of the caller or is named twice, a grant charged to a node handle's node, or a grant that fails the quiescence check |
| 5 | `UNAUTHORIZED` | A phys-class caller |

#### Label 28: `ATTACH_OBJECT`

Attach pages of a memory object, or of the zero object, as a region of the
caller. Privilege: universal — attributed to the caller by `recv.badge`; the
object handle is the authority to attach its object.

**Request:**

| Field | Value |
|---|---|
| label | 28 |
| data[0] | `va_base` (page-aligned virtual address) |
| data[1] | `len_bytes` (page-multiple, nonzero) |
| data[2] | `prot`: `MAP_READ`; `MAP_WRITABLE` for a private attachment only; `MAP_EXECUTABLE` for an object's attachment that is not writable |
| data[3] | `first_page`: the object page the region starts at; 0 for the zero object |
| data[4] | flags: bit 0 `ATTACH_PRIVATE`; 0 for none |
| cap[0] | The object handle (§ Object Handles), whose badge memmgr reads before it deletes it; none for the zero object |

The region's pages are the object's pages from `first_page` on, which lie
inside the object, or, for the zero object, pages that read zero. A shared
attachment maps them read-only and is never writable. A private one maps them
read-only until the caller writes a page, which its fault then gives a copy of
its own that no other process sees, a zeroed page for the zero object. memmgr
charges the caller's budget node the region's pages, its page-table reservation
and the metadata pages its slots add, as for a committed region of its length
(§ Label 7), so a process pays for what it maps however many others map it. A
private attachment is a committed region: its admission, its share of
`promised` and its faults are those of § Label 7. A shared one takes no page
but its page tables and its metadata pages: its pages count against the max of
the budget node and its ancestors, and only its page-table reservation and its
metadata pages against the free pages outside `promised`; it adds the
reservation to `promised`
([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects). An
attachment is never evicted, `EXTEND_REGION`, `SHRINK_REGION` and
`DISCARD_RANGE` refuse it, and `UNREGISTER_REGION` (§ Label 9) and
`PROCESS_DIED` detach it, releasing its commitment. An object lives while a
region attaches it, whatever became of its handle state.

An object's attachment may be executable, never writable and executable both.
An executable map needs a capability with the execute right, and a leaf mapped
through one lets a text write of `SYS_THREAD_WRITE_MEM` change its frame while
no other leaf maps it
([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md#leaf-grant)
§ Leaf Grant). memmgr maps an object's pages into an executable attachment
with the kernel's shared-text mark, `MAP_SHARED_TEXT`
([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_mem_map-16)
§ `SYS_MEM_MAP` (16)), so the kernel refuses that write with `InvalidState`
while the page maps the object's frame, and a process cannot patch a page
others attach; `MAKE_PRIVATE` (§ Label 30) gives the page a copy of its own
first, which the write then patches alone. A zero-object attachment is never
executable.

A reply that does not reach the caller detaches the region again, so a caller
whose call was interrupted makes it again.

**Reply (success):** label 0. Nothing is mapped until a fault.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | The attachment's share of `promised`, and the metadata pages its slots add, would leave fewer of the free pages and the overcommit allowance outside `promised` than the growth floor, for a caller outside the system reserve, or than none ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit), or the zero frame of a zero-object attachment could not be taken |
| 3 | `QUOTA` | Tracking-metadata arena could not grow (system RAM exhausted), for the region or for a new zero frame's record |
| 4 | `INVALID_ARGUMENT` | Unknown badge, bad alignment, zero length, an unknown prot or flag bit, `MAP_EXECUTABLE` with `MAP_WRITABLE` or for the zero object, `MAP_WRITABLE` without `ATTACH_PRIVATE`, a cap that is no live object handle, pages past the object's end, a `first_page` other than 0 for the zero object, or overlap |
| 8 | `LIMIT` | The attachment's charge, the metadata pages its slots add included, would take the subtree of the caller's budget node, or of an ancestor, over its max; or it would map a frame past the bound memmgr keeps its mappings under: the object is attached `OBJECT_MAX_ATTACHMENTS` times, or a zero-object attachment is longer than `ZERO_FRAME_SPAN` pages, the most one zero frame backs ([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects, Mapping bound) |

#### Label 29: `OBJECT_RELEASE`

Drop the handle state of a memory object. Privilege: object, over an object
handle (§ Object Handles).

**Request:** label 29, no words, no caps.

memmgr drops the state, so every handle carrying its key is refused from then
on; the sealer's `PROCESS_DIED` does the same for each object it sealed. An
object no region attaches is freed then, and an attached one when its last
attachment goes, once the request that took the last name away is handled:
each frame is pooled, its charge on the sealer's
budget node released, or held on the deferred list, still charged, while a
mapping or a capability other than memmgr's still reaches it
([`memory-pool.md`](memory-pool.md#reclamation) § Reclamation).

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no live object |

### Label 30: `MAKE_PRIVATE`

Give each page of a range of a process's attachments (§ Label 28) that maps
its origin a page of its own, for a debugger about to write a breakpoint into
it: a text write of `SYS_THREAD_WRITE_MEM` to such a page is refused while the
page maps the object's frame, and once the page is the process's own the write
patches the process alone
([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects, Make
private). Privilege: procmgr only, which sends it for a holder of its debug
authority (`services/procmgr/docs/ipc-interface.md` § `MAKE_PRIVATE`).

**Request:**

| Field | Value |
|---|---|
| label | 30 |
| data[0] | the process's memmgr badge (from its `REGISTER_PROCESS` reply) |
| data[1] | `va` |
| data[2] | `len_bytes` (nonzero) |

Each page gets what a write fault in a private attachment gives it: a copy of
its object page, or a zeroed page for the zero object, mapped with the region's
protection and recorded on its chunk. A page outside every attachment, and a
page that has a page of its own already, is passed over, and so is every page
of a process with no delegated address space, which no fault has mapped. A
private attachment's copy draws a page its attach promised; a shared one's
first promises a page, admitted as a committed region's pages are (§ Label 7).
memmgr walks the regions the range meets in address order and stops after
`MAKE_PRIVATE_PAGES` (16) copies or `MAKE_PRIVATE_VISITS` (1024) pages and
regions visited ([docs/limits.md](../../../docs/limits.md) § memmgr).

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 |
| data[0] | where memmgr stopped: `va + len_bytes` when the whole range is done, else the address to send the request again from, with the rest of the range |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | A shared attachment's copy was refused its page as a committed `REGISTER_REGION` is, or a copy could not be made, mapped or recorded; the pages before it are the process's own |
| 3 | `QUOTA` | memmgr's metadata arena could not grow |
| 4 | `INVALID_ARGUMENT` | Unknown badge, zero length, or a range past the address space |

### Label 31: `CAPTURE_CHUNKS`

Describe every page of a process's regions, and copy the content memmgr holds of them into Memory
caps the request carries, for procmgr's `SNAPSHOT` of a process whose address space it holds
(`services/procmgr/docs/ipc-interface.md` § Label 33: `SNAPSHOT`). memmgr's ledger is the authority
on every page of a region it registered, mapped or not, so the walk names each region with the
arguments that made it, and each of its pages by what memmgr holds of it; a page outside every
region is the kernel's page table's, which procmgr reads from the process. memmgr reads a chunk's
own pages where it holds them in that turn: from its frames when it is resident, being evicted, or
held raw, and decoded from its store when it is held compressed, a chunk being written to disk read
from where it is held meanwhile ([`memory-pool.md`](memory-pool.md#eviction) § Eviction). The pages
of an attachment of an object other than the process's image and the zero object the kernel copies
from memmgr's capabilities on the object's frames ([`memory-pool.md`](memory-pool.md#memory-objects)
§ Memory objects, Copies). It maps nothing into the process, draws no frame, and evicts nothing, so
no eviction of the held process's chunks, before or after the request, can take a chunk's content
out of the capture: each chunk is read once, from one place. A chunk on disk it posts to the swap
service as `MAKE_RESIDENT` does (§ Label 21), when the registered swap service gave a want
Notification (§ Label 22), and reports it pending: the swap service restores it into the process
(`SWAP_RESTORE`, § Label 25), and procmgr asks for that chunk again. A lost chunk, and a chunk on
disk with no swap service to ask, it reports with no page written
([`memory-pool.md`](memory-pool.md#disk-tier) § Disk tier). Privilege: procmgr only.

**Request:**

| Field | Value |
|---|---|
| label | 31 |
| data[0] | the process's memmgr badge (from its `REGISTER_PROCESS` reply) |
| data[1] | the cursor, where the walk starts: page-aligned, and inside a region a chunk's base |
| data[2] | the end, past the cursor: page-aligned, and inside a region a chunk's base |
| data[3] | flags: `CAPTURE_COUNT` (1), `CAPTURE_IMAGE` (2), or 0 |
| data[4] | the page offset into `caps[0]` at which the destination starts; not sent with `CAPTURE_COUNT` |
| data[5 + i] | the destination pages of `caps[i]`, from that offset for `caps[0]`: one word for each destination cap, and none with `CAPTURE_COUNT` |
| caps | Memory caps with the map and write rights: the destination, in order; with `CAPTURE_IMAGE`, then the handle of the process's image object (`SEAL_OBJECT`, § Label 27), so at most three destination caps. memmgr deletes them once it has served the request, whatever the reply |

memmgr walks the process's regions that `[cursor, end)` meets, in address order. A region whose
base the walk reaches it describes first; then the region's chunks from there, each chunk that has
an entry, and the chunks with none between as one range. In an attachment of an object other than
the image and the zero object it describes each chunk, and writes each of its pages. A region's
class is that of its `REGISTER_REGION` (a demand region) or its `ATTACH_OBJECT`: an attachment of
the object `CAPTURE_IMAGE` names (the image), of the zero object, or of any other object. Of a
chunk it has the content of, it writes the pages it holds, in page order, into the next pages of
the destination: the chunk's backed pages (the process's own, and in an attachment its own
copies), and in an attachment of another object each other page from the object. A chunk whose
pages the rest of the destination cannot hold ends the walk at that chunk, the reply naming the
pages it needs. It stops after `CAPTURE_SUPPLIED` (4) chunks written, `DESCRIPTORS_MAX` (15)
descriptors, or `CAPTURE_VISITS` (64) regions, chunks and ranges visited
([docs/limits.md](../../../docs/limits.md) § memmgr), never between a region and its first chunk or
range: a walk that stops there stops at the region's base, before its descriptor.

With `CAPTURE_COUNT`, the request ends at `data[3]` and carries no destination cap, and memmgr
writes nothing: it counts the pages it would write that no mapping of the process shows, the
backed pages of the evicted chunks of the range, those on disk included and lost ones aside, and
the pages of attachments of an object other than the image and the zero object with no copy of
their own, so procmgr can take frames for them before it holds the process; and it posts each
chunk on disk to the swap service, counting those it posted.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 |
| data[0] | the cursor the next request goes on from: the end when the walk is done |
| data[1] | the destination pages written; with `CAPTURE_COUNT`, the pages counted |
| data[2] | the destination pages the chunk at `data[0]` needs, when the walk stopped for want of them, else 0; with `CAPTURE_COUNT`, the chunks on disk walked whose slot word memmgr posted |
| data[3] | the count of descriptors, at most `DESCRIPTORS_MAX` (15); absent with `CAPTURE_COUNT` |
| data[4 + 4i] to data[7 + 4i] | descriptor `i` (`ipc::memmgr_capture::Descriptor`), in address order: its address, its pages, its kind in bits 0 to 3 of its third word and the kind's fields, and a fourth word |

A descriptor is one of three kinds:

- `REGION` (0): a region's base and pages; its `MAP_*` protection in bits 8 to 15, its class in
  bits 16 to 19 (0 demand, 1 the image, 2 the zero object, 3 another object), and `COMMIT`,
  `NO_EVICT` and `PRIVATE` (an `ATTACH_PRIVATE` attachment) in bits 20 to 22; the fourth word, an
  attachment's first object page, else 0. A reader treats a class it does not know as a region no
  page of which it can read.
- `CHUNK` (1): a chunk's base and pages (16, or fewer for a region's last); its backed pages in
  bits 16 to 31, one bit a page; the pages memmgr wrote, in bits 32 to 47, in page order after
  those of the chunk before it; bit 48 set when the chunk is on disk and memmgr posted its slot
  word to the swap service; the fourth word 0. A backed page memmgr did not write it could not
  read: the chunk is lost, on disk, or held where memmgr could not decode or map it.
- `RANGE` (2): whole chunks of one region with no entry, by their first page and their pages: no
  fault backed a page of them, so each is what the region's class gives: zero for a demand region
  or the zero object, the image's page at its offset for the image.

A page of a `CHUNK` neither backed nor written is, likewise, what its region's class gives; in an
attachment of another object memmgr writes every page its object holds, so such a page is one it
could not read.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | The kernel did not write a destination page (`SYS_MEMORY_WRITE`, or `SYS_MEMORY_COPY` for an object page): a cap without the map and write rights, or a range of it the kernel refuses |
| 4 | `INVALID_ARGUMENT` | Unknown badge, an end not past the cursor, a cursor or end not on a page or inside a region off a chunk's base, a flag bit not defined, `CAPTURE_IMAGE` without a cap or with one that names no object, or words or caps other than the flags call for: a destination page count missing for a cap or without one, or with `CAPTURE_COUNT` a word past `data[3]` or a destination cap |

### Label 32: `NODE_SET_RECLAIM`

Set the floor and the weight of the handle's budget node
([`memory-pool.md`](memory-pool.md) § Distribution policy, Floors and weights). Privilege: node,
over a node handle (§ Node Handles).

**Request:**

| Field | Value |
|---|---|
| label | 32 |
| data[0] | `floor_pages`: the evictable resident pages of the node's subtree that eviction leaves, 0 for none |
| data[1] | `weight`: `NODE_WEIGHT_MIN` (1) to `NODE_WEIGHT_MAX` (10000); a node none was set on has `NODE_WEIGHT_DEFAULT` (100) |

The floor is the hard guarantee: memmgr evicts no chunk, in the background or by direct reclaim,
that would take the evictable resident pages of the node's subtree below it. The weight is the soft
preference: above their floors, memmgr reclaims from nodes in proportion to the pages each holds
above its floor over its weight. A floor or a weight covers the node's whole subtree, and the most
protective of the node and its ancestors holds. Neither reserves a free page or changes what memmgr
admits: a charge to any node is admitted against the free pages a floor covers, and when every
evictable page left lies under some floor, eviction finds no victim and the out-of-memory path
decides. No ancestor bounds either, since a process can exempt any page of its own from eviction
with `REGION_NO_EVICT` (§ Label 7), and the node's max bounds what a floor withholds as it bounds
what a no-evict region does. `NODE_QUERY_USAGE` reads both back with the pages the floor is held
against (§ Label 16).

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | the floor the node took |
| data[1] | the weight the node took |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state, or the weight is outside `NODE_WEIGHT_MIN` to `NODE_WEIGHT_MAX` |

### Label 33: `NODE_CHARGE_HANDLE`

Return a charge-only handle to the handle's node (§ Node Handles). Privilege:
node, over a node handle, full or charge-only.

**Request:** label 33, no words, no caps.

The handle's badge is the key of the handle state with the rights `NODE_CHARGE_ONLY`, so every
charge-only handle to a node carries the same badge. It names the handle state the request's handle
names, and is refused once that state goes. A reply that does not reach the caller deletes the cap.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| cap[0] | a charge-only handle to the node |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `QUOTA` | The handle could not be derived |
| 4 | `INVALID_ARGUMENT` | The handle's key names no handle state |

### Label 34: `REGISTER_DONATION_END`

Register the Notification memmgr signals when the handle state of a node the
caller holds grants charged to goes (§ Node Handles). Privilege: universal,
attributed to the caller by `recv.badge`.

**Request:**

| Field | Value |
|---|---|
| label | 34 |
| data[0] | `bits`: the bits to send on the event; nonzero |
| cap[0] | a Notification cap with Notify rights; ownership transfers to memmgr |

memmgr keeps one registration per process: a second replaces the first, and
memmgr deletes the cap the first carried. The registration goes with the
caller's `PROCESS_DIED`. When the handle state of a node goes, on
`NODE_RELEASE` (§ Label 18) or at its owner's `PROCESS_DIED`, memmgr sends
`bits` once, without blocking, to the registration of each process that holds
grants charged to that node (§ Label 1), from a later turn than the one that
drops the state, a bounded batch of holders at a time
([`memory-pool.md`](memory-pool.md) § Receive loop); a holder whose own
`PROCESS_DIED` has come is not told. The event
names no node: a holder with grants charged to several nodes finds the ended
ones by `NODE_QUERY_USAGE` over its charge-only handles, which an ended state
refuses with `INVALID_ARGUMENT`. Bits not yet taken coalesce, and a send that
fails, for a cap the holder revoked, is dropped. A holder with no registration
is not told; its grants keep their charge until it releases them or dies.

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `QUOTA` | The registration's arena slot could not be allocated: system RAM exhausted; memmgr deletes the cap, and any earlier registration stays |
| 4 | `INVALID_ARGUMENT` | Zero `bits`, `cap[0]` not a Notification with Notify rights, or the badge names no process; memmgr deletes the cap, and any earlier registration stays |

### Labels 35 to 37: checkpoint and restore

A checkpoint is a memory object procmgr seals from a quiesced process's capture and marks as one
([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#checkpoint) § Checkpoint); a
restore reads the object and backs the new process's memory with copies of its pages
(§ Restore creation there). Each label has the kernel copy the object's pages from memmgr's
capabilities on its frames ([`memory-pool.md`](memory-pool.md#memory-objects) § Memory objects,
Copies).

#### Label 35: `OBJECT_READ`

Copy pages of a memory object into Memory caps the caller presents, and report the object's pages
and its checkpoint mark. Privilege: universal, sent on the caller's own memmgr SEND; the object
handle, the authority to read every page of the object (§ Object Handles), comes as `cap[0]`.

**Request:**

| Field | Value |
|---|---|
| label | 35 |
| data[0] | The first object page to copy |
| data[1] | The page offset into `cap[1]` at which the destination starts |
| data[2 + i] | The destination pages of `cap[1 + i]`, counted from the offset for `cap[1]` |
| cap[0] | The object handle, a SEND on memmgr's endpoint whose badge memmgr reads with `SYS_ENDPOINT_BADGE` |
| cap[1..] | Memory caps with the map and write rights, at most three; none to read only the reply's words |

memmgr deletes every cap, whatever the reply.

memmgr copies the object's pages from `data[0]` on, in order, into the destination, `cap[1]`'s
pages first, at most `OBJECT_READ_PAGES` (64) of them and none past the object's end. The kernel
copies them into the destination from the object's frames (`SYS_MEMORY_COPY`); memmgr maps no
page of either. A request with the handle alone reads the object's pages and its mark, as
procmgr's restore does before it reads the layout.

The handle comes as a cap, not as the endpoint the request is sent on, because a process relies on
the reply: procmgr restores a process from an object only when the reply says the object carries
the checkpoint mark, and builds it from the bytes the copy writes. A request sent on a cap another
party handed the caller reaches whatever endpoint that cap names, and the caller cannot tell a
SEND on memmgr's endpoint from one on the giver's own, since `SYS_ENDPOINT_BADGE` needs a receive
right on the endpoint. Sent on the caller's own memmgr SEND, the request is answered by memmgr,
which refuses a handle that is not a SEND on its own endpoint (§ Object Handles).

**Reply (success):** label 0, `data[0]` the pages copied, `data[1]` the object's flags
(`OBJECT_CHECKPOINT`, bit 0: the object carries the checkpoint mark, § Label 37), `data[2]` the
object's pages; no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | The kernel did not copy into a destination page (`SYS_MEMORY_COPY`): a cap without the map and write rights, or a range of it the kernel refuses |
| 4 | `INVALID_ARGUMENT` | A `cap[0]` that is not a SEND on memmgr's endpoint carrying a live object handle (one whose state is gone included, § Label 29), `data[0]` past the object's end, or a destination page count missing for a cap or without one |

#### Label 36: `FILL_REGION`

Back pages of chunks of the caller's own regions with copies of a memory object's pages, as a
write fault backs a page. Privilege: universal, attributed to the caller by `recv.badge`; the
object handle comes as `cap[0]`.

**Request:**

| Field | Value |
|---|---|
| label | 36 |
| data[0] | The first object page the copies take |
| data[1] | `n`, the chunks, 1 to `FILL_CHUNKS` (4) |
| data[2 + 2i] | Chunk `i`'s base: a demand chunk's base (`DEMAND_CHUNK_BYTES`) in a demand region of the caller, or in a private attachment of the zero object; the chunks in ascending order |
| data[3 + 2i] | Chunk `i`'s page mask: bit `j` for its page `j`, none past the chunk's pages |
| cap[0] | The object handle; memmgr reads its badge and deletes it, whatever the reply |

Each page a mask names takes the next object page, in chunk and page order, so the request takes
as many object pages as its masks name bits, as a snapshot's chunk descriptors lay out the pages
memmgr wrote (§ Label 31). memmgr backs each run of named pages as a write fault on it backs it
([`memory-pool.md`](memory-pool.md#demand-faults) § Demand faults): from runs of the pool the
budget admits, charged to the caller's budget node and, in a committed region, to its commitment,
written with the object's pages in place of the zeroes, mapped with the region's protection and
recorded on the chunk. In a private attachment of the zero object it unmaps the zero frame from the
span first, as the write fault does. A page no mask names stays as it is.

A named page that holds data already, from a fault or an earlier request, is left as it is, its
object page passed over. A failure part way leaves the pages before it backed and the reply reports
the failure alone, so a repeat of the request, after a failure or a reply that did not arrive,
backs the named pages still holding no data, each with the object page it takes, and nothing twice.
A chunk that is evicting, evicted, compressed or on disk takes no run: when a page its mask names
holds no data, the request is refused `INVALID_ARGUMENT`, checked before anything is backed. A
chunk the request's own draws for room evict after that check fails it part way, as a draw the pool
cannot meet does.

**Reply (success):** label 0, `data[0]` the pages backed; no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY_BEST_EFFORT` | No page of the pool could back a page, a committed region's commitment was spent, a map failed, or the request's own draws evicted a chunk it names |
| 3 | `QUOTA` | The arena slots recording a run could not be allocated |
| 4 | `INVALID_ARGUMENT` | The badge names no process, the process has no delegated address space (§ Label 8), `n` is out of range or not the count of chunks sent, a base is no chunk's base in such a region or not above the one before, a mask names a page past its chunk, `cap[0]` is no live object handle, the masks name pages past the object's end, or a chunk that is not resident has a named page holding no data |
| 8 | `LIMIT` | The max of the caller's budget node or of an ancestor refused a page, as for a fault |

#### Label 37: `MARK_CHECKPOINT`

Mark a memory object as a checkpoint. Privilege: procmgr-only.

**Request:**

| Field | Value |
|---|---|
| label | 37 |
| cap[0] | The object handle |
| cap[1] | The account the checkpoint's capture was sealed on, a SEND on memmgr's endpoint |

memmgr reads both caps' badges (`SYS_ENDPOINT_BADGE`) and deletes both, whatever the reply. It
marks the object when the handle names a live object and the account's badge is that of the
process record that sealed it: procmgr seals a checkpoint's capture on the account its caller
presents, so the mark names that seal, and an account that is not memmgr's own names no record
([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#checkpoint) § Checkpoint). The
mark stays with the object for its life, through `OBJECT_RELEASE` while a region attaches it; no
label clears it. `OBJECT_READ` reports it (§ Label 35).

**Reply (success):** label 0, no words, no caps.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The handle names no live object, or the account is no SEND on memmgr's endpoint or names another record than the object's sealer |

#### Label 38: `MARK_NO_LEND`

Mark a process no-lend. Privilege: procmgr-only.

**Request:**

| Field | Value |
|---|---|
| label | 38 |
| data[0] | The process's memmgr badge (from its `REGISTER_PROCESS` reply) |
| data[1] | The address the walk of its lent chunks goes on from: 0 for the first request, then the reply's `data[1]` |

procmgr sends it when the process declares itself undebuggable, before it removes the process's
crash binding ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Label 21:
`DECLARE_NO_DEBUG`), and when it restores a process whose checkpoint declared it, before the
process's entry is inserted ([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md)
§ Restore creation). From then on no eviction lends a chunk of the process to a short committed
draw, and each chunk of it lent already is lent no more, its pages leaving the lent count
(`QUERY_POOL_STATUS` `data[30]`), so the restore of any of its uncommitted chunks draws on the
restore headroom and is never a lent chunk's restore, which memmgr declines with code 11 while the
draw room is short, a decline that would end the crash service, or hold a process it waits on
([`memory-pool.md`](memory-pool.md#eviction) § Eviction, Lent chunks). The mark stays with the
record for its life.

The first request sets the mark, so no chunk is lent from then on. The walk of the chunks lent
already goes in address order from `data[1]` and visits at most `NO_LEND_VISITS` regions and chunks
with an entry in one request, so the request holds the ledger lock for a bounded walk however many
regions the process has ([docs/limits.md](../../../docs/limits.md) § memmgr). A reply that is not
done gives the address to ask again from; procmgr asks again until a reply is done, and only then
removes the crash binding, since a chunk the walk has not reached is still lent. A repeat of a done
walk unlends nothing more.

**Reply (success):** label 0, no caps.

| Field | Value |
|---|---|
| data[0] | 1 when the walk is done; 0 when it stopped at its bound |
| data[1] | When not done, the address the next request goes on from |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | The badge names no process |

### Label 39: `QUERY_RESIDENCY`

Count the pages of a range of a process's address space by residency state, for a debugger or a test
that must know where a process's pages are ([`memory-pool.md`](memory-pool.md#eviction) § Eviction,
and § Disk tier). memmgr reads the process's regions and their chunk tables and changes nothing: no
chunk changes state, no age is touched, no restore is begun and no charge moves. The reply carries
counts and one address, which lies in the range the sender named. Privilege: procmgr only, which
sends it for a holder of its debug authority (`services/procmgr/docs/ipc-interface.md` § Label 36:
`QUERY_RESIDENCY`).

**Request:**

| Field | Value |
|---|---|
| label | 39 |
| data[0] | the process's memmgr badge (from its `REGISTER_PROCESS` reply) |
| data[1] | `va`, page-aligned |
| data[2] | `len_bytes`, a nonzero multiple of the page size |
| data[3] | a NUMA node `n` as `n + 1`, whose resident pages `data[10]` of the reply counts; 0 for none |

memmgr counts under the ledger lock, taken exclusively after the process's stripe
([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency), so the part of the range one request
counts is counted at one instant. It walks the process's regions in address order and, in each, only
the chunks that have an entry, counting the pages between them by arithmetic, and stops after
`RESIDENCY_VISITS` (64) regions and chunks with an entry visited
([docs/limits.md](../../../docs/limits.md) § memmgr), so a request that names no node holds the lock
no longer than a `MAKE_RESIDENT` that finds nothing to restore. A request that names a node also
reads, with one `cap_info` call each (`CAP_INFO_MEMORY_NODE`), the node of each frame of the
resident chunks it counts, at most `RESIDENCY_NODE_READS` (64) frames, and stops before the chunk
whose frames would pass that bound; so its hold is that walk and at most 64 such kernel calls. It
reads them on a machine of one node too, where a frame outside every range the firmware gives a node
is on none. A range past these bounds is counted over several requests, each from where the one
before stopped: the parts are disjoint, so no page is counted twice, but a range counted over
several requests is not counted at one instant, and a chunk can change state between two of them. A
process with no delegated address space is counted as any other.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 |
| data[0] | where memmgr stopped: `va + len_bytes` when the whole range is counted, else the address to send the request again from, with the rest of the range |
| data[1] | pages resident: mapped in the process on runs of its own, a chunk being restored included |
| data[2] | pages of a chunk whose eviction is in flight |
| data[3] | pages held raw, waiting for a swap slot |
| data[4] | pages held compressed in the store |
| data[5] | pages the swap service is writing to a swap slot, compressed or raw |
| data[6] | pages held only in a swap slot |
| data[7] | pages lost: their bytes failed authentication when read back |
| data[8] | pages of a registered region that hold no data of the process's own: no fault backed them, or, in a memory-object attachment, no write copied them |
| data[9] | pages in no registered region |
| data[10] | of the resident pages (`data[1]`), those on frames the node `data[3]` names holds; 0 when the request names none |

A page of a chunk is counted in the chunk's state when the chunk's backed mask names it, and in
`data[8]` otherwise. Words 1 to 9 sum to the pages from `va` to `data[0]`; word 10 is a part of
word 1. A resident page on a frame whose region no one node holds (`MEMORY_NODE_NONE`) is counted
for no node. `memmgr_labels::RESIDENCY_STOP` to `memmgr_labels::RESIDENCY_ON_NODE` name the words.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_ARGUMENT` | Unknown badge, a `va` or a length off a page, a zero length, a range past the address space, or a node at or past the kernel's node count (`SystemInfoType::NodeCount`) |

### Label 40: `QUERY_PRESSURE`

Read the coarse pool status: the memory-pressure level, whether the draw room is open, and whether
memmgr evicts for a short committed draw. Privilege: universal, on any client badge whatever its
rights (§ Badge Discipline): it is the floor every process holds, a session's included, where
`QUERY_POOL_STATUS` is not served. It reads no record and changes nothing, and its reply carries no
size, count or total: each word is a level or a flag, so it gives no process the machine's memory
shape (`memmgr_labels::pressure_reply`).

**Request:** label 40, no words, no caps.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | the level, `QUERY_POOL_STATUS` `data[7]`: 0 `PRESSURE_NORMAL`, 1 `PRESSURE_LOW`, 2 `PRESSURE_CRITICAL` |
| data[1] | 1 while the draw room is open, `QUERY_POOL_STATUS` `data[16]` being `DEMAND_CHUNK_BYTES` or more, room for any one committed draw ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit); 0 otherwise |
| data[2] | `QUERY_POOL_STATUS` `data[22]`: 1 while a committed draw has found too few free pages since the draw room last opened, 0 otherwise |

The three words are read at one instant, under the ledger lock. `memmgr_labels::PRESSURE_LEVEL`,
`PRESSURE_DRAW_OPEN` and `PRESSURE_DRAW_SHORT` name them, and `memmgr_labels::decode_pressure`
reads a reply, refusing one whose words are not of that form. A `REGISTER_PRESSURE` registrant
woken by a bit reads here the level or the opening the bit announced, or a later state (§ Label 11).

### Label 41: `HOLD_REGISTER`

Register the endpoint memmgr redirects each page fault to that it would decline for want of memory,
codes 6, 7, 8 and 11 (§ Kernel-origin fault message), in place of the forward to the thread's
exception handler. Privilege: the hold authority only (§ Badge Discipline). memmgr sets no bound on
the wait: the receiver decides how long the thread waits, and resumes the fault, which faults into
memmgr again, or forwards it with the code ([crashd Operation §
Hold](../../crashd/docs/operation.md#hold)).

**Request:**

| Field | Value |
|---|---|
| label | 41 |
| caps[0] | a SEND on the endpoint, with any rights; memmgr keeps it |
| caps[1] | the registering process's own SEND on memmgr's endpoint, whose badge names its process record; memmgr deletes it |

A registration replaces the one before it, whose cap memmgr deletes. memmgr redirects no fault of
the registering process, which would wait on its own reply, and drops the registration, deleting its
cap, at the first `PROCESS_DIED` of that process (§ Label 4). With none registered each such fault
is forwarded. A redirect made between the process's death and that `PROCESS_DIED` names an endpoint
with no receiver, which ends the fault unhandled: the thread is killed, or its kernel copy's syscall
fails, and no exception handler sees it ([docs/fault-handling.md](../../../docs/fault-handling.md) §
Liveness, rule 3). memmgr cannot tell that an endpoint has no receiver.

**The redirected fault.** The receiver gets the kernel's four words of the fault, with the badge of
`caps[0]`, and as data word `FAULT_REDIRECT_WORD` (4) the hold word (`memmgr_labels::HoldFault`):
the decline code in bits 0 to 15, and memmgr's identity of the faulting process, the 48 identity
bits of the badge memmgr minted at `REGISTER_PROCESS`, in bits 16 to 63. The faulting process
chooses neither. The label is the kernel's alone
([docs/fault-handling.md](../../../docs/fault-handling.md) § Fault Message), and the word is
memmgr's as far as no one but memmgr can redirect a fault to the endpoint, which its receiver sees
to by giving a SEND on it to memmgr alone. The identity tells one process's faults from another's
and names the process to nothing but memmgr. The packing is a property of the `ipc` crate, proven
there (`property::memmgr::hold_word_holds`).

**Reply:**

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | Registered |
| 4 | `INVALID_ARGUMENT` | `caps[0]` no Endpoint cap, or a cap on memmgr's own endpoint; or `caps[1]` a cap on no badge of a live process record. memmgr deletes both caps, and any earlier registration stays |

### Label 42: `SWAP_LOST`

The swap service's partition is lost: nothing can be written to a slot of it any more. Privilege:
the swap authority only (§ Badge Discipline). From then until the next `SWAP_REGISTER` no slot is
free: `SWAP_TAKE` replies `SWAP_FULL`, and the overcommit allowance counts no slot, so memmgr
admits no commitment against slots no eviction can free a page through
([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit). The commitments admitted before
stay, and so do the chunks on disk, each fault on one still redirected to the swap service, which
decides what the thread gets, and the write in flight, which `SWAP_DONE` ends. A repeat changes
nothing.

| Field | Value |
|---|---|
| label | 42 |

| Code | Name | Meaning |
|---|---|---|
| 0 | `SUCCESS` | No slot is free until the next registration |

### Kernel-origin fault message (`FAULT_LABEL`)

Not a callable label. When a demand-paged process's thread takes a page fault the kernel cannot
resolve, it synthesises an IPC to memmgr's endpoint with label `FAULT_LABEL` (`u64::MAX - 1`),
`badge` = the derivation badge of the Endpoint cap bound by `SYS_THREAD_SET_FAULT_HANDLER` (procmgr
binds the process's own badged memmgr cap on its main thread, and every thread the process
creates in its own address space starts with its creator's bindings, so this is the process's memmgr
badge), and data words `[kind, faulting_va, access, ip]` (see
[docs/fault-handling.md](../../../docs/fault-handling.md)). For a `FAULT_KIND_VM` fault whose
`faulting_va` lies in a registered region of a process with a delegated address space, and whose
`access` the region's protection grants, memmgr backs a window of pages that no earlier run backs,
chosen from the region's access pattern ([`memory-pool.md`](memory-pool.md#demand-faults) § Demand
faults): the part of the region's chunk containing the page, one zeroed Memory cap mapped across up
to `DEMAND_CHUNK_PAGES` pages, and, for a sequential stream, whole chunks past it, each with a
zeroed cap of its own, up to `WINDOW_MAX` (32) pages in all; an isolated fault in a sparse region
backs its page alone. It maps them with the region's protection and replies `FAULT_REPLY_RESUME` to
retry the access; a fault on a page an earlier run already backed (another thread's fault on the
same chunk, delivered before the mapping) is resumed without backing. When no free run covers that
part, the largest free run backs the pages around the faulting one, so the fault is declined for
want of RAM only when no page it may take is free ([`memory-pool.md`](memory-pool.md#demand-faults)
§ Demand faults). A fault in a committed region (§ Label 7) takes the pages `promised` holds for it,
and is admitted without the budget and RAM tests that follow
([`memory-pool.md`](memory-pool.md#commit) § Commit); § Committed fault declines lists the cases it
is declined in. For an uncommitted region of a process whose budget node is outside the system
reserve, neither the pages
`promised` holds nor the growth floor's pages are among them: the fault is declined with code 7 when
no free page lies above the floor, and with code 9 when the floor refuses the page-table funding its
map needs ([`memory-pool.md`](memory-pool.md#distribution-policy) § Distribution policy). Backing
whole chunks keeps cap-slot consumption to one cap per chunk of a stream on an unfragmented pool, so
a deep demand stack cannot exhaust memmgr's CSpace; stacks grow contiguously, so a chunk's pages are
consumed as the stack descends. A sparse region's isolated faults take one cap per page they back.
The page tables the map needs come from the process address space's own page-table pool. When the
kernel reports that pool exhausted, memmgr funds it from its free pool, accounted to the process,
and maps the chunk again, at most four times for each leaf-table window of the chunk
([`memory-pool.md`](memory-pool.md#client-page-table-funding) § Client page-table funding). So a
fault in a region does not depend on the process having funded the pool beforehand. A non-VM fault
replies `FAULT_REPLY_KILL`, and every other case — unknown process, address outside every region, a
write to a region without `MAP_WRITABLE` or an instruction fetch from one without `MAP_EXECUTABLE`
(which no backing satisfies), no delegated AS, a charge over the max of the process's budget node or
an ancestor, or any allocation/map failure — replies `FAULT_REPLY_FORWARD`; each carries data word 0
the decline reason: the code below in its low 32 bits, and in its high 32 the magnitude of the
failed syscall's error for code 9, else zero. The kernel hands the fault to the thread's exception
handler, the crash endpoint procmgr binds, with the word as data word 4; with no exception handler
bound, or for the fault of a kernel copy (a restartable syscall's user copy, which then fails with
`InvalidAddress`), the forward is a decline, and the kernel prints the word on the kill diagnostic
of a user-mode access ([docs/fault-handling.md § Reply](../../../docs/fault-handling.md#reply)).
Either way the fault takes the decline's outcome unless that handler resumes it, and memmgr waits on
no handler it forwards to.

A decline for want of memory, code 6, 7, 8 or 11, is a `FAULT_REPLY_REDIRECT` to the hold's endpoint
instead while one is registered (§ Label 41), for every process but the one that registered it: the
thread stays fault-blocked until the receiver resumes the fault or forwards it with the code. When
memmgr's own `CSpace` has no slot for the copy of the endpoint the redirect names
([`memory-pool.md`](memory-pool.md#receive-loop) § Receive loop), the fault is forwarded. A restore
the swap service asks for a fault it holds (§ Label 25) that finds no memory is answered
`RESTORE_STALE` with a hold registered, and the chunk's next fault, which the swap service's resume
brings, is redirected to the hold with that restore's code in place of another redirect to the swap
service; when no hold can take it by then, it goes to the swap service. A restore made ahead of any
fault leaves no code: no fault waits on it.

A fault on a chunk memmgr is evicting, or holds raw on its own runs, maps the chunk's runs back and
resumes, a raw chunk's write cancelled, declined with code 10 or 9 when a page-table donation the
map needs is refused at the max or the growth floor, and with code 9 when the map fails; a fault on
a chunk it evicted restores the whole chunk from its compressed store before it resumes, declined
with code 7 when the free frames (with no swap slot registered, the free pages outside `promised`)
and, for a process outside it, the system reserve do not cover the chunk's backed pages or the runs
covering them cannot be taken, with code 6 or 8 when the runs cannot be recorded, with code 10 or 9
when a page-table donation its map needs is refused at the max or the growth floor, and with code 9
when a map fails or, with detail 0, the store runs cannot be mapped or the stored chunk does not
decode (a committed region's chunk, or a lent one: § Committed fault declines); the chunk then stays
evicted ([`memory-pool.md`](memory-pool.md#eviction) § Eviction). A fault on a writing compressed
chunk is restored from its store runs as a compressed chunk's, and its write cancelled. A fault on a
chunk on disk replies `FAULT_REPLY_REDIRECT` naming the registered swap service's endpoint, with
data word 0 the slot word, which the endpoint receives as data word `FAULT_REDIRECT_WORD` (4): the
slot in its low 28 bits, the slot's byte count less one in the next 16 (1 to 65536 bytes, a full
slot's), and in the top 20 the low bits of the nonce counter of the seal the slot holds
(`free_pool::disk::slot_word`). The thread stays fault-blocked until the swap service, having handed
memmgr the slot's bytes with the word (§ Label 25), resumes it on `SUCCESS` or `RESTORE_STALE`, or
forwards it with the decline word of `RESTORE_DECLINED`. Two threads faulting on one chunk on disk
are redirected twice; the first restore makes the chunk resident, the second is `RESTORE_STALE`, and
both threads resume onto the mapped chunk. A fault on a chunk on disk with no swap service
registered, and one on a lost chunk, are declined with code 12
([`memory-pool.md`](memory-pool.md#disk-tier) § Disk tier).

A fault in an attachment (§ Label 28) maps its origin read-only, and executable
in an executable attachment, over the part of the faulting page's chunk that no
write has copied: the object's pages there that the frame holding the faulting
page holds, or its zero frame at each page, through a capability derived with
the map right alone, and the execute right for an executable attachment, so no
leaf of an origin carries a write grant. A write to a private attachment gives
the faulting page a copy of its object page, a page drawn as a committed
region's fault draws it, which the kernel copies from the object's frame
(`SYS_MEMORY_COPY`), mapped once memmgr has
unmapped the page's read-only leaf; in a zero-object attachment it backs the
span as a committed region's fault does, once memmgr has unmapped the span's
leaves of its zero frame ([`memory-pool.md`](memory-pool.md#memory-objects)
§ Memory objects). A write to a shared attachment, and a fetch from one that is
not executable, is declined with code 4.

| Code | Decline |
|---|---|
| 1 | Not a `FAULT_KIND_VM` fault |
| 2 | No process record carries the badge |
| 3 | `faulting_va` lies in no registered region |
| 4 | The region's protection refuses the access |
| 5 | No delegated address space |
| 6 | The metadata arena cannot grow for the slots recording the run takes: its descriptor, and the chunk's path in the region's chunk table |
| 7 | No free page can back the faulting page: for a fault in an uncommitted region, the free pool is empty after the deferred runs are rechecked, every free page outside `promised` is in the growth floor and the process's budget node is outside the system reserve, or none is outside `promised`; for any fault, the split of a run larger than the pages to back failed. A fault in a committed region whose draw finds no page, and a lent chunk's restore that finds too few, are code 11 |
| 8 | The run cannot be recorded on its chunk in the region's chunk table |
| 9 | The kernel's zero of the run failed ([`memory-pool.md`](memory-pool.md#frame-contents) § Frame contents), or the kernel's write of its content (an attachment's object page, a restored chunk's pages), or a map of the run into the process failed, after the page-table funding above when the pool was exhausted; memmgr unmaps whatever part of the run the failed map left mapped |
| 10 | In an uncommitted region, the faulting page, or the faulting page and the least page-table funding its map needs, would take the subtree of the process's budget node, or of an ancestor, over its max; in a committed region, the least page-table funding would, once the region's page-table reservation no longer holds it (§ Committed fault declines); for a fault on a chunk memmgr is evicting, holds raw or evicted, in either kind of region, the page-table funding the map of the chunk's runs needs would, past what a committed region's page-table reservation still holds; a longer run is shortened before the fault is declined ([`memory-pool.md`](memory-pool.md) § Client page-table funding) |
| 11 | A commit overrun: the faulting page lies in a committed region, or its chunk is an evicted chunk of one or a lent chunk ([`memory-pool.md`](memory-pool.md#eviction) § Eviction, Lent chunks), and the free pool has no page for it (above the committed draws' floor, for a process outside the system reserve, while a swap service has registered swap slots) even after memmgr evicted victims in its turn; no chunk of a process marked no-lend (§ Label 38) is lent; only registered swap slots, or memmgr's own metadata taking free pages without admission, make it reachable ([`memory-pool.md`](memory-pool.md#commit) § Commit, Overcommit). crashd holds it until the draw room opens (`QUERY_PRESSURE` `data[1]`), and re-asks it while the room reads short and `data[2]` 0 (§ Label 41) |
| 12 | The faulting page's chunk is on disk: detail 0 when no swap service is registered to restore it, detail 1 when its slot's bytes failed authentication and the chunk is lost, detail 2 when the swap service could not read the chunk's slot (swapd forwards a held fault with it) and the chunk stays on disk, detail 3 when memmgr's own `CSpace` had no slot for the copy of the swap service's endpoint a redirect names ([`memory-pool.md`](memory-pool.md#receive-loop) § Receive loop) and the chunk stays on disk; memmgr itself produces details 0, 1 and 3 |

Each demand run is recorded on its chunk in the region's chunk table, so
`PROCESS_DIED` / `UNREGISTER_REGION` reclaim it and the all-RAM-accounted
identity is unaffected (the pages move from a free run to the chunk table;
they were already owned). The runs memmgr donates to the process's page-table
pool are recorded on the process record, like a grant, and reclaimed by
`PROCESS_DIED` only. Both are charged to the process's budget node: memmgr
admits as much of the span as the node takes, at least the faulting page,
before it selects the run, and each donation, beside the run whose map needs
it, before it makes it ([`memory-pool.md`](memory-pool.md) § Demand faults).

#### Committed fault declines

This is the one full statement of when memmgr declines a fault in a committed region (§ Label 7),
and with which code; every other statement refers here. It covers the first touch of a page, the
refault of a page `DISCARD_RANGE` discarded (§ Label 20), which is admitted as its first touch
was, and a fault on a chunk of the region that memmgr is evicting, holds raw or evicted. Such a
fault is admitted without the budget
and RAM tests of an uncommitted one: the commitment carries its charge, and `promised` holds a free
page for each of the region's pages that holds no frame
([`memory-pool.md`](memory-pool.md#commit) § Commit). Besides codes 1 to 5, which a fault outside
its process's or its region's contract takes whatever the region, a first touch or a refault is
declined only:

- with code 7, when the split of a run larger than the pages to back fails;
- with code 11, a commit overrun, when its draw finds no free page even after memmgr evicted
  victims in its turn, which only registered swap slots, or memmgr's own metadata taking free pages
  without admission, make reachable (§ Commit, Overcommit);
- with code 10 or 9, when a page-table donation its map needs falls past what is left of the
  region's page-table reservation and is admitted as any other, and the max of the process's budget
  node or an ancestor (10) or the growth floor (9) refuses it; only the process spends the
  reservation early, by a thread that maps between the rounds of one map, or by a reclaiming unmap
  of page tables in the region's span that it made or asked for (§ Commit, Faults);
- with code 9, when the kernel's zero of the run fails, or a map of the run fails as any map can:
  the map into the process when no two contiguous free pages remain for a donation, or when a
  thread of the process takes the donated pages faster than four rounds fund them;
- with code 6 or 8, when memmgr's metadata arena cannot grow, past what is left of the region's
  metadata bound, for the slots that record the run, or the run cannot be recorded on its chunk.

Only registered swap slots make a committed region's chunks evictable, and never an attachment's.
A fault on one memmgr is evicting, or holds raw, maps the chunk's own runs back, and a fault on one
it evicted restores the chunk; either is declined only, as is the restore of a lent chunk of an
uncommitted region, a committed draw too ([`memory-pool.md`](memory-pool.md#eviction) § Eviction,
Lent chunks):

- with code 11, when a restore's draw finds too few free pages for the chunk's backed pages even
  after memmgr evicted victims in its turn, and with code 7 when the runs covering them cannot then
  be taken from the pool;
- with code 10 or 9, when a page-table donation the map needs is refused at the max of the
  process's budget node or an ancestor (10) or at the growth floor (9): either admits its
  donations as any other, whatever is left of the region's page-table reservation;
- with code 9, when a map fails as any map can, and with detail 0 when a restore's store runs
  cannot be mapped at the receive thread's chunk window or its stored bytes do not decode;
- with code 6 or 8, when memmgr's metadata arena cannot grow for a restore's run descriptors, or
  the runs cannot be recorded on the chunk;
- with code 12, when the chunk is on disk and cannot be restored.

An attachment (§ Label 28) is a committed region here, never evicted. A write to a private one is
declined as a first touch above; one that copies an object page also with code 9 when the kernel's
write of the copy fails, or the unmap of the page's
read-only leaf from the process does. A read of either kind takes no page but the page-table
donations its map needs, so it is declined only with code 10 or 9 for a donation as above, with
code 9 when the derivation of its map capability or the map fails as any map can, and with code 6
when memmgr's metadata arena cannot grow for a donation's descriptor.

A refusal of a commitment itself, at a registration, a growth or an attachment, is the error reply
of that call, never a fault.

---

## Capability Transfer

Every Memory cap memmgr returns is a derive-twice copy: memmgr retains
an intermediary in its own CSpace, the caller receives the second
derivation. This guarantees memmgr can reclaim on `PROCESS_DIED` even
after the caller's CSpace is torn down. See [`memory-pool.md`](memory-pool.md)
§"Allocation".

Neither `RELEASE_MEMORY_CAPS` nor `PROCESS_DIED` transfers the caps it
reclaims. `RELEASE_MEMORY_CAPS` names each region by its region id, and
`PROCESS_DIED` names the dead process by badge. Reclamation returns memmgr's
retained intermediary to the free pool; memmgr does not derive from the
caller's cap.

Seventeen labels carry caps in their contract: `DONATE_MEMORY_CAPS`, `CAPTURE_CHUNKS`, `OBJECT_READ`
and `SEAL_OBJECT` (up to four), `REQUEST_MEMORY_CAPS`, `DELEGATE_ASPACE`, `REGISTER_PRESSURE`,
`REGISTER_PROCESS`, `SWAP_TAKE`, `SWAP_RESTORE`, `ATTACH_OBJECT`, `REGISTER_DONATION_END` and
`FILL_REGION` (`cap[0]`), and `NODE_REGISTER_LIMIT`, `SWAP_REGISTER`, `HOLD_REGISTER` and
`MARK_CHECKPOINT` (`cap[0]` and `cap[1]`). The gate refuses a message with more or fewer than its
label's row admits and deletes every cap of a message it refuses, so a handler receives its label's
contract caps and no other, and deletes them in the error cases the labels' sections state.
`SEAL_OBJECT` deletes the caps handed back to it before it looks at the grants, and `CAPTURE_CHUNKS`
and `OBJECT_READ` delete their caps once they have served the request, whatever the reply.
`SWAP_REGISTER` keeps its `cap[0]` as the swap service's endpoint, and its `cap[1]`, when present,
as the swap service's want Notification, and `HOLD_REGISTER` its `cap[0]` as the hold's endpoint;
`SWAP_TAKE` and `SWAP_RESTORE` move their `cap[0]` back on every reply, and delete it only when that
reply cannot reach the caller. `REQUEST_MEMORY_CAPS`, `REGISTER_PROCESS`, `ATTACH_OBJECT` and
`FILL_REGION` read the badge of their `cap[0]` and delete it on every path, `NODE_REGISTER_LIMIT`
and `HOLD_REGISTER` their `cap[1]`, and `MARK_CHECKPOINT` both
of its caps. An attached cap therefore never outlives the call that carried it unless memmgr takes
ownership of it, so no client can grow memmgr's `CSpace` by attaching caps. memmgr funds that growth
from its own pool after every turn that can take a slot
([`memory-pool.md`](memory-pool.md#cspace-headroom) § CSpace headroom), so caps it kept would cost
the pool a slot page per `CSPACE_SLOTS_PER_PAGE` of them rather than wedge its receive threads;
`QUERY_POOL_STATUS` `data[19]` counts its used slots, which svctest's stray-cap flood reads around
each case.

---

## Out-of-Order and Reordered Calls

memmgr serves on one receive thread per CPU, under one ledger lock and a per-process stripe lock
([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency); calls for one process do not run
at once, apart from a grant's zero, which holds neither lock and reaches no state another call
reads ([`memory-pool.md`](memory-pool.md#concurrency) § Concurrency, A grant's zero), and a
`PROCESS_DIED` call's revokes, which hold neither lock either: another `PROCESS_DIED` call for the
same process that reaches a grant being revoked does not take it back, and replies
`TEARDOWN_WAIT` (§ Label 4). So there is no ordering hazard between concurrent callers of it.
Within a single caller,
the kernel guarantees that `REQUEST_MEMORY_CAPS` and `RELEASE_MEMORY_CAPS`
execute in the order the caller issued them.

A process can die while a call of its own is in flight: the kernel cancels a
thread blocked on its reply when it stops the thread
([Thread Lifecycle](../../../core/kernel/docs/thread-lifecycle-and-sleep.md)
§ BlockedOnReply Edge — Symmetry Rules), so procmgr's `PROCESS_DIED` for P
can arrive while memmgr still serves P's last `REQUEST_MEMORY_CAPS`, during
its grant's zero (§ Label 1). That call's own section then finds P's record
dying and returns the grant's runs to the pool, and the record's count of
grants being zeroed holds P's teardown until it has (§ Label 4), so the
`PROCESS_DIED` reply `0` still means every page of P is back.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [memmgr/docs/memory-pool.md](memory-pool.md) | Pool structure, allocation, reclamation, coalescing |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Boot order, ProcessInfo handover, death-notification flow |
| [docs/ipc-design.md](../../../docs/ipc-design.md) | IPC message format, cap transfer protocol, reply-side limits |
| [abi/process-abi](../../../abi/process-abi/README.md) | `ProcessInfo.memmgr_endpoint_cap` placement |

---

## Summarized By

[Kernel Cross-Boundary Disclosure
Inventory](../../../core/kernel/docs/cross-boundary-disclosure.md), [Capability
Model](../../../docs/capability-model.md), [Device Management](../../../docs/device-management.md),
[Fault Handling](../../../docs/fault-handling.md), [Process
Lifecycle](../../../docs/process-lifecycle.md), [Session
Supervision](../../../docs/session-supervision.md), [Userspace Memory
Model](../../../docs/userspace-memory-model.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md),
[services/fixtures/program-modes/README.md](../../fixtures/program-modes/README.md),
[services/memmgr/README.md](../README.md), [procmgr IPC
Interface](../../procmgr/docs/ipc-interface.md), [swapd Operation](../../swapd/docs/operation.md)


