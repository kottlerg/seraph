# namespace-protocol

Wire-format specification, the filesystem drivers' request gate
(`driver::TABLE`), name validation, rights composition, and the `NS_*`
dispatch (`dispatch_request`) that every Seraph namespace server calls on a
request its gate admitted.

The request and reply decoders read hostile input, so they carry the parser
rule's property and its three drivers
([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing, § Bounded
verification). The property, `property::namespace_protocol_holds`, holds each
decoder to its documented contract on any input: a driver's request gate
(`driver::TABLE`) and the decoders of its variable-length requests, a server's
decode of an `NS_FORWARD` rights word (`forward_start`) and its build of a
relayed one (`relay_rights_word`), its decode of an `NS_LOOKUP` path
(`validate_name` on each component), its answer to the reply of a forwarded
walk (`ForwardedWalk`), and a client's decode of the replies it takes (`PathWalk::take_reply`,
`readdir_reply`, `stat_reply` and `remint_reply`). Its drivers are the fuzz target
`namespace-protocol` (`xtask/fuzz/targets`), which starts from the seeds under
`fuzz/namespace-protocol/seeds/`; the replay of those seeds and any
`fuzz/namespace-protocol/regressions/` in the crate's tests; and the Kani proofs in `badge.rs`,
`driver.rs`, `name.rs`, `lib.rs`, `client.rs` and `forward.rs`, whose module comments state their
bounds and how the name and path checks compose from proven steps.

---

## Authority

This crate is authoritative for the **wire format and dispatch
semantics** of the `NS_*` namespace protocol — labels, request and
reply layouts, error codes, name rules, badge shape, and rights
composition.

The high-level capability model (cap-as-namespace, sandboxing,
visibility filtering as policy) is authoritatively specified in
[`docs/namespace-model.md`](../../docs/namespace-model.md). This
README implements it.

---

## Wire labels

All requests and replies follow the `ipc::IpcMessage` shape: a 64-bit
label, an inline data buffer of up to 64 `u64` words, and up to four
capability slots ([docs/ipc-design.md](../../docs/ipc-design.md)
§ Message Format). Numeric label values live in `ipc::ns_labels` in
`shared/ipc`.

| Opcode | Label | Direction | Purpose |
|---:|---|---|---|
| 20 | `NS_LOOKUP` | client → server | Walk a path of one or more components from a directory cap |
| 21 | `NS_STAT` | client → server | Attribute snapshot for the addressed node |
| 22 | `NS_READDIR` | client → server | Enumerate one entry of a directory by index |
| 24 | `NS_FORWARD` | server → server | Walk zero or more components from a node cap within a bound on its rights |

Label bits 0..16 carry the opcode; bits 16..32 carry an opcode-defined
header (today: path length for `NS_LOOKUP` and `NS_FORWARD`); bits 32..64
are zero. Opcode 23 is `FS_SESSION`'s, a label of the filesystem driver
protocol on the same endpoint.

Error replies use the matching `NsError` discriminant value as the
reply label; success replies use label `0`.

No `NS_*` request carries a capability: the server's request gate refuses one
that does, and deletes what it carried. `dispatch_request` neither reads nor
deletes a capability. A server deletes every capability of an admitted request
that it answers without taking it, such as one with a label it does not serve;
one left in place holds a slot of the server's `CSpace` for the server's life.
A label of another protocol on the same endpoint keeps the capabilities its
own protocol gives it (a filesystem driver's `FS_*` labels,
[`services/fs/docs/fs-driver-protocol.md`](../../services/fs/docs/fs-driver-protocol.md)).

---

## Badge shape

Every node capability is a badged SEND on a server's namespace
endpoint ([docs/namespace-model.md](../../docs/namespace-model.md)
§ Node Capabilities). The badge is opaque to the kernel; servers decode
it on every request. Layout (low-to-high):

| Bits | Field | Meaning |
|---:|---|---|
| 0..40 | `node_id` | Server-private inode identifier (`NodeId`) |
| 40..64 | `rights` | 24-bit `NamespaceRights` mask |

`node_id == 0` is conventionally the server's root directory. `pack` is the
public encoder; a server reads a badge through its request gate (§ Request
gate below), which also applies the operation's rights requirement. Backends
that need more than 2^40 distinct nodes per server lifetime MUST split into
multiple servers; the protocol does not provide badge expansion.

**Open-instance caps.** Bit 48 (bit 8 of the rights field, the lowest reserved
one) is `OPEN_INSTANCE`, a badge-kind flag and not a right. A badge carrying
it is an open cap a filesystem driver minted at `FS_OPEN`
([services/fs/docs/fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md)
§ Label 18): it holds a 54-bit server-private open id instead of a `NodeId` (Session caps, below,
gives the id's bits), and bits 40..48 the rights as above. `pack_open` is its encoder and
`driver::holder` its decoder. The one `NS_*` label `driver::TABLE` admits on such a badge is
`NS_STAT`. The open id is never read as a node's: the server finds the open and makes the request of
its node with `NodeRequest::resolved`, while one `NodeRequest::new` makes of an open's badge holds
no right, so `dispatch_request` refuses it. Open ids are kept out of the `NodeId` space so that
opens do not share the node bound, and so that a backend unaware of opens never acts on whichever
node shares an open's number.

**Session caps.** Bit 49 (bit 9 of the rights field) is `SESSION`, a second
badge-kind flag. It marks a session cap a filesystem driver minted at
`FS_SESSION` (fs-driver-protocol.md § Label 23), which carries no rights. A
badge carries at most one of the two flags; one with both names nothing: no
row admits it, and `session_id` refuses it. An open or a session badge holds a
54-bit server-private identifier (`KIND_ID_BITS`): its low 40 bits in badge
bits 0..40 and its high 14 bits in badge bits 50..64, which a node cap keeps
reserved. `pack_session` is the encoder and `session_id` reads a session cap's
badge. No request is sent on a session cap, so no row of `driver::TABLE`
admits one.

---

## NS_LOOKUP

Walk a relative path of one or more components from the directory
addressed by the caller's badge, as far as the server that answers it owns
the entries.

**Request**

| Field | Value |
|---|---|
| `label` bits 0..16 | `20` |
| `label` bits 16..32 | `path_len` (1..=504, `MAX_LOOKUP_PATH_LEN`: the data words after `data[0]`) |
| `data[0]` | Caller-requested rights (low 24 bits; sentinel `0xFFFF` requests "everything I am allowed") |
| `data[1..]` | Path bytes packed little-endian, `path_len` bytes total: one or more components joined by single `/` |
| `caps` | empty |

A path of one component is a single name.

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `data[0]` | Kind of the last entry walked: `0 = File`, `1 = Dir`, `2 = Socket`, `3 = Fifo` |
| `data[1]` | Its cached size hint in bytes (zero for directories) |
| `data[2]` | Components consumed, `1` up to the number the request carried |
| `caps[0]` | Badged SEND on the owning server's namespace endpoint for the last entry walked (with GRANT, for a local entry and across a mount alike) |

**Reply (error)**: label is the matching `NsError` code, `data[0]` the
zero-based index in the request's path of the component that failed, and
no caps.

The server MUST:

1. Refuse the request if the caller's badge lacks the `LOOKUP` rights bit: the
   request gate does, with its own refusal; `dispatch_request` rejects with
   `PermissionDenied` a request a table admitted without that check.
2. Reject with `InvalidName` if `path_len` is zero, larger than
   `MAX_LOOKUP_PATH_LEN`, or larger than the request's data, or if a
   component (an empty one, from a leading, trailing or doubled `/`,
   included) fails `validate_name`.
3. Walk the components in order from the caller's node, each with the
   checks a separate request for it would apply, against the node and the
   rights the previous component reached (for the first, the caller's
   badge):
   1. Reject with `PermissionDenied` if those rights lack `LOOKUP` (for a
      component after the first).
   2. Resolve `(parent_node, name)` via `NamespaceBackend::lookup`.
   3. Reject with `NotFound` for hidden entries per the rule
      `parent_rights & entry.visible_requires == entry.visible_requires`.
      Hidden and absent MUST be indistinguishable to the caller
      ([docs/namespace-model.md](../../docs/namespace-model.md) § Per-Entry Rights and Visibility).
   4. Compute the entry's rights as
      `parent_rights ∩ entry.max_rights ∩ caller_requested`
      ([docs/namespace-model.md](../../docs/namespace-model.md) § Per-Entry Rights and Visibility).
      Reject with `PermissionDenied` if they are empty, whatever the
      entry's node: a cap with no rights can do nothing.
4. Stop the walk at the last component; at an entry that is not
   `EntryTarget::Local` (a mount point or a forwarded entry, whose
   components another server resolves); and at a local directory
   for which `NamespaceBackend::continues_walk` returns `false`. Reject
   with `NotADirectory` a local entry that is not a directory with
   components after it.
5. Mint the cap of the entry the walk stopped at, and no other, carrying
   that entry's rights via `cap_derive_badge`: for `EntryTarget::Local`,
   on the server's own namespace endpoint at the entry's `NodeId`; for
   `EntryTarget::External`, on the peer server's namespace endpoint at
   the peer node. External mints afresh from the peer's *unbadged*
   endpoint — rather than copying a stored cap — because the kernel
   forbids re-badging an already-badged cap
   ([docs/capability-model.md](../../docs/capability-model.md)
   § Badges), so attenuation can only cross the boundary by a fresh mint
   ([docs/namespace-model.md](../../docs/namespace-model.md) § Cross-server entries).
   For `EntryTarget::Forwarded`, mint nothing: the walk goes on in the
   server that minted the entry's cap (§ Forwarded entries).

An error names the component it failed at: steps 1 and 2 name component
0 or the failing one, step 3 and step 4's `NotADirectory` the component
being walked, and a failed mint the last component consumed.

Each component is checked against exactly the node and rights the cap of
the previous one would carry, so the walk reaches the cap, the rights and
the error a walk of one request per component reaches, and the client
gets no authority that walk would not give it.

The dispatch crate's `dispatch_request` enforces all of the above;
backends own only the storage lookup.

**The client's walk.** A client sends the components of its path it has
not yet walked, as many whole ones as fit `MAX_LOOKUP_PATH_LEN`, and
continues from the returned cap with the components the reply did not
consume, until none are left. It refuses a reply whose consumed count is
zero or more than the request carried, and one that reached a file with
components after it. `client::PathWalk` holds that state, for std's walk
and `shared/ns-client`'s alike. `PathWalk::take_reply` decodes the whole
reply first: it refuses a success with other than the three words and one
cap above or with an unknown kind, and an error with a cap or a label no
error has, and the client deletes every cap of a reply it refuses. The
request gate's refusal (§ Request gate) it reads as `PermissionDenied` for
a cap without `LOOKUP`, and as `NotSupported` for any other reason, never as
`IoError`, since the gate refuses the same request again each time. The
decoders of the other replies (`client::readdir_reply`, `client::stat_reply`
and `client::remint_reply`) read it the same.

---

## NS_FORWARD

Walk zero or more components from the node addressed by the caller's
badge as a cap of the badge's rights within a bound would. A server sends
it to a forwarded entry's cap (§ Forwarded entries), and relays with it a
request it cannot resolve to another server's cap of wider rights, as
vfsd's fall-through does
([services/vfsd/docs/namespace-composition.md](../../services/vfsd/docs/namespace-composition.md)
§ NS_LOOKUP composition).

**Request**

| Field | Value |
|---|---|
| `label` bits 0..16 | `24` |
| `label` bits 16..32 | `path_len`: `0` for no path, or 1..=504 (`MAX_LOOKUP_PATH_LEN`) |
| `data[0]` bits 0..24 | Requested rights `R` (no sentinel: every bit is a right) |
| `data[0]` bits 32..56 | Bound `K` on the rights the walk acts with |
| `data[0]` bits 24..32 and 56..64 | Reserved: zero |
| `data[1..]` | Path bytes as for `NS_LOOKUP` |
| `caps` | empty |

`forward_rights_word` builds `data[0]`. With `B` the badge's rights, the
walk acts with `A = B ∩ K`. The server MUST:

1. Reject with `NotSupported` if a reserved bit of `data[0]` is set.
2. With no path, reject with `PermissionDenied` if `A ∩ R` is empty, and
   otherwise mint the cap of the addressed node itself, carrying `A ∩ R`.
   The reply is label `0`, `data[0]` through `data[2]` zero (no entry was
   walked, so no kind, no size hint and no component), and `caps[0]` the cap.
   An error reply carries index `0`.
3. With a path, apply `NS_LOOKUP`'s steps 1 to 5 with `A` in place of the
   badge's rights and `R` as `caller_requested`. The replies are
   `NS_LOOKUP`'s.

So the walk is the `NS_LOOKUP` of the same path from a cap of rights `A`
on the addressed node: when `K` lies within `B`, a cap of rights `K`,
whatever wider rights the cap the request is sent to carries. Visibility
and `LOOKUP` are checked against `A`, so an entry hidden from `K` stays
hidden and the walk acts with no right the bound lacks.

The request gate asks only some right of the badge (§ Request gate): the walk
checks `LOOKUP` itself, and the form with no path needs none. That form lets
any holder of a node cap re-mint the node at fewer rights, which is
attenuation by request: the cap carries no right its badge lacks, and an empty
result is refused, never minted.

---

## NS_STAT

Attribute snapshot for the node addressed by the caller's badge, or for the node of the open an open
cap names (§ Badge shape): the one `NS_*` request an open cap takes. A client that keeps no node cap
of a file it opened learns the file's length and kind so. A server answers it with the node's
attributes as they are at the request, so a client that needs the length asks each time and keeps
none as the file's.

**Request**

| Field | Value |
|---|---|
| `label` | `21` |
| body | empty |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `data[0]` | Size in bytes |
| `data[1]` | `mtime_us` (best-effort; zero on backends that do not track) |
| `data[2]` | Kind: `0 = File`, `1 = Dir`, `2 = Socket`, `3 = Fifo` |

**Reply (error)** — label is the matching `NsError` code.

The server MUST refuse the request if the caller's badge lacks the `STAT` rights bit, a node cap's
or an open cap's alike: the request gate does, with its own refusal; `dispatch_request` rejects with
`PermissionDenied` a request a table admitted without that check. An open cap whose open is gone is
answered `NotFound` (`driver::dead_open`), as every open cap is by a server that keeps no opens.

---

## NS_READDIR

Enumerate one directory entry by zero-based index. Clients iterate by
incrementing the index until the reply label is `END_OF_DIR`. Hidden
entries (per the visibility rule above and [docs/namespace-model.md](../../docs/namespace-model.md)
§ Per-Entry Rights and Visibility) MUST be skipped without contributing to
the index.

**Request**

| Field | Value |
|---|---|
| `label` | `22` |
| `data[0]` | Zero-based entry index |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `data[0]` | Kind: `0 = File`, `1 = Dir`, `2 = Socket`, `3 = Fifo` |
| `data[1]` | Name length in bytes |
| `data[2..]` | Name bytes packed little-endian |

**Reply (end of directory)** — `label == ipc::fs_labels::END_OF_DIR`
(value `6`), empty body. The label is shared with the surviving
fs-driver surface to keep one end-of-iteration sentinel across the
two protocols.

**Reply (error)** — label is the matching `NsError` code, never `InvalidOffset`, whose code is
`END_OF_DIR`'s: `dispatch_request` answers `IoError` for a backend that returns it.

The server MUST refuse the request if the caller's badge lacks the `READDIR`
rights bit: the request gate does, with its own refusal;
`dispatch_request` rejects with `PermissionDenied` a request a table
admitted without that check.

A client reads the reply with `client::readdir_reply`, which refuses one that
carries a capability, an unknown kind, a name of no byte or of more than
`MAX_NAME_LEN`, or other words than its name fills.

`NS_READDIR` returns names only; clients follow up with `NS_LOOKUP`
to obtain a node cap for an entry of interest.

---

## Names

Each component of an `NS_LOOKUP` or `NS_FORWARD` path MUST satisfy `validate_name`:

- UTF-8 encoded.
- Length 1..=255 bytes (`MAX_NAME_LEN`).
- MUST NOT contain `/` (0x2F) or `\0` (0x00).
- MUST NOT be `.` or `..`.

Path resolution is client-side ([docs/namespace-model.md](../../docs/namespace-model.md)
§ Walking): a client sends the components of its path in `NS_LOOKUP`
requests (§ `NS_LOOKUP`), each against the cap the previous one returned,
and each server walks as many of them as it owns. There is no `..`
operation; walking up requires a separately-held parent cap.

Backends MAY further restrict (reserved words, on-disk encoding
limits, case-sensitivity rules); such restrictions surface as
`NotFound` or `InvalidName` from the backend's `lookup` method.

---

## Rights

Namespace rights are a 24-bit mask packed in badge bits 40..64. Eight
bits are defined, bits 8 and 9 are the `OPEN_INSTANCE` and `SESSION` kind
flags (§ Badge shape), and fourteen are reserved.

| Bit | Constant | Meaning |
|---:|---|---|
| 0 | `LOOKUP` | `NS_LOOKUP` into this directory, and an `NS_FORWARD` path from it (checked against the badge's rights within the bound) |
| 1 | `READDIR` | `NS_READDIR` enumeration |
| 2 | `STAT` | `NS_STAT` |
| 3 | `READ` | `FS_READ` / `FS_READ_MEMORY` (file); `FS_OPEN_FIFO_READ` (FIFO) |
| 4 | `WRITE` | `FS_WRITE` / `FS_WRITE_MEMORY` / `FS_TRUNCATE` (file); `FS_CONNECT` (socket); `FS_OPEN_FIFO_WRITE` (FIFO) |
| 5 | `EXEC` | File is executable (design intent; not yet implemented: no loader tests it) |
| 6 | `MUTATE_DIR` | `FS_CREATE` / `FS_REMOVE` / `FS_MKDIR` / `FS_RENAME` / `FS_BIND` / `FS_MKFIFO` (directory) |
| 7 | `ADMIN` | Visibility-gating bit |
| 8 | `OPEN_INSTANCE` | Not a right: marks an open cap's badge (§ Badge shape); never part of a `NamespaceRights` value |
| 9 | `SESSION` | Not a right: marks a session cap's badge (§ Badge shape); a badge with both kind flags names nothing; never part of a `NamespaceRights` value |
| 10..23 | — | Reserved in a node cap's badge; MUST be zero on derive, ignored on read. A badge with a kind flag holds its identifier's high bits there (§ Badge shape) |

Every node cap is a `SEND` cap from the kernel's perspective; the
rights mask above is opaque to the kernel and inspected only by the
server. Rights MUST narrow on every walk ([docs/namespace-model.md](../../docs/namespace-model.md)
§ Namespace Rights); the dispatch crate enforces
this through the intersection at step 3 of `NS_LOOKUP`. Any holder can
also narrow its own cap: an `NS_FORWARD` with no path re-mints the
addressed node at the badge's rights within the request's bound and its
requested rights, and refuses them empty (§ `NS_FORWARD`).

### Request gate

`driver::TABLE` is the fs-driver protocol's request gate (`ipc::gate`,
[docs/ipc-design.md](../../docs/ipc-design.md)): one table for every request a
server of this protocol receives, the `NS_*` labels and the `FS_*` labels of
[fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md). A
filesystem driver checks every request on its service endpoint and its
per-session endpoints against it, vfsd every request on its namespace endpoint
and its session endpoints, and the view service's drivers theirs, so a request
is judged alike wherever a node cap leads. The view service's view endpoint
has a table of its own, whose badge layout holds no namespace right.

`driver::DriverLayout` reads a badge into the gate's kinds: `NODE` (no kind
flag), `OPEN` (`OPEN_INSTANCE`), `SESSION_CAP` (`SESSION`, on which no row
admits a request), `SERVICE` (badge 0, the un-badged SEND only vfsd holds,
carrying `FS_MOUNT`, `FS_UNMOUNT`, `FS_ADD_SESSION_ENDPOINT` and
`FS_END_SESSION_ENDPOINT`) and `NAMELESS` (both flags, admitted nowhere). A
row names the label, the kind it is sent on, the rights the badge must hold
(the requirement in the table above; `NS_FORWARD`, `FS_RELEASE_MEMORY`,
`FS_CLOSE`, `FS_OPEN` and `FS_SESSION` ask only some right), and the data words and caps the request
carries; a label sent on two kinds (`FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY`, `FS_TRUNCATE` and
`NS_STAT` on a node cap and on an open cap) has a row for each. The label mask of the two writes
admits `WRITE_APPEND`, the flag of an append, which names no offset: their decoders give the place
as a `driver::WriteAt`, an offset or the file's end. The typed decoders (`decode_read`,
`decode_read_memory`, `decode_write`, `decode_write_memory`, `decode_named`, `decode_rename`, and
`ipc::fs_labels::decode_endpoint` for the two session endpoint labels) read the fields inside the
words, and `driver::holder` the node or open the badge names.

A server answers a request the gate refuses with the gate's refusal
(`REQUEST_REFUSED`, the code in `data[0]`) and deletes the caps it carried.
The table holds every label a driver must answer, so a server that does not
serve one of them refuses it in its own handler, `UNKNOWN_OPCODE`. An admitted
`NS_*` request becomes a `NodeRequest`, the only request `dispatch_request`
takes. A new label takes a row for each kind of cap it is sent on.

---

## Errors

`NsError` discriminants are stable wire codes:

| Code | Variant | Meaning |
|---:|---|---|
| 1 | `NotFound` | Name absent or hidden by visibility |
| 2 | `PermissionDenied` | A walk's rights lack `LOOKUP` at a component, the badge lacks the operation's right on a server whose table does not ask it, or an `NS_LOOKUP` or `NS_FORWARD` would mint a cap with no rights |
| 3 | `NotADirectory` | Operation requires a directory; node is a file |
| 4 | `IsADirectory` | Operation requires a file; node is a directory |
| 5 | `InvalidName` | Name failed `validate_name` |
| 6 | `InvalidOffset` | Reserved for `NS_READ` and `NS_READ_MEMORY`: read past EOF |
| 7 | `InvalidMemoryCap` | Reserved for `NS_READ_MEMORY`: Memory cap without the rights or the shape required |
| 8 | `InvalidCookie` | Reserved for `NS_READ_MEMORY`: cookie zero or duplicate |
| 9 | `Evicted` | Reserved for `NS_READ_MEMORY`: the page a held cookie names has been evicted |
| 10 | `IoError` | Backend storage failed |
| 11 | `NotSupported` | Operation not implemented on this server, an `NS_FORWARD` rights word with a reserved bit set, or a walk that reaches a forwarded entry on a server that does not forward |
| 12 | `OutOfResources` | Server resource exhaustion |
| 13 | `Busy` | The server does not admit the request while others wait; nothing was done, and the same request may be sent again |
| 14 | `Held` | As `Busy`, because the requests it would wait behind wait for disks that a system sleep holds ([docs/power-management.md](../../docs/power-management.md#what-a-client-sees) § What a client sees) |

A server answers `Busy` or `Held` only where a repeat of the request can pass without the client
freeing anything, and `OutOfResources` otherwise. The view service answers either for a launch
view's walk whose forward it does not admit ([view.md](../../services/viewd/docs/view.md) §
Threads), and vfsd answers `Held` for a request that would take its last free thread into a wait
for a sleep's device phase
([namespace-composition.md](../../services/vfsd/docs/namespace-composition.md#a-held-disk) § A held
disk). How long a server answers `Busy` tells its client something of the server; how long it
answers `Held` does not, since the phase's length is the drivers'. So std, which sends both again,
bounds the repeats from the first answer or from the last `Held` one, whichever is later
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Namespace capabilities).

No server sends codes 6 to 9: `NS_READ` and `NS_READ_MEMORY` are not implemented (§ Backend trait).
The `FS_*` labels, `FS_READ_MEMORY` among them, answer with `ipc::fs_errors` codes, where the same
numbers mean other things ([fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md) §
Label 7).

Reordering or renumbering breaks the wire contract. The crate's
`tests::error_codes_match_protocol_specification` test guards against
accidental edits.

---

## Backend trait

Filesystem drivers (`fs/fat`, future `fs/ext4`, future `tmpfs`) and composing
servers (`vfsd`'s synthetic root) embed this crate: they implement
`NamespaceBackend` over their storage layer, and the crate owns every
security-relevant code path. `dispatch_request` decodes each admitted request
and runs the caller-rights checks (and, for `NS_LOOKUP` and `NS_FORWARD`, the
name validation) before it calls a trait method; it then filters what `lookup`
and `readdir_entry` return by visibility and, for a lookup, composes the
rights of each component it walks and of the minted cap. Backends never
re-implement those checks.

| Method | Called from |
|---|---|
| `lookup` | `NS_LOOKUP` and `NS_FORWARD`, once per component walked |
| `continues_walk` | `NS_LOOKUP` and `NS_FORWARD`, at a local directory with components after it |
| `readdir_entry` | `NS_READDIR` |
| `may_hide_entries` | `NS_READDIR` |
| `stat` | `NS_STAT` |
| `read_inline` | not called; reserved for an `NS_READ` label (design intent; not yet implemented) |
| `read_memory` | not called; reserved for an `NS_READ_MEMORY` label (design intent; not yet implemented) |
| `release_memory` | not called; reserved for an `NS_RELEASE_MEMORY` label (design intent; not yet implemented) |
| `close` | not called; reserved for an `NS_CLOSE` label, a best-effort cleanup hint (design intent; not yet implemented) |

`may_hide_entries` (default `true`) reports whether any entry of a
directory may be hidden. When it returns `false`, `NS_READDIR` serves the
client's index with one `readdir_entry` call; otherwise the crate scans
the directory from index 0 on each request, skipping hidden entries. A
hidden entry returned on the direct path makes the crate fall back to that
filtered scan, so a wrong `false` cannot reveal a hidden name.

`continues_walk` (default `true`) reports whether an `NS_LOOKUP` walk that
reached a local directory may look its next component up there. A backend
returns `false` for a directory whose lookups another dispatcher may answer:
vfsd's synthetic nodes other than a sealed one
([services/vfsd/docs/namespace-composition.md](../../services/vfsd/docs/namespace-composition.md)).
The walk then stops at the directory and the client sends the rest of its
path to the directory's cap, where that dispatcher sees it.

Memory-cap reads continue to use the `ipc::fs_labels::FS_READ_MEMORY`
surface today; they are documented in
[`services/fs/docs/fs-driver-protocol.md`](../../services/fs/docs/fs-driver-protocol.md).
Migrating the read surface to `NS_*` labels is design intent; not yet implemented.

---

## Composing servers

A server MAY return entries whose target lies on a different server's
namespace endpoint (`EntryTarget::External`). `NS_LOOKUP` mints a
fresh cap on that peer endpoint carrying the composed rights
(`parent_rights ∩ entry.max_rights ∩ caller_requested`), and subsequent
operations bypass the composing server ([docs/namespace-model.md](../../docs/namespace-model.md)
§ Cross-server entries). This is how filesystem mounting works:
[`services/vfsd/docs/namespace-composition.md`](../../services/vfsd/docs/namespace-composition.md)
describes vfsd's synthetic-root composition in detail.

### Forwarded entries

A server MAY return an entry whose target is a node cap that another server
minted and this server holds (`EntryTarget::Forwarded`), as a view service
serves the entries of a view ([docs/namespace-model.md](../../docs/namespace-model.md)
§ Views). This server serves the entry's name, its ceiling and its
visibility; the other server serves everything beneath it.

A walk that reaches the entry stops there, as at a mount, with the entry's
composed rights `K = parent_rights ∩ entry.max_rights ∩ caller_requested`
(`NS_LOOKUP` step 3). The server sends the components after the entry, none
when the entry ends the path, to the entry's cap in one `NS_FORWARD` with
`K` as both the requested rights and the bound, and answers the client from
the reply:

- A success with exactly one cap passes the cap on unchanged, with the
  consumed count of this server's walk (the entry's component included)
  added to the reply's. With no path forwarded, the reply's consumed count
  must be `0`, and the client gets the entry's own kind and size hint and
  the entry's component as the last consumed. Otherwise the reply's count
  must be 1 up to the components forwarded and its kind one `NodeKind` has, `0` to `3`.
- An error with no cap passes the error on, its index offset the same way.
  With no path forwarded, its index must be `0`, and the client gets the
  entry's component.
- Any other reply (another cap count, a count or index out of range, a
  label no `NsError` has) is answered `IoError` at the entry's component,
  and its caps are deleted. A call that fails is answered with its error at
  the entry's component.

With `B` the rights of the entry's cap, the other server walks with
`B ∩ K` and requests `K`. So when the entry's cap holds `K`, the client
reaches exactly the cap, the rights and the error that a walk through a
local directory of the entry's ceiling and visibility on the same node would
reach; with a narrower cap, the rights narrow further. The rights the
forwarding server's own cap carries never reach the client, and an entry
hidden from the client's rights stays hidden.

The forwarding server makes the call itself: `dispatch_request_or_forward`
answers every other request as `dispatch_request` does, and returns a walk
that reaches a forwarded entry as a `ForwardedWalk` (the cap, the
`NS_FORWARD` request, and `reply`, which answers the client from the
outcome). The server bounds the call's time and holds no lock across it
([docs/coding-standards.md](../../docs/coding-standards.md)).
`dispatch_request` answers a walk that reaches a forwarded entry
`NotSupported` at the entry's component.

`request_reply` is `dispatch_request` for a server that may not send the
reply it gets: vfsd serves a session's lookup again once it has made what
the lookup needed, and sets the turn's one reply from the last answer.

---

## Source Layout

```
namespace-protocol/
├── Cargo.toml
├── README.md
├── fuzz/
│   └── namespace-protocol/
│       ├── regressions/  # Inputs of defects the fuzz target found, replayed by `cargo xtask test`
│       └── seeds/     # Checked-in inputs of the `namespace-protocol` fuzz target
└── src/
    ├── lib.rs         # NodeKind, NodeStat, EntryName, EntryTarget, EntryView, MemoryReply,
    │                  #   NamespaceBackend, NodeOp, NodeRequest, dispatch_request,
    │                  #   request_reply, dispatch_request_or_forward, the
    │                  #   NS_LOOKUP and NS_FORWARD walk and its path scan, MAX_LOOKUP_PATH_LEN;
    │                  #   the proofs of the path decode
    ├── badge.rs       # NodeId and badge packing (pack)
    ├── client.rs      # PathWalk: the client's NS_LOOKUP requests and continuation; the client's
    │                  #   decoders of the NS_* replies; their proofs
    ├── driver.rs      # The fs-driver request gate: TABLE, DriverLayout, DriverOp, holder, and
    │                  #   the decoders of its variable-length requests; their proofs
    ├── forward.rs     # ForwardedWalk, the NS_FORWARD rights word (forward_rights_word,
    │                  #   relay_rights_word); the proofs of the word's decode and the reply
    ├── name.rs        # validate_name and its character scan, MAX_NAME_LEN
    ├── property.rs    # The decoders' contract as one property (host tests, proofs and
    │                  #   fuzzing only)
    ├── rights.rs      # NamespaceRights and the bit constants
    └── wire.rs        # NsError wire codes
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/namespace-model.md](../../docs/namespace-model.md) | Cap-as-namespace principles, sandboxing, visibility |
| [docs/capability-model.md](../../docs/capability-model.md) | Badge semantics, derivation tree |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC message format |
| [services/fs/docs/fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md) | Surviving fs-driver-specific labels |
| [services/vfsd/docs/namespace-composition.md](../../services/vfsd/docs/namespace-composition.md) | vfsd's synthetic root and root-mount delegation |

---

## Summarized By

[Namespace Model](../../docs/namespace-model.md),
[services/fs/README.md](../../services/fs/README.md),
[Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md),
[services/fs/fat/README.md](../../services/fs/fat/README.md),
[Synthetic Root and Namespace Composition](../../services/vfsd/docs/namespace-composition.md),
[shared/ns-client/README.md](../ns-client/README.md)
