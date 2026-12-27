# hwrng-protocol

The wire protocol of the `hwrng` device class: the one label a hardware random-number generator
driver serves, its right, the table its request gate checks, its error codes, the codec of its
reply, and a consumer's reading of the whole reply. A driver of the class and every consumer of the
class compile against this crate. `no_std`; host unit tests cover all of them, and its decoders,
which read words from across an IPC boundary, have the property in `src/property.rs` that the fuzz
target `hwrng-protocol`, the replay of its checked-in inputs under `fuzz/hwrng-protocol/`, and the
proof harnesses in `src/lib.rs` drive ([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing,
§ Bounded verification).

---

## Authority

This crate is authoritative for the **wire format** of the `hwrng` class: the label, the request and
reply layouts, the reply bound, the error codes, the right, and the gate table. The class model
(class files, grants, `QUERY_DEVICE` through a class SEND) is specified in
[docs/driver-binding.md](../../docs/driver-binding.md) § Device Classes; the class file is
`rootfs/system/config/devmgr/classes/hwrng.class`.

---

## Reaching a driver

svcmgr publishes the class SEND seed-only as `devmgr.class.hwrng`. A consumer seeded with it asks
devmgr for a driver of the class with `devmgr_labels::QUERY_DEVICE` (or waits for one with
`WATCH_CLASS`), and devmgr answers with a SEND on that driver's service endpoint, badged with the
class file's rights: `READ_AUTHORITY` (right 0 of the client kind).

---

## Label 1: `READ`

| | Layout |
|---|---|
| Request | `data[0]` = `n`, the most bytes the caller takes; one data word, no cap, on a badge carrying `READ_AUTHORITY` |
| Reply `SUCCESS` (0) | `data[0]` = `k` ≤ `min(n, MAX_READ_BYTES)`; the `k` bytes from `data[1]`, packed little-endian, the last word zero-padded |
| Reply `NOT_READY` (3) | the device produced no bytes within the driver's wait bound; no data, and the caller asks again later |

No reply carries a capability.

`MAX_READ_BYTES` is 504: every data word of a message (`MSG_DATA_WORDS_MAX`, 64) but the count
word, eight bytes each. `k` is 0 for `n` = 0 and may be below `n` when the device produced
fewer bytes. `encode_reply` writes a reply's words. A consumer passes the whole reply to
`read_reply`, since the reply is another process's: it deletes every capability the reply delivered
and takes such a reply as malformed (`ipc::reply::capless`), takes `NOT_READY` with no data as the
one refusal, and reads the words of a `SUCCESS` with `decode_reply`, which refuses a count past the
caller's buffer, past `MAX_READ_BYTES`, or past the words delivered. Any other reply is malformed.

The protocol says nothing of the quality of the bytes. A consumer mixes them into a pool that
credits them with no entropy, as the kernel's contribution path does
([core/kernel/docs/entropy.md](../../core/kernel/docs/entropy.md)).

A driver's request gate ([docs/ipc-design.md](../../docs/ipc-design.md) § Request Contract) checks
every request against `TABLE` and answers any other request than the one above
`ipc::gate::REQUEST_REFUSED`, with its caps deleted. No request carries a protocol version:
`PROCESS_ABI_VERSION` covers the driver and its consumers, which build together.

---

## Summarized By

None
