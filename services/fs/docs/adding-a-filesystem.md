# Adding a Filesystem

The procedure for adding a filesystem driver under `services/fs/`. The driver model is in
[README.md](../README.md), and the protocol a driver serves in
[fs-driver-protocol.md](fs-driver-protocol.md).

---

## Procedure

1. Create a subdirectory under `fs/` named for the filesystem (e.g.
   `ext4/`, `tmpfs/`).
2. Add a `Cargo.toml` for a binary crate that depends on the
   `namespace-protocol` and `ipc` crates from `shared/`, and on `fs-session` from
   `services/fs/session/`, which keeps its sessions, opens and held pages (see
   [`services/fs/session/README.md`](../session/README.md) § The driver's part, the section it
   implements).
3. Implement `namespace_protocol::NamespaceBackend` for your
   storage layer; route incoming `NS_*` labels through
   `namespace_protocol::dispatch_request` (see
   [`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
   § Backend trait) and the surviving `FS_*` labels through your own
   dispatcher (see [`docs/fs-driver-protocol.md`](fs-driver-protocol.md)).
4. For disk-backed filesystems, read from the partition-scoped block
   device endpoint vfsd delivers at mount time (see
   [`docs/fs-driver-protocol.md`](fs-driver-protocol.md) § Bootstrap caps).
5. For in-memory filesystems (e.g. tmpfs), no block device endpoint
   is needed; the storage layer lives in driver-private RAM.
6. Decide whether the driver can serve the root: whether a boot bundle can carry it as the root
   filesystem's driver. If it can, it follows the four rules of
   [`docs/supervision.md`](../../../docs/supervision.md) § Filesystem Drivers That Can Serve the
   Root in every mount it serves:
   - each decoder of the volume's structures, of a request and of a reply lands with its property,
     fuzz target and proof harnesses
     ([`docs/testing.md`](../../../docs/testing.md) § Fuzzing, Parser rule);
   - each block request, and each other wait on a less-trusted server, ends within a stated bound;
   - each resource held for a client is counted against that client, beneath a total;
   - each reply of the block driver is decoded before any part of it is used.

   List the code that meets each rule in
   [`docs/threat-model.md`](../../../docs/threat-model.md) § Disk Images. A driver that cannot serve
   the root still follows the parser rule of `docs/testing.md`.

---

## Summarized By

[services/fs/README.md](../README.md)
