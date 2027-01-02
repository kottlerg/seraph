# shared

Utility crates shared across components, none of them a kernel/userspace ABI;
[abi/README.md](../abi/README.md) indexes the ABI contract crates.

| Crate | Purpose |
|---|---|
| [`ansi/`](ansi/README.md) | Incremental ANSI SGR colour parser for the terminal output path |
| [`aml/`](aml/README.md) | ACPI Machine Language encodings, resource-template decoder, term parser, namespace and evaluator, host-tested over QEMU's tables |
| [`app-manifest/`](app-manifest/README.md) | Decoder of an app's manifest and its agreement check with the app's seal, `no_std`, no allocation |
| [`bench/`](bench/README.md) | Benchmark counters, the hardware event counters (feature `pmu`), sample statistics, and the one result line every benchmark reports, with its parser; `no_std`, no allocation |
| [`blk-server/`](blk-server/README.md) | The server side of the block contract: partition grants, registered regions, their bounds and the reply codes, `no_std` with `alloc` |
| [`boot-policy/`](boot-policy/README.md) | Parser of the boot-time policy, `/system/config/boot/policy.conf`, shared by devmgr and xtask, `no_std`, no allocation |
| [`byte-size/`](byte-size/README.md) | A byte count in the form a size takes in a log message, the largest binary unit that gives a whole number, for every log line that prints a size, `no_std`, no dependencies |
| [`cap-reaper/`](cap-reaper/README.md) | A thread that ends the capabilities a server's clients can derive from, each in turn, so no serving thread waits for a client's derived capabilities (virtio-blk, logd) |
| [`console-prefix/`](console-prefix/README.md) | The prefix of a console line in the system log's shape, `[sec.usfrac] LEVEL  [name] `, for its every writer and reader, `no_std`, no dependencies |
| [`crash-report/`](crash-report/README.md) | Crash-report block emitter and parser, shared by crashd and xtask |
| [`crypto/`](crypto/README.md) | In-OS crypto primitives — SHA-512 hashing, Ed25519 and ML-DSA-65 signature verification, Ed25519 and ML-DSA-65 key generation and signing for the host signer, and ChaCha20-Poly1305 AEAD, `no_std`, zero-dependency |
| [`death-set/`](death-set/README.md) | Growable death-queue set and main wait set used by supervisor services, and the overflow watch of a death-queue drain |
| [`device-tracker/`](device-tracker/README.md) | A device class's current driver, followed across a driver restart, for `std` clients (terminal, gdbstub, debug-echo) |
| [`driver-binding/`](driver-binding/README.md) | Driver declarations in the ELF note `.note.seraph.driver` (`driver_declaration!`) and the resource list devmgr delivers a bound driver |
| [`elf/`](elf/README.md) | ELF64 parser — header validation, segment enumeration |
| [`firmware-tables/`](firmware-tables/README.md) | Decoders of the firmware tables' formats — ACPI RSDP, XSDT, MCFG and MADT structures, the FADT, DMAR remapping structures, SPCR, and the flattened device tree — shared by devmgr and the bootloader, `no_std`, no allocation |
| [`font/`](font/README.md) | Embedded 9×20 bitmap font shared by every framebuffer console |
| [`gdb-rsp/`](gdb-rsp/README.md) | GDB remote serial protocol — packet framing, packet parse and encode, and the target descriptions a stub serves |
| [`held-disk/`](held-disk/README.md) | How a client that bounds its wait on a server of files tells a disk a system sleep holds from a server that does not answer, and the one question to devmgr a client's threads share; it uses `std` |
| [`hwrng-protocol/`](hwrng-protocol/README.md) | Wire protocol of the `hwrng` device class: the `READ(n)` label, its reply bound, and the `READ_AUTHORITY` right |
| [`ipc/`](ipc/README.md) | IPC helpers — `IpcMessage` snapshot type, `ipc_call`/`recv`/`reply` wrappers, bootstrap protocol, and the `RecvGuard` receive-failure policy for blocking recv loops |
| [`json/`](json/README.md) | Strict JSON value (RFC 8259): a bounded parser of untrusted text and compact and indented printers, for host tools |
| [`log/`](log/README.md) | System log primitives — wire-format helpers and process-global cache for the badged log cap |
| [`log-follow/`](log-follow/README.md) | The reader's side of logd's query interface — slot table, ascending walk with its gaps, and the follower's subscription — shared by the programs that follow the log |
| [`mem-fill/`](mem-fill/README.md) | Fills memmgr's pool up to the system reserve, for the out-of-memory test fixtures |
| [`mmio/`](mmio/README.md) | Architecture-specific MMIO ordering barriers for device drivers |
| [`namespace-protocol/`](namespace-protocol/README.md) | Cap-native namespace wire format, name validation, rights composition, and per-request `NamespaceBackend` dispatch used by every namespace server |
| [`ns-client/`](ns-client/README.md) | `no_std` namespace walk helpers for holders of a vfsd namespace cap |
| [`objsig/`](objsig/README.md) | Codec and verifier of signed objects: signature trailer, certificate, trust store, enrolled trust store and trust request, and verification policy, `no_std`, no allocation |
| [`pmu/`](pmu/README.md) | Hardware performance counters behind a `PmuControl` capability: the portable events, the syscalls' register packing, the per-vendor decode and event tables, and the user API, `no_std`, no allocation |
| [`process-layout/`](process-layout/README.md) | Per-process bootstrap virtual-address layout for process creators |
| [`recv-pool/`](recv-pool/README.md) | Worker-pool receive helper: several threads serving one endpoint, each on its own IPC buffer page |
| [`registry/`](registry/README.md) | Growable name→endpoint-cap registry used by supervisor services |
| [`registry-client/`](registry-client/README.md) | Client-side helper for the svcmgr name→cap discovery registry |
| [`restart-budget/`](restart-budget/README.md) | Windowed restart budget svcmgr keeps per service, devmgr per device record whose driver it restarts, and vfsd per mount whose fs driver it restarts and for the block layer |
| [`riscv-step/`](riscv-step/README.md) | Successor-address decoder a debugger single-steps a riscv64 thread with |
| [`shmem/`](shmem/README.md) | Shared-memory byte transport — SPSC ring, and read-once reads of peer-writable memory |
| [`storage-statement/`](storage-statement/README.md) | Format, parser and writer of the storage statement, `/system/config/vfsd/storage.conf`, shared by vfsd and xtask, `no_std` with `alloc` |
| [`svc-grammar/`](svc-grammar/README.md) | Line grammar of the `.svc` files (`key = value`, `#` comments), shared by svcmgr's definition and class parsers, devmgr's platform table parser, the boot-time policy's parser and the app manifest decoder |
| [`syscall/`](syscall/README.md) | Userspace syscall wrappers — inline asm over `abi/syscall/` |
| [`text/`](text/README.md) | Byte-stream → glyph primitives shared by every framebuffer console |
| [`unnamed-files/`](unnamed-files/README.md) | Bounded scan of a configuration directory's listing for the files its signed index does not name, shared by svcmgr and sessiond |

---

## Summarized By

None
