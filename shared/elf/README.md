# shared/elf

ELF64 parser shared by the bootloader, kernel, and userspace loaders.

`no_std`; its one dependency is `abi/process-abi` (the stack-note and release-note formats).
Provides header validation (`ET_EXEC` and `ET_DYN` via `validate_executable`/`ElfKind`; `validate`
additionally restricts to `ET_EXEC` and has no in-tree caller), `PT_LOAD` segment enumeration,
`PT_TLS` and stack-note extraction (`parse_stack_note`, resting on `find_note`, which returns a
named note section's descriptor), the release note's check (`check_release`, which decodes the
descriptor with `release_of`, a release of exactly `process_abi::RELEASE_NOTE_DESC_BYTES` bytes,
judges it with `served` against the releases the build serves, and refuses as `ReleaseRefusal`),
load-span computation, the `PT_GNU_RELRO` span (`relro_span`), and `.rela.dyn` relocation support
for position-independent executables: `rela_table` locates the table through `PT_DYNAMIC`, and
`relative_relocs` decodes its `RELATIVE` records for a loader to apply at a chosen load bias.
Non-`RELATIVE` relocation formats are rejected, never skipped. `plan` composes these for a loader in
one call: it validates the header, computes the load span, locates and validates the relocation
table of an `ET_DYN` image, reads the RELRO span, the stack note and the `PT_TLS` segment, and
refuses a `PT_LOAD` segment whose file data lies outside the file or is larger than its memory
image, and a RELRO span, or a TLS template's initialised bytes (its `filesz` from its address), that
lies outside the load span, returning the first refusal; procmgr plans every create's load through
it, an agent's image no signature names among them ([docs/signing.md](../../docs/signing.md) §
Verifier Discipline). Does not allocate or perform I/O; the parsers read an image held in memory,
and `find_note_streaming` fetches the section headers and the one note section it needs through a
caller-supplied reader. Headers are decoded byte-wise, the file header returned by value, and every
header read is bounds-checked against the data it is given, so an image needs no alignment and a
header paired with data it was not validated against yields an error (the stack-note parsers, whose
result is optional, read it as no note), not an out-of-bounds read.

Used by the bootloader (validates and loads the kernel and init images, enumerates their
`PT_LOAD` segments, and validates and applies the kernel's `RELATIVE` relocations, per
[core/boot/docs/elf-loading.md](../../core/boot/docs/elf-loading.md)), by `init` (loads
memmgr and procmgr from boot modules) and `procmgr` (loads all other processes), per
[docs/process-lifecycle.md](../../docs/process-lifecycle.md#userspace-boot-order), by `devmgr`
(locates each driver binary's declaration note, `.note.seraph.driver`, per
[docs/driver-binding.md](../../docs/driver-binding.md#driver-declarations)), and by the
kernel (Phase 9 `RELATIVE` relocation of a PIE init via `mm/init_reloc`, per
[core/kernel/docs/initialization.md](../../core/kernel/docs/initialization.md#phase-9-init-creation-and-scheduler-entry)),
and by xtask (reads each staged binary's release note with `check_release` in the image check,
and derives the release fixtures, per [xtask/README.md](../../xtask/README.md) § The image check).
No stability obligation; internal code reuse only.

The parsers read hostile input, so they carry the parser rule's property and its three drivers
([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing, § Bounded verification). The property,
`property::elf_holds`, holds every public parser to its documented contract on any input read as an
image (and as a raw relocation table). Its drivers are the fuzz target `elf`
(`xtask/fuzz/targets`), which starts from the seeds under `fuzz/elf/seeds/`; the replay of those
seeds and any `fuzz/elf/regressions/` in the crate's tests; and the Kani proofs in `lib.rs`, whose
module comment states their bounds and how they compose into the property.

---

## Source Layout

```
shared/elf/
├── Cargo.toml                  # Workspace member; no_std library
├── README.md
├── fuzz/
│   └── elf/
│       └── seeds/              # Checked-in inputs of the `elf` fuzz target
└── src/
    ├── lib.rs                  # ELF64 header validation, segment iteration, named and
    │                           #   stack and release notes, TLS and RELRO spans, RELATIVE
    │                           #   relocations;
    │                           #   the proofs of the property
    └── property.rs             # The parsers' contract as one property (host tests,
                                #   proofs and fuzzing only)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System design, init/procmgr roles |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Userspace boot order; which loader loads which process |
| [abi/process-abi/README.md](../../abi/process-abi/README.md) | Stack-size note format (`.note.seraph.stack`) the stack-note parsers read |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |

---

## Summarized By

[core/boot/README.md](../../core/boot/README.md), [ELF Loading](../../core/boot/docs/elf-loading.md)
