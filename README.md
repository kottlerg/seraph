# Seraph

[![build-test](https://github.com/kottlerg/seraph/actions/workflows/build-test.yml/badge.svg?branch=master)](https://github.com/kottlerg/seraph/actions/workflows/build-test.yml?query=branch%3Amaster)
[![license](https://img.shields.io/github/license/kottlerg/seraph)](LICENSE)
[![language](https://img.shields.io/github/languages/top/kottlerg/seraph)](https://www.rust-lang.org/)
[![targets](https://img.shields.io/badge/targets-x86__64%20%7C%20RISC--V-blue)](docs/architecture.md)
[![tag](https://img.shields.io/github/v/tag/kottlerg/seraph)](https://github.com/kottlerg/seraph/tags)

Seraph is a microkernel operating system written in Rust, targeting
x86-64 and RISC-V. The kernel provides only mechanism (IPC, scheduling,
memory management, and capabilities); drivers, filesystems, and services
live in userspace. Capabilities are the sole access control mechanism.
Seraph defines its own native system interfaces, not a POSIX surface
or any other OS's ABI. Userspace reaches them through standard language
runtimes (`ruststd`; `libc` is design intent, not yet implemented).

## Goals

- Minimal, modular microkernel; most functionality in userspace
- Capability-based security model throughout
- Clear component boundaries with explicit IPC contracts
- Architecture-specific code isolated behind a shared arch-dispatch surface
- Self-hosting as a long-term goal

The framing above and these goals are summarized from [docs/architecture.md](docs/architecture.md);
see there for the authoritative statement.

## Structure

| Directory | Purpose |
|---|---|
| [`abi/`](abi/README.md) | Stable cross-boundary contracts |
| [`apps/`](apps/README.md) | General-purpose userspace applications and utilities, and the programs-surface test orchestrator |
| [`core/`](core/README.md) | Core OS: bootloader, kernel, and the kernel-validation harness (ktest) |
| [`docs/`](docs/) | Architecture and design documentation |
| [`rootfs/`](rootfs/README.md) | System files installed into the sysroot during builds (config files, etc) |
| [`runtime/`](runtime/README.md) | Language runtime layers consumed by userspace (ruststd; libc is design intent, not yet implemented) |
| [`services/`](services/README.md) | Userspace OS processes: managers, drivers, filesystems, daemons |
| [`shared/`](shared/README.md) | Shared utility crates |
| [`xtask/`](xtask/README.md) | Build task runner (`cargo xtask`); custom target JSON specs under `xtask/targets/` |

Three hidden tooling directories sit beside these. [`.cargo/`](.cargo/) holds the Cargo
configuration: the `cargo xtask` alias, the custom-target search path, and the workspace
rustflags. [`.github/`](.github/) holds the CI workflows, their composite actions, and the
Issue and PR templates (outside the documentation hierarchy). [`.claude/`](.claude/) holds the
assistant operating instructions, agents, and workflows (outside the documentation hierarchy).

## Usage

All build, run, and test operations are driven by `cargo xtask`. The full
command reference lives in [xtask/README.md](xtask/README.md); toolchain
requirements, sysroot layout, and QEMU / firmware configuration are in
[docs/build-system.md](docs/build-system.md). Common commands:

```sh
cargo xtask build                            # build (defaults: x86_64, debug)
cargo xtask build --arch riscv64             # build for RISC-V
cargo xtask build --debug kernel             # build all; debuginfo for kernel only
cargo xtask mkdisk                           # repack disk.img after rootfs/ edits
cargo xtask mkdisk --harness ktest           # swap boot bundle to ktest harness
cargo xtask run                              # launch existing sysroot under QEMU
cargo xtask run --gdb                        # pause at start; GDB on :1234
cargo xtask run --runs 1 --timeout 300       # one unattended boot, judged by its log
cargo xtask test                             # fmt, test lints, host and riscv64 unit tests
cargo xtask kani                             # bounded proofs (Kani) of pure, sequential code
cargo xtask lint-docs                        # check docs and source-header rules
cargo xtask clean [--all]                    # remove sysroot/, symbols, disk images (+target/)
```

Testing spans host-side `cargo xtask test`, bounded proofs of pure, sequential code (`cargo xtask
kani`), in-tree QEMU harnesses (`ktest`, `svctest`, `usertest`), host-driven boot test cases (`cargo
xtask test <CASE>`: `terminal`, `wedge`, `cet`, `vmgenid`, `tpm`, `kaslr`, `shutdown`, `debug-port`,
`signing`, `hotplug`), and the host-side check of a boot's serial log (`run --crash-reports`); the
default boot is interactive and runs no harness. See [docs/testing.md](docs/testing.md) for the full
model.

---

## Documentation

Overall project design documents live in [`docs/`](docs/):

- [Architecture Overview](docs/architecture.md) — component structure and design philosophy
- [System Bootstrap](docs/bootstrap.md) — end-to-end boot lifecycle summary (bootloader
  steps, kernel phases, init bootstrap)
- [Memory Model](docs/memory-model.md) — virtual address space layout, paging, allocation
- [Userspace Memory Model](docs/userspace-memory-model.md) — three-surface VA model,
  memmgr authority, page-reservation contract
- [Process Lifecycle](docs/process-lifecycle.md) — userspace boot order,
  ProcessInfo/InitInfo handover, process-death flow
- [Checkpoint and Restore](docs/checkpoint-restore.md) — the cooperative quiesce point,
  checkpoint, restore creation and restore entry of a process, within one boot
- [Supervision](docs/supervision.md) — supervision hierarchy, core set and system death,
  restart shapes, late-launch rule
- [Session Supervision](docs/session-supervision.md) — sessions as supervision units, sessiond
  and its interfaces, stop sources and the order oomd stops in
- [IPC Design](docs/ipc-design.md) — message passing, endpoints, synchronous vs async
- [Capability Model](docs/capability-model.md) — permissions, delegation, revocation
- [Fault Handling](docs/fault-handling.md) — userspace fault-handler protocol (pager):
  per-thread fault endpoint, fault taxonomy, suspend/resume/kill semantics, demand paging
- [Application Model](docs/application-model.md) — apps, their seals, manifests and entries,
  identity, stores and sets, asks and grants, launching (design intent)
- [Filesystem Layout](docs/filesystem-layout.md) — the machine's tree under `/system` and `/data`,
  owners, the session namespace's names, the compatibility mapping (design intent)
- [Namespace Model](docs/namespace-model.md) — node capabilities, per-entry rights and
  visibility, walking, sandboxing as cap-distribution
- [Storage](docs/storage.md) — composition of vfsd, fs drivers, and block drivers;
  GPT role-GUID discovery; mount lifecycle; the block layer, storage units, mount policy and
  encryption placement (design intent)
- [Device Management](docs/device-management.md) — platform enumeration, devmgr,
  driver binding, DMA safety
- [Driver Binding](docs/driver-binding.md) — data-driven device enumeration, driver
  declarations, matching, and the device-class registry query (design intent)
- [Power Management](docs/power-management.md) — system sleep: the kernel's sleep entry, the clock,
  the device order, wake sources, and what QEMU does on a wake (design intent)
- [Platform Requirements](docs/platform-requirements.md) — per-arch
  required/opportunistic/unsupported CPU and platform feature baseline; boot-time feature-gate
- [Signing and Chain of Trust](docs/signing.md) — threat model, signed-object, certificate and
  trust-store formats, which stage verifies what, verifier discipline
- [Threat Model](docs/threat-model.md) — trust boundaries, the attacker each faces, its
  mitigations, fuzz and proof coverage, and gaps (provisional until v0.13.0)
- [Peer-Writable Memory Inventory](docs/peer-writable-memory.md) — how the sites that read memory
  another party can write are found, each site, and whether it follows the read-once rule
- [Boot Media](docs/boot-media.md) — installed copies, the ESP as derived state, the bootstrap
  closure, and the bootstrap-only use of boot copies
- [Limits](docs/limits.md) — catalogue of every in-tree bound, classified against
  hardware-realistic ceilings and pay-as-you-go cost
- [Console Model](docs/console-model.md) — serial/console output ownership across boot;
  serial-driver-mediated userspace output
- [Build System](docs/build-system.md) — toolchain, workspace layout, sysroot, xtask commands
- [Coding Standards](docs/coding-standards.md) — Rust conventions, safety contracts,
  documentation rules, log message wording
- [Documentation Standards](docs/documentation-standards.md) — document hierarchy,
  authority, backlinks, required structure
- [Conventions](docs/conventions.md) — versioning, backlog tracking via GitHub Issues,
  branch and PR workflow, CI gating, release production
- [Testing](docs/testing.md) — tier taxonomy, marker format, per-program tester protocol,
  sysroot layout, gating
- [Performance](docs/performance.md) — measurement method, cost model, budgets as relations, and
  the benchmark line each performance claim rests on
- [Release Notes](docs/releases/README.md) — per-tag notes catalogue, naming,
  source-of-truth discipline, workflow integration

Each component's `README.md` references the design docs relevant to that component
(see [Documentation Standards](docs/documentation-standards.md#required-structure)).
