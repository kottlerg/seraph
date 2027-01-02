# Architecture Overview

This document describes Seraph's component structure and the boundaries between
kernel mechanisms and userspace policy.

---

## Project Goals

- Minimal, modular microkernel; most functionality in userspace
- Capability-based security model throughout
- Clear component boundaries with explicit IPC contracts
- Architecture-specific code isolated behind a shared arch-dispatch surface
- Self-hosting as a long-term goal

Seraph defines its own native interfaces, and none of them is POSIX-shaped: no service, IPC
protocol or kernel interface carries a process group, a signal name, a user id, a current session
or any other ambient state. Filesystem formats and network protocols may be adopted as data
formats, not as API commitments. Seraph does not provide binary compatibility with other operating
systems. 32-bit and legacy x86 are not targeted.

The language runtimes are the compatibility layer. Userspace targets the native interfaces through
the standard language runtimes (`ruststd`; `libc` is design intent, not yet implemented), which look
and behave like their language standards, POSIX-shaped where a standard is, and present the surfaces
ported programs expect (environment variables, paths, process numbers, descriptors, job control's
names) over the native interfaces. Every such surface is built from capabilities the process holds
and grants no ambient authority, so code that relies on ambient authority (granting access by
permission bits, signalling an arbitrary process number, opening any absolute path without a held
namespace capability) does not work without change. No compatibility shim sits below the runtimes,
and conformance to POSIX is not a goal: a runtime presents the POSIX-shaped surfaces its standard
and the programs it ports need. ruststd presents an app's
environment variables, paths, spawns, process numbers and descriptors over its view and its job's
capabilities ([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Spawning, § Compatibility
variables). libc's surfaces are design intent
([#681](https://github.com/kottlerg/seraph/issues/681),
[#2177](https://github.com/kottlerg/seraph/issues/2177)).

---

## Kernel Responsibilities

The kernel provides only the core mechanisms required to support the system.

The kernel is responsible for:

**IPC**
Message delivery between processes, including endpoint management and asynchronous
notifications. The kernel enforces that communication occurs only via authorised
capabilities and does not interpret message contents.

**Scheduling**
Preemptive, priority‑based scheduling across all CPUs, in two classes: the top
levels by strict fixed priority (RT), the lower ones fairly, weighted by level
(see [core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md#scheduling-classes)).
Assigning a thread's priority requires a SchedControl capability whose `[min, max]`
band covers the requested level; there is no ambient priority authority. The normal/elevated
partition is userspace policy expressed through capability distribution, not a
kernel boundary — see [capability-model.md](capability-model.md#schedcontrol).

**Memory management**
Physical frame allocation, virtual address space management, and page table
maintenance. The kernel enforces isolation between address spaces and explicit,
capability‑controlled sharing (revoking a Memory capability does not unmap pages
already mapped through its descendants, and a server verifies their withdrawal through
the capability's mappings count; see [capability-model.md](capability-model.md#memory)).

**Capabilities**
The sole access control mechanism. All resources—memory regions, IPC endpoints,
interrupt lines, and CPU time—are represented as capabilities and enforced
unconditionally by the kernel. See [capability-model.md](capability-model.md)
for the full model.

The kernel does not implement filesystems, device drivers, network stacks, user
management, or other policy. These components run in userspace.

---

## System Architecture

All inter-component communication crosses the kernel via IPC. There are no shared
memory shortcuts between services except where explicitly established as a
capability-granted shared mapping.

---

## Userspace Services

System functionality beyond core mechanisms is implemented in userspace as isolated
services and applications. All services communicate exclusively via IPC and operate
under explicit capability grants.

**init**
First userspace process. Bootstraps memmgr and procmgr by raw syscalls,
spawns the remaining early services, delegates per-service capabilities,
then exits. See [`process-lifecycle.md`](process-lifecycle.md) and
[`services/init/README.md`](../services/init/README.md).

**memmgr**
Owns the userspace RAM frame pool and serves frame-allocation IPC to
std-built services. `no_std`. See
[`userspace-memory-model.md`](userspace-memory-model.md) and
[`services/memmgr/README.md`](../services/memmgr/README.md).

**procmgr**
Process lifecycle manager. All post-boot process creation, ELF loading,
and teardown go through procmgr. See
[`process-lifecycle.md`](process-lifecycle.md) and
[`services/procmgr/README.md`](../services/procmgr/README.md).

**svcmgr**
Service supervisor and discovery registry. Detects crashes and restarts
services via procmgr. memmgr, procmgr, and svcmgr form the core set, which
never restarts: the death of any of the three powers the system off
through pwrmgr, which observes the core set on a queue svcmgr binds
their death observers to; a death
during the service's bootstrap rounds, before svcmgr's handover, halts
the boot. The
supervision hierarchy and the restart model are specified in
[`supervision.md`](supervision.md). See
[`services/svcmgr/README.md`](../services/svcmgr/README.md).

**devmgr**
Device manager. Enumerates platform hardware, spawns driver processes,
and delegates per-device capabilities. See
[device-management.md](device-management.md).

**pwrmgr**
Power manager. Owns the platform shutdown surface and serves
`SHUTDOWN` / `REBOOT` IPC; it also powers off on the power button. See
[`services/pwrmgr/README.md`](../services/pwrmgr/README.md).

**acpid**
ACPI service. Runs the firmware's AML on every boot and pushes each PCI host bridge's `_OSC` result,
windows and routes to devmgr; devmgr evaluates none. It also serves pwrmgr's S5 power-off and reset,
takes the interrupts ACPI signals events on (on x86-64 the SCI, on both architectures those of a
Generic Event Device), and reports the power button to pwrmgr. See
[`services/acpid/README.md`](../services/acpid/README.md).

**timed**
Wall-clock service. Reads the platform RTC through devmgr at startup and after each system sleep,
and serves `GET_WALL_TIME` from its offset against the kernel's monotonic clock. See
[`services/timed/README.md`](../services/timed/README.md).

**entropyd**
Entropy contributor. Holds the one `EntropyControl` capability svcmgr gives, reads each driver of
the `hwrng` device class, and mixes the bytes into the kernel entropy pool on a fixed pace, with
no credit; it serves nothing. See [`services/entropyd/README.md`](../services/entropyd/README.md).

**drivers**
Isolated userspace processes. Access hardware only through capabilities
granted by devmgr; see [device-management.md](device-management.md).

**block layer**
Registers the block devices, holds their whole-disk capabilities and parses their partition tables
(design intent; not yet implemented, [#1957](https://github.com/kottlerg/seraph/issues/1957);
vfsd does this work as built). Transfers bypass it. See [storage.md](storage.md) § Block Layer.

**vfsd**
Unified filesystem namespace over separate fs driver processes. The
system-scope composition (cap-delegation chain, GPT role-GUID
discovery, storage units, mount lifecycle and policy) is specified in [storage.md](storage.md).

**fs drivers**
Separate binaries under `services/fs/` (currently FAT only), launched by
vfsd. See [`services/fs/README.md`](../services/fs/README.md).

**netd**
Network stack (design intent; not yet implemented). Manages interfaces via driver IPC
and exposes socket-like endpoints to applications. See
[`services/netd/README.md`](../services/netd/README.md).

**logd**
Owner of the master log endpoint; drains log messages from every
process holding a pre-installed log SEND cap. See
[`services/logd/README.md`](../services/logd/README.md).

**terminal**
The operator console's interface: relays the input, framebuffer and serial drivers to the standard
streams of the leader of an operator session, which sessiond creates. See
[`services/terminal/README.md`](../services/terminal/README.md).

**programs**
Unprivileged programs (the shell and utilities) under `apps/`, which the pack seals into the
base apps.

---

## Kernel Primitives vs. Userspace Abstractions

Three of the kernel's object types make up what userspace calls a process:

- **Thread** — a schedulable unit of execution with a saved register state, a priority,
  and bindings to an AddressSpace, a CSpace, and an IPC buffer.
- **AddressSpace** — a virtual address space with a page table root and a set of frame mappings.
  When the last capability to an AddressSpace (or a CSpace) is deleted and the object is freed,
  every thread bound to it is stopped (see
  [capability-model.md](capability-model.md#kill-process-pattern)); an AddressSpace an Mmio
  capability's object records a mapping into is freed only when that Mmio object is freed (see
  [capability-model.md](capability-model.md#mmio)).
- **CSpace** — a capability space: a growable array of capability slots that a thread
  uses to name kernel objects.

The kernel has no "Process" object. A **process** is a userspace convention: a group
of threads sharing an AddressSpace and a CSpace, managed by procmgr. The kernel
enforces isolation via AddressSpace and CSpace boundaries, not via a process abstraction.
See [capability-model.md](capability-model.md#kill-process-pattern) for the authoritative
object and process-teardown model.

---

## Bootstrap Sequence

The end-to-end boot lifecycle — power-on through svcmgr handover — is
summarized in [`bootstrap.md`](bootstrap.md). Authoritative enumerations
live in the component scope:

- Bootloader steps 1–10 — [`core/boot/docs/boot-flow.md`](../core/boot/docs/boot-flow.md).
- Kernel phases 0–9 — [`core/kernel/docs/initialization.md`](../core/kernel/docs/initialization.md).
- Userspace boot order (init → memmgr → procmgr → svcmgr) and
  ProcessInfo/InitInfo handover — [`process-lifecycle.md`](process-lifecycle.md).
- init's userspace bootstrap — [`services/init/README.md`](../services/init/README.md) and
  [`services/init/docs/bootstrap.md`](../services/init/docs/bootstrap.md).

Boot modules (the files the init harness's bundle list of the architecture in
[`rootfs/system/config/bundle/`](../rootfs/system/config/bundle/) names: procmgr, memmgr,
devmgr, vfsd, virtio-blk, fatfs, the architecture's IOMMU driver, iommu-vtd on
x86-64 and iommu-riscv on riscv64, the log-level configuration, and the boot-time policy
`/system/config/boot/policy.conf`), each named by its install path
(`/system/services/drivers/virtio-blk`) and copied from its installed file, are packed into
`\EFI\seraph\bootstrap.bundle` by every pack of the disk image (see
[`xtask/README.md`](../xtask/README.md) for the producer side and
[`abi/boot-protocol`](../abi/boot-protocol/README.md)'s
[`bundle.rs`](../abi/boot-protocol/src/bundle.rs) for the wire format); the bootloader exposes each
entry but `init` and the bundle's signed index as a named `BootModule`, the kernel publishes those
names in the `InitInfo` module-name table, and init looks each module up by name there.

---

## Driver Model

Device drivers run as unprivileged userspace processes. No driver code executes in
kernel space. Hardware access is granted explicitly via capabilities and is fully
revocable: deleting the capability an MMIO mapping, a port binding, or an interrupt binding was
made through, consuming it with a split (or, for an MMIO mapping, a merge), or revoking an ancestor
of it withdraws it.

**MMIO**
Physical MMIO regions are mapped into a driver’s address space under capability
control. Once mapped, drivers access registers directly without kernel mediation.
Revoking an Mmio capability unmaps, with TLB shootdown, every mapping made through its
descendants before the revoke returns (a descendant a concurrent syscall still holds has its
mappings unmapped when that syscall releases it); the revoked capability itself is preserved, so
mappings made through it remain (see [capability-model.md](capability-model.md#mmio)).

**Port I/O (x86‑64 only)**
Drivers receive an IoPort capability for assigned port ranges. Binding an IoPort
capability to a thread enables direct execution of port I/O instructions for those
ranges. Revoking an IoPort capability withdraws port access from every thread bound
through its descendants, on every CPU, with the same timing as for MMIO; the revoked capability
itself is preserved, so bindings made through it remain (see
[capability-model.md](capability-model.md#ioport-x86-64-only)).
RISC‑V does not support port I/O.

**DMA**
DMA isolation is exclusively a userspace concern. devmgr discovers IOMMU
hardware (via firmware-table passthrough), has a separate IOMMU driver process
per IOMMU family program the translation tables (VT-d on x86-64, the RISC-V
IOMMU on riscv64), and authorises
DMA on a per-device basis: each DMA-capable driver maps
the buffers its device reaches through a DMA capability devmgr gives it and
programs the device only with the device addresses devmgr returns: IOVAs in the
device's own domain where an IOMMU confines it, physical addresses where none does.
The kernel reads no IOMMU registers, holds no
per-device DMA state, and exposes no DMA-grant syscall. See
[device-management.md](device-management.md#dma-authorisation).

**Interrupts**
Hardware interrupts are received by the kernel and delivered to drivers as
asynchronous IPC notifications. Drivers re‑enable interrupt delivery explicitly
after handling.

**Binding**
A module declares what it serves and the always-shipped core discovers the declaration: no
resident binary every deployment ships carries knowledge of one particular driver, so a
deployment ships only the drivers it needs. Each driver binary declares its match keys,
device class, and resource needs, and devmgr matches enumerated devices against those
declarations and binds them through one path (design intent; not yet implemented,
[#165](https://github.com/kottlerg/seraph/issues/165)). See
[driver-binding.md](driver-binding.md).

---

## IPC (summary — [ipc-design.md](ipc-design.md))

All inter‑process communication occurs via the kernel’s IPC mechanism. Shared memory
is established only via explicit capability-granted mappings.

- **Synchronous calls** for structured request/reply between services.
- **Asynchronous notifications** for interrupts and completion notifications.

---

## Memory Model (summary — [memory-model.md](memory-model.md))

Higher-half kernel layout on both architectures. Each process has an isolated address
space. The kernel enforces W^X at the page table level.

---

## Capability Model (summary — [capability-model.md](capability-model.md))

Capabilities are the sole access control mechanism. Every resource is represented by
a capability; threads MUST hold a valid capability to access any resource.

---

## Target Platforms

Seraph targets 64‑bit architectures with modern MMU and privilege support.

**x86‑64**
Uses APIC. VT-d IOMMU hardware, when present, is discovered by devmgr and
programmed by its `iommu-vtd` driver in userspace; the kernel does not
touch it. See
[device-management.md](device-management.md#iommu-discovery-and-programming).

**RISC‑V**
Embedded or non-standard configurations are not targeted. The RISC-V IOMMU,
when present as a PCI function, is discovered by devmgr through the ACPI
RIMT and programmed by its `iommu-riscv` driver in userspace; the kernel
does not touch it.

Per-arch kernel and userspace target specifications (soft-float / FP
profile, psABI feature floor, microarchitecture pins) are in
[`build-system.md`](build-system.md#custom-targets). The
required / opportunistic / unsupported CPU and platform feature
classification per architecture, and the boot-time feature-gate that
enforces it, are in
[platform-requirements.md](platform-requirements.md). Architectural code
isolation rules are in
[coding-standards.md#c-architecture-invariants](coding-standards.md#c-architecture-invariants).

---

## Platform Requirements (summary — [platform-requirements.md](platform-requirements.md))

Each architecture pins a two-layer floor — an instruction baseline (x86-64-v3 / an RVA23U64
subset) and a platform/silicon-era floor — and classifies every CPU and platform feature as
required, opportunistic, or unsupported. A boot-time feature-gate refuses hardware missing a gated
required feature with a clear diagnostic. The IOMMU is opportunistic with a degraded DMA-unconfined
mode, which a system's signed boot-time policy may refuse
([device-management.md](device-management.md#required-dma-confinement) § Required DMA Confinement).

---

## Limits (summary — [limits.md](limits.md))

What the system can hold is meant to be limited only by the hardware: a bound that would still
stop the system first on a machine with more RAM, CPUs, devices, or address space is a defect,
unless a hardware or format specification, a committed ABI width, or provable unreachability
sets it. The cost of a ceiling is meant to be paid in proportion to use, not up front. The
catalogue classifies every in-tree bound against this test and marks those that do not yet meet
either aim.

---

## Summarized By

[README.md](../README.md), [core/kernel/README.md](../core/kernel/README.md),
[Syscall Interface Specification](../core/kernel/docs/syscalls.md),
[Supervision](supervision.md),
[runtime/libc/README.md](../runtime/libc/README.md),
[services/drivers/README.md](../services/drivers/README.md),
[services/netd/README.md](../services/netd/README.md),
[services/timed/README.md](../services/timed/README.md)
