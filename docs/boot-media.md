# Boot Media

Where the one real copy of every shipped object lives, what the EFI System Partition (ESP) holds
in relation to it, and for how long an object loaded from the ESP runs.

---

## Scope

This document is authoritative for:

- The installed copy: where the real copy of a shipped object lives, and when it is signed.
- The ESP as derived state: what it holds, and how it is composed from installed files.
- The bootstrap closure: which objects the bootstrap bundle carries.
- The lifetime of a boot copy: what runs from the bundle, and what the loss of the root
  filesystem's support means.
- The constraints this model sets for the root filesystem type, encryption at rest, Secure Boot
  and update, which the work that owns each meets.
- The firmware variable store: what can write the variables the bootloader keeps there, on each
  platform the project has measured.

The formats and the verification of signed objects are specified in [signing.md](signing.md),
the bundle's wire format in [`abi/boot-protocol::bundle`](../abi/boot-protocol/src/bundle.rs),
the sysroot and the disk images in [build-system.md](build-system.md) § Build Output: the
Sysroot, the userspace boot order in [process-lifecycle.md](process-lifecycle.md), and the root
mount in [storage.md](storage.md).

---

## Implementation Status

Partly implemented. Implemented: every shipped object, the kernel (`/system/kernel/kernel`) and the
bootloader (`/system/kernel/boot.efi`) included, is installed on the root filesystem at its install
path, and every signed one is signed there once, with the set of roles it may be loaded in
([signing.md](signing.md) § Signing); every pack composes the ESP from the installed files, so each
object on it is its installed file byte for byte, and the composition copies files, signs nothing
and reads no key; the bundle's entries are chosen by a list per harness in configuration
(`/system/config/bundle/`), and every entry other than `init` is named by its install path; every
pack checks, once it has composed the ESP, that each object on it equals its installed file, and the
pack then checks the same of the image it wrote, its ESP against the installed files (§ The ESP);
the bootloader refuses an entry without the boot-module role, or, under `/system/config/` (a
platform table excepted), without the configuration role (the boot-time policy and the bundle's
index: with neither configuration nor boot-configuration), and a bundle without the boot-time policy
`/system/config/boot/policy.conf` ([signing.md](signing.md) § Configuration); the default bundle is
the bootstrap closure, the consoles' drivers and the platform description tables loaded from the
root filesystem (§ The Bootstrap Closure); the bundle is used during bootstrap alone, apart from the
IOMMU driver's image, which devmgr keeps for the driver's restart (§ Bootstrap-Only Boot Copies);
the loss of the root filesystem's driver or of its disk is system death; and the ESP holds no
secret.

The policy-bearing configuration files are signed in the configuration role, and each is verified
before its consumer parses it ([signing.md](signing.md) § Configuration).

Design intent, not yet implemented: the bundle index a machine's local signer signs (§ Installed
Copies; #1416).

---

## Installed Copies

Every shipped object has one real copy: a file on the root filesystem at its install path. The
kernel and the bootloader are included. An object that is signed is signed when it is built or
packaged, never on the machine that runs it, so no signing key is ever needed on that machine
(design intent: one exception below). Every other copy of the object (on the ESP, in the bundle, in
memory) is a byte copy of the installed file, made by a step that needs no key.

Two files are exceptions. The bootloader's key files under `\EFI\seraph\keys\` are written on the
machine by the bootloader, from the keys a trust request carries or the version-1 store it migrates
holds, and copy no installed file (§ The ESP; [signing.md](signing.md) § Trust Store, Key files).
Design intent: the bundle index of a machine whose bundle differs from the image's is signed on the
machine, by its local signer in the boot-configuration role; the entries it names stay byte copies
of installed files, the boot policy among them the image's ([signing.md](signing.md) §
Configuration, Local signer; #1416). No object in a role of the project's release line is signed on
the machine.

The signature belongs to the object, not to the place it is copied to: an object has one
identity, signed once, under its install path, with the set of roles it may be loaded in
([signing.md](signing.md) § Signed Attributes). A copy therefore verifies wherever it lies as
the installed file does. The kernel and the object in the bundle's `init` slot are signed under
their slot names, `kernel` and `init`, since the bootloader loads them by slot, not by path.

---

## The ESP

The ESP is derived state. It holds the bootloader (at `\EFI\seraph\boot.efi` and at the UEFI
fallback path), the kernel (`\EFI\seraph\kernel`), and the bootstrap bundle
(`\EFI\seraph\bootstrap.bundle`), whose entries are byte copies of installed files chosen by a list
in configuration, and the bundle's signed index, which the compose appends. Beside them it holds
only the bootloader's presence-only knobs, which carry no content ([bootstrap.md](bootstrap.md)),
and, when one is staged, a trust request (`\EFI\seraph\trust-request`), which changes the trust
store the bootloader keeps in firmware storage ([signing.md](signing.md) § Trust Store). It holds
too the bootloader's key files, `\EFI\seraph\keys\<pin>`, the keys of the roots the enrolled store
pins, each named by the 128 lowercase hex digits of its pin, which the bootloader writes when it
applies a request or migrates a store of version 1.

Composing the ESP copies files. It never signs, needs no key, and writes nothing secret: every
object on the ESP is signed and public, and the trust stores the bootloader verifies against are
built into it or kept in firmware storage ([signing.md](signing.md) § Trust Store). The build
composes the ESP this way, and so does any later recomposition on a running system. The list names
only objects that carry the boot-module role, or, under `/system/config/` (a platform table
excepted), the configuration role (the boot-time policy: the configuration or the boot-configuration
role); the bootloader refuses an entry without it, so writing the list
cannot make an object bootable that its signer did not permit.

An ESP whose objects all equal their installed files verifies as those files do. Composition checks
that equality once it has written the ESP, and refuses an ESP it cannot establish it for: one whose
object is missing, differs from its installed file or copies one that is not installed, whose bundle
holds an entry its list does not name, its signed index apart, or lacks one it names, or that holds
any other file than an empty presence-only knob in `\EFI\seraph\` or a trust request at
`\EFI\seraph\trust-request`. Composition keeps the key files the bootloader wrote, and accepts a
file under `\EFI\seraph\keys\` whose name is the 128 lowercase hex digits of a pin, whose length is
1,984 bytes and whose SHA-512 equals its name, and refuses any other file there. A key file is
public, and the bootloader uses one only when its SHA-512 equals a pin the enrolled store holds, so
a kept key file makes no key trusted. Once it has written the disk image, the pack makes the same
check of the image, its ESP against the installed files (those of its root partition, or the
sysroot's for the kernel layer's image, whose root and data partitions hold no file), read back by
xtask's FAT reader, after `fsck.fat -n` has checked every FAT volume of it, so a pack that wrote one
side alone, or wrote a volume an independent reader refuses, fails
([xtask/README.md](../xtask/README.md#the-image-check) § The image check).

---

## The Bootstrap Closure

The bundle is the bootstrap closure: what is needed to reach the root filesystem and begin
loading from it, and nothing else. On the default boot that is:

- `init`, which starts the bootstrap services, and the log-level configuration it reads before
  the root is mounted;
- the boot-time policy, `/system/config/boot/policy.conf`, which every bundle carries: the
  bootloader refuses a bundle without it ([signing.md](signing.md) § Configuration);
- the bundle's signed index, `/system/config/boot/bundle.index`, which names every other entry: the
  bootloader refuses a bundle with an entry the index does not name, and exposes the index as no
  boot module ([signing.md](signing.md) § Which Stage Verifies What);
- memmgr and procmgr, which init loads itself, and devmgr and vfsd, which it starts through
  procmgr ([process-lifecycle.md](process-lifecycle.md) § Userspace Boot Order);
- the IOMMU driver of the architecture, which devmgr binds before any DMA-capable driver maps a
  ring ([driver-binding.md](driver-binding.md) § Matching);
- the driver of the root filesystem's disk (`virtio-blk`), the block layer (`blockd`), which finds
  the disk's partitions and has the root's granted, and the root filesystem's driver (`fatfs`).

A test harness in the `init` slot (ktest) is its own closure together with the boot-time policy
every bundle carries. Anything else is loaded from the root filesystem once vfsd has mounted it: by
svcmgr from its recipes, by devmgr from `/system/services/drivers/`, the serial and framebuffer
drivers of the consoles included, by vfsd from `/system/services/fs/`. Each is verified before it is
used: an image by procmgr as it creates the process, and a data file by procmgr at its reader's
request, the platform description tables devmgr reads from `/system/config/devmgr/platform/` among
them ([driver-binding.md](driver-binding.md) § Platform Description Tables) and svcmgr's recipes and
class files, in the configuration role ([signing.md](signing.md) § Configuration). An object outside
the closure costs memory on every boot and is a second path by which the same object starts.

Until the root mount, the only console is init-logd's: it writes the UART directly, and the
kernel's console stays on a framebuffer, since no driver has claimed it
([console-model.md](console-model.md)). A boot whose root does not mount therefore reports the same
lines on serial as one with the consoles' drivers in the bundle, and leaves the kernel's console on
the screen of a machine with a framebuffer alone. A table that describes a device the root mount
needs would be a bundle entry ([driver-binding.md](driver-binding.md) § Platform Description
Tables); none in the tree does.

---

## Bootstrap-Only Boot Copies

A bundle copy runs only during bootstrap, the IOMMU driver's aside (below), and its memory is
returned when bootstrap ends: each consumer deletes its copy of a module once it has started the
process (vfsd its `blockd` copy and, after the root mount, its `fatfs` copy, devmgr each driver
module after its IOMMU and boot passes), and init donates the modules' sources to memmgr at its reap
([process-lifecycle.md](process-lifecycle.md) § Init reap).

Every later start of an object, a restart of the IOMMU driver aside (below), is from its installed
path, a further instance of a driver that also booted included: vfsd starts `fatfs` from the
bundle for the root mount alone and from `/system/services/fs/fatfs` for every later mount
([storage.md](storage.md) § First-mount structural
constraint), and restarts `blockd` from `/system/services/blockd`; and devmgr starts a driver from
its bundle copy in its IOMMU and boot passes alone, and from the root filesystem in every later
pass, a hot-added device's included ([driver-binding.md](driver-binding.md) § Declaration Bounds,
Source). A restart of a driver by devmgr ([devmgr responsibilities § Driver
Restart](../services/devmgr/docs/responsibilities.md#driver-restart)) or of a filesystem driver
([namespace composition § Driver
restart](../services/vfsd/docs/namespace-composition.md#driver-restart)) is a later start.

The IOMMU driver is the one exception. devmgr copies the driver's boot-module image into pages it
allocates before it releases the module, keeps the copy for the boot, and starts every restart of
the driver from it ([device-management.md](device-management.md#iommu-driver-restart) § IOMMU
Driver Restart): the driver's installed file cannot be read before the root filesystem is mounted,
whose mount waits for its regions' `DMA_MAP`s, which need the IOMMU driver. The
copy is a second real copy, the image rounded up to whole pages ([limits.md](limits.md)), kept in
memory for the life of the system, and an update of the installed file does not reach a restarted
IOMMU driver before the next boot.

Loss of what the root filesystem stands on is fatal: the root filesystem's driver and the driver
of the disk under it are never restarted, and the root is not remounted in a running system. No
other image is kept from boot for a restart, since a copy kept for that purpose would be a second
real copy, kept in memory for the life of the system, that no update of the installed file
reaches. vfsd ends on the death of the root mount's driver or the loss of its disk, and its death is
system death ([storage.md](storage.md) § Failure and Revocation Invariants;
[supervision.md](supervision.md) § Core Set and System Death); devmgr's restart of a driver
(vfsd declines it for the root disk's driver) and vfsd's restart of a mount's driver
(namespace composition § Driver restart) exclude both drivers.

---

## Firmware Variable Store

The bootloader keeps the machine's security floor (`SecurityFloor`), the enrolled trust store
with the variable's lock (`TrustStore`) and the persistent-store base (`SeraphPstore`) in UEFI
variables under the Seraph vendor GUID, each `NON_VOLATILE | BOOTSERVICE_ACCESS`
([signing.md](signing.md) § Trust Store, § Rollback Floor;
[core/boot/docs/uefi-environment.md](../core/boot/docs/uefi-environment.md) § Variable Services).
Those attributes keep a variable from the firmware's variable services once boot services have
exited. Whether they keep it from the running system depends on where the firmware keeps its
variable store and what guards that storage.

**riscv64 (QEMU `virt`, the EDK2 the project runs): not isolated, measured.** The riscv64 EDK2
keeps its variable store in `virt`'s second pflash unit, at physical `0x2200_0000`, and its
flash driver writes that flash from S-mode, so no M-mode code stands between the flash and the
supervisor, and the kernel's privilege level reaches the store. The firmware reports the flash as
runtime MMIO in its memory map, from which the bootloader derives no aperture: only a window a
firmware table, the device tree or the platform names becomes one
([core/boot/docs/firmware-parsing.md](../core/boot/docs/firmware-parsing.md) § Firmware
exclusion), so no aperture the bootloader hands on covers the store and no userspace holder of a
device window reaches it. ktest's `integration::varstore_isolation` case finds no capability that
reaches into the store (`unreachable`), and the `varstore` case finds the store file as seeded
([testing.md](testing.md) § Variable-store isolation). The supervisor's write was measured while
the bootloader still handed the flash on in an aperture: the case, from a user thread through that
mapping, which makes the same write to the device the kernel would, changed the `SecurityFloor`
record's data and deleted the record with the flash commands EDK2 itself uses, and the store file
showed the record changed and deleted. No launch measures it since: QEMU accepts no added ACPI
table on riscv64, and the EDK2 publishes no device tree, so no test-only window can name the
flash there. The firmware's runtime variable
services are no path to the store from the running system as Seraph is built: nothing calls
firmware after `ExitBootServices`, the boot protocol carries no runtime-services table, and no
capability covers the firmware's runtime code. Were they called, the UEFI specification has them
refuse a variable without `RUNTIME_ACCESS` after the exit, which is cited, not measured. On riscv64
the floor, the enrolled store and the variable's lock are therefore no boundary against the running
system's supervisor level, a compromised kernel, nor, by inference and not measurement, are Secure
Boot's keys, which the firmware keeps in the same store, and the bootloader logs at every boot that
the lock is not in force ([signing.md](signing.md) § Trust Store, The effective lock).

Unverified: riscv64 hardware firmware and other EDK2 builds. A firmware that keeps its variable
store where S-mode cannot write it, behind M-mode code and its physical-memory protection, would
make the lock a boundary there; the two cases do not show it on riscv64, where no launch gives the
case a capability over the flash.

**x86_64 (QEMU `q35`, the OVMF builds the project runs): not isolated without SMM, a direct write
refused with SMM, measured.** QEMU maps OVMF's two pflash units contiguously below 4 GiB, the code
image at the top and the variable store directly below it, at physical `0xFFC0_0000` for the 4 MiB
builds. The same two cases boot both builds the launches use, each on a store seeded with
`SecurityFloor` ([testing.md](testing.md) § Variable-store isolation):

- OVMF built without SMM, which ordinary x86_64 launches boot, writes its store's flash from the
  operating system's own privilege, as the riscv64 EDK2 does, so the kernel's privilege level
  reaches the store. It reports its whole flash as runtime MMIO, from which the bootloader derives
  no aperture, so no userspace holder of a device window reaches the store and ktest's case finds
  no path to it. To measure the flash itself, a further launch adds an ACPI `MCFG` that names a
  window at the flash, which the bootloader hands on as a named window: ktest's case, from a user
  thread through it, writes as the kernel would, changes and deletes the `SecurityFloor` record
  with the flash's own commands, one byte at a time as OVMF's flash driver writes, and the
  `varstore` case finds the record changed and deleted in the store file.
- OVMF built with SMM, which the `secureboot` case boots, launched with SMM as it requires: the
  firmware does not report the flash as runtime MMIO, and no aperture the bootloader hands on covers
  it, so ktest's case finds no path to it. The same further launch hands the flash on, and a write
  from the running system reaches the device as the kernel's would: the device drops the change and
  the delete without a fault, the record reads back as it was, and the store file holds it
  unchanged.

The firmware's runtime variable services are no path on either build, as on riscv64: nothing calls
firmware after `ExitBootServices`, and the specification's refusal of a variable without
`RUNTIME_ACCESS` after the exit is cited, not measured. Under OVMF without SMM the floor, the
enrolled store and the variable's lock are therefore no boundary against the running system's
kernel level, and the bootloader logs at every boot that the lock is not in force. Under OVMF with
SMM the running system's direct write of the store is refused, which is what this measures; the
firmware's SMM handler, which a kernel could call, is not measured.

The x86_64 bootloader logs the line when the firmware installs neither MM communication protocol
(`EFI_MM_COMMUNICATION_PROTOCOL`, `EFI_MM_COMMUNICATION2_PROTOCOL`): such a firmware runs its
variable services, and writes its store, without SMM. A firmware that installs one runs them in
SMM, which says nothing of whether its flash refuses the running system's writes, so the bootloader
logs nothing there and claims nothing. Unverified: x86_64 hardware firmware and other OVMF builds,
those with SMM included; the `varstore` case booted on one would show its result.

---

## Constraints on Later Work

The model sets these constraints for work it does not design. Each is met by the work named.

- **A root filesystem other than FAT.** The ESP stays FAT, as the firmware requires. The bundle
  list names the root filesystem type's driver in place of `fatfs`, and `fatfs` is then started
  only from the root filesystem, to mount the ESP and any other FAT volume. vfsd selects the
  driver by its declaration and carries no knowledge of `fatfs`
  ([#884](https://github.com/kottlerg/seraph/issues/884)).
- **A root filesystem on several partitions.** The storage statement is on the root, so it cannot
  name the partitions of a pool that holds the root. The bundle then carries a configuration
  entry under `/system/config/` that names them, each by its disk and its unique partition GUID,
  which the bootloader verifies with the bundle's other configuration and vfsd reads before the
  root mount ([storage.md](storage.md) § The root unit; design intent, not yet implemented,
  [#2012](https://github.com/kottlerg/seraph/issues/2012)). A change of the root's members is a
  recomposition of the bundle.
- **Encryption at rest.** The ESP holds only signed, public objects. An encrypted root is
  unreadable until it is unlocked, so the unlock stage belongs to the bootstrap closure, and its
  key comes from outside the disk (a TPM against the measured chain, the console, a token), never
  from the ESP. Configuration read before the unlock is on the ESP, a bundle entry the
  bootloader verifies ([signing.md](signing.md) § Configuration).
- **Secure Boot.** Firmware verifies the bootloader, the bootloader verifies the kernel and each
  bundle entry, and procmgr verifies every later file; a copied ESP verifies as the installed
  files do ([signing.md](signing.md) § Secure Boot).
- **Update.** Composition on the machine is the same copy-only step the build runs. Between an
  update of the root filesystem and the recomposition of the ESP the two can disagree, which the
  updater detects ([#683](https://github.com/kottlerg/seraph/issues/683)). The release key never
  needs to be on a machine, since no object of a release-line role is signed there
  ([#1073](https://github.com/kottlerg/seraph/issues/1073)); the local signer's keys sign the
  machine's roles alone (design intent, [#1416](https://github.com/kottlerg/seraph/issues/1416)).
- **Anti-rollback and enrolment.** A composed ESP is as old as the installed files it copies, so the
  floor that refuses an older image is not state composition writes: the bootloader keeps it in
  firmware storage ([signing.md](signing.md) § Rollback Floor). Nor is a root enrolled without
  rebuilding the bootloader ([#1074](https://github.com/kottlerg/seraph/issues/1074)). Nor is the
  boot chain's lock: it
  lives in the enrolled store and the built-in store, never in a bundle entry an older signed bundle
  could put back ([signing.md](signing.md) § Trust Store).

---

## Summarized By

[System Bootstrap](bootstrap.md), [Build System](build-system.md),
[Driver Binding](driver-binding.md), [Process Lifecycle](process-lifecycle.md),
[Signing and Chain of Trust](signing.md), [Storage](storage.md),
[Supervision](supervision.md)