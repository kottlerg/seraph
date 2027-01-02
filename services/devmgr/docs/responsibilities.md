# devmgr Responsibilities and Capabilities

The responsibilities devmgr carries, the capabilities it receives at bootstrap, and its
authority over driver processes.

---

## Responsibilities

devmgr is launched by init early in the bootstrap sequence. It is a privileged service whose
hardware, platform, and scheduling authority is only what it receives at bootstrap (from init,
plus the SchedControl band procmgr delivers) and the `/system/services/drivers/` cap svcmgr sends
after handover. Init exits after handover, and devmgr is `restart = never`, `critical = yes`, so its
death triggers a graceful shutdown rather than re-delegation (see [docs/device-management.md §
Security boundary](../../../docs/device-management.md#security-boundary)). The full design is
specified in [docs/device-management.md](../../../docs/device-management.md); devmgr's
responsibilities are:

- **Parse firmware tables** — locate every PCI ECAM window, from read-only
  memory capabilities, through every allocation entry of the ACPI MCFG table
  (RSDP → XSDT → MCFG; preferred on either architecture whenever an RSDP is
  present and it yields a window) or, failing that, every
  `pci-host-ecam-generic` node of the Device Tree blob; and serve ACPI tables
  to acpid (below). When neither yields an ECAM, devmgr on RISC-V falls back to
  the QEMU `virt` platform-default ECAM window (`platform_default_ecam`:
  `0x3000_0000`, 256 MiB, buses 0..=255); on x86-64 the boot halts. devmgr
  takes each function's interrupt line from its Interrupt Line register, else
  from the arch `INTx` fallback (on riscv64 the firmware's static `_PRT` or
  `interrupt-map` routes, on x86-64 the `_PRT` acpid pushes; see
  [`docs/pci-enumeration.md`](pci-enumeration.md) § Per-Device Capability
  Creation); resolving power domains from firmware tables is design intent;
  not yet implemented.
- **Enumerate PCI devices** — for each ECAM window, reserve VA, map the
  window via `std::os::seraph::mmio_map_funded`, which funds the AS's
  page-table growth budget the map needs, read configuration space, discover
  every function and its BARs, resolve interrupt assignments. See
  [`docs/pci-enumeration.md`](pci-enumeration.md).
- **Bind drivers** — match discovered devices to driver binaries in
  [`drivers/`](../../drivers/README.md) by the declaration each binary
  carries, request procmgr to create driver processes, and delegate
  per-device capabilities (MMIO, interrupt, and IoPort where applicable)
  ([docs/driver-binding.md](../../../docs/driver-binding.md), whose § Status
  names what of it runs). Each PCI device is bound by declaration through
  one bind path (below), and so is each platform device record
  ([docs/driver-binding.md](../../../docs/driver-binding.md#device-records)
  § Device Records), in record order: the boot framebuffer; the static
  `Device` objects of the DSDT and every SSDT; the SPCR's console UART; and
  the devices of the platform description table whose `oem_table_id` equals
  the XSDT's OEM table ID (§ Platform Description Tables there). devmgr merges
  the records by resource identity and delivers each driver the record's
  resource list: each `Mmio` carved as
  [docs/driver-binding.md](../../../docs/driver-binding.md#binding) § Binding
  step 1 says, each `IoPort` from its
  port capability, and the wired line carved exclusive, shared with no other
  device (only a PCI function's line is shared,
  [docs/driver-binding.md](../../../docs/driver-binding.md) § Declaration Bounds:
  every PCI device's line is held and shared,
  [docs/pci-enumeration.md](pci-enumeration.md) step 4), then the service
  endpoint and the driver's devmgr query cap (below). The serial driver
  matches an SPCR interface type 0x00 or 0x12 or `_HID` `PNP0501`, the
  framebuffer driver the `boot-framebuffer` key, `cmos-rtc` `_HID` or `_CID`
  `PNP0B00`, `PNP0B01` or `PNP0B02`, `tpm` `_HID` `MSFT0101`,
  and `goldfish-rtc` the platform key `google,goldfish-rtc`. devmgr attaches
  the FADT's `DAY_ALRM`, `MON_ALRM` and `CENTURY` indices to the record
  carrying `PNP0B00`, `PNP0B01`, or `PNP0B02` as device info
  (`ipc::device_info_kind::RTC_REGISTERS`, a three-byte payload), which
  `cmos-rtc` reads with `QUERY_DEVICE_INFO` and judges. devmgr marks that
  record's line as one that wakes the machine when the FADT's flags say that the RTC's alarm does
  ([docs/power-management.md](../../../docs/power-management.md#wake-sources)
  § Wake Sources). The IOMMU driver, matched against the IOMMU family
  record (below), takes the same resource list, with one unit round opening
  each unit's resources.
  A DMA-capable driver programs its device only with the device addresses
  devmgr returns from `DMA_MAP` on the driver's DMA capability, never with a
  physical address (below, and
  [docs/device-management.md § DMA Authorisation](../../../docs/device-management.md#dma-authorisation)).
  devmgr confines each DMA-capable device with the IOMMU driver of its
  architecture's family, `iommu-vtd` (VT-d) on x86-64 and `iommu-riscv` (the
  RISC-V IOMMU) on riscv64, which it spawns from its boot module before the
  boot batch, in a settle batch of its own, delivering it in its resource
  list each unit's segment, its scope resolved against the PCI scan, its
  register `Mmio` cap, and its anchor, a zeroed page devmgr allocates from memmgr
  that the driver makes the unit's root structure; devmgr keeps its own register
  cap and the anchor for the boot, for a restart. A VT-d unit's cap is carved from the
  apertures and its scope is the DMAR's, resolved against the scan's bridges;
  a RISC-V IOMMU is a PCI function the ACPI RIMT names, whose cap is the first
  page of its BAR 0, carved before devmgr turns on the function's memory
  decode and bus mastering, the hand-over's last step, so an IOMMU not
  handed over is left as the firmware left it, and whose scope is the RIMT's
  ID mappings: each bus they cover whole and each scanned function on a bus
  they cover in part.
  The driver is created `CREATE_PINNED`, `CREATE_DMA_HOLD`,
  `CREATE_PHYS_ACCESS`, and `CREATE_RESERVE` at `BOOT_DRIVER_PRIORITY`, and its hold is
  released only once a restarted instance has committed tables of its own: devmgr keeps the
  release token of each instance's create reply, so a dead instance's table pages stay
  quarantined until then; devmgr and it are
  the processes that read physical addresses
  ([docs/device-management.md](../../../docs/device-management.md#physical-addresses)
  § Physical Addresses). Once it is ready devmgr attaches every
  DMA-capable device it binds to a domain of its own (`iommu_labels::ATTACH`)
  before the device's DMA grant and maps there, at their own addresses, the
  ranges an RMRR reserves for it (`iommu_labels::MAP_RESERVED`), logging each.
  It refuses, with a log line, a device whose reserved ranges overlap pooled
  memory, pass its unit's width, number past `MAX_RESERVED_RANGES_PER_DEVICE`,
  or fail to map, one the RIMT gives an IOMMU device ID other than its
  requester ID, one whose unit it could not hand over, and one whose `ATTACH`
  fails; a device no unit translates
  runs DMA-unsafe. With no DMAR or RIMT, no driver module, or a driver not
  ready within the settle bound, devmgr logs once that DMA runs unconfined and
  every DMA-capable driver runs DMA-unsafe (a driver that died or hung after
  it turned a unit's translation on leaves that unit blocking the devices
  behind it, which the log line states). Under the boot-time policy's
  `dma-confinement = required`, which devmgr reads from the policy boot module
  before it starts the IOMMU driver (no policy module, or one that does not
  parse, reads as required), each of these cases refuses the device instead:
  devmgr logs once that no DMA-capable device is given a driver, refuses each
  unconfined DMA-capable device at its DMA grant with a line naming the
  driver, the device and the setting, and starts no driver for it; a machine
  whose root disk is refused does not boot, and is recovered as
  [docs/device-management.md § Required DMA Confinement](../../../docs/device-management.md#required-dma-confinement)
  says. A thread of devmgr's
  takes the driver's recorded faults every second (`TAKE_FAULTS`) and logs
  each against its device. If the driver dies after it reported ready, a death
  watch thread of devmgr's own, which no call of its control thread can delay, marks the
  IOMMU client restarting at once and devmgr restarts the driver beneath its units (§ Driver
  Restart); it fails closed only when the death is an exit of the driver's own, the restart
  budget is spent, or devmgr lacks what a restart needs: it then logs once, refuses every later
  `DMA_MAP` of every confined device, answers any of its own calls still queued on the
  driver's endpoint from the death watch thread, and withdraws every confined device's
  driver. See
  [docs/device-management.md § IOMMU Driver Restart](../../../docs/device-management.md#iommu-driver-restart)
  and
  [docs/device-management.md § IOMMU Discovery and Programming](../../../docs/device-management.md#iommu-discovery-and-programming).

  devmgr binds PCI devices in two passes
  ([docs/driver-binding.md](../../../docs/driver-binding.md#matching)
  § Matching): the boot pass, over the declarations of the boot modules it
  holds, and the
  drivers-directory pass at `SET_DRIVERS_DIR`, over the declarations of the
  `/system/services/drivers/` entries (below). Each pass gathers the declarations
  that match an unbound device, walks the unbound devices in PCI
  segment, bus, device, function order, and binds each to its most specific
  match: an exact vendor and device key outranks a class key, two equally
  specific matches are a conflict that devmgr logs and binds neither of, and a
  declaration's instance limit counts the devices bound to a driver of its
  name in that order.
  A pass binds a device's record at most once for the function that holds it, so a
  drivers-directory declaration never takes a device a boot module's driver holds. The bind
  (`services/devmgr/src/bind.rs`) gives the driver its own service endpoint
  and, from the device's record only
  ([docs/pci-enumeration.md](pci-enumeration.md) § Per-Device Capability
  Creation):

  - an `Mmio` cap per MMIO BAR: for a driver that declares the VirtIO
    status reset, and so is given the VirtIO register layout, each BAR the
    layout names, clipped to the pages its regions reach, and for any other
    driver every MMIO BAR, whole. For a
    function devmgr may give MSI-X the pages holding its MSI-X table and
    Pending Bit Array are cut out, so a BAR may be up to three caps, each
    naming its offset in its BAR; devmgr keeps the table's pages and writes
    every table entry itself. I/O BARs are not delivered;
  - for a declaration that takes an interrupt, its own derivation of its
    line's held `Interrupt` cap with `RIGHTS_IRQ_NOTIFY` only, so devices that
    share an `INTx` line are all served and no driver holds Mint (devmgr routed
    the line when it carved it); a device with no line is not bound when its
    declaration requires one. A declaration that
    asks for vectors (nonzero `msi_vectors`) and for DMA gets message-signaled
    vectors in place of the line: MSI-X (`min(requested, table size)` vectors,
    table entries 0 onwards, each entry's message written and unmasked by
    devmgr), else MSI (one vector), else the line. Each vector is one
    `Interrupt` resource (kind `Msi` or `MsiX`, mode 0) devmgr mints with
    `SYS_IRQ_MSG_ALLOC`; a bind delivers at most 72 resources
    (`MAX_BOUND_RESOURCES`, 8 BAR ranges and 64 vectors). On riscv64
    behind the RISC-V IOMMU devmgr maps each target's IMSIC interrupt file
    into the device's domain with `MAP_MSI` before it enables the vectors;
    VT-d refuses `MAP_MSI`, and its interrupt remapping governs the write instead.
    [docs/device-management.md](../../../docs/device-management.md#message-signaled-interrupts)
    § Message-Signaled Interrupts owns the rule;
  - for a DMA declaration, the device's DMA capability, after its grant
    attaches it to its IOMMU domain where a unit translates it (above); the
    driver is then created `CREATE_PINNED` and `CREATE_DMA_HOLD`;
  - for a driver of the `block` device class, `CREATE_RESERVE` as well, inside memmgr's system
    reserve: the storage path swapd calls to end a pressure episode
    (`firmware::binding::Grants::reserve`, `STORAGE_CLASS`). procmgr honours it because devmgr's
    own node is a reserve node;
  - a catalog entry carrying the VirtIO startup info for a driver given the
    VirtIO register layout, and no startup info otherwise.

  devmgr keeps the function's configuration page, which it carves at the bind
  and delegates to no driver, and writes the Command register through it:
  Memory Space Enable on, Bus Master Enable on only for a DMA declaration, and
  Interrupt Disable clear only for a driver given the line (MSI Enable or
  MSI-X Enable set for one given vectors). It creates the
  driver at `BOOT_DRIVER_PRIORITY` for a declaration of the boot tier from a
  boot module and at `AUX_DRIVER_PRIORITY` otherwise, a drivers-directory
  declaration's boot tier logged and ignored, and grants no PCI-bound driver
  physical access. It delivers the caps as the resource list of
  `driver_binding::resources`: one round per resource naming its kind and
  fields, then a terminal round carrying the service endpoint, the driver's
  devmgr query cap, and the DMA capability
  ([shared/driver-binding/README.md](../../../shared/driver-binding/README.md)).
  A device none of these can be had for is logged and not bound.

  The DMA capability is a SEND, badged with the device badge, on devmgr's DMA
  endpoint, which devmgr creates before its first spawn and serves on a thread
  of its own for the rest of the boot, placed at `BOOT_DRIVER_PRIORITY` (26,
  above devmgr's 24) since a client of virtio-blk's waits on it for each region
  it registers: `DMA_MAP` records a mapping of the Memory cap a driver sends,
  which devmgr keeps while the mapping stands and whose whole region it holds by
  a read-only mapping in its hold space, and replies its device address, and
  `DMA_UNMAP` removes one (`ipc::devmgr_dma_labels`). A mapping spans at most
  `MAX_MAPPING_BYTES` (2 MiB), and a revoked cap or one whose region holds a
  kernel object is refused `INVALID_REQUEST`. For a confined device the address
  is an IOVA devmgr allocates in the device's own IOVA space, below the smaller
  of the unit's translated width and the DMA address width the bound declaration
  states (`devmgr_firmware::dma::iova_limit`), and the thread has the IOMMU
  driver install the mapping (`MAP`, moving it a derivation of the cap) before
  it replies, and remove it (`UNMAP`) before it deletes the cap; a refused or
  failed IOMMU call replies `IOMMU_FAILED`. The thread serves it apart from the registry and
  the control thread (below) because the control thread makes nested calls and settles
  batches during which drivers map their buffers: procmgr's verified read of a driver binary
  goes through a filesystem driver, whose start waits for its regions' mappings, and every
  `VirtIO` driver maps its rings before it reports ready. The two threads share the device
  and mapping table (`devmgr_firmware::dma::DmaTable`) under one lock, taken only around
  table operations and never across IPC: a mapping is pending in the table
  while its IOMMU call is in flight, so a withdrawal meanwhile neither races
  its commit nor deletes the cap the call carries. A device that cannot be given a DMA
  capability is not spawned; devmgr exits, logged, when it cannot start the DMA endpoint,
  since no DMA-capable driver could set its device up
  ([Supervision § Setup Failure](../../../docs/supervision.md#setup-failure)).

  devmgr serves a driver's endpoint only once the driver has set its device
  up. It spawns its drivers in three production settle batches: the IOMMU
  batch (the IOMMU driver alone, settled first so it is ready before any
  device is attached), the boot batch (the boot pass, over the PCI and platform records the boot
  modules' declarations match), and the on-disk batch (the drivers-directory
  pass, which binds the RTC driver to its platform record). Each hotplug arrival that appends a
  record after `SET_DRIVERS_DIR` runs one more drivers-directory pass, in a batch of its own,
  the hotplug batch ([hotplug.md](hotplug.md#binding) § Binding).
  Each driver's devmgr query cap is a
  SEND, badged with its device badge, on its batch's private endpoint; the
  IOMMU driver's badge, and those of PCI-bound drivers given no VirtIO
  register layout (any that declares no VirtIO status reset), name catalog
  entries that carry no startup info;
  a platform record's badge names an entry too, the framebuffer's carrying its
  geometry and the CMOS RTC's its register indices. Once a driver's bootstrap is
  served,
  devmgr binds two death observers on the driver to its driver death queues
  (§ Relationship to drivers): a counted death set (`shared/death-set`)
  whose first queue is sized at enumeration to both observers of every
  driver the boot's records can be given (one per PCI device, one per
  platform device record, the IOMMU driver), and which adds a further queue
  of twice the last when the queues' binds are spent. Each queue's ring has
  an entry per observer it takes and each observer posts at most once, so
  every bind is funded and no death is dropped. A driver that
  needs startup info (the VirtIO drivers, the framebuffer) calls
  `QUERY_DEVICE_INFO` on its query cap before its device setup, and every
  driver calls `DRIVER_READY` on it after, immediately before its service
  loop. devmgr waits on a wait set over the batch's private endpoint and the
  death queues, until the settle bound at most, serving those two labels on the private endpoint
  and taking deaths from the queue, until every driver of the batch has
  reported ready or died or the settle bound elapses, and then takes every
  death still queued. It then ends the private endpoint, serves each driver
  that reported ready, and withdraws the rest (§ Withdrawal).

  The catalog entry of a withdrawn driver, or of one that failed to spawn,
  stays, so a badge is never reused. No `QUERY_DEVICE` reply hands out the endpoint
  of a driver that has not reported its device ready.

  The settle bound, `SETTLE_TIMEOUT` (`services/devmgr/src/settle.rs`), is
  twice `virtio_core::pci::RESET_TIMEOUT` (5 s), so 10 s, counted from the
  start of the settle, after the batch's last spawn. The VirtIO reset, which
  a virtio-blk, virtio-input, virtio-rng, or virtio-console driver polls for once, is the
  longest bounded wait a driver's setup makes, so the settle never ends before
  a driver's own timeout has, and a margin of one further `RESET_TIMEOUT`
  covers the rest of the setup. The platform drivers (serial, framebuffer, and RTC) make
  no bounded wait in their setup. The synchronous IPC calls every driver's setup makes (memmgr,
  and devmgr's own `QUERY_DEVICE_INFO`) are not bounded; a driver blocked in
  one past the bound is withdrawn like a hung one. The bound is the timeout of
  the control thread's own wait, so no settle is without it. A driver of an
  earlier batch that dies meanwhile is withdrawn from the settle, which answers
  no call until that ends, so the time it takes is added to the bound. Once the
  bound has passed, the settle still takes what is ready, at most one call for
  each driver, so a report made in time is not lost and a driver that keeps
  calling does not extend the settle.

  A further batch runs for each `devmgr_labels::BIND_DRIVERS`, gated on `BIND_AUTHORITY`, which only
  svctest's seed-only `devmgr.bind` cap carries (seeded as `SEND|GRANT`, as only it and each
  `:grant` name are, since the request moves a directory cap to devmgr). devmgr replies `SUCCESS` at
  once; its control thread then runs a drivers-directory pass over the directory cap, named by the
  directory's absolute path the request carries as a name block from data word
  `DRIVERS_DIR_PATH_WORD` (`decode_dir_path`), under the same declaration bounds as the
  `SET_DRIVERS_DIR` pass (auxiliary tier, no physical access, no IOMMU family key) against the
  device records still unbound, starts the drivers it binds in a settle batch of its own, and serves
  them once it settles, under the settle bound above. A pass binds a record at most once for the
  function that holds it, and none binds it again once its driver is withdrawn, until a hotplug
  arrival takes the record over, so a second request over the same directory binds nothing; a
  limited driver's bound devices are counted across passes by driver name (`BoundCounts`), so each
  pass binds it only to the devices its limit leaves, and a device's hotplug removal returns its
  instance. A request with no directory cap or no path, before `SET_DRIVERS_DIR`, or while an
  earlier one is not done gets `INVALID_REQUEST`. A `QUERY_DEVICE` whose answer would name no driver
  waits until the pass and its settle end, or is refused `BUSY` (§ Registry Workers).

  The [`test-dma`](../../drivers/test-dma/README.md) fixture is bound like any
  driver: its declaration matches QEMU's `edu` device (PCI `1234:11e8`, which
  only `--test-devices` launches attach), so the drivers-directory pass binds
  it whenever the device is present, delivering BAR 0 whole and the device's
  DMA capability. The DMA endpoint's `devmgr_dma_labels::DMA_FAULTS` answers a
  device's own caller: devmgr takes and logs the IOMMU driver's recorded faults
  (`iommu_labels::TAKE_FAULTS`), and replies `data[0]` = `DMA_CONFINED` (1)
  when an IOMMU confines the device, else 0, `data[1]` = DMA translation
  faults taken for the device since its DMA grant, `data[2]` = the latest's IOVA,
  page aligned, 0 with none (a VT-d interrupt-remapping fault, whose
  recorded address is a remapping table handle, is logged only);
  `UNAUTHORIZED` when the device is withdrawn or was never given DMA.

  The [`test-fault`](../../drivers/test-fault/README.md) fixture lives in
  `/system/tests/drivers/`, which no boot-time pass reads: it binds the QEMU
  `pci-testdev` functions (PCI `1b36:0005`) only through `BIND_DRIVERS`, its
  role taken from its resource list (no BAR 2 serves, a 4 KiB BAR 2 never
  reports ready, an 8 KiB BAR 2 fails its bootstrap's terminal round so devmgr
  withdraws the device and destroys the fixture mid-bootstrap, a 16 KiB BAR 2
  exits before its next bootstrap request so devmgr abandons the bind and goes
  on binding).

  The instance ordinals of a class count its served drivers in spawn order
  and are fixed once its batch settles. devmgr observes the death of every
  driver for the rest of the boot (an exit of its main thread, or a terminal
  fault of any of its threads; § Relationship to drivers): its control thread
  waits on the death queues and its job notification together, and a settle
  hands the deaths of drivers outside its batch back to it. A served driver
  that dies is withdrawn (§ Withdrawal), so callers queued on its endpoint return
  (the endpoint's teardown wakes them), and a tombstone holds its ordinal:
  its query replies `devmgr_errors::WITHDRAWN` for the rest of the boot, and
  the ordinals after it keep their drivers, so blockd's probe of block
  ordinals, which continues past a `WITHDRAWN` reply, skips no live disk.

  The serving order follows from where each batch settles. devmgr's main thread is its control
  thread: it enumerates, spawns and settles every batch, and withdraws every driver whose death it
  takes. Five registry worker threads (`REGISTRY_WORKERS`, a concurrency setting that bounds no
  capacity) receive on the registry endpoint once the boot batch has settled, each on its own IPC
  buffer page ([shared/recv-pool](../../../shared/recv-pool/README.md)); blockd's block class
  probes, and every query of the serial and framebuffer drivers, wait in the registry endpoint's
  queue until then. A request that leaves work for the control thread (`SET_DRIVERS_DIR`'s
  drivers-directory pass and on-disk settle, and `BIND_DRIVERS`'s pass and settle) posts it as a job
  and replies; the control thread runs it. A query whose answer names no driver (an ordinal past the
  class's last served driver, so `NO_DEVICE`) waits while a posted job is not done, and, for at most
  `WITHDRAWAL_WAIT` in all, while a withdrawal of its own class's driver that a restart may follow
  is not over (§ Driver Restart). It is then answered, `NO_DEVICE` when the class still has no
  driver there, and a later start signals the class's watchers. So a query received after
  `SET_DRIVERS_DIR`'s reply sees the on-disk batch's drivers, at most the settle bound plus the
  bound of each withdrawn device's reset (§ Withdrawal) after its pass, with no such withdrawal
  under way. A query whose answer names a driver, live or withdrawn, is answered at once, during a
  settle too: a class's ordinals only grow, so that answer is final. The requests that wait are
  bounded, so they never hold every worker (§ Registry Workers). The workers and the control thread
  share the served drivers under one lock, under which no thread logs or makes an IPC call but the
  heap's to memmgr, which never calls devmgr, when a table added to under it grows; a reply carrying
  a SEND derived from a driver's endpoint is sent while the lock is held, so a withdrawal, which
  takes the driver out under the lock and ends its endpoint after, cannot delete that SEND before
  the reply. Such a reply would otherwise reach its caller as `IPC_REPLY_TRANSFER_FAILED` with no
  cap. The hold then spans one `SYS_IPC_REPLY` from the pooled worker, which never blocks, so it
  adds no unbounded wait to the lock.

  The settle does not deadlock against the log path as long as the drivers' synchronous log calls
  reach a receiver that does not wait on devmgr. During the boot settle, before handover, that
  receiver is init-logd, which never calls devmgr; the serial and framebuffer drivers do not log at
  all. During the on-disk settle it may be logd. logd calls devmgr only from its main thread, to
  register a `WATCH_CLASS` watch on the serial and the framebuffer class and resolve both drivers.
  It does so before its `HANDOVER_PULL`, while init-logd still drains the log endpoint, and resolves
  a driver again only when devmgr signals that class's watch; its emit path never calls devmgr, so
  no receive worker of logd waits on a query that names no driver while a driver the on-disk job
  settles waits on a log call.

  Driver binaries are sourced from one of two places:

  - **Boot bundle** — bootstrap-essentials (virtio-blk and the IOMMU driver, `iommu-vtd` on x86-64
    and `iommu-riscv` on riscv64, and any platform description table a root mount needs) arrive
    untagged as `procmgr_labels::CREATE_PROCESS`-ready Memory caps in devmgr's MODULE bootstrap
    rounds. devmgr tells a module by its content, after taking the body of each through the
    parse-only `objsig::split` (`decls::classify`; a module whose trailer does not parse is logged
    and released): an ELF image is a driver, read for its declaration (one without a declaration is
    logged and released); valid UTF-8 text named under `/system/config/devmgr/platform/`
    (`boot_protocol::bundle::is_platform_table`, which binds a table to the boot-module role the
    bootloader verified it in; [docs/signing.md](../../../docs/signing.md) § Configuration) is a
    platform description table, parsed by `firmware::platform::parse_module` (one rejected is
    logged and released); anything else is logged and released. devmgr spawns the drivers during
    initial enumeration, before the registry loop opens: the IOMMU driver, matched against the
    IOMMU family record in a pass of its own, and every other module by the declaration it
    carries, read from the module mapped read-only and bound in the boot pass (above). Every
    module cap is released once its pass ends.
  - **On-disk rootfs** — the drivers at `/system/services/drivers/<driver>` (among them the per-arch
    RTC, virtio-input, virtio-console, virtio-rng, test-dma, and a copy of virtio-blk), created by
    `procmgr_labels::CREATE_PROCESS` from a copy of the run procmgr verified. svcmgr delivers a
    `LOOKUP | READ | READDIR`-attenuated `/system/services/drivers/` subtree cap via
    `devmgr_labels::SET_DRIVERS_DIR` after handover (gated by `DRIVERS_DIR_AUTHORITY`), with the
    directory's absolute path as a name block from data word `DRIVERS_DIR_PATH_WORD`, so devmgr
    names each driver `<path>/<entry>` to procmgr (a malformed path is refused
    `INVALID_REQUEST`), and, when its walk finds it, the directory of the platform description
    tables (`devmgr_labels::PLATFORM_TABLES_PATH`) as an optional `caps[1]` at the same rights;
    devmgr replies SUCCESS immediately (so svcmgr never blocks on driver work), and its control
    thread runs the drivers-directory pass, settling the on-disk batch (above). Before the pass,
    unless a boot module's table matched, the job reads the platform description tables as
    [docs/driver-binding.md](../../../docs/driver-binding.md#platform-description-tables) § Platform
    Description Tables describes, and deletes the directory cap. The pass reads the directory's
    signed index, `/system/services/drivers/index`, through procmgr's verified read in the
    configuration role ([docs/signing.md](../../../docs/signing.md) § Configuration, Directory
    index), and lists the directory (`NS_READDIR`, at most 4096 entries) only to report a file the
    index does not name, which it does not read. It has procmgr read and verify each entry the index
    names, in its order, once (`procmgr_labels::READ_VERIFIED` in the driver role, under the entry's
    install path), as [docs/driver-binding.md](../../../docs/driver-binding.md) § Driver
    Declarations describes, and accepts a body only when its SHA-512, which the reply carries, is
    the index line's; a named entry the directory lacks or whose body differs is reported and not
    bound. With no index, or one procmgr refuses, no driver of the directory is read; a read of the
    index procmgr refuses with an error a later read can outlive is retried first. devmgr reads the
    declaration from the verified body alone and creates the driver from a copy of the run's Memory
    cap, which procmgr verifies again. A read procmgr refuses with an error a later read can outlive
    is retried ([Create retry](#create-retry)). A file that does not verify is passed over, procmgr
    logging the refusal. A binary with no declaration note is passed over unlogged, one whose
    declaration matches no unbound device is not loaded, and the pass is skipped when every device
    is bound. Each spawn is at-most-once per boot, apart from the restart of a served driver that
    dies, which devmgr serves at the class's next ordinal ([Driver Restart](#driver-restart)), and
    the retries of a start whose read or create procmgr refuses with an error a later one can
    outlive ([Create retry](#create-retry)); failure, including an on-disk driver's death, or its
    overrun of the settle bound, before it reports ready, is sticky and surfaced as
    `devmgr_errors::NO_DEVICE` on subsequent `QUERY_DEVICE` queries of the rtc, input, hwrng, and
    debug-port classes, the same reply as before `SET_DRIVERS_DIR` arrives, so a client that needs
    the class waits on a `WATCH_CLASS` watch. See [docs/device-management.md § Driver binary
    sources](../../../docs/device-management.md#driver-binary-sources).
- **Expose device registry** — maintain an IPC service that other services
  query to discover device endpoints after drivers are bound: blockd resolves
  every block device, logd the serial and framebuffer drivers,
  `services/terminal` the framebuffer, input, and serial drivers, timed the
  platform RTC, and netd (design intent; not yet implemented, #30). devmgr
  owns each driver's service endpoint and mints a badged SEND on query. One
  label, `QUERY_DEVICE`, serves every class, sent on a *class SEND*: a SEND on
  the registry endpoint whose badge is of the class kind and names a class slot, the
  rights the reply carries, and the client the SEND was made for, its holder
  (`devmgr_labels::class_badge`). The class and the rights come
  from the badge, never the message; `data[0]` is the instance ordinal
  (0 is the first), counted over the class's served drivers (those
  that reported their device ready) in PCI segment, bus, device, function
  order and not stable across boots. A registry SEND not of the class kind
  (`devmgr.registry`, `devmgr.bind`) is refused for its kind by the request
  gate. A withdrawn driver's
  ordinal replies `WITHDRAWN` (above) and an ordinal past the last served
  driver of the class `NO_DEVICE`. The query logs nothing.

  A second label on a class SEND, `WATCH_CLASS`, registers a watch on the class ([driver-binding.md
  § Device Classes](../../../docs/driver-binding.md#device-classes)), refused for the kind to a SEND
  not of the class kind. A class SEND carries no grant right, so devmgr creates the watch's
  Notification from its own object slab, before it takes the registry lock, and replies with a
  wait-only copy and the class's ordinal count, read in the hold that adds the watch to the class's
  watcher list (`firmware::watchers`). devmgr signals every watch of a class
  (`WATCH_CLASS_CHANGED`), without blocking, in the hold that serves a new driver of the class and
  in each that withdraws one, so the signal and the ordinal it reports are ordered with every query.
  Before it signals a watch, and when a registration finds the class at `MAX_CLASS_WATCHERS` (8) or
  the badge's holder at `MAX_HOLDER_WATCHES` (2) of the class, devmgr asks whether its own copy is
  the only reference left to the Notification (`CAP_INFO_SOLE_REFERENCE`); a watch whose consumer
  deleted its copy or exited is deleted and dropped. A registration past either bound with no watch
  gone is refused `WATCHERS_FULL`, so one holder leaves places to the others. A class therefore
  holds at most 8 Notifications of 88 B each. The handler logs nothing, as the query does not.

  `QUERY_DEVICE_LOCATION` on a class SEND answers where the device of the
  driver at an ordinal sits: the segment, bus, device, and function of the
  PCI function devmgr bound it to, the address devmgr reads that function's
  configuration space at ([pci-enumeration.md § ECAM Configuration
  Space](pci-enumeration.md#ecam-configuration-space)), packed as
  `devmgr_labels::pci_function` packs it. An ordinal only counts the
  class's drivers in serving order; the location names the device. A driver
  of a platform device (the serial, framebuffer, and RTC drivers) gets
  `NO_LOCATION`. Like the query, it is refused for the kind to a SEND
  not of the class kind, answers `WITHDRAWN` and `NO_DEVICE` at the same
  ordinals, waits for a settle as the query does, and logs nothing. blockd
  asks it of each block driver it finds ([services/blockd/README.md](../../blockd/README.md)).

  `QUERY_DEVICE_PHASE`, on a client badge that carries `PHASE_QUERY`, answers whether the device
  phase of a system sleep is open, or how long ago the last one ended, and names no device and no
  owner of the phase ([docs/power-management.md](../../../docs/power-management.md#devices) §
  Devices). `PHASE_QUERY` (right 7 of the registry's client kind) gates that label and no other:
  init mints it for vfsd and procmgr, and svcmgr for itself and for the seed-only name
  `devmgr.phase`, which sessiond and crashd seed. The control thread records the opening before the
  phase's first step acts on a driver, and the end with its last, or, when the root disk was lost,
  once the disks still suspended are resumed, in the registry's state (`firmware::phase::Record`),
  and a worker answers from that record, so the answer comes during the phase too and waits for
  nothing, and takes no slot of devmgr's `CSpace` (`firmware::headroom::registry_takes_slots`). vfsd
  asks it before it takes a silent filesystem driver for a failed one
  ([namespace-composition.md](../../vfsd/docs/namespace-composition.md#a-held-disk) § A held disk).
  The handler logs nothing.

  devmgr mints class SENDs on `MINT_CLASS_SEND`, gated on `CLASS_AUTHORITY`
  (right 4 of the registry's client kind), which svcmgr and init each derive from their badge-0
  registry source and no published name carries. The request carries the rights
  and the class name (at most `MAX_CLASS_NAME_BYTES`, 32, bytes); devmgr
  interns the class into its class table and replies a SEND whose badge
  carries the class's slot and those rights. svcmgr sends one per
  class file before `SET_DRIVERS_DIR` ([service-definitions.md § Device class
  files](../../svcmgr/docs/service-definitions.md#device-class-files)); init requests the
  `block` class SEND for vfsd. The class table holds at most
  `MAX_CLASSES` (64) classes: a new class's request past it is refused, and a
  ready driver of a new class is withdrawn, logged. After the drivers-directory
  settle devmgr logs
  each class configured with no served driver and each served class no class
  file configured.

  The `block` class's reply is the whole-disk cap carrying `MOUNT_AUTHORITY`, and it reaches only
  vfsd, through the class SEND init requests for it, blockd, to which vfsd hands a copy of that
  SEND, and a service whose definition seeds `devmgr.class.block`, which no shipped definition does.
  The `debug-port` class answers with the debug port: the driver served under that class, which
  virtio-console declares with an instance limit of 1, so it is bound to the first virtio-console
  device in PCI order. It serves the serial protocol
  ([services/drivers/virtio/console/README.md](../../drivers/virtio/console/README.md)), a byte
  transport apart from the console's UART that a debugger stub owns. Its reply writes the port and
  opens its receive side, which reads it, so only a service whose definition seeds
  `devmgr.class.debug-port` reaches it; a further console device is left unbound, and a boot with
  none has no debug port. Each query looks its class up by slot in the class table devmgr interns
  the class names into (`devmgr_firmware::classes::Classes`).
- **Broker ACPI tables to acpid and the shutdown cap to pwrmgr** — devmgr is the
  sole owner of the ACPI Memory caps and the only service that walks the ACPI
  table tree (RSDP → XSDT). `QUERY_ACPI_TABLE` locates a table by
  signature or physical address and serves a read-only view of it (devmgr
  reads only the directory and table headers to locate it).
  `QUERY_SHUTDOWN_DEVICE` serves the cap pwrmgr needs on RISC-V to power off,
  reboot and enter a system sleep, an `SbiControl` derivation with the Reset and
  Suspend rights; on x86-64 it replies
  `NO_DEVICE`, since pwrmgr powers off and resets through acpid and devmgr
  serves it no port. On every call the cap is re-derived from the `SbiControl`
  cap devmgr holds, so nothing is consumed and a restarted pwrmgr re-acquires it cleanly.
  devmgr runs no shutdown logic; it brokers the cap, pwrmgr actuates.
  `QUERY_ACPI_TABLE` is gated on `REGISTRY_QUERY_AUTHORITY`; `QUERY_SHUTDOWN_DEVICE` on
  `SHUTDOWN_DEVICE_AUTHORITY`, which only the `devmgr.shutdown` cap carries:
  a seed-only name pwrmgr alone seeds, which svcmgr's `QUERY_ENDPOINT`
  refuses.
- **Serve acpid** — acpid, the service that evaluates AML, calls devmgr and devmgr never calls
  acpid. Labels 24 to 29 and 31 (`QUERY_ACPI_RESOURCES`, `ACPI_REGION_GRANT`,
  `ACPI_PCI_CONFIG`, `OSC_RESULT`, `BRIDGE_WINDOWS`, `PRT_TABLE`, `ACPI_HOTPLUG`) are gated on
  `ACPI_AUTHORITY`, which only the seed-only `devmgr.acpi` cap carries, seeded by acpid's
  recipe alone ([acpid and devmgr](../../acpid/docs/devmgr.md) § Capabilities).
  - devmgr grants each operation region acpid's AML reaches against its policy, and makes
    each configuration-space access for it
    ([acpid and devmgr](../../acpid/docs/devmgr.md) § Region grants and § Configuration access).
  - devmgr keeps acpid's first `_OSC` result for the boot, and the windows and routes that agree
    with its boot records, and serves them per bridge with `QUERY_HOST_BRIDGE`
    ([acpid and devmgr](../../acpid/docs/devmgr.md) § Pushes).
  - devmgr serves acpid the FADT's register blocks, or a hardware-reduced FADT's sleep control
    and status registers, `RESET_REG` in the memory or the I/O space, and, on x86-64, the SCI's
    `Interrupt`, a derivation of the line it holds for the boot
    ([acpid and devmgr](../../acpid/docs/devmgr.md) § Capabilities).
  - devmgr serves acpid the `Interrupt` of each interrupt that devmgr's own reading of the DSDT and
    the SSDTs, once at its start, finds in the `_CRS` of a Generic Event Device, and refuses any
    other ([acpid and devmgr](../../acpid/docs/devmgr.md) § Event lines).
  - Every acpid request but `QUERY_ACPI_RESOURCES` for a register block (the PM1a and GPE0
    blocks and `SMI_CMD`) runs on the control thread
    ([acpid and devmgr](../../acpid/docs/devmgr.md) § Ordering).
- **Take the devices through a system sleep** — `SLEEP_STEP`, `WAKE_STEP` and `ABORT_STEP` (labels
  34 to 36) take the device phase of
  [docs/power-management.md](../../../docs/power-management.md#devices) § Devices one step at a
  time, on the control thread. They are gated on `SLEEP_AUTHORITY`, which only the seed-only
  `devmgr.sleep` cap carries, seeded by pwrmgr's recipe and svctest's alone. From the first step to
  the last answer devmgr runs no bind pass, restart or hotplug job, leaving each posted for the
  phase's end, answers `ACPI_HOTPLUG` and, while no IOMMU unit may be called, the requests for the
  SCI and an event device's interrupt with `BUSY`, and it keeps the poller off the slots from the
  save of the configuration space on.
- **Handle hotplug** — devmgr finds the PCI Express hotplug slots in the boot scan and manages
  each under a native-control grant (its host bridge's `_OSC`, or the platform description
  table's `pcie_native_hotplug`). A poller thread reads each managed slot's Slot Status every
  second, powers up a slot a card arrives in, and posts the arrival; the control thread places
  and programs the new functions' BARs in the slot's windows, appends their records, and binds
  them in a hotplug batch (above). When a card leaves, or its removal is asked for with the
  attention button, the poller posts the removal; the control thread withdraws each driver behind
  the slot as below, quiesces the functions, returns their BAR pages to the apertures and removes
  their records, and the poller then powers the slot off. A slot whose firmware drives hotplug
  (its `_OSC` withholds native control) is left to the firmware: devmgr holds the BAR pages
  behind it, and runs the add or removal job for each `ACPI_HOTPLUG` event acpid posts. See
  [`docs/hotplug.md`](hotplug.md).

---

## Capabilities Received

devmgr receives the following capabilities during bootstrap. Init delivers every one
except SchedControl over the bootstrap protocol in rounds; procmgr delivers SchedControl
in `ProcessInfo`. Round 1 carries the registry endpoint, then whichever of the
Interrupt range, RSDP, and DTB caps are present, with a presence bitmap, the exact
RSDP physical address, the DTB page base, and the DTB's page-rounded size in its data
words. Each later round names its kind in `data[0]`: `APERTURE` rounds carry up to
four Mmio caps and `ACPI_REGION` rounds up to four Memory caps, each round with its
base/size pairs; cap-less `RAM_EXTENT` rounds carry the base/size pair of every
extent of RAM memmgr pools, against which devmgr checks the regions firmware reserves
for a device
([docs/device-management.md](../../../docs/device-management.md#iommu-discovery-and-programming)
§ IOMMU Discovery and Programming); `MODULE` rounds of one Memory cap each (round data
`[MODULE, 1, size, name (32 words)]`, the module's size in bytes, since a module's cap covers
whole pages and devmgr reads no byte past the module's end, then the module's bundle entry
name, its install path: `BOOT_MODULE_NAME_LEN` (256) bytes, little-endian, NUL-padded, which
devmgr gives procmgr to verify the module's signature under) carry every boot module outside
init's bootstrap set (init, procmgr, memmgr, devmgr, vfsd, blockd, fatfs, the log-level
configuration, trust-store), untagged: the driver images, any platform description table, and the
boot-time policy; a cap-less `FRAMEBUFFER_INFO` round carries the framebuffer geometry (a zero base
means no framebuffer); and the terminal `SVCMGR_BUNDLE` round carries the svcmgr publish cap and the
arch shutdown-authority cap (a full-rights derivation of init's root `IoPort` on x86-64, an
`SbiControl` derivation with the Reset and Suspend rights on RISC-V). Init's side of the transfer is
summarized in [services/init/docs/bootstrap.md § Per-stage authority
transfers](../../init/docs/bootstrap.md#per-stage-authority-transfers). See
[docs/capability-model.md](../../../docs/capability-model.md) for capability type definitions and
[docs/device-management.md](../../../docs/device-management.md) for how devmgr uses them.

| Capability | Rights | Purpose |
|---|---|---|
| Endpoint (devmgr registry, round 1 `caps[0]`) | `RIGHTS_ALL` (incl. Recv, Send, Grant) | Service endpoint for the device-registry IPC: devmgr serves the client queries (`QUERY_DEVICE`, `WATCH_CLASS`, `DECLINE_RESTART` and `QUERY_DEVICE_LOCATION`, on a class SEND; `QUERY_DEVICE_PHASE`, `MINT_CLASS_SEND`, `QUERY_ACPI_TABLE`, `QUERY_SHUTDOWN_DEVICE`, `QUERY_HOST_BRIDGE`), acpid's labels (`QUERY_ACPI_RESOURCES`, `ACPI_REGION_GRANT`, `ACPI_PCI_CONFIG`, `OSC_RESULT`, `BRIDGE_WINDOWS`, `PRT_TABLE`, `ACPI_HOTPLUG`), `SET_DRIVERS_DIR`, and `BIND_DRIVERS` on it; every driver's query cap, for `QUERY_DEVICE_INFO` and `DRIVER_READY`, is on its settle batch's private endpoint instead (above). `BIND_DRIVERS` is gated on `BIND_AUTHORITY`, which only the `devmgr.bind` cap carries: a seed-only name svctest alone seeds. |
| Mmio (one per boot-provided aperture) | Map, Write | Per-device BAR / register caps derived from it, over ranges devmgr gives out once, for drivers, and into each IOMMU unit's register cap (a VT-d unit's register page, a RISC-V IOMMU's BAR 0 page), which devmgr delivers to the IOMMU driver, keeping its own for a restart; the ECAM windows carved from them stay devmgr's, from which it derives the configuration page of each function devmgr binds a driver to, which devmgr keeps to write its Command register (above) |
| Interrupt (full-rights derivation of init's root IRQ range) | Notify, Mint | Per-line Interrupt caps derived from it (`SYS_CAP_DERIVE` with a range), each routed with `SYS_IRQ_ROUTE` when derived and kept for the boot, whose derivations are delegated to drivers; mint message-signaled targets with `SYS_IRQ_MSG_ALLOC` through a copy carrying `RIGHTS_IRQ_MINT` alone, derived at startup ([docs/device-management.md](../../../docs/device-management.md#message-signaled-interrupts) § Message-Signaled Interrupts) |
| IoPort (x86-64, full-rights derivation of init's root) | Use / carve | Carve narrow per-driver port caps (a platform record's `IoPort` resource, such as CMOS or COM1) and acpid's FADT register-block ports |
| SbiControl (RISC-V) | Reset, Suspend | Steady-state holder of the platform power-state SBI authority (init is reaped); broker a derivation with both rights to pwrmgr for SBI SRST shutdown / reboot and the kernel's sleep call |
| Memory (firmware tables) | Map (read-only) | Parse ACPI RSDP / Device Tree blob; broker read-only ACPI tables via `QUERY_ACPI_TABLE`; read the DMAR's VT-d units, scopes, and RMRRs on x86-64, and the RIMT's PCI IOMMUs and ID mappings on riscv64 |
| Memory (boot modules, MODULE rounds) | As held by init | Boot-bundle driver images (virtio-blk and the IOMMU driver, `iommu-vtd` on x86-64 and `iommu-riscv` on riscv64) and any platform description table a root mount needs, untagged and held in `DevmgrCaps.modules`, and the boot-time policy (`/system/config/boot/policy.conf`), told by its name; a driver is spawned via `procmgr_labels::CREATE_PROCESS` by the declaration devmgr reads from it (above), a table is parsed, the policy is read into `DevmgrCaps::dma_confinement` and released; a module that is neither, or that fails to read, is logged and released. The IOMMU driver's module is released once devmgr has copied its image into contiguous pages it allocates, from which every restart spawns the driver |
| svcmgr publish authority (Endpoint, SVCMGR_BUNDLE round) | Send, Grant (`PUBLISH_AUTHORITY` badge) | Register service caps in svcmgr's registry; held but unused today, reserved for future devmgr publications |
| SchedControl (baseline, via `ProcessInfo`) | band `[1, 26]` (`sched_policy::DEVMGR_BAND_MAX`) | Place spawned drivers at their assigned levels (each driver of the boot tier from a boot module, the IOMMU driver and each PCI-bound one, at 26; every other driver, the serial, framebuffer and RTC drivers included, at 25 — the `CREATE_PRIORITY` field of each driver spawn) and set devmgr's own threads' priorities (the DMA thread at 26, the IOMMU fault-log thread at 24, through `std::os::seraph::thread::BuilderExt::spawn_at_priority`; the reaper's thread at 20 for its capability syscalls, § Withdrawal). Like every process, devmgr receives this from procmgr (`ProcessInfo.sched_control_cap`); init requests the deliberately-elevated ceiling (above devmgr's own level 24) via the create label's `CREATE_BAND_MAX` field |

IOMMU register regions are not pre-minted as distinct capabilities.
`devmgr` discovers VT-d units from the DMAR, carves an `Mmio` cap for each
unit's register range through the same aperture-carving flow as any other
device (the bootloader seeds an aperture over each, since no other table
names those pages), and delivers each to the VT-d IOMMU driver. It discovers
the RISC-V IOMMUs from the RIMT, carves the first page of each one's BAR 0,
which lies in a PCI window the bootloader seeds already, and delivers each to
the RISC-V IOMMU driver, keeping its own cap of each for a restart (see
[docs/device-management.md § IOMMU Discovery and Programming](../../../docs/device-management.md#iommu-discovery-and-programming)).

---

## Registry Workers

A registry worker is held by its request until it replies. Three kinds of request wait for the
control thread meanwhile: a step of a system sleep's device phase (`SLEEP_STEP`, `WAKE_STEP`,
`ABORT_STEP`); each acpid request it answers (`ACPI_REGION_GRANT`, `ACPI_PCI_CONFIG`, `OSC_RESULT`,
`BRIDGE_WINDOWS`, `PRT_TABLE`, `ACPI_HOTPLUG`, `QUERY_ACPI_RESOURCES` for the SCI, an event device's
interrupt, the reset and the sleep registers) with `QUERY_HOST_BRIDGE`, and a `QUERY_DEVICE` or
`QUERY_DEVICE_LOCATION` whose answer a posted job can still change, that of a driver withdrawn for a
sleep among them, until the phase is over, or the end of a withdrawal under way of its class's
driver, for a bounded time (§ Driver Restart). devmgr bounds them, so neither a compromised acpid
nor the holders of a class SEND can hold every worker (`firmware::waits::Waits`, under the
registry's lock):

- one step holds a worker at a time, in a place of its own, and a second is refused, so the phase
  goes on whatever else waits;
- at most `MAX_WAITS`, `REGISTRY_WORKERS - 2`, of the others hold a worker at a time, so one worker
  is always left for the requests answered at once. When fewer workers started the bound falls with
  them, to one waiting request at least: a registry with one worker still serves acpid;
- at most `MAX_QUERY_WAITS`, all but one, of those places are held by queries, so the queries of
  drivers withdrawn for a sleep leave one to acpid, whose requests the way into the sleep makes;
- at most `devmgr_labels::ACPI_CALLERS` of them are of one badge, so one client never holds every
  place. The count is the number of threads acpid calls devmgr from, one request each, its
  evaluation thread and its hotplug thread ([acpid's devmgr.md](../../acpid/docs/devmgr.md#ordering)
  § Ordering), so acpid alone is never past it.

A request past a bound is refused `devmgr_errors::BUSY` before devmgr acts on it, and leaves its
worker at once. Its client sends it again after a pause (`shared/ipc/src/devmgr_busy.rs`, which
`ipc::devmgr_client` and acpid call through). The bound is on the requests that wait, not on what
they ask for: a client whose request is refused is served once another's ends.

The control thread takes a bounded number of jobs from each queue on each turn of its loop
(`firmware::turn::Turn`): `ACPI_JOBS`, as many acpid requests as can wait, and `HOTPLUG_JOBS`, one,
since an add job runs a bind pass and its settle. A client that posts a job as each of its jobs ends
therefore delays the withdrawals, restarts, registry jobs and passes of the same loop by one turn's
jobs, not for as long as it goes on. While a queue may still hold jobs the loop goes round without
waiting.

What such a client can make devmgr keep is bounded too: the pages of its region grants
(`MAX_REGION_PAGES`), the host bridges it pushes results for (`MAX_HOST_BRIDGES`, each on a bus an
ECAM window decodes; [acpid's devmgr.md](../../acpid/docs/devmgr.md) § Region grants and § Pushes),
the PCI records, one per address ([hotplug.md](hotplug.md#add-job) § Add Job), and the rate of
its hotplug adds ([hotplug.md](hotplug.md#acpi-hotplug) § ACPI Hotplug).
[docs/limits.md](../../../docs/limits.md) lists each bound.

---

## CSpace headroom

devmgr runs on the `CSpace` procmgr seeds every child with, and holds a few capabilities for each
driver it binds, each device record's carves, each class watch, and each DMA mapping, so its
slots grow with the drivers and classes it serves. The `CSpace`'s body arena, which holds the
body of each `Mmio`, `IoPort`, and `Interrupt` derivation, draws whole pages from the same
growth budget the slot pages come from, and each page it takes lowers the capacity by a page's
slots. devmgr holds its headroom above a low-water mark through `std::os::seraph::CSpaceHeadroom`,
whose rule [runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § CSpace slot headroom
states, with two marks (`firmware/src/headroom.rs`): below a growth budget of the arena pages
`CSPACE_BODIES` take, or a headroom of `CSPACE_LOW_WATER` plus those pages' slots, it funds the
slot-page pool from memmgr for `CSPACE_TOPUP_SLOTS`, three times the slot mark, and those pages.

Together the marks are the most one record's bind takes, its carves and its driver's spawn, at the
declaration bound of resources (`spawn::MAX_BOUND_RESOURCES`), with what the other threads take
meanwhile, so a bind the hold admits lacks neither a slot nor a body:

- **`CSPACE_BODIES`**, 163 bodies, six arena pages: devmgr's carved cap and the driver's copy of
  each resource, the function's configuration page and the bind's copy of it, its MSI-X table's
  pages, and the requests the registry's workers and the DMA thread serve meanwhile, any of which
  may make one (on x86-64 a worker derives the `IoPort` cap of a fixed ACPI register block). They
  are held as growth budget, apart from the slots, because the headroom also counts the free slots
  of pages the `CSpace` already has, which hold no body.
- **`CSPACE_LOW_WATER`**, 236 slots: one for each of those bodies; the device's DMA capability, the
  driver's endpoints with their slabs and the copy of its binary; the spawn's other copies (the end
  round's endpoints, the badged creator, the argv and env, procmgr's create reply, the death
  observer's copy); and a page's slots for a directory page the `CSpace` may spend as it grows.

devmgr holds it before each turn of the control thread's loop (acpid's requests, hotplug jobs,
withdrawals, and the bind passes they start), before each record's carves (PCI and platform), before
each driver spawn (the IOMMU driver's included), before each hotplug slot's grant and each hotplug
add job, before each registry request a worker serves but one that takes no slot
(`QUERY_DEVICE_PHASE`; `firmware::headroom::registry_takes_slots`), and before each DMA request. A
failed top-up is retried at the next hold; the control thread logs a run of them once, whichever
thread's top-up failed.

While the `CSpace` is short of either mark and its top-up was refused, devmgr takes no capability it
would keep, so the slots left and the IPC receive reserve the next top-up's reply needs stay free: a
record's carves and a driver spawn fail, logged, and the record is not bound; a hotplug slot whose
grant has come waits, logged once, and a later turn manages it or leaves it to the firmware, either
of which keeps capabilities (`firmware::hotplug::held_grant`); a hotplug add job, which keeps the
configuration page of each function it reads and the held pages of its BARs, is refused, logged, and
records nothing, acpid's answered `OUT_OF_RESOURCES` (`firmware::headroom::hotplug_refusal`;
[hotplug.md](hotplug.md#grant) § Grant and § Add Job); the registry refuses `WATCH_CLASS`, whose
watch keeps a Notification, with `OUT_OF_RESOURCES`; the DMA thread refuses `DMA_MAP`, which keeps
the mapped Memory cap, with `OUT_OF_RESOURCES` (`firmware::headroom`); and acpid's
`ACPI_REGION_GRANT` for a memory page devmgr does not keep yet, whose carve it would keep for the
boot, is refused `OUT_OF_RESOURCES`, logged (`firmware::acpid::Grants::room`; [acpid's
devmgr.md](../../acpid/docs/devmgr.md#region-grants) § Region grants). A hotplug removal job runs,
since its card is leaving: it frees the capabilities of each driver it withdraws. Every other
request keeps nothing past its reply, or a fixed number of capabilities that a repeat does not add
to, and is served: `SET_DRIVERS_DIR` the drivers directory's and the platform tables' (`caps[1]`,
which the drivers-directory job deletes), once per boot; `BIND_DRIVERS` one while its pass is
pending; `QUERY_ACPI_RESOURCES` the page of each of the three registers the FADT can place in
memory; and acpid's configuration access and a hotplug removal's quiesce the configuration page of
the function they reach, which devmgr keeps once per function for the boot (`bind::config_page`).

---

## Log Sender

devmgr starts its log sender before anything else (`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md#log-sender) § Log sender), so no
thread of devmgr waits on the log receiver: a line is queued, and the sender sends it. The
registry's workers serve logd, and the one DMA thread serves every device's `DMA_MAP` and
`DMA_UNMAP`, those of the disk a restart of logd is read from among them. The DMA thread logs each
IOMMU fault it takes for a `DMA_FAULTS`, as many as a driver makes its device raise, and each
mapping whose frames it keeps; neither may add a wait on logd to another driver's request. Lines
past the queue's 16 KiB are dropped and counted, as the lines logd refuses past a process's window
are.

A sender that cannot be started leaves devmgr sending its lines as it logs them, warned once. The
handlers of the requests logd makes, `QUERY_DEVICE` and `WATCH_CLASS` among them, therefore log
nothing, and no line is logged under the registry's lock. A setup failure ends devmgr through
`std::process::exit`, which drains the sender first
([docs/supervision.md](../../../docs/supervision.md#setup-failure) § Setup Failure).

---

## Relationship to drivers

devmgr is the sole authority for spawning device drivers. It observes each driver's death and
withdraws the driver. It binds two death observers on each driver, with the driver's device badge as
the correlator: one on the driver's main thread, which an exit or a fault of that thread posts, and
one procmgr binds on the driver's address space at devmgr's request ([procmgr IPC
Interface](../../procmgr/docs/ipc-interface.md) § Label 25: `BIND_DEATH_OBSERVER`), which the first
terminal end of any of the driver's threads, a fault or an exit, posts, once. A fault or exit of a
worker thread drives procmgr's teardown of the driver, whose stop of the main thread posts nothing,
so only the address-space observer reports that death. A fault or exit of the main thread that is
the driver's first terminal end posts to both observers; devmgr takes the first post and drops the
second, which names a driver already dead or withdrawn. A `SYS_THREAD_EXIT` of the main thread
posts only the thread observer, since the kernel fires an address space's observers on a terminal
end alone, so neither observer covers the other. A served driver that dies is restarted as § Driver
Restart describes (the supervision hierarchy is in
[docs/supervision.md](../../../docs/supervision.md)), on the exit reason procmgr gives the driver's
process (`QUERY_PROCESS` on the process handle devmgr keeps for every served driver, answered
`EXITED`), the post's own reason when the call fails or procmgr answers otherwise: a post can be
the end of the main thread alone, which is the process's end only when it is the first terminal end
of any of its threads ([docs/process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason)
§ Exit reason). After discovering a device, devmgr requests procmgr to create the driver process
and then delegates the per-device capability set via IPC. Drivers MUST NOT be started
independently of devmgr. See [`drivers/README.md`](../../drivers/README.md) for the driver model.

---

## Withdrawal

Withdrawing a driver devmgr bound to a PCI device, live or dead, takes the device from it in the
order below, so a live driver ends before it loses a register, the driver's memory returns to memmgr
only once the device's DMA is confirmed stopped or blocked
([docs/device-management.md](../../../docs/device-management.md#dma-safe-teardown) § DMA-Safe
Teardown), and the device is used again only once no copy of a capability on it is left. The order
is `firmware::withdrawal`'s (`services/devmgr/firmware/src/withdrawal.rs`), host-tested there;
`services/devmgr/src/withdrawal.rs` does what it says to the driver and its device.

A driver derives what it likes from the capabilities it was given, so how long the revoke of its
copies takes is the driver's choice, and devmgr's control thread, which serves the binds, the
hotplug jobs, acpid and the system's sleep, waits for none of it. The thread gives the copies of
each capability one bounded call (`SYS_CAP_REVOKE`, at most 256 capabilities,
[docs/limits.md](../../../docs/limits.md)), which ends all a driver of the tree derives; what a call
leaves, devmgr's reaper thread carries on
([shared/cap-reaper](../../../shared/cap-reaper/README.md), `services/devmgr/src/ends.rs`), in the
fair class, below devmgr's level (that README's § The level), so a driver's copies keep no service
from a CPU for longer than one call, and end later while services keep every CPU busy. It signals
the control thread when an end a withdrawal waits for is done. The withdrawal is then *under way*:
steps 1 to 4 have run, and the rest follow in later turns of the control loop. The room of the
reaper's queue for every end a driver can owe is promised before the driver is started; a driver
whose room cannot be had is not started, logged.

1. devmgr sends `DESTROY_PROCESS` on the driver's process handle, which it
   keeps while the driver is served. procmgr replies once no thread of the
   driver runs or will run again
   ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md#label-8-destroy_process)
   § Label 8), so a live driver ends without a fault, and without a crash
   report, instead of at its first access to a register the steps below take
   from it; for a dead one, reaped or not, the destroy changes nothing. A
   destroy whose call fails is logged, and the steps below run all the same.
2. devmgr withdraws the device's DMA: it refuses every request on the device's DMA capability from
   then on, whoever holds a copy, drops the device's mappings, and blocks a
   confined device in the IOMMU (`iommu_labels::BLOCK`, which withdraws every
   range of its domain), so no holder of a copy maps anything more and a confined
   device reaches nothing. It keeps the Memory caps it kept for the mappings
   and the read-only mappings that hold their frames in its hold space, which
   keep the frames out of memmgr's pool, and unmaps the holds and deletes the
   caps only after steps 3 to 6 have run, when the block is in place or
   steps 3, 5, and 6 all confirm; a device that meets neither leaves them
   held for the rest of the boot. A driver with no DMA capability skips
   this step.
3. devmgr clears the function's Bus Master Enable through the `Mmio` cap of
   the function's configuration page, which it carves at the bind and
   delegates to no driver ([`docs/pci-enumeration.md`](pci-enumeration.md)
   § Per-Device Capability Creation), and reads the Command register back.
   While the bit is clear the function issues no memory request of its own,
   so it performs no DMA; a driver is given only BAR caps, so nothing it
   passed on can set the bit again.
4. devmgr clears the function's MSI Enable and MSI-X Enable bits and sets its Interrupt Disable
   bit through the same page and reads the latter back, so the function no longer signals a
   message or asserts its wired line, whoever else shares it; a bit that does not read back set is
   logged, and does not decide whether the device is quiet, which concerns its DMA alone. devmgr
   then begins the ends of every copy of the function's Interrupt caps, of its BAR caps and of its
   DMA cap, one the driver sent to another process included, and those of the driver's endpoints:
   the service endpoint, and those only its clients or devmgr hold a SEND on. An end that fails is
   logged, and its copies count as left.
5. devmgr waits for the ends of the BAR caps' copies, whose holder could program the device after
   its reset. With the last of them every mapping made through them is gone.
6. devmgr runs the reset the driver's declaration names. The VirtIO status reset maps the BAR cap
   holding the common configuration region, writes 0 to `device_status`, and waits, bounded by
   `RESET_TIMEOUT` (`virtio_core::pci::RESET_TIMEOUT`, 5 s), for the status to read 0, which
   completes the reset: the device has then dropped its pending interrupt. A PCI Express Function
   Level Reset finds the function's PCI Express capability, checks that Device Capabilities offers
   the reset, sets Initiate Function Level Reset in Device Control, sleeps `FLR_COMPLETION_MS`
   (`devmgr_firmware::pci`, 100 ms), and, once the Vendor ID answers, writes back the BARs and
   Device Control as they read before the reset, which clears them, with the function's decode off
   (`devmgr_firmware::flr`). It confirms the reset when the BARs read back as written: the next
   bind's caps cover the addresses they hold. A declaration of no reset, of a VirtIO reset for a
   device whose status byte no delivered BAR holds, or of a Function Level Reset the function does
   not offer, both of which the bind finds, is never confirmed.
7. devmgr settles the driver's memory. Every driver of a DMA
   declaration is created `CREATE_DMA_HOLD`, so procmgr holds the driver's
   memory on its memmgr record, out of the free pool, whether the driver
   died on its own or was destroyed at step 1. Only when the IOMMU blocked the device
   at step 2, or Bus Master Enable read back clear, every BAR copy
   ended, and the reset confirmed, does devmgr send `RELEASE_HOLD` on the
   driver's release
   token, the third cap of the driver's create reply, which devmgr keeps
   with the device's caps and hands to no one; procmgr then sends memmgr
   `PROCESS_DIED`, and the memory returns to the pool
   ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md#label-3-release_hold)
   § Label 3). Otherwise the device may still be writing that memory:
   devmgr logs the device, deletes the token, and never releases the hold,
   so the memory stays quarantined on the dead driver's memmgr record,
   counted and never handed out again, for the rest of the boot. The frames
   a client registers with a virtio-blk driver as a region are on the
   client's memmgr record, which no hold covers; devmgr's read-only mapping
   of them in its hold space keeps them out of the pool, whatever the client
   revokes or releases and if it dies, since a revoke withdraws no mapping
   ([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#reclamation)
   § Reclamation;
   [docs/device-management.md](../../../docs/device-management.md#dma-safe-teardown)
   § DMA-Safe Teardown). The device reaches such a frame only through a
   standing mapping, which devmgr unmaps, with the hold mapping, only as
   step 2 says, so such a frame too returns only once the device is
   confirmed stopped or blocked. A status byte past the span its
   BAR cap was carved to is not written, and a BAR copy whose revocation
   fails leaves its mapping; either counts as an unconfirmed
   reset.

Each withdrawal resets once, and the wait for the confirmation holds devmgr's control thread (the
settle, or a death's withdrawal) per withdrawn device for up to the bound of its reset:
`RESET_TIMEOUT` for the VirtIO status reset, all of it for a device whose status does not read 0
within the bound, and `FLR_COMPLETION_MS` for a Function Level Reset. A driver still running (one
pending, one devmgr has no memory to serve, one devmgr's batch cannot record at its spawn, or one
whose bootstrap failed after its start) is withdrawn the same way, destroyed before anything
is taken from it. A driver that dies on its own is withdrawn when devmgr takes its
death from the death queues; procmgr may reap it first, and holds its memory until devmgr's
release. A driver that dies after its start and before one of its bootstrap requests sends none,
and its death observers are bound only after its rounds, so devmgr does not wait for a request
without bound: each wait is a receive bounded at `ipc::bootstrap::WATCH_POLL_MS` (50 ms), after
each expiry of which devmgr reads the driver's main thread through the thread cap of its create
reply and the clock (`ipc::bootstrap::serve_round_until`). Every driver keeps its SEND on the one
endpoint devmgr serves rounds on, so a wait can take another driver's request: devmgr answers it
`NO_CHILD`, reads the thread and the clock as after an expiry, and waits on. A driver that is
dead, or whose rounds have not ended `ipc::bootstrap::ROUNDS_BOUND_MS` (12 s) after its start,
ends them as a failed bootstrap does: devmgr logs it, destroys the process, withdraws the device,
leaves it without a driver, and goes on with the bind's next device. devmgr binds no driver to a
PCI device whose configuration page it cannot carve or map, since it could not clear that
function's Bus Master Enable.

A withdrawal is over once the ends of every copy are done, those of the interrupt and DMA caps
included: a holder of one could reach the device, or keep its line masked, once it is another
driver's. devmgr then releases the device's caps: its DMA, configuration-page and IRQ caps, which
frees the line's binding or the message target, and its BAR caps (an `Mmio` resource's, and the
MSI-X table's), whose range goes back to devmgr's held BAR pages, from which a later bind carves it
again. A range is lost for the boot, logged, only when a copy of a BAR cap could not be ended or the
table cannot record the range ([`docs/hotplug.md`](hotplug.md#removal) § Removal). Until it is
over the driver is held in `firmware::withdrawal::Withdrawals`, and nothing else acts on its
device:

- the record stays bound, or leaving when its slot is being emptied or its function is gone, so no
  pass binds it, and the driver's restart waits for the end (§ Driver Restart);
- the removal of a hotplug slot's functions, or of one a wake found gone, and a step of a system
  sleep that suspends a kept driver or confirms the devices quiet, take a proof from that type that
  no withdrawal they concern is under way (`Clear`). acpid's eject and the sleep's step wait for it
  for at most `WITHDRAWAL_WAIT` ([docs/limits.md](../../../docs/limits.md)); past it the request is
  refused and the withdrawal goes on. A device phase that opens while an eject waits refuses it at
  once, since no removal goes on in the phase.

Nothing waits for the ends of a driver's endpoints: a holder of a SEND reaches no device through it,
and the driver that received on it is gone.

A withdrawn driver of a platform record is destroyed first too, through its process handle, which
devmgr keeps while the driver is served, and then the copies of the record's caps are ended the
same way, the `Mmio`, `IoPort`, and wired-line caps devmgr carved and keeps; none of them drives a
DMA-capable device, none is created `CREATE_DMA_HOLD`, and the device is quiet once the copies of
its `Mmio` and `IoPort` caps are gone.

procmgr's reply to the destroy covers the driver alone: processes the driver created are marked by
it, and stopped soon after ([procmgr IPC
Interface](../../procmgr/docs/ipc-interface.md#label-8-destroy_process) § Label 8). No driver of
the tree creates a process or sends a copy of its register, line or DMA caps to one. One that did
gains its child nothing: the ends above reach every copy, whoever holds it, so the
withdrawal does not rest on the child having stopped, and a child still running that touches a
register mapping it has lost faults, and is reported, on its own account.

Every svctest boot runs this order on PCI functions without DMA: its `devmgr_on_demand_bind` phase
has devmgr withdraw four `test-fault` fixtures bound to QEMU `pci-testdev` functions, one on its
death after `FAULT_EXIT`, one still pending at its settle's bound, one whose bootstrap fails, and
one that dies before its next bootstrap request, so the Bus Master Enable and Interrupt Disable
writes, the endpoint revocation, and the BAR and configuration-page releases run; the fixture
declares no reset and no DMA, so neither a reset nor a DMA release runs there. Every
`--test-devices` boot runs it on one DMA-capable PCI-bound driver: svctest's `devmgr_msi_release`
phase has the `test-dma` fixture, bound to QEMU's `edu` device and declaring no reset, exit
(`ipc::test_dma_labels::FIXTURE_EXIT`), and devmgr withdraws it on its death, so step 2 and the hold
of step 7 run. svctest holds copies of the fixture's register and interrupt caps from which it
derived 16384 more of each, so their ends outlast devmgr's first call and the withdrawal is under
way until the reaper has done the rest: behind an IOMMU the block lets `RELEASE_HOLD` return the
fixture's memory, and without one its reset is never confirmed, so the memory stays quarantined.
Every svctest boot runs it on live drivers too: its `devmgr_sleep` phase has devmgr withdraw the
serial, virtio-input and virtio-rng drivers for a sleep, the last two DMA-capable, and the
framebuffer driver where one runs, while a client keeps the serial driver at its registers, and
fails on a crash report of any of them. No svctest boot withdraws a live virtio-blk driver, since a
sleep keeps it: the oversize-block boot withdraws one that ended in its setup, on the disk it
refuses. The `hotplug` case withdraws one, idle, when it removes a disk
([docs/testing.md](../../../docs/testing.md#pci-express-hotplug-hotplug-case) § PCI Express
hotplug). No boot can place a late device write after a free, since the emulated devices complete a
request on their own event loop, with nothing a guest can hold in flight. What every boot does run
is the carve of each bound function's configuration page, the bind's Command register write through
it, and the mapping helper (`with_mmio_mapped`), through which the ECAM scan maps each window. The
Command register arithmetic, the Interrupt Disable read-back, and the Function Level Reset with the
restoring of the BARs are host-tested in the devmgr firmware crate, and the held reclaim the order
rests on in procmgr's process table (`process_table::dma_holds`): a started held child's reclaim is
parked at its teardown until the release on its token. No boot measures the held pages against
memmgr's pool, since only a fatal service may hold a child and svctest is none. The order in which
devmgr deletes its mapping caps at a withdrawal has no boot, for the same reasons. Nor has the
deletion of a lent cap in a virtio-blk reply that fails: it needs the driver's client to die, or run
out of slots, mid-request, and no test process can call the driver, since only vfsd, blockd, fatfs
and swapd hold a SEND on it (svctest's devmgr phase checks that `QUERY_DEVICE` on a registry SEND of
the client kind is refused for its kind).

---

## Driver Restart

devmgr restarts a served driver that dies: it starts the same driver again on the same device
record, from the driver's installed path, and serves the new instance at its class's next ordinal
([docs/supervision.md](../../../docs/supervision.md) § Restart Shapes). The policy's decisions are
pure functions of `services/devmgr/firmware/src/restart.rs`, host-tested there; the restart itself
is `bind::restart` (`services/devmgr/src/bind.rs`), run by the control thread.

### Restart shape

Every driver bound to a device record serves on an endpoint devmgr creates at the bind; the driver
is delivered its receive copy, and a client holds a SEND devmgr derives from it at
`QUERY_DEVICE`, badged with the rights the client may use
([`devmgr_labels`](../../../shared/ipc/src/devmgr_labels.rs)). Three drivers create
endpoints of their own, each a derivation child of the service endpoint, so a revoke of the service
endpoint takes them too: `virtio-blk` one for each partition grant, and `serial` and
`virtio-console` one each, the receive side, whose SEND a client asks the driver for. What a badge
names differs:

| Driver | A client's badge names | A client registers |
|---|---|---|
| `virtio-blk` | its rights (`MOUNT_AUTHORITY`); on a partition's SEND, the partition | a partition range, whose badged SEND and grant cap the driver derives (blockd, for vfsd) |
| `virtio-input` | its rights (`READ_AUTHORITY`) | nothing |
| `virtio-console` | its rights; on the receive side, `READ_AUTHORITY` | the receive notification (`SERIAL_REGISTER_RX_NOTIFY`), on the receive side |
| `virtio-rng` | its rights (`READ_AUTHORITY`) | nothing |
| `tpm` | its rights (`READ_AUTHORITY`) | nothing |
| `serial` | its rights; on the receive side, `READ_AUTHORITY` | the receive notification (`SERIAL_REGISTER_RX_NOTIFY`), on the receive side |
| `framebuffer` | its rights (`WRITE_AUTHORITY`) | nothing |
| `cmos`, `goldfish-rtc` | its rights (`READ_AUTHORITY`) | nothing |
| `test-dma`, `test-fault` | nothing | nothing |

Every driver restarts by revoke and re-resolve. The withdrawal of the dead instance revokes its
endpoint, so every call queued on it and every later call through a client's SEND fails at once,
whether a restart follows or not; the class's watchers are signalled; and a client resolves the new
instance at the class's next ordinal (Clients below). A persistent endpoint, kept across instances,
is used for no driver, the stateless ones included: a caller of such an endpoint whose restart was
refused or failed would wait on an endpoint no instance receives on, state a client registered
with the dead instance would be lost without a sign to the client, and the registry's answers would
stop being final (an ordinal's driver once answered could change).

### When a driver restarts

A restart is considered for the death of a served driver of a class, which devmgr's death watch
takes (§ Relationship to drivers), and for a withdrawal of a live one for a system sleep
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices), which checks 2 to
4 decide and which is charged to no budget. No other withdrawal restarts its driver: a hotplug
removal's, the withdrawal of a device whose replay into a restarted IOMMU driver failed, the
withdrawals of the IOMMU driver's fail-closed (`fail_iommu`), or a settle's withdrawal of a driver
that died or did not report ready before its batch settled, which was never served. The IOMMU driver
itself is restarted beneath its units, not by this policy ([docs/device-management.md § IOMMU Driver
Restart](../../../docs/device-management.md#iommu-driver-restart)).

The death is restarted when every check passes, in this order:

1. **A fault or a kill.** The driver process's exit reason, as procmgr gives it on the process
   handle (the post's own reason when that fails), is `EXIT_FAULT_BASE` or above. A driver that
   exits with a code of its own has decided to stop serving, and is not restarted.
2. **Not declined.** The driver's consumer has not declined its restart (§ Root disk below).
3. **Installed.** `SET_DRIVERS_DIR` has installed the drivers directory, and the driver's install
   path is an entry the directory's index names. A boot module is named by its install path
   ([docs/boot-media.md](../../../docs/boot-media.md)), so a driver of the boot pass restarts from
   its entry under `/system/services/drivers/`, never from a boot module or an image kept from boot.
   A driver started through `BIND_DRIVERS` from another directory is never restarted.
4. **Quiet.** The withdrawal confirmed the device quiet: Bus Master Enable read back clear, every
   copy of its BAR caps ended, and the reset its driver declares confirmed
   ([docs/device-management.md](../../../docs/device-management.md) § DMA-Safe Teardown). An
   IOMMU's block of the device does not suffice: it releases the dead driver's memory, but the
   new instance's bind enables the device's bus mastering again, under a new domain. A platform
   device has no DMA and is quiet once every copy of its register and port caps has ended. The
   withdrawal also released the driver's DMA hold, or it held none.
5. **Within the budget.** The record's restart budget has room: `restart_budget::RestartBudget`
   ([shared/restart-budget](../../../shared/restart-budget/README.md)), `RESTART_BURST` restarts in
   a `RESTART_WINDOW_NS` window, the bound svcmgr applies to a service, carried from each instance
   of the record's driver to the next. It stops a driver that dies at once on its device from
   restarting in a loop; a rarer death always restarts. Only a restart that passes every other
   check is charged.

The first three are read in the hold of the registry lock that takes the dead driver out, which also
counts the withdrawal in the class's list (`firmware::served::Served::returns`), so a `QUERY_DEVICE`
of the class from then on that would find no driver waits for the restart. The last two are read
once the withdrawal is over (§ Withdrawal), in a later turn of the control loop when the driver
derived more than one call ends, and the restart job is posted then, whose settle such a query waits
out. How long the withdrawal takes is the driver's choice, so a query waits for withdrawals under
way at most `WITHDRAWAL_WAIT` in all (10 s, [docs/limits.md](../../../docs/limits.md),
`firmware::waits::query_wait`), and is then answered `NO_DEVICE`; a later start signals the class's
watchers. A withdrawal of another class's driver holds no query up.

A refused restart is logged with its reason, and the record stays bound with no driver, as a
withdrawal leaves it.

### How a driver restarts

The control thread runs each restart in a settle batch of its own. It reads the directory's index
again, then the declaration of the entry it names at the dead driver's install path, from a body
whose SHA-512 is the index's, and starts it only when it declares the
dead driver's name and interrupt and matches the record under the drivers-directory declaration
bounds (the auxiliary tier, no physical access, no IOMMU family key): an entry replaced by another
driver, or by a version that declares another interrupt, is not started in its place. It binds the
record to the driver as a pass does, which delivers the new instance the device's caps again: a PCI
device's BARs, carved again from the held BAR pages its withdrawal gave them back to, its interrupt,
and its DMA grant and IOMMU domain; a platform record's resources, which devmgr cannot carve again
once released, kept from the dead instance's withdrawal, every copy derived from them ended, and
delivered again. Each instance gets a new catalog entry, and so a new device badge, so a late death
post of the dead instance names no live driver.

The record stays bound throughout, so no drivers-directory, `BIND_DRIVERS` or hotplug pass takes it,
and the new instance replaces the dead one in its driver's instance count. A restart whose entry is
missing or unreadable, whose declaration differs, or whose bind fails is logged, and the record
stays bound with no driver; a read or a create procmgr refuses with an error a later one can outlive
is retried first (§ Create retry), and the record stays bound with no driver once its retries are
given up. A new instance that dies or does not report ready before its batch settles is withdrawn
and not served, as any batch's driver is, and its death is not restarted.

### Create retry

A driver's start, a restart's included, whose create, or whose read of the driver's
drivers-directory entry or of the directory's signed index, procmgr refuses with an error a later
attempt can outlive is retried within a bound, beside the restart rules above, and so is a
drivers-directory pass whose read of the index procmgr refuses so. The policy is
`services/devmgr/firmware/src/restart.rs`, host-tested there: `create_retryable` and
`retry_delay_ms`, and `Retries`, the list of pending retries. Which refusals of the read are
retried is `read_retryable` in `services/devmgr/src/decls.rs`.

-  **What is retried.** A create procmgr answered with the reply label `OUT_OF_MEMORY` (memory
  pressure), and a verified read of the driver's entry (`procmgr_labels::READ_VERIFIED` in the
  driver role), or of the drivers directory's index (in the configuration role), refused for want of
  memory or of room under a max, or because the file was not read (procmgr's `IO_ERROR`: the file
  failed or did not answer in time, as a file server under load does), or a read call not answered
  in time, and a walk to either file that the file server failed, refused for want of a resource, or
  did not answer in time (`walk_unread`). devmgr creates every driver from a Memory cap
  (`CREATE_PROCESS`), which reads no file, so a file server's stall reaches the read and not the
  create. Any other refusal is final: a refused signature, an image that is no valid ELF, a
  malformed request. So is devmgr's own failure before the call, and a driver that started and
  failed its bootstrap. A create call that fails, rather than being answered, is never retried: the
  call can end after procmgr acted on it (a stop of devmgr's thread interrupting it), so devmgr
  cannot tell whether a child exists, and a retry could create a second one. Only a reply label
  proves that procmgr answered and created nothing. A read
  creates nothing, so a read call that fails is retried as a refused read is.
- **The bound.** `CREATE_RETRY_LIMIT` retries, the first `CREATE_RETRY_FIRST_MS` after the
  refusal and each later one after twice the delay before it
  ([docs/limits.md](../../../docs/limits.md)); the refused reads and the refused creates of one
  start count against the same bound. The restart budget is charged nothing: it bounds a driver's
  deaths, as svcmgr's memory wait charges a service's restart budget nothing for its retries
  ([services/svcmgr/docs/restart-protocol.md](../../svcmgr/docs/restart-protocol.md)). A
  restart's retries carry its budget unchanged. Each retry is logged with its count and delay, and
  the last refusal with the retries given up.
- **What delays it.** The control thread holds the pending retries and waits on its wait set no
  longer than the earliest is due. On every wake it runs each retry that is due, whatever woke it,
  so no stream of jobs or deaths holds one off. With none pending it waits untimed.
- **What a retry repeats.** The same start, on the same record, from the same drivers-directory
  entry: at the refusal devmgr keeps a copy of the entry's file cap, its install path, and what the
  driver is restarted from, which names the driver and its interrupt. A platform record's caps,
  which devmgr cannot carve again once released, are kept with it; a PCI record's are released and
  carved again by the retry's bind, as a restart's are. A retry holds no copy of the image: it has
  procmgr read and verify the entry again, and starts the driver only when the declaration it reads
  still names the same driver and matches the record, as a restart checks. A restart whose read of
  the index was refused is made again whole: it reads the index, then the entry the index names. A
  pass whose read of the index was refused is run again with a copy of the directory's cap and its
  path, which a `BIND_DRIVERS` pass deletes once it ends, and binds the records still unbound. An
  entry whose walk failed in a pass is walked to again with such a copy, under the digest the index
  its pass read holds for it. Each retry runs as a restart runs, in a settle batch of its own on the
  control thread, counted a registry job while it runs, so a `QUERY_DEVICE` that would find no
  driver waits for its settle, and its instance is served at the class's next ordinal.
- **The record.** A start's record is bound at its first refused create, so no drivers-directory,
  `BIND_DRIVERS` or hotplug pass takes it while its retry is pending; a restart's is bound
  throughout. A retry whose record was removed meanwhile, or is leaving (a hotplug removal, or a
  function a wake found gone), is not made, its read of the index included, and its caps are
  released. Once the retries are given up the record stays
  bound with no driver. A pass whose read of the index was refused leaves its records unbound
  meanwhile, for it or any pass to bind, and once its retries are given up no driver of the
  directory is read. An entry whose walk, or whose read by procmgr, a pass could not complete for
  such a reason is walked to and read again on the same delays, and its driver then binds the
  records still unbound that its declaration matches. The pass binds its other entries' drivers
  without it, so a driver of the same pass that also matches one of those records (one the unread
  entry would have outranked, or tied with) binds it first, for the boot, as can a driver of a later
  pass.
- **Which starts.** Every start from a drivers directory: the drivers-directory pass, a
  `BIND_DRIVERS` pass, a hot-added function's bind (the hotplug add job binds through the
  drivers-directory pass), and every restart. A boot-pass start is not retried: its binary is a
  boot module, whose cap pins init's donated pool run until the boot pass releases it, and
  procmgr's only refusal of it a later create could outlive is for want of memory, which nothing
  frees while only the bootstrap substrate runs. Its record stays unbound for the drivers-directory
  pass.

### Clients

A client recovers from a restart the same way every time. Its calls on the dead instance fail once
the withdrawal revokes the endpoint, `QUERY_DEVICE` answers `WITHDRAWN` at the dead instance's
ordinal, and its `WATCH_CLASS` watch is signalled at the withdrawal and again when the new instance
is served. A `QUERY_DEVICE` at the next ordinal (`first_device_from`) then waits for the restart's
settle and names the new instance, or answers `NO_DEVICE` when the restart was refused or failed,
when the withdrawal outlasts the query's bound (§ When a driver restarts), and between the retries
of a refused start (§ Create retry), whose served instance signals the watch as any new instance
does. A client re-registers with the new instance whatever it registered with the dead one.
`ipc::refresh_device` is the look a client makes at its class on a signal. The `std` clients that
follow a class for their run (the terminal, gdbstub and debug-echo) do it through
[shared/device-tracker](../../../shared/device-tracker/README.md), whose crate documentation states
the contract they keep; logd's sinks and entropyd re-resolve this way in their own loops.

### Root disk

The driver of the disk the root filesystem sits on is not restarted: its loss is fatal
([docs/boot-media.md](../../../docs/boot-media.md); vfsd ends on the loss of the root's disk,
[services/vfsd/docs/namespace-composition.md](../../vfsd/docs/namespace-composition.md) § Driver
death and device loss). vfsd declines that driver's restart with `DECLINE_RESTART` on its `block`
class SEND once it has mounted the root, before it serves anything. devmgr marks the served driver,
and its death is then withdrawn and not restarted. devmgr refuses the request once
`SET_DRIVERS_DIR` has arrived: from then a restart can happen and reads the mark, so the marks are
sealed, and no class SEND holder can switch off a driver's restart once restarts are possible.

---

## Summarized By

[Device Tree Parsing](../../../core/boot/docs/dtb.md),
[Capability Model](../../../docs/capability-model.md),
[Device Management](../../../docs/device-management.md),
[Power Management](../../../docs/power-management.md),
[Supervision](../../../docs/supervision.md), [services/devmgr/README.md](../README.md),
[services/drivers/README.md](../../drivers/README.md),
[services/drivers/cmos/README.md](../../drivers/cmos/README.md),
[Driver Model](../../drivers/docs/driver-model.md),
[services/drivers/framebuffer/README.md](../../drivers/framebuffer/README.md),
[services/drivers/goldfish-rtc/README.md](../../drivers/goldfish-rtc/README.md),
[services/drivers/serial/README.md](../../drivers/serial/README.md),
[services/drivers/test-dma/README.md](../../drivers/test-dma/README.md),
[services/drivers/test-fault/README.md](../../drivers/test-fault/README.md),
[services/drivers/virtio/blk/README.md](../../drivers/virtio/blk/README.md),
[services/drivers/virtio/console/README.md](../../drivers/virtio/console/README.md),
[services/drivers/virtio/input/README.md](../../drivers/virtio/input/README.md),
[services/init/README.md](../../init/README.md),
[init Bootstrap Stages](../../init/docs/bootstrap.md),
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md),
[services/pwrmgr/README.md](../../pwrmgr/README.md)
