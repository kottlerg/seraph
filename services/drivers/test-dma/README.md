# test-dma

Test-only driver for QEMU's `edu` device (PCI `1234:11e8`), which xtask attaches only to a test
launch (`cargo xtask run --test-devices`), behind the IOMMU when one is attached. The driver carries
a declaration (PCI `1234:11e8`, class `test-dma`, an optional interrupt asking for one MSI vector,
DMA with a 28-bit address width, no reset, instance limit 1, auxiliary tier) in the ELF note section
`.note.seraph.driver`, and devmgr binds it to the `edu` device in its drivers-directory pass at
`SET_DRIVERS_DIR` (see [driver-binding.md](../../../docs/driver-binding.md)). devmgr gives the
device its DMA grant, attaching it to its IOMMU domain where a remapping unit translates it, turns
on its memory decode and bus mastering, and spawns this driver with the resource list of
`driver_binding::resources`: the `Mmio` cap of BAR 0, whole, the `Interrupt` cap of the device's one
MSI vector (its wired line where devmgr cannot give MSI), then the end round with the service
endpoint, the devmgr query cap, and the device's DMA capability.

The driver checks the device's identification register, binds its interrupt to a notification of its
own (`SYS_IRQ_REGISTER`), reports ready, and answers `ipc::test_dma_labels::INTERRUPT_PROBE`,
`INTERRUPT_CHURN`, `FIXTURE_EXIT`, `DMA_PROBE`, `MSI_FORGE`, `DMA_STREAM_START`, `DMA_STREAM_COUNT`,
`DMA_STREAM_STOP`, `DMA_SEND_COPY`, `INTERRUPT_COPY` and `REGISTERS_COPY`. The interrupt probe has
the device raise its interrupt (register `0x60`), waits for the notification for at most
`test_dma_labels::INTERRUPT_WAIT_MS`, acknowledges it at the device (register `0x64`) and with
`SYS_IRQ_ACK`, and reports whether it was delivered and the kind of interrupt the driver holds.
`ipc::test_dma_labels::INTERRUPT_CHURN` has a thread of the driver raise and acknowledge the
interrupt in a loop while the driver deletes its bound `Interrupt` cap, then, in a second case, its
notification's last cap and the binding's cap. Before each case it derives a spare copy of the cap;
after it, it binds the spare to a new notification and runs the interrupt probe through it. It
reports the cases whose next binding received the interrupt, the kind of interrupt, and the raises
the loop made. `ipc::test_dma_labels::FIXTURE_EXIT` has the driver reply, raise the interrupt and
leave it raised, and exit after `test_dma_labels::EXIT_DELAY_MS`, so devmgr withdraws the driver and
releases the device, freeing its message-signaled target, with the interrupt asserted. No driver
serves the class afterwards. The driver takes one page of memory at its start, which the DMA probe,
the forged-message probe and the DMA stream map in turn, so its requests take no memory of their
own. The DMA probe maps the page for the device (`DMA_MAP`), has the device's DMA engine copy a
pattern from the page into its 4 KiB buffer and back to the page's second half, unmaps the page
(`DMA_UNMAP`), clears the second half, and has the device copy its buffer to the same device address
once more. It reports whether the mapped copies arrived, whether the copy after the unmap reached
the page, and the device address. Where an IOMMU confines the device that last copy is stopped and
the IOMMU records a fault. The driver then asks devmgr for its device's faults
(`devmgr_dma_labels::DMA_FAULTS`) until the stopped copy is counted, for at most
`test_dma_labels::FAULT_WAIT_MS`, and reports with the probe whether an IOMMU confines the device,
the fault count, the count before the stopped copy, and the latest fault's IOVA. The fixture
declares 28 address bits, so with no IOMMU a page above 256 MiB is not copied to; the test launch
widens the device's DMA mask to 32 bits so its engine reaches the interrupt addresses.
`ipc::test_dma_labels::MSI_FORGE` runs where an IOMMU confines the device and the driver holds an
MSI vector. It reads the vector's message (`SYS_CAP_INFO` with `CAP_INFO_IRQ_MSG_ADDRESS` and
`CAP_INFO_IRQ_MSG_DATA`) and has the device's DMA engine write that message to its own address,
which must reach the driver's notification, then to a forged address, which must not. On riscv64 the
forged address is the interrupt file page beside the target's, which the device's domain does not
map; the IOMMU blocks the write and devmgr counts the fault for the device at that page, which the
driver waits for through `DMA_FAULTS`. On x86_64 the message must be remappable (address bit 4) and
the forged address is a remappable message naming handle `0xFFFF`, which no remapping table entry
holds; QEMU records no requester id for a fault the DMA engine's write raises, so devmgr cannot
attribute it and the check is non-delivery. An unconfined device makes no forged write.
`ipc::test_dma_labels::DMA_STREAM_START` maps the page for the device, which stays mapped, and
starts a thread that loops: it writes a fresh pattern, derived from the round number, to the page's
first half, has the device copy it into its buffer and back to the page's second half, and checks
it; a round whose copy does not arrive or whose transfer does not complete counts as failed. It
replies with whether the stream started (not when the page's device address lies past the device's
28-bit reach), the device address, whether an IOMMU confines the device, and the faults devmgr has
taken for it. `DMA_STREAM_COUNT` reports the rounds that arrived and failed so far;
`DMA_STREAM_STOP` ends the thread after its round, unmaps the page, and reports the rounds, the
device address, and the faults. While a stream runs the driver refuses `DMA_PROBE`,
`INTERRUPT_PROBE`, `INTERRUPT_CHURN` and `MSI_FORGE`. `DMA_SEND_COPY` replies with a copy of the
driver's SEND on devmgr's DMA endpoint, through which svctest checks that endpoint's request gate.
`INTERRUPT_COPY` replies with a copy of the driver's `Interrupt` cap, and `REGISTERS_COPY` with one
of its registers' `Mmio` cap, by which svctest checks that devmgr's withdrawal of the driver ends
each copy and all derived from it. The driver waits for every transfer by reading the device's
command register with a sleep between reads, never a yield: it runs at the auxiliary driver level,
above logd and svctest, and on one CPU a loop that never blocked would hold the CPU from them, under
a stream until svctest, which it starves, stopped it.

[svctest](../../svctest/README.md)'s DMA confinement, MSI delivery, forge, and churn, IOMMU driver
restart, and MSI release phases reach it through the `test-dma` class (`QUERY_DEVICE`) and drive it.

---

## Source Layout

```
test-dma/
├── Cargo.toml
├── README.md
└── src/
    └── main.rs            # Bootstrap, edu register access, the interrupt and DMA probes,
                           #   the MSI forge, the interrupt churn, the fixture exit
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/device-management.md](../../../docs/device-management.md) | DMA authorisation, IOMMU discovery and programming, interrupt delivery |
| [devmgr Responsibilities](../../devmgr/docs/responsibilities.md) | Driver settle, withdrawal, and the DMA endpoint |

---

## Summarized By

[Testing](../../../docs/testing.md), [services/drivers/README.md](../README.md),
[services/svctest/README.md](../../svctest/README.md)
