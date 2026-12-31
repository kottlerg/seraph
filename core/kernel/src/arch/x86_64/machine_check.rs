// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/machine_check.rs

//! Machine checks: the hardware errors a CPU reports by `#MC`.
//!
//! `CR4.MCE` is clear after a reset, and a machine check while it is clear
//! shuts the processor down, which resets the machine with nothing printed. So
//! every CPU, once its IDT is loaded and its per-CPU pointer installed, turns on
//! the error reporting of its machine-check banks and sets the bit
//! ([`enable_this_cpu`]): the boot CPU in `interrupts::init_bsp_local`, every
//! other CPU, and each that starts again after a stop or a sleep, in
//! `interrupts::init_ap`. The `#MC` handler halts the CPU that takes one,
//! whatever it interrupted, and prints what its banks hold ([`report`]).

/// `CPUID.01H:EDX[7]`: the CPU has `#MC` and `CR4.MCE`.
const CPUID_MCE: u32 = 1 << 7;

/// `CPUID.01H:EDX[14]`: the CPU has the machine-check banks and their MSRs.
const CPUID_MCA: u32 = 1 << 14;

/// `CPUID.80000007H:EBX[3]` (AMD): the banks' registers lie at
/// [`Layout::Scalable`].
const CPUID_SCALABLE_MCA: u32 = 1 << 3;

/// `CR4.MCE` (bit 6): a machine check raises `#MC` instead of a shutdown.
#[cfg(not(test))]
const CR4_MCE: u64 = 1 << 6;

/// `IA32_MCG_CAP`: the bank count in bits \[7:0\], [`CAP_CTL`].
const MCG_CAP: u32 = 0x179;

/// `IA32_MCG_CAP` bit 8: [`MCG_CTL`] exists.
const CAP_CTL: u64 = 1 << 8;

/// `IA32_MCG_STATUS`: the state of the machine check being handled.
#[cfg(not(test))]
const MCG_STATUS: u32 = 0x17A;

/// `IA32_MCG_CTL`: turns the reporting of the CPU's features on.
const MCG_CTL: u32 = 0x17B;

/// `MCi_STATUS` bit 63: the bank holds an error.
const STATUS_VALID: u64 = 1 << 63;

/// `MCi_STATUS` bit 59: `MCi_MISC` holds more on it.
const STATUS_MISC_VALID: u64 = 1 << 59;

/// `MCi_STATUS` bit 58: `MCi_ADDR` holds its address.
const STATUS_ADDRESS_VALID: u64 = 1 << 58;

/// `MCA_CONFIG` bit 32, `McaXEnable`: software uses the scalable registers. In a
/// bank where it is clear, an error that raises `#MC` resets the machine instead.
const CONFIG_ACKNOWLEDGE: u64 = 1 << 32;

/// The MSRs of this module, on the CPU that runs or in a host test's table.
trait Msrs
{
    fn read(&self, msr: u32) -> u64;
    fn write(&mut self, msr: u32, value: u64);
}

/// Where a CPU's banks lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout
{
    /// From MSR 400H, on every CPU without scalable MCA.
    Legacy,
    /// AMD's scalable MCA: from MSR `C000_2000H`.
    Scalable,
}

/// The registers of a CPU's banks: `MCi_CTL`, `MCi_STATUS`,
/// `MCi_ADDR` and `MCi_MISC` in this order, then in a scalable bank
/// `MCA_CONFIG`, from `first` for bank 0 and `stride` further for each next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Banks
{
    first: u32,
    stride: u32,
    count: u32,
    layout: Layout,
}

impl Banks
{
    /// The banks of a CPU with this `IA32_MCG_CAP`. The legacy range ends before
    /// MSR 480H, so it holds 32 banks; the scalable one holds every bank the
    /// register can count.
    fn of(cap: u64, layout: Layout) -> Self
    {
        let (first, stride, most) = match layout
        {
            Layout::Legacy => (0x400, 4, 32),
            Layout::Scalable => (0xC000_2000, 0x10, 0xFF),
        };
        Self {
            first,
            stride,
            count: ((cap & 0xFF) as u32).min(most),
            layout,
        }
    }

    // `bank` is below `count`, so no register's number wraps.
    const fn control(self, bank: u32) -> u32
    {
        self.first.wrapping_add(self.stride.wrapping_mul(bank))
    }

    const fn status(self, bank: u32) -> u32
    {
        self.control(bank).wrapping_add(1)
    }

    const fn address(self, bank: u32) -> u32
    {
        self.control(bank).wrapping_add(2)
    }

    const fn misc(self, bank: u32) -> u32
    {
        self.control(bank).wrapping_add(3)
    }

    /// `MCA_CONFIG`, which only a scalable bank has.
    const fn config(self, bank: u32) -> Option<u32>
    {
        match self.layout
        {
            Layout::Legacy => None,
            Layout::Scalable => Some(self.control(bank).wrapping_add(4)),
        }
    }
}

/// The error a bank holds. An address or a `misc` the bank marks as not valid
/// is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held
{
    bank: u32,
    status: u64,
    address: u64,
    misc: u64,
}

/// The error `bank` holds, if it holds one. Its address and `misc` registers
/// are read only where the status marks them valid: they need not exist
/// otherwise.
fn held(msrs: &impl Msrs, banks: Banks, bank: u32) -> Option<Held>
{
    let status = msrs.read(banks.status(bank));
    if status & STATUS_VALID == 0
    {
        return None;
    }
    let marked = |valid: u64, msr: u32| {
        if status & valid != 0
        {
            msrs.read(msr)
        }
        else
        {
            0
        }
    };
    Some(Held {
        bank,
        status,
        address: marked(STATUS_ADDRESS_VALID, banks.address(bank)),
        misc: marked(STATUS_MISC_VALID, banks.misc(bank)),
    })
}

/// Turn on every bank's error reporting and empty the bank, giving `found` the
/// error it held from before (a bank keeps its error over a warm reset).
fn arm(msrs: &mut impl Msrs, cap: u64, banks: Banks, mut found: impl FnMut(Held))
{
    if cap & CAP_CTL != 0
    {
        msrs.write(MCG_CTL, u64::MAX);
    }
    for bank in 0..banks.count
    {
        if let Some(error) = held(msrs, banks, bank)
        {
            found(error);
        }
        if let Some(config) = banks.config(bank)
        {
            let value = msrs.read(config) | CONFIG_ACKNOWLEDGE;
            msrs.write(config, value);
        }
        msrs.write(banks.control(bank), u64::MAX);
        msrs.write(banks.status(bank), 0);
    }
}

/// The CPU's own MSRs.
#[cfg(not(test))]
struct ThisCpu(());

#[cfg(not(test))]
impl ThisCpu
{
    /// # Safety
    /// Ring 0, on a CPU with [`CPUID_MCA`], with interrupts disabled for as
    /// long as the value is used, and it is given only the MSRs of this module
    /// that the CPU enumerates.
    const unsafe fn new() -> Self
    {
        Self(())
    }
}

#[cfg(not(test))]
impl Msrs for ThisCpu
{
    fn read(&self, msr: u32) -> u64
    {
        // SAFETY: ring 0, and the CPU has the MSR (`new`'s contract).
        unsafe { super::cpu::read_msr(msr) }
    }

    fn write(&mut self, msr: u32, value: u64)
    {
        // SAFETY: as for the read. Only control registers, every value of which
        // is valid, a status register, which takes 0, and a configuration as it
        // was read with one defined bit set are written; none reaches memory.
        unsafe { super::cpu::write_msr(msr, value) };
    }
}

/// The features of leaf 01H's EDX, and where the banks lie.
#[cfg(not(test))]
fn features() -> (u32, Layout)
{
    let scalable = super::cpu::cpuid(0x8000_0000).0 >= 0x8000_0007
        && super::cpu::cpuid(0x8000_0007).1 & CPUID_SCALABLE_MCA != 0;
    let layout = if scalable
    {
        Layout::Scalable
    }
    else
    {
        Layout::Legacy
    };
    (super::cpu::cpuid(1).3, layout)
}

/// Turn machine checks on for this CPU: every bank reports its errors and is
/// empty, and a machine check raises `#MC`. Prints an error a bank held from
/// before. Does nothing on a CPU without `#MC`, and sets `CR4.MCE` alone on one
/// without banks.
///
/// # Safety
/// Ring 0 on the kernel's GDT with its TSS and IDT loaded, since the `#MC` gate
/// switches to IST1, its per-CPU pointer installed, since the report names the
/// CPU, and interrupts disabled.
#[cfg(not(test))]
pub unsafe fn enable_this_cpu()
{
    let (features, layout) = features();
    if features & CPUID_MCE == 0
    {
        return;
    }
    if features & CPUID_MCA != 0
    {
        // SAFETY: ring 0 with interrupts disabled (contract); the CPU has the
        // banks, and only those `IA32_MCG_CAP` counts are named below.
        let mut msrs = unsafe { ThisCpu::new() };
        let cap = msrs.read(MCG_CAP);
        arm(&mut msrs, cap, Banks::of(cap, layout), |error| {
            crate::kprintln!(
                warn: "machine check: from before, cpu={} bank={} status={:#018x}",
                super::cpu::current_cpu(),
                error.bank,
                error.status,
            );
            // The other two can be physical addresses or kernel VAs
            // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
            // diagnostics).
            crate::kprintln_serial!(
                warn: "  bank {}: addr={:#018x}  misc={:#018x}",
                error.bank,
                error.address,
                error.misc,
            );
        });
    }
    // SAFETY: ring 0; CPUID enumerates the bit.
    unsafe { super::cpu::write_cr4(super::cpu::read_cr4() | CR4_MCE) };
}

/// Print what this CPU's banks hold, for an `#MC`, before the exception report.
/// The lines go to the serial port only, since an address can be physical or a
/// kernel VA (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
/// diagnostics), and take no lock: a machine check can interrupt the holder of
/// the console's, for which the exception report waits. The banks and
/// `IA32_MCG_STATUS` are left as they are: the CPU halts, and a bank keeps its
/// error over a warm reset, after which the next kernel prints it. Prints
/// nothing on a CPU without banks.
///
/// # Safety
/// Ring 0 with this CPU's per-CPU pointer installed and interrupts disabled.
#[cfg(not(test))]
pub(super) unsafe fn report()
{
    let (features, layout) = features();
    if features & CPUID_MCA == 0
    {
        return;
    }
    // SAFETY: ring 0 with interrupts disabled (contract); the CPU has the
    // banks, and only those `IA32_MCG_CAP` counts are named below.
    let msrs = unsafe { ThisCpu::new() };
    crate::kprintln_nmi!(
        emergency: "MACHINE CHECK: cpu={} mcg_status={:#x}",
        super::cpu::current_cpu(),
        msrs.read(MCG_STATUS),
    );
    let banks = Banks::of(msrs.read(MCG_CAP), layout);
    for error in (0..banks.count).filter_map(|bank| held(&msrs, banks, bank))
    {
        crate::kprintln_nmi!(
            emergency: "  bank {}: status={:#018x}  addr={:#018x}  misc={:#018x}",
            error.bank,
            error.status,
            error.address,
            error.misc,
        );
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use super::*;

    /// A CPU's MSRs: a read of one it lacks fails the test, as it raises `#GP`.
    struct Table
    {
        words: BTreeMap<u32, u64>,
        read: RefCell<Vec<u32>>,
    }

    impl Table
    {
        fn with(words: &[(u32, u64)]) -> Self
        {
            Self {
                words: words.iter().copied().collect(),
                read: RefCell::default(),
            }
        }
    }

    impl Msrs for Table
    {
        fn read(&self, msr: u32) -> u64
        {
            self.read.borrow_mut().push(msr);
            *self.words.get(&msr).expect("an MSR the CPU has")
        }

        fn write(&mut self, msr: u32, value: u64)
        {
            *self.words.get_mut(&msr).expect("an MSR the CPU has") = value;
        }
    }

    // Defect guarded: a register outside the banks the CPU counts raises #GP at
    // boot, before a machine check could be reported.
    #[test]
    fn the_banks_lie_where_each_layout_puts_them()
    {
        let legacy = Banks::of(0x10A, Layout::Legacy);
        assert_eq!(legacy.count, 10);
        assert_eq!((legacy.control(0), legacy.status(0)), (0x400, 0x401));
        assert_eq!((legacy.address(9), legacy.misc(9)), (0x426, 0x427));
        // The last MSR of the legacy range is 47FH.
        assert_eq!(
            Banks::of(0xFF, Layout::Legacy).misc(Banks::of(0xFF, Layout::Legacy).count - 1),
            0x47F
        );

        let scalable = Banks::of(0x40, Layout::Scalable);
        assert_eq!(scalable.count, 64);
        assert_eq!(
            (scalable.control(0), scalable.status(0)),
            (0xC000_2000, 0xC000_2001)
        );
        assert_eq!(
            (scalable.address(63), scalable.misc(63)),
            (0xC000_23F2, 0xC000_23F3)
        );
    }

    // Defect guarded: a bank whose control stays clear reports no error, and one
    // that keeps an old error reports it as the next machine check's.
    #[test]
    fn arming_turns_every_bank_on_and_gives_what_it_held()
    {
        let old = STATUS_VALID | STATUS_ADDRESS_VALID | 0x135;
        // Bank 1 has no address or misc register, which its status says.
        let mut msrs = Table::with(&[
            (MCG_CTL, 0),
            (0x400, 0),
            (0x401, old),
            (0x402, 0x1234_5000),
            (0x404, 0),
            (0x405, 0x135),
        ]);
        let mut found = Vec::new();
        arm(
            &mut msrs,
            CAP_CTL | 2,
            Banks::of(CAP_CTL | 2, Layout::Legacy),
            |error| found.push(error),
        );
        assert_eq!(
            found,
            [Held {
                bank: 0,
                status: old,
                address: 0x1234_5000,
                misc: 0
            }]
        );
        assert_eq!(msrs.words[&MCG_CTL], u64::MAX);
        assert_eq!(
            (msrs.words[&0x400], msrs.words[&0x404]),
            (u64::MAX, u64::MAX)
        );
        assert_eq!((msrs.words[&0x401], msrs.words[&0x405]), (0, 0));
    }

    // Defect guarded: a scalable bank not acknowledged resets the machine where it
    // would raise #MC, and one that loses its other settings reports otherwise than
    // the firmware set it to.
    #[test]
    fn arming_acknowledges_every_scalable_bank_and_keeps_its_settings()
    {
        let mut msrs = Table::with(&[
            (0xC000_2000, 0),
            (0xC000_2001, 0),
            (0xC000_2004, 0x125),
            (0xC000_2010, 0),
            (0xC000_2011, 0),
            (0xC000_2014, 0),
        ]);
        arm(&mut msrs, 2, Banks::of(2, Layout::Scalable), |_| {
            panic!("no bank holds an error")
        });
        assert_eq!(
            (msrs.words[&0xC000_2004], msrs.words[&0xC000_2014]),
            (CONFIG_ACKNOWLEDGE | 0x125, CONFIG_ACKNOWLEDGE)
        );
        assert_eq!(
            (msrs.words[&0xC000_2000], msrs.words[&0xC000_2010]),
            (u64::MAX, u64::MAX)
        );
    }

    // Defect guarded: MCG_CTL written on a CPU that lacks it raises #GP.
    #[test]
    fn arming_writes_mcg_ctl_only_where_the_cpu_has_it()
    {
        let mut msrs = Table::with(&[(0x400, 0), (0x401, 0)]);
        arm(&mut msrs, 1, Banks::of(1, Layout::Legacy), |_| {
            panic!("no bank holds an error")
        });
        assert_eq!(msrs.words[&0x400], u64::MAX);
        assert_eq!(*msrs.read.borrow(), [0x401]);
    }
}
