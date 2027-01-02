// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/build.rs

//! Build command: cross-compile Seraph components and populate the sysroot.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Context, Result, bail};

use crate::arch::Arch;
use crate::built_from::{self, Installs};
use crate::cli::{BuildArgs, BuildComponent};
use crate::context::{Context as BuildContext, Profile};
use crate::layers::{self, Layer};
use crate::rust_src;
use crate::shadow_stack_check;
use crate::stack_sizes;
use crate::symbolize::store::{self, Store};
use crate::sysroot;
use crate::util::{find_llvm_objcopy, run_cmd, step};

// ── Component classification ──────────────────────────────────────────────────

/// Build profile for a component.
///
/// Determines the target triple and the `-Z build-std` component list.
/// The bootloader is special-cased — see [`build_boot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuildProfile
{
    /// The microkernel itself. Kernel triple, `core+alloc+compiler_builtins`.
    Kernel,
    /// Low-level userspace that bootstraps std or stays on core+alloc
    /// deliberately (init, procmgr, ktest). Kernel triple,
    /// `core+alloc+compiler_builtins`.
    LowLevelUser,
    /// Std-enabled userspace service. Uses `user_target_triple` +
    /// `core+alloc+std+panic_abort` through the overlaid ruststd mirror.
    StdUser,
}

/// Where the built binary is installed in the sysroot.
///
/// Mirrors the repo's source-tree shape: a service under `services/<x>/`
/// installs under `/system/services/`, a crate under `apps/<x>/` under
/// `sysroot/programs/`, as the base apps' input, which no image holds. The test
/// features (harnesses, per-program testers, and the fixtures of
/// `services/fixtures/<x>/`) install under `/system/tests/`, their own
/// Seraph-native tree rather than borrowed FHS spelling.
#[derive(Clone, Copy, Debug)]
enum InstallDest
{
    /// Installed under `sysroot/system/kernel/<install_name>`: only the kernel ELF,
    /// signed there, which every pack copies to `\EFI\seraph\kernel` on the
    /// ESP for the bootloader to load (`xtask/src/esp.rs`). Init, ktest, and
    /// the userspace modules live under [`Self::Services`] and
    /// [`Self::Tests`], and reach the ESP through the bundle
    /// (`xtask/src/bundle.rs`).
    Kernel,
    /// Installed under `sysroot/system/services/<install_name>`. Holds the
    /// non-driver, non-fs userspace components sourced from
    /// `services/<x>/` (init, procmgr, memmgr, devmgr, blockd, vfsd,
    /// svcmgr, logd, pwrmgr, acpid, timed, entropyd).
    Services,
    /// Installed under `sysroot/system/services/drivers/<install_name>`.
    /// Holds device drivers sourced from `services/drivers/<x>/`
    /// (cmos-rtc, goldfish-rtc, virtio-blk). Grouping anticipates
    /// future per-component namespace attenuation: devmgr / init can
    /// be confined to walking `/system/services/drivers/` rather than the
    /// whole `/system/services/` tree.
    ServicesDrivers,
    /// Installed under `sysroot/system/services/fs/<install_name>`. Holds
    /// filesystem drivers sourced from `services/fs/<x>/` (fatfs).
    /// Grouped for the same future-attenuation reason as
    /// [`Self::ServicesDrivers`] — vfsd is the sole spawner of fs
    /// drivers and can be confined to `/system/services/fs/`.
    ServicesFs,
    /// Installed under `sysroot/programs/<install_name>` — the userspace
    /// programs sourced from `apps/<x>/`, as the input the pack seals
    /// into the base apps (`crate::apps::base`), which no image holds.
    Programs,
    /// Installed under `sysroot/system/tests/<install_name>` — the test
    /// harnesses (kernel-surface `ktest`, service-surface `svctest`,
    /// programs-surface orchestrator `usertest`) and the `ubench`
    /// benchmark suite.
    /// svcmgr does not scan this path; harness recipes live in
    /// `rootfs/system/config/svcmgr/tests/`. See
    /// docs/testing.md § Sysroot layout.
    Tests,
    /// Installed under `sysroot/system/tests/programs/<install_name>` —
    /// per-program tester binaries discovered by the `usertest`
    /// orchestrator. See docs/testing.md § Sysroot layout.
    TestsPrograms,
    /// Installed under `sysroot/system/tests/fixtures/<install_name>` — the test
    /// fixtures that run as services, sourced from
    /// `services/fixtures/<x>/` (`service-modes`, `debug-echo`,
    /// `hotplug-check`). See docs/testing.md § Sysroot layout.
    TestsFixtures,
    /// Installed under `sysroot/system/tests/fixtures/programs/<install_name>` —
    /// the test fixtures that run as programs, sourced from
    /// `services/fixtures/<x>/`: the `programs` component keeps their
    /// program signing role. See docs/testing.md § Sysroot layout.
    TestsFixturesPrograms,
    /// Installed under `sysroot/system/tests/drivers/<install_name>` — test-only
    /// drivers no drivers-directory pass of the boot lists, which devmgr
    /// binds only on svctest's `BIND_DRIVERS` with a cap on that directory.
    /// See docs/testing.md § Sysroot layout.
    TestsDrivers,
}

/// Static description of a single buildable component (other than boot).
struct Spec
{
    /// Cargo package/bin name. The cargo invocation uses this for both
    /// `-p` and `--bin`; cargo writes the binary at `target/.../<name>`.
    name: &'static str,
    /// Filename under [`InstallDest`]. When `None`, equals [`Spec::name`]
    /// — the long-standing default for every production component. Set
    /// to `Some(...)` only when the install filename differs from the
    /// cargo crate name (per-program testers: crate `hello-tester` →
    /// installs as `/system/tests/programs/hello`).
    install_name: Option<&'static str>,
    profile: BuildProfile,
    dest: InstallDest,
    /// If `Some`, only build/install this component when the active arch
    /// matches. Used by per-arch HW drivers (CMOS on x86-64, goldfish RTC
    /// on RISC-V) whose source is architecture-specific.
    arch_only: Option<Arch>,
}

impl Spec
{
    /// Filename of the installed binary under [`Spec::dest`].
    fn install_name(&self) -> &'static str
    {
        self.install_name.unwrap_or(self.name)
    }
}

/// Every buildable component except `boot`. Order matters for `All` builds:
/// kernel → init → ktest → procmgr → dependent services → rootfs binaries.
const SPECS: &[Spec] = &[
    Spec {
        name: "kernel",
        install_name: None,
        profile: BuildProfile::Kernel,
        dest: InstallDest::Kernel,
        arch_only: None,
    },
    Spec {
        name: "init",
        install_name: None,
        profile: BuildProfile::LowLevelUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "ktest",
        install_name: None,
        profile: BuildProfile::LowLevelUser,
        dest: InstallDest::Tests,
        arch_only: None,
    },
    Spec {
        name: "procmgr",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "memmgr",
        install_name: None,
        profile: BuildProfile::LowLevelUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "devmgr",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "blockd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "vfsd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "virtio-blk",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    Spec {
        name: "virtio-input",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    Spec {
        name: "virtio-rng",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    // The debug port's driver: devmgr spawns it only for a virtio-console
    // device, which a launch attaches only with `--debug-port`.
    Spec {
        name: "virtio-console",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    Spec {
        name: "serial",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    Spec {
        name: "framebuffer",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    Spec {
        name: "cmos-rtc",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: Some(Arch::X86_64),
    },
    // The TPM 2.0 driver: devmgr binds it to the ACPI `MSFT0101` device, an
    // x86-64 PC Client TPM, which a launch attaches only for the `tpm` case.
    Spec {
        name: "tpm",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: Some(Arch::X86_64),
    },
    Spec {
        name: "goldfish-rtc",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: Some(Arch::Riscv64),
    },
    // Test-only fault-injection driver for QEMU's `pci-testdev`, which a
    // launch attaches only with `--test-devices`, exercising devmgr's
    // on-demand bind, settle bound, mid-bootstrap teardown, and driver
    // withdrawal; devmgr binds it only on svctest's `BIND_DRIVERS`.
    Spec {
        name: "test-fault",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsDrivers,
        arch_only: None,
    },
    // Test-only driver for QEMU's `edu` DMA device, which a launch attaches
    // only with `--test-devices`; devmgr binds it to that device by its
    // declaration at SET_DRIVERS_DIR.
    Spec {
        name: "test-dma",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: None,
    },
    // The VT-d IOMMU driver: a module of the init harness's bundle
    // (`rootfs/system/config/bundle/init.x86_64.list`) devmgr spawns before any
    // DMA-capable driver.
    Spec {
        name: "iommu-vtd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: Some(Arch::X86_64),
    },
    // The RISC-V IOMMU driver: a boot-bundle module, as `iommu-vtd` is.
    Spec {
        name: "iommu-riscv",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesDrivers,
        arch_only: Some(Arch::Riscv64),
    },
    Spec {
        name: "fatfs",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::ServicesFs,
        arch_only: None,
    },
    Spec {
        name: "service-modes",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixtures,
        arch_only: None,
    },
    // The GDB stub: installed on every image, started only on a boot that
    // stages its recipe (`--debug-target` of `run`, the `debug-port` case).
    Spec {
        name: "gdbstub",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    // The debug-port fixture the `debug-port` case stages: it answers fixed GDB
    // remote serial protocol packets on the debug port.
    Spec {
        name: "debug-echo",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixtures,
        arch_only: None,
    },
    // The hotplug fixture the `hotplug` case stages: it waits for the `test-dma`
    // fixture on a hot-added `edu` device and checks its DMA and MSI, its
    // withdrawal at the device's removal, and the device added again.
    Spec {
        name: "hotplug-check",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixtures,
        arch_only: None,
    },
    Spec {
        name: "crashd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "oomd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "swapd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "sessiond",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "sessiond-reader",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "viewd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "terminal",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "svcmgr",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "pwrmgr",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "acpid",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "logd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "timed",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "logdisk",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "entropyd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Services,
        arch_only: None,
    },
    Spec {
        name: "svctest",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Tests,
        arch_only: None,
    },
    Spec {
        name: "usertest",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Tests,
        arch_only: None,
    },
    Spec {
        name: "ubench",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Tests,
        arch_only: None,
    },
    Spec {
        name: "hello",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "hello-tester",
        install_name: Some("hello"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "log-cli",
        install_name: Some("log"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "log-tester",
        install_name: Some("log"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "fb-charset",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "shell",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "shell-tester",
        install_name: Some("shell"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "run",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "run-tester",
        install_name: Some("run"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "ls",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "ls-tester",
        install_name: Some("ls"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "cp",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "cp-tester",
        install_name: Some("cp"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "mv",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "mv-tester",
        install_name: Some("mv"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "mkdir",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "mkdir-tester",
        install_name: Some("mkdir"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "rm",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "rm-tester",
        install_name: Some("rm"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "pwd",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "pwd-tester",
        install_name: Some("pwd"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "echo",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "echo-tester",
        install_name: Some("echo"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "touch",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "touch-tester",
        install_name: Some("touch"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "wc",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "wc-tester",
        install_name: Some("wc"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "grep",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "grep-tester",
        install_name: Some("grep"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "stat",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "stat-tester",
        install_name: Some("stat"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "free",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "free-tester",
        install_name: Some("free"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "uptime",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "uptime-tester",
        install_name: Some("uptime"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "date",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "date-tester",
        install_name: Some("date"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "nproc",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "nproc-tester",
        install_name: Some("nproc"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "cat",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "cat-tester",
        install_name: Some("cat"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "head",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "head-tester",
        install_name: Some("head"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "tail",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::Programs,
        arch_only: None,
    },
    Spec {
        name: "tail-tester",
        install_name: Some("tail"),
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsPrograms,
        arch_only: None,
    },
    Spec {
        name: "fsbench",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "stdiotest",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "spawn-target",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "program-modes",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "leader",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "debugger",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
    Spec {
        name: "crashme",
        install_name: None,
        profile: BuildProfile::StdUser,
        dest: InstallDest::TestsFixturesPrograms,
        arch_only: None,
    },
];

/// The crate names of the spec table, in its order: the components
/// `--component` and `--debug` accept besides `boot` and `all`.
pub(crate) fn spec_names() -> impl Iterator<Item = &'static str>
{
    SPECS.iter().map(|spec| spec.name)
}

/// The spec table's own copy of the crate name `name`, `None` when no entry
/// has it.
pub(crate) fn spec_name(name: &str) -> Option<&'static str>
{
    spec_names().find(|spec| *spec == name)
}

fn spec_for(component: BuildComponent) -> Option<&'static Spec>
{
    match component
    {
        BuildComponent::Boot | BuildComponent::All => None,
        BuildComponent::Spec(name) => SPECS.iter().find(|s| s.name == name),
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Entry point for `cargo xtask build`.
pub fn run(ctx: &BuildContext, args: &BuildArgs) -> Result<()>
{
    sysroot::check_arch(ctx, args.arch)?;
    check_opt_levels(ctx, args)?;
    if !args.skip_lints
    {
        step("Checking formatting");
        crate::util::check_formatting(&ctx.root, &["--all"])?;
        step("Checking log messages");
        crate::log_lint::check(&ctx.root)?;
        clippy_host(ctx)?;
    }

    check_ktest_options(args)?;

    // The sysroot says what it was built from only once the build succeeds.
    let building = built_from::begin_build(
        ctx,
        match args.component
        {
            BuildComponent::All => Installs::Every,
            BuildComponent::Boot | BuildComponent::Spec(_) => Installs::Component,
        },
        crate::run_record::command_line(&ctx.root),
    )?;
    match args.component
    {
        BuildComponent::Boot => build_boot(ctx, args)?,
        BuildComponent::All =>
        {
            build_boot(ctx, args)?;
            build_all_specs(ctx, args)?;
            sysroot::install_rootfs(ctx, args.arch)?;
            // A full build records the init harness, whose bundle every later
            // pack composes until `cargo xtask mkdisk --harness` records
            // another; the pack signs the sysroot and composes the ESP from
            // it.
            sysroot::record_harness(ctx, crate::bundle::Harness::Init)?;
            crate::disk::create_disk_image(ctx, args.arch, crate::disk::DiskLayout::default())?;
        }
        c @ BuildComponent::Spec(_) =>
        {
            let spec = spec_for(c)
                .with_context(|| format!("no build spec registered for component {c:?}"))?;
            build_spec(ctx, args, spec)?;
        }
    }

    sysroot::record_arch(ctx, args.arch)?;
    built_from::end_build(ctx, building)?;
    let profile = args.profile().dir_name();
    step(&format!("Build complete ({}, {})", args.arch, profile));
    Ok(())
}

// ── Bootloader (special-cased: RISC-V objcopy + dual install path) ────────────

/// `RUSTFLAGS` for the UEFI bootloader build and its lint pass, on every
/// architecture.
///
/// Set in place of every config-file `rustflags` and of an inherited
/// `RUSTFLAGS`, which the bootloader build replaces rather than extends;
/// `docs/build-system.md` § Custom Targets says why.
const BOOT_RUSTFLAGS: &str = "-Zunstable-options";

fn build_boot(ctx: &BuildContext, args: &BuildArgs) -> Result<()>
{
    step(&format!(
        "Building bootloader for {} ({})",
        args.arch,
        args.profile().dir_name()
    ));

    // The trust store the bootloader is built with, at a fixed path of the
    // build output (docs/signing.md § Signing).
    let signer = crate::signing::Signer::for_bootloader(ctx, args.arch)?;
    let store = crate::signing::write_boot_store(ctx, &signer)?;
    step(&format!("Trust store: {}", store.display()));

    // Installed at `/system/kernel/boot.efi`; every pack copies it to the ESP
    // (`xtask/src/esp.rs`).
    let boot_dir = ctx.sysroot_kernel();
    fs::create_dir_all(&boot_dir).with_context(|| format!("creating {}", boot_dir.display()))?;
    let dst_boot = ctx.installed_bootloader();
    compile_boot(ctx, args, &store, &dst_boot)?;
    step(&format!("Bootloader: {}", dst_boot.display()));
    // The Authenticode signature UEFI Secure Boot verifies, with the
    // configured db key; with none the bootloader is not signed
    // (docs/signing.md § Secure Boot).
    match crate::secure_boot::DbKey::from_env()?
    {
        Some(key) =>
        {
            crate::secure_boot::sign(&dst_boot, &dst_boot, &key)?;
            step(&format!(
                "Bootloader: Authenticode-signed with {}",
                key.cert.display()
            ));
        }
        None => step(&format!(
            "Bootloader: not Authenticode-signed ({} and {} unset)",
            crate::secure_boot::ENV_SECURE_BOOT_KEY,
            crate::secure_boot::ENV_SECURE_BOOT_CERT
        )),
    }
    keep_boot_symbols(ctx, args)
}

/// Keep the symbols of the bootloader `build_boot` installed in the symbols
/// store, as `/system/kernel/boot.efi`'s: on riscv64 the ELF the flat image is made
/// from, keyed by its build id; on x86-64 the PDB of the PE image, keyed by
/// the image's `CodeView` record (docs/build-system.md § Symbols Store).
fn keep_boot_symbols(ctx: &BuildContext, args: &BuildArgs) -> Result<()>
{
    let out = ctx.cargo_output_dir(args.arch.boot_target_triple(), args.profile());
    let store = Store::at(ctx.symbols_dir());
    let read = |path: &Path| fs::read(path).with_context(|| format!("reading {}", path.display()));
    let kept = if args.arch == Arch::Riscv64
    {
        store.keep_elf(args.arch, BOOTLOADER_INSTALL, &read(&out.join("boot"))?)?
    }
    else
    {
        store.keep_pdb(
            args.arch,
            BOOTLOADER_INSTALL,
            &read(&out.join("boot.efi"))?,
            &read(&out.join("boot.pdb"))?,
        )?
    };
    step(&format!(
        "Bootloader symbols: {}",
        ctx.symbols_dir().join(kept).display()
    ));
    Ok(())
}

/// The bootloader's install path.
const BOOTLOADER_INSTALL: &str = "/system/kernel/boot.efi";

/// Compile the bootloader for `args.arch` in `args`'s profile, embedding the
/// trust store in the file `store`, and write its PE image to `out`; the
/// clippy pass runs first unless `args.skip_lints`. the `signing` case builds a
/// bootloader under a store of its own this way, outside the sysroot.
///
/// # Errors
///
/// When the store's path cannot be resolved or is not UTF-8, when the lint
/// pass or the build fails, when the build's output is missing, or when it
/// cannot be converted or copied to `out`.
pub fn compile_boot(ctx: &BuildContext, args: &BuildArgs, store: &Path, out: &Path) -> Result<()>
{
    let boot_triple = args.arch.boot_target_triple();

    let mut flags = vec![
        "-p",
        "boot",
        "--target",
        boot_triple,
        "-Zbuild-std=core,alloc,compiler_builtins",
        "-Zbuild-std-features=compiler-builtins-mem",
    ];
    if args.profile() == Profile::Release
    {
        flags.push("--release");
    }

    // `core/boot/src/signing.rs` embeds the store from the path
    // `SERAPH_BOOT_TRUST_STORE` names. rustc tracks the file and the
    // variable, so the bootloader rebuilds when the store changes, and only
    // then: `write_boot_store` leaves an unchanged file untouched.
    let store =
        std::path::absolute(store).with_context(|| format!("resolving {}", store.display()))?;
    let store = store
        .to_str()
        .with_context(|| format!("the trust store path {} is not UTF-8", store.display()))?;

    let rustflags = with_linker_script(BOOT_RUSTFLAGS, args.arch.boot_linker_script());
    let env = [
        ("RUSTFLAGS", rustflags.as_str()),
        ("SERAPH_BOOT_TRUST_STORE", store),
    ];
    if !args.skip_lints
    {
        clippy_check_ext(ctx, &flags, &env, None)?;
    }

    let mut cmd = cargo(&ctx.root);
    cmd.arg("build").args(&flags);
    cmd.args(debug_config_flags(args, "boot"));
    cmd.args(opt_level_config_flags(args));
    cmd.envs(env);
    run_cmd(&mut cmd)?;

    if args.arch == Arch::Riscv64
    {
        // RISC-V: cargo produces an ELF; convert to a flat PE32+ binary via
        // llvm-objcopy. The UEFI spec requires a PE32+ image on disk.
        let elf_out = ctx
            .cargo_output_dir(boot_triple, args.profile())
            .join("boot");
        if !elf_out.exists()
        {
            bail!("expected ELF output not found: {}", elf_out.display());
        }
        let objcopy = find_llvm_objcopy()?;
        run_cmd(
            Command::new(&objcopy)
                .args(["-O", "binary"])
                .arg(&elf_out)
                .arg(out),
        )?;
    }
    else
    {
        // x86_64 (and future PE-native archs): cargo produces a .efi PE directly.
        let cargo_out = ctx
            .cargo_output_dir(boot_triple, args.profile())
            .join("boot.efi");
        if !cargo_out.exists()
        {
            bail!("expected EFI output not found: {}", cargo_out.display());
        }
        copy_file(&cargo_out, out)?;
    }
    Ok(())
}

// ── Grouped component build ───────────────────────────────────────────────────

/// Build every non-boot component, one `cargo build` invocation per group
/// of [`spec_groups`]. A single cargo invocation walks the dependency graph
/// once, re-uses one `-Z build-std` cache, and shares fingerprint work
/// across packages — on a no-change tree this turns roughly
/// `N_specs × 5s` of cargo re-entry overhead into one pass per group.
fn build_all_specs(ctx: &BuildContext, args: &BuildArgs) -> Result<()>
{
    let mut std_lint = StdLint::Run;
    for (profile, _, group) in spec_groups(args.arch)?
    {
        build_group(ctx, args, profile, &group, std_lint)?;
        // The std members' lint pass is the same for every group of the
        // profile that builds std, so it runs with the first.
        if profile == BuildProfile::StdUser
        {
            std_lint = StdLint::Skip;
        }
    }
    Ok(())
}

/// Whether a group's build runs the lint pass of the workspace crates std
/// depends on ([`clippy_std_members`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StdLint
{
    Run,
    Skip,
}

/// The components a build of `arch` builds, in the groups of one cargo
/// invocation each: per [`BuildProfile`], the components of each layer
/// apart, lowest layer first, each group in [`SPECS`] order. Cargo unifies
/// the features of a crate over every package of one invocation, so a
/// higher layer built with a lower one could turn on a feature of a crate
/// the lower layer links and change the lower layer's binaries; built
/// apart, a layer's binaries depend on its own manifests and those below
/// it alone (docs/testing.md § Harnesses), which the CI selection relies
/// on (`cargo xtask cells`).
///
/// # Errors
/// A component whose install path no install row of the layer record
/// places.
fn spec_groups(arch: Arch) -> Result<Vec<(BuildProfile, Layer, Vec<&'static Spec>)>>
{
    let mut groups = Vec::new();
    for profile in [
        BuildProfile::Kernel,
        BuildProfile::LowLevelUser,
        BuildProfile::StdUser,
    ]
    {
        for layer in [Layer::Kernel, Layer::Services, Layer::Programs]
        {
            let mut group = Vec::new();
            for spec in SPECS
                .iter()
                .filter(|s| s.profile == profile && arch_refusal(s, arch).is_none())
            {
                if spec_layer(spec)? == layer
                {
                    group.push(spec);
                }
            }
            if !group.is_empty()
            {
                groups.push((profile, layer, group));
            }
        }
    }
    Ok(groups)
}

/// The layer whose harness `spec`'s binary serves, by its install row.
fn spec_layer(spec: &Spec) -> Result<Layer>
{
    let path = install_relative(spec);
    let path = path.to_string_lossy();
    match layers::install_row(&path)
    {
        Some(install) => Ok(install.layer),
        None => bail!(
            "{}: no install row of xtask/src/layers.rs places {path}",
            spec.name
        ),
    }
}

fn build_group(
    ctx: &BuildContext,
    args: &BuildArgs,
    profile: BuildProfile,
    group: &[&Spec],
    std_lint: StdLint,
) -> Result<()>
{
    let (triple, build_std, needs_seraph_rustc) = profile_params(args.arch, profile);
    let names: Vec<&str> = group.iter().map(|s| s.name).collect();

    step(&format!(
        "Building {} ({:?}) for {} ({})",
        names.join(", "),
        profile,
        args.arch,
        args.profile().dir_name()
    ));

    let build_std_flag = format!("-Zbuild-std={build_std}");
    let mut flags: Vec<String> = Vec::new();
    for name in &names
    {
        flags.push("-p".into());
        flags.push((*name).to_string());
        flags.push("--bin".into());
        flags.push((*name).to_string());
    }
    flags.extend(feature_flags(args, &names));
    flags.extend([
        "--target".into(),
        triple.into(),
        build_std_flag,
        "-Zbuild-std-features=compiler-builtins-mem".into(),
    ]);
    if args.profile() == Profile::Release
    {
        flags.push("--release".into());
    }

    let seraph: Option<rust_src::SeraphToolchain> = if needs_seraph_rustc
    {
        Some(
            rust_src::ensure_seraph_toolchain(ctx)
                .context("materialising seraph toolchain mirror")?,
        )
    }
    else
    {
        None
    };

    let flags_ref: Vec<&str> = flags.iter().map(String::as_str).collect();
    let mut env_owned = profile_env(args.arch, profile);
    env_owned.extend(shadow_stack_wrapper(ctx, args.arch, profile)?);
    env_owned.extend(selection_env(args, &names));
    let env: Vec<(&str, &str)> = env_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    if !args.skip_lints
    {
        clippy_check_ext(ctx, &flags_ref, &env, seraph.as_ref())?;
        if std_lint == StdLint::Run
        {
            clippy_std_members(ctx, triple, build_std, args.profile(), seraph.as_ref())?;
        }
    }

    let mut cmd = cargo(&ctx.root);
    cmd.arg("build").args(&flags_ref);
    for &pkg in &names
    {
        cmd.args(debug_config_flags(args, pkg));
    }
    cmd.args(opt_level_config_flags(args));
    cmd.envs(env.iter().copied());
    if let Some(s) = seraph.as_ref()
    {
        s.apply_env(&mut cmd);
    }
    run_cmd(&mut cmd)?;

    // Install each spec's binary from the shared cargo output directory.
    for spec in group
    {
        let cargo_out = ctx.cargo_output_dir(triple, args.profile()).join(spec.name);
        if !cargo_out.exists()
        {
            bail!(
                "expected {} binary not found: {}",
                spec.name,
                cargo_out.display()
            );
        }
        check_kernel_image(args.arch, profile, &cargo_out)?;
        install_spec(ctx, args, spec, &cargo_out)?;
    }

    Ok(())
}

/// The build environment variable that carries a focused ktest build's
/// selection to ktest's compile (`core/ktest/src/cmdline.rs`,
/// `KtestConfig::SELECTED`). [`cargo`] clears it on every invocation, so only
/// `--ktest-only` sets it ([`selection_env`]).
const KTEST_SELECTION_VAR: &str = "SERAPH_KTEST_ONLY";

/// Refuse the ktest and kernel feature options of `args` on a build they
/// cannot apply to: `--ktest-bench-only` or `--ktest-only` with a component
/// other than `all` or `ktest`, the two together, since a bench-only ktest
/// runs no named test a selection could select, and `--sched-stages` with a
/// component other than `all` or `kernel`.
fn check_ktest_options(args: &BuildArgs) -> Result<()>
{
    let builds_ktest = matches!(
        args.component,
        BuildComponent::All | BuildComponent::Spec("ktest")
    );
    if args.ktest_bench_only && args.ktest_only.is_some()
    {
        bail!("--ktest-only and --ktest-bench-only: a bench-only ktest runs no named test");
    }
    if args.ktest_bench_only && !builds_ktest
    {
        bail!("--ktest-bench-only builds ktest: give --component all or --component ktest");
    }
    if args.ktest_only.is_some() && !builds_ktest
    {
        bail!("--ktest-only builds ktest: give --component all or --component ktest");
    }
    let builds_kernel = matches!(
        args.component,
        BuildComponent::All | BuildComponent::Spec("kernel")
    );
    if args.sched_stages && !builds_kernel
    {
        bail!("--sched-stages builds the kernel: give --component all or --component kernel");
    }
    Ok(())
}

/// The environment entry that focuses a build of the components `names` on
/// `--ktest-only`'s selection ([`KTEST_SELECTION_VAR`]) when ktest is among
/// them; `None` otherwise, which leaves the variable cleared.
fn selection_env(args: &BuildArgs, names: &[&str]) -> Option<(&'static str, String)>
{
    args.ktest_only
        .as_ref()
        .filter(|_| names.contains(&"ktest"))
        .map(|selection| (KTEST_SELECTION_VAR, selection.clone()))
}

/// Install `spec`'s link output `cargo_out` at each of its install paths;
/// for ktest, record the build's selection beside it, a bench-only build as
/// [`sysroot::BENCH_KTEST`] ([`sysroot::record_ktest_selection`]), so the
/// record always names the ktest the sysroot holds.
fn install_spec(ctx: &BuildContext, args: &BuildArgs, spec: &Spec, cargo_out: &Path) -> Result<()>
{
    for dst in install_paths(ctx, spec)
    {
        if let Some(parent) = dst.parent()
        {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        install(ctx, args.arch, spec, cargo_out, &dst)?;
        step(&format!("{}: {}", spec.name, dst.display()));
        if spec.name == svctest_fixtures::RELEASE_FIXTURE_SOURCE
        {
            install_release_fixtures(ctx, args.arch, &dst)?;
        }
    }
    if spec.name == "ktest"
    {
        sysroot::record_ktest_selection(&ctx.sysroot, ktest_selection(args))?;
    }
    Ok(())
}

/// Install the release fixtures (`svctest_fixtures::RELEASE_FIXTURES`), each
/// derived from the stripped binary installed at `source` with its release
/// note broken as listed and no other byte changed
/// ([`crate::release_note::derive`]). The pack signs them in the program role
/// by their path, as every fixture under `programs/`.
///
/// # Errors
///
/// `source` cannot be read, a fixture cannot be derived, or a fixture cannot
/// be written.
fn install_release_fixtures(ctx: &BuildContext, arch: Arch, source: &Path) -> Result<()>
{
    let bytes = fs::read(source).with_context(|| format!("reading {}", source.display()))?;
    for fixture in svctest_fixtures::RELEASE_FIXTURES
    {
        let dst = ctx.sysroot.join(fixture.path.trim_start_matches('/'));
        let derived = crate::release_note::derive(&bytes, arch, fixture.defect)
            .with_context(|| format!("deriving {} from {}", fixture.path, source.display()))?;
        fs::write(&dst, derived).with_context(|| format!("writing {}", dst.display()))?;
        step(&format!(
            "{:?} release fixture: {}",
            fixture.defect,
            dst.display()
        ));
    }
    Ok(())
}

/// The selection a ktest build records ([`sysroot::record_ktest_selection`]):
/// [`sysroot::BENCH_KTEST`] for a bench-only build, the `--ktest-only`
/// prefixes for a focused one, and `None` for a ktest that runs every test.
fn ktest_selection(args: &BuildArgs) -> Option<&str>
{
    if args.ktest_bench_only
    {
        Some(sysroot::BENCH_KTEST)
    }
    else
    {
        args.ktest_only.as_deref()
    }
}

/// The cargo feature flags of a build of the components `names`: ktest's
/// `bench-only` feature under `--ktest-bench-only` when ktest is among them,
/// the kernel's `sched-stages` feature under `--sched-stages` when the kernel
/// is, none otherwise.
fn feature_flags(args: &BuildArgs, names: &[&str]) -> Vec<String>
{
    let mut features = Vec::new();
    if args.ktest_bench_only && names.contains(&"ktest")
    {
        features.push("ktest/bench-only");
    }
    if args.sched_stages && names.contains(&"kernel")
    {
        features.push("kernel/sched-stages");
    }
    if features.is_empty()
    {
        return Vec::new();
    }
    vec!["--features".into(), features.join(",")]
}

// ── Single component build ────────────────────────────────────────────────────

/// Why `spec` may not be built for `arch`: it is an [`Spec::arch_only`]
/// component of another architecture. `None` when it may.
fn arch_refusal(spec: &Spec, arch: Arch) -> Option<String>
{
    spec.arch_only.filter(|only| *only != arch).map(|only| {
        format!(
            "{} is built only for {only}, and the build is for {arch}",
            spec.name
        )
    })
}

/// Build a single component per its [`Spec`] and install to the sysroot.
fn build_spec(ctx: &BuildContext, args: &BuildArgs, spec: &Spec) -> Result<()>
{
    if let Some(reason) = arch_refusal(spec, args.arch)
    {
        bail!("{reason}");
    }
    let (triple, build_std, needs_seraph_rustc) = profile_params(args.arch, spec.profile);

    step(&format!(
        "Building {} ({:?}) for {} ({})",
        spec.name,
        spec.profile,
        args.arch,
        args.profile().dir_name()
    ));

    let build_std_flag = format!("-Zbuild-std={build_std}");
    let mut flags: Vec<String> = vec![
        "-p".into(),
        spec.name.into(),
        "--bin".into(),
        spec.name.into(),
        "--target".into(),
        triple.into(),
        build_std_flag,
        "-Zbuild-std-features=compiler-builtins-mem".into(),
    ];
    flags.extend(feature_flags(args, &[spec.name]));
    if args.profile() == Profile::Release
    {
        flags.push("--release".into());
    }

    // StdUser builds materialise the seraph toolchain mirror and point
    // RUSTC at the mirror's rustc wrapper so `-Z build-std` reads our
    // overlay. Clippy additionally needs RUSTC_WORKSPACE_WRAPPER pointed
    // at the mirror's ws-clippy wrapper; see rust_src.rs for why.
    // Default (non-StdUser) builds leave both env vars alone.
    let seraph: Option<rust_src::SeraphToolchain> = if needs_seraph_rustc
    {
        Some(
            rust_src::ensure_seraph_toolchain(ctx)
                .context("materialising seraph toolchain mirror")?,
        )
    }
    else
    {
        None
    };

    let flags_ref: Vec<&str> = flags.iter().map(String::as_str).collect();
    let mut env_owned = profile_env(args.arch, spec.profile);
    env_owned.extend(shadow_stack_wrapper(ctx, args.arch, spec.profile)?);
    env_owned.extend(selection_env(args, &[spec.name]));
    let env: Vec<(&str, &str)> = env_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    if !args.skip_lints
    {
        clippy_check_ext(ctx, &flags_ref, &env, seraph.as_ref())?;
        clippy_std_members(ctx, triple, build_std, args.profile(), seraph.as_ref())?;
    }

    let mut cmd = cargo(&ctx.root);
    cmd.arg("build").args(&flags_ref);
    cmd.args(debug_config_flags(args, spec.name));
    cmd.args(opt_level_config_flags(args));
    cmd.envs(env.iter().copied());
    if let Some(s) = seraph.as_ref()
    {
        // Routes RUSTC + RUSTC_WORKSPACE_WRAPPER through the shim,
        // sets the SERAPH_SHIM_* config (so the shim knows what to
        // exec), and applies RUSTC_BOOTSTRAP=1 — unlocking the unstable
        // features that `-Zbuild-std` and the std overlay's workspace
        // deps (process-abi, syscall, ipc, shmem, log) require:
        // `rustc_private` and `rustc-dep-of-std`. The `seraph` OS is
        // recognised as a std target by the std `build.rs` overlay, so
        // `std` is not `restricted_std`-gated and bins need no feature
        // preamble.
        s.apply_env(&mut cmd);
    }
    run_cmd(&mut cmd)?;

    let cargo_out = ctx.cargo_output_dir(triple, args.profile()).join(spec.name);
    if !cargo_out.exists()
    {
        bail!(
            "expected {} binary not found: {}",
            spec.name,
            cargo_out.display()
        );
    }
    check_kernel_image(args.arch, spec.profile, &cargo_out)?;
    install_spec(ctx, args, spec, &cargo_out)
}

/// Install `spec`'s link output `cargo_out`, built for `arch`, at `dst`, and
/// keep its symbols in the symbols store as those of its install path. Every
/// image procmgr loads is installed stripped ([`install_stripped`]), since
/// procmgr reads an image whole through the filesystem to load it; the
/// kernel, under `/system/kernel`, is installed and kept as linked
/// (docs/build-system.md § Symbols Store).
///
/// # Errors
///
/// The link output carries no build id, [`install_stripped`] fails, or a
/// file cannot be read or written.
fn install(ctx: &BuildContext, arch: Arch, spec: &Spec, cargo_out: &Path, dst: &Path)
-> Result<()>
{
    let install = format!("/{}", install_relative(spec).display());
    let store = Store::at(ctx.symbols_dir());
    if matches!(spec.dest, InstallDest::Kernel)
    {
        let linked =
            fs::read(cargo_out).with_context(|| format!("reading {}", cargo_out.display()))?;
        store.keep_elf(arch, &install, &linked)?;
        return copy_file(cargo_out, dst);
    }
    let kept = install_stripped(cargo_out, dst)?;
    store.keep_elf(arch, &install, &kept)?;
    Ok(())
}

/// Install the link output `linked` at `dst` stripped, and return the file
/// the symbols store keeps for it: the link output as `llvm-objcopy` lays it
/// out, every section kept ([`laid_out`]). The strip ([`strip`]) lays the
/// segments out the same way, so the kept file's program headers are the
/// installed image's, which a debugger reading a process or its core finds
/// at `AT_PHDR` and compares against its executable's before it relocates
/// the image ([`store::same_program_headers`]).
///
/// # Errors
///
/// `llvm-objcopy` fails, the strip changes the build id, the kept file's
/// program headers differ from the installed image's, or a file cannot be
/// read or written.
fn install_stripped(linked: &Path, dst: &Path) -> Result<Vec<u8>>
{
    let kept = laid_out(linked)?;
    strip(linked, dst)?;
    let installed = fs::read(dst).with_context(|| format!("reading {}", dst.display()))?;
    let (ours, theirs) = (store::build_id(&kept), store::build_id(&installed));
    if ours != theirs
    {
        bail!(
            "stripping {} changed its build id: {ours:?} became {theirs:?}",
            linked.display()
        );
    }
    if let Err(reason) = store::same_program_headers(&kept, &installed)
    {
        bail!(
            "the symbols store's file of {} cannot stand for its stripped image: {reason}",
            linked.display()
        );
    }
    Ok(kept)
}

/// The ELF `src` rewritten by `llvm-objcopy` with no option: every section
/// kept, the segments laid out as [`strip`] lays them out. lld places
/// `.comment` between the last `PT_LOAD` and the riscv64
/// `.riscv.attributes` its `PT_RISCV_ATTRIBUTES` segment covers, and
/// `llvm-objcopy` places a segment no other contains right after the one
/// before it, so any rewrite moves that segment's `p_offset`.
fn laid_out(src: &Path) -> Result<Vec<u8>>
{
    let objcopy = find_llvm_objcopy()?;
    let output = Command::new(&objcopy)
        .arg(src)
        .arg("-")
        .output()
        .with_context(|| format!("failed to launch {}", objcopy.display()))?;
    if !output.status.success()
    {
        bail!(
            "{} {} exited with {}: {}",
            objcopy.display(),
            src.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

/// Write `src` to `dst` with `llvm-objcopy --strip-all`, which removes the
/// symbol table, the debug sections and `.comment`, and keeps the segments,
/// the notes and the section headers.
fn strip(src: &Path, dst: &Path) -> Result<()>
{
    let objcopy = find_llvm_objcopy()?;
    run_cmd(Command::new(&objcopy).arg("--strip-all").arg(src).arg(dst))
}

/// `RUSTFLAGS` for the riscv64 kernel build and its lint pass: the
/// workspace's `-Zunstable-options`, since `RUSTFLAGS` replaces the config
/// file's `rustflags`; `-Zemit-stack-sizes`, which writes the
/// `.stack_sizes` section [`check_kernel_image`] reads; the placeholder that
/// `xtask/wrapper-shim`'s `shadow-stack-rustc` replaces for each unit
/// ([`shadow_stack_wrapper`]), which stops a unit that bypasses it; and
/// LLVM's machine outliner off, since a function it makes is called through
/// `t0`, where [`shadow_stack_check`] follows no path. Through `RUSTFLAGS`
/// the flags reach the `-Z build-std` crates as well, whose functions the
/// kernel image also holds.
const RISCV64_KERNEL_RUSTFLAGS: &str = "-Zunstable-options -Zemit-stack-sizes \
     -Cllvm-args=-forceattrs-csv-path=set-by-shadow-stack-rustc \
     -Cllvm-args=-enable-machine-outliner=never";

/// `RUSTFLAGS` for the x86-64 kernel build and its lint pass: the
/// workspace's `-Zunstable-options`, since `RUSTFLAGS` replaces the config
/// file's `rustflags`, and `-Zretpoline-external-thunk`, which sends every
/// indirect call and jump the compiler emits through the kernel's
/// `__x86_indirect_thunk_r11` and lowers no `match` to a jump table
/// (core/kernel/docs/transient-execution.md § Controls). Through `RUSTFLAGS`
/// the flag reaches the `-Z build-std` crates as well, whose functions the
/// kernel image also holds.
const X86_64_KERNEL_RUSTFLAGS: &str = "-Zunstable-options -Zretpoline-external-thunk";

/// The environment a build of `profile` for `arch`, and its lint pass, run
/// with: for the kernel, `RUSTFLAGS` with the kernel's linker script, and on
/// riscv64 one codegen unit for the dev profile too. The unit's list of
/// functions ([`shadow_stack_wrapper`]) covers the whole crate, and LLVM
/// complains of each name a codegen unit lacks, so with one unit any such
/// complaint is an error.
fn profile_env(arch: Arch, profile: BuildProfile) -> Vec<(&'static str, String)>
{
    let base = match (arch, profile)
    {
        (Arch::Riscv64, BuildProfile::Kernel) => RISCV64_KERNEL_RUSTFLAGS,
        (Arch::X86_64, BuildProfile::Kernel) => X86_64_KERNEL_RUSTFLAGS,
        _ => return Vec::new(),
    };
    let rustflags = with_linker_script(base, Some(arch.kernel_linker_script()));
    let mut env = vec![("RUSTFLAGS", rustflags)];
    if arch == Arch::Riscv64
    {
        env.push(("CARGO_PROFILE_DEV_CODEGEN_UNITS", "1".to_owned()));
    }
    env
}

/// `RUSTC_WRAPPER` for a build of `profile` for `arch` and its lint pass, with
/// the wrapper installed: for the riscv64 kernel, the shim that has LLVM
/// protect every function of each unit with the shadow stack, which the pinned
/// rustc has no option for (rust-lang/rust#165215); for any other build none.
/// The lint pass comes first and compiles `core` and `compiler_builtins` in
/// full, which the build then reuses, so it needs the wrapper as the build does.
///
/// # Errors
///
/// The shim cannot be built or installed, or its path is not UTF-8.
fn shadow_stack_wrapper(
    ctx: &BuildContext,
    arch: Arch,
    profile: BuildProfile,
) -> Result<Option<(&'static str, String)>>
{
    if arch != Arch::Riscv64 || profile != BuildProfile::Kernel
    {
        return Ok(None);
    }
    let wrapper =
        rust_src::install_rustc_wrapper(ctx, "kernel-shim", rust_src::SHADOW_STACK_WRAPPER)?;
    let wrapper = wrapper
        .to_str()
        .with_context(|| format!("{} is not UTF-8", wrapper.display()))?;
    Ok(Some(("RUSTC_WRAPPER", wrapper.to_owned())))
}

/// `rustflags` with the `-T` link argument that passes `script`, a linker
/// script named relative to the workspace root, to the link, when there is
/// one.
///
/// The path stays relative: Cargo runs rustc for a workspace member, the
/// kernel and the bootloader among them, from the workspace root, and the
/// linker from there, so the flags, which Cargo fingerprints, are the same in
/// every checkout and a build output carried to another one (a CI cell, a
/// test lane) stays fresh. The crate that links with the script includes it
/// as well, which makes it an input Cargo judges by content
/// (docs/build-system.md § Custom Targets).
fn with_linker_script(rustflags: &str, script: Option<&str>) -> String
{
    match script
    {
        Some(script) => format!("{rustflags} -Clink-arg=-T{script}"),
        None => rustflags.to_owned(),
    }
}

/// Fail a riscv64 kernel build whose `image` has a frame above
/// [`stack_sizes::RISCV64_KERNEL_FRAME_MAX`], or a function that returns
/// through an address the shadow stack has not verified, before the image is
/// installed. Other builds have neither check: on x86-64 the call's
/// return-address push and the stack probes touch every page a frame spans,
/// and the CPU's own `CALL` and `RET` keep the shadow stack.
fn check_kernel_image(arch: Arch, profile: BuildProfile, image: &Path) -> Result<()>
{
    if arch == Arch::Riscv64 && profile == BuildProfile::Kernel
    {
        stack_sizes::check_riscv64_kernel(image)?;
        step(&format!(
            "Frame bound: every frame of {} is at most {} B",
            image.display(),
            stack_sizes::RISCV64_KERNEL_FRAME_MAX
        ));
        shadow_stack_check::check_riscv64_kernel(image)?;
        step(&format!(
            "Shadow stacks: every function of {} that returns does so through a verified address",
            image.display()
        ));
    }
    Ok(())
}

/// Resolve profile → (target triple, build-std component list, needs patched
/// rust-src).
fn profile_params(arch: Arch, profile: BuildProfile) -> (&'static str, &'static str, bool)
{
    match profile
    {
        BuildProfile::Kernel => (
            arch.kernel_target_triple(),
            "core,alloc,compiler_builtins",
            false,
        ),
        BuildProfile::LowLevelUser => (
            arch.lowlevel_user_target_triple(),
            "core,alloc,compiler_builtins",
            false,
        ),
        BuildProfile::StdUser => (
            arch.user_target_triple(),
            "core,alloc,std,panic_abort",
            true,
        ),
    }
}

fn install_paths(ctx: &BuildContext, spec: &Spec) -> Vec<PathBuf>
{
    vec![ctx.sysroot.join(install_relative(spec))]
}

/// The sysroot-relative path `spec` installs its binary at.
fn install_relative(spec: &Spec) -> PathBuf
{
    let dir: &[&str] = match spec.dest
    {
        InstallDest::Kernel => &["system", "kernel"],
        InstallDest::Services => &["system", "services"],
        InstallDest::ServicesDrivers => &["system", "services", "drivers"],
        InstallDest::ServicesFs => &["system", "services", "fs"],
        InstallDest::Programs => &["programs"],
        InstallDest::Tests => &["system", "tests"],
        InstallDest::TestsPrograms => &["system", "tests", "programs"],
        InstallDest::TestsFixtures => &["system", "tests", "fixtures"],
        InstallDest::TestsFixturesPrograms => &["system", "tests", "fixtures", "programs"],
        InstallDest::TestsDrivers => &["system", "tests", "drivers"],
    };
    dir.iter().collect::<PathBuf>().join(spec.install_name())
}

/// The install path of every binary a build of `arch` installs, the
/// kernel's and the bootloader's included.
#[cfg(test)]
pub(crate) fn install_names(arch: Arch) -> Vec<String>
{
    SPECS
        .iter()
        .filter(|spec| arch_refusal(spec, arch).is_none())
        .map(|spec| format!("/{}", install_relative(spec).display()))
        .chain(["/system/kernel/boot.efi".to_owned()])
        .collect()
}

/// The crate and the sysroot-relative install path of every binary a build of
/// `arch` installs, the kernel's and the bootloader's included.
#[cfg(test)]
pub(crate) fn crate_installs(arch: Arch) -> Vec<(&'static str, String)>
{
    SPECS
        .iter()
        .filter(|spec| arch_refusal(spec, arch).is_none())
        .map(|spec| (spec.name, install_relative(spec).display().to_string()))
        .chain([("boot", "system/kernel/boot.efi".to_owned())])
        .collect()
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Clippy-gate the host crates (`xtask`, `seraph-wrapper-shim`,
/// `seraph-path-account-plugin`) under the
/// workspace deny-lints. The sysroot crates are linted per-component via the
/// seraph-toolchain path in `clippy_check_ext`; the host crates build with the
/// plain host toolchain, which a rustc-only build never clippy-checks. Runs
/// `cargo clippy -p xtask -p seraph-wrapper-shim -p seraph-path-account-plugin
/// -- -D warnings`, then the
/// same over the code only `cargo xtask fuzz` compiles: the fuzz engine, the
/// fuzz targets and the parsers' property modules, with `--cfg fuzzing`.
/// Clippy lints every workspace crate a named one builds, so naming the
/// targets crate lints each parser crate it depends on.
pub(crate) fn clippy_host(ctx: &BuildContext) -> Result<()>
{
    clippy_check(
        ctx,
        &[
            "-p",
            "xtask",
            "-p",
            "seraph-wrapper-shim",
            "-p",
            "seraph-path-account-plugin",
        ],
    )?;
    clippy_check_ext(
        ctx,
        &["-p", "fuzz-engine", "-p", "fuzz-targets"],
        &[("RUSTFLAGS", "--cfg fuzzing")],
        None,
    )
}

/// Run `cargo clippy` with the given flags, no extra environment, and the
/// plain toolchain, treating all warnings as errors: the host crates' lint
/// pass (`clippy_host`).
fn clippy_check(ctx: &BuildContext, flags: &[&str]) -> Result<()>
{
    clippy_check_ext(ctx, flags, &[], None)
}

/// Clippy invocation that optionally wires the seraph toolchain mirror so
/// `StdUser` lints see the overlaid `std::sys::seraph`.
///
/// For non-StdUser builds this is a straightforward `cargo clippy -- -D
/// warnings`. For `StdUser` builds the path differs: `cargo clippy` hard-
/// sets `RUSTC_WORKSPACE_WRAPPER=clippy-driver` itself, clobbering any
/// value callers set. That baked-in clippy-driver reports the real rustup
/// sysroot regardless of `RUSTC`, so cargo's build-std probe reads std
/// from rustup instead of our mirror and the overlay never takes effect.
/// To keep our wrapper in place we drive clippy ourselves: `cargo check`
/// with `RUSTC_WORKSPACE_WRAPPER=<ws-clippy>` runs the mirror-aware
/// wrapper on every workspace crate, and `CLIPPY_ARGS`, which
/// [`rust_src::SeraphToolchain::apply_env`] sets for the build too
/// ([`rust_src::CLIPPY_ARGS`]), feeds the same lint args that
/// `cargo clippy -- …` would pass through.
///
/// Called before every component `cargo build` with identical flags and
/// `env`, so lints are enforced on every component build — not just on
/// dedicated lint passes — and the lint pass compiles what the build
/// compiles. A `StdUser` build calls it once more, through
/// [`clippy_std_members`], for the workspace crates std depends on.
fn clippy_check_ext(
    ctx: &BuildContext,
    flags: &[&str],
    env: &[(&str, &str)],
    seraph: Option<&rust_src::SeraphToolchain>,
) -> Result<()>
{
    let mut cmd = cargo(&ctx.root);
    cmd.envs(env.iter().copied());
    if let Some(s) = seraph
    {
        cmd.arg("check").args(flags);
        // Routes RUSTC + RUSTC_WORKSPACE_WRAPPER through the shim,
        // sets the SERAPH_SHIM_* config and the lint args (CLIPPY_ARGS),
        // and re-applies RUSTC_BOOTSTRAP=1. `std` is a recognised
        // (non-restricted) target via the std `build.rs` overlay, so
        // service code stays preamble-free.
        s.apply_env(&mut cmd);
    }
    else
    {
        cmd.arg("clippy").args(flags);
        cmd.args(["--", "-D", "warnings"]);
    }
    run_cmd(&mut cmd)
}

/// Clippy-check, as workspace members, the workspace crates std depends on
/// ([`rust_src::std_workspace_packages`]), on the `StdUser` target; a no-op
/// for the other profiles, whose builds compile no std (`seraph` is `None`).
///
/// A `-Z build-std` build compiles these crates as dependencies of std, with
/// lints capped, so `[workspace.lints]` and a crate-root lint level bind
/// nothing there; a crate no workspace member depends on (`ruststd-heap-fit`,
/// for one) would be checked nowhere. The check is a `cargo` invocation of
/// its own so the component lint pass keeps the build's feature resolution.
fn clippy_std_members(
    ctx: &BuildContext,
    triple: &str,
    build_std: &str,
    profile: Profile,
    seraph: Option<&rust_src::SeraphToolchain>,
) -> Result<()>
{
    if seraph.is_none()
    {
        return Ok(());
    }
    let flags = std_member_lint_flags(triple, build_std, profile);
    let flags_ref: Vec<&str> = flags.iter().map(String::as_str).collect();
    clippy_check_ext(ctx, &flags_ref, &[], seraph)
}

/// The `cargo check` flags of [`clippy_std_members`]: the library of each
/// std dependency, on `triple`, against the std `build_std` names.
fn std_member_lint_flags(triple: &str, build_std: &str, profile: Profile) -> Vec<String>
{
    let mut flags: Vec<String> = Vec::new();
    for package in rust_src::std_workspace_packages()
    {
        flags.push("-p".into());
        flags.push(package.into());
    }
    flags.extend([
        "--lib".into(),
        "--target".into(),
        triple.into(),
        format!("-Zbuild-std={build_std}"),
        "-Zbuild-std-features=compiler-builtins-mem".into(),
    ]);
    if profile == Profile::Release
    {
        flags.push("--release".into());
    }
    flags
}

/// Construct a `cargo` Command with the working directory set to the workspace
/// root, [`crate::util::CI_CARGO_ENV`] applied, and [`KTEST_SELECTION_VAR`]
/// cleared, so a variable the caller's environment holds cannot focus a
/// build (a caller sets it after, [`selection_env`]).
fn cargo(root: &Path) -> Command
{
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root);
    cmd.envs(crate::util::CI_CARGO_ENV);
    cmd.env_remove(KTEST_SELECTION_VAR);
    cmd
}

/// Convenience wrapper for `fs::copy` with a context-annotated error.
fn copy_file(src: &Path, dst: &Path) -> Result<()>
{
    fs::copy(src, dst)
        .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
    Ok(())
}

/// Whether `selected` (the components of `--debug` or `--limited-debug`)
/// names `pkg`. [`BuildComponent::All`] selects every package;
/// [`BuildComponent::Boot`] selects only `boot` (which has no [`Spec`], hence
/// the explicit arm).
fn selects(selected: &[BuildComponent], pkg: &str) -> bool
{
    selected.iter().any(|c| match c
    {
        BuildComponent::All => true,
        BuildComponent::Boot => pkg == "boot",
        BuildComponent::Spec(name) => *name == pkg,
    })
}

/// `--config` flags opting `pkg` into debuginfo within the active profile:
/// `debug = 2` and `opt-level = 1` when `--debug` named it, else
/// `debug = "limited"` alone when `--limited-debug` named it, which
/// leaves the code as the profile emits it; empty when neither did. The
/// package segment is quoted so hyphenated names (`virtio-blk`, `cmos-rtc`,
/// `*-tester`) parse as a single TOML key.
fn debug_config_flags(args: &BuildArgs, pkg: &str) -> Vec<String>
{
    let profile = args.profile().cargo_profile();
    let key = format!("profile.{profile}.package.\"{pkg}\"");
    if selects(&args.debug, pkg)
    {
        vec![
            "--config".into(),
            format!("{key}.debug=2"),
            "--config".into(),
            format!("{key}.opt-level=1"),
        ]
    }
    else if selects(&args.limited_debug, pkg)
    {
        vec!["--config".into(), format!("{key}.debug=\"limited\"")]
    }
    else
    {
        Vec::new()
    }
}

/// Refuse the `--opt-level` overrides of `args` when the build cannot honour
/// one ([`opt_level_refusal`]), reading the workspace's packages only when
/// there is an override.
///
/// # Errors
/// The refusal, or a failure to read the workspace.
fn check_opt_levels(ctx: &BuildContext, args: &BuildArgs) -> Result<()>
{
    if args.opt_level.is_empty()
    {
        return Ok(());
    }
    let workspace = crate::affected::Workspace::load(&ctx.root)?;
    match opt_level_refusal(args, |name| workspace.package(name).is_some())
    {
        Some(reason) => bail!("{reason}"),
        None => Ok(()),
    }
}

/// Why the `--opt-level` overrides of `args` cannot be honoured, `known`
/// telling the workspace's package names: an override of a package the
/// workspace does not have, which Cargo would pass over with a warning; of a
/// component `--debug` selects, which it builds at opt-level 1 (`--debug`
/// sets the level of components alone, so `--debug all` leaves a library's
/// to its override); or a second override of one package. `None` when every
/// override can be.
fn opt_level_refusal(args: &BuildArgs, known: impl Fn(&str) -> bool) -> Option<String>
{
    for (i, o) in args.opt_level.iter().enumerate()
    {
        let given = format!("--opt-level {}={}", o.package, o.level);
        if !known(&o.package)
        {
            return Some(format!(
                "{given}: the workspace has no package {}",
                o.package
            ));
        }
        let component = o.package == "boot" || spec_name(&o.package).is_some();
        if component && selects(&args.debug, &o.package)
        {
            return Some(format!(
                "{given}: --debug also names {}, and builds it at opt-level 1",
                o.package
            ));
        }
        if args
            .opt_level
            .iter()
            .take(i)
            .any(|p| p.package == o.package)
        {
            return Some(format!("{given}: --opt-level names {} twice", o.package));
        }
    }
    None
}

/// `--config` flags setting the opt-level of each package `--opt-level`
/// names within the active profile. Every cargo build of the build takes them
/// all: a library is compiled inside the build of each component that links
/// it, `-Z build-std`'s included, and an override of a package outside one
/// build's graph changes nothing in it. The package segment is quoted as in
/// [`debug_config_flags`]; `s` and `z` are TOML strings, the digits integers.
fn opt_level_config_flags(args: &BuildArgs) -> Vec<String>
{
    let profile = args.profile().cargo_profile();
    args.opt_level
        .iter()
        .flat_map(|o| {
            let value = if o.level.bytes().all(|b| b.is_ascii_digit())
            {
                o.level.to_owned()
            }
            else
            {
                format!("\"{}\"", o.level)
            };
            [
                "--config".to_owned(),
                format!(
                    "profile.{profile}.package.\"{}\".opt-level={value}",
                    o.package
                ),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a --ktest-bench-only build recorded the selection of
    // --ktest-only, always none for it, so the record said the installed
    // ktest runs every test and run --runs passed a bench-only image.
    #[test]
    fn a_bench_only_build_records_its_selection()
    {
        let mut args = build_args(BuildComponent::All, None);
        assert_eq!(ktest_selection(&args), None);
        args.ktest_bench_only = true;
        assert_eq!(ktest_selection(&args), Some(sysroot::BENCH_KTEST));
        let focused = build_args(BuildComponent::All, Some("ipc"));
        assert_eq!(ktest_selection(&focused), Some("ipc"));
    }

    /// A build of `component` with `--ktest-only` set to `ktest_only`, every
    /// other option at its default.
    fn build_args(component: BuildComponent, ktest_only: Option<&str>) -> BuildArgs
    {
        BuildArgs {
            arch: Arch::X86_64,
            release: false,
            component,
            debug: Vec::new(),
            limited_debug: Vec::new(),
            opt_level: Vec::new(),
            skip_lints: true,
            ktest_bench_only: false,
            ktest_only: ktest_only.map(str::to_string),
            sched_stages: false,
            host: crate::cli::HostArgs::default(),
        }
    }

    // Defect caught: a focused build whose ktest compile does not see the
    // selection (so it runs every test under a focused record), or a
    // selection passed to the compile of a group without ktest.
    #[test]
    fn the_selection_reaches_ktest_builds_only()
    {
        let focused = build_args(BuildComponent::All, Some("stress::waiter_"));
        assert_eq!(
            selection_env(&focused, &["init", "ktest"]),
            Some((KTEST_SELECTION_VAR, "stress::waiter_".to_string()))
        );
        assert_eq!(selection_env(&focused, &["init", "procmgr"]), None);
        assert_eq!(
            selection_env(&build_args(BuildComponent::All, None), &["ktest"]),
            None
        );
    }

    // Defect caught: a caller's `SERAPH_KTEST_ONLY` reaching a cargo
    // invocation that `--ktest-only` did not ask to focus, so a CI or
    // validation build would bake in a selection.
    #[test]
    fn every_cargo_invocation_clears_the_selection_variable()
    {
        let cmd = cargo(Path::new("."));
        assert!(
            cmd.get_envs()
                .any(|(key, value)| key == KTEST_SELECTION_VAR && value.is_none())
        );
    }

    // Defect caught: a ktest option accepted on a build that does not build
    // ktest (where it would do nothing, silently), or a focused bench-only
    // build, whose selection no test of its tier could match.
    #[test]
    fn the_ktest_options_are_refused_where_they_cannot_apply()
    {
        let kernel = BuildComponent::Spec("kernel");
        let ktest = BuildComponent::Spec("ktest");
        check_ktest_options(&build_args(ktest, Some("cap::"))).unwrap();
        check_ktest_options(&build_args(BuildComponent::All, Some("cap::"))).unwrap();
        let error = check_ktest_options(&build_args(kernel, Some("cap::"))).unwrap_err();
        assert!(
            error.to_string().contains("--ktest-only builds ktest"),
            "{error}"
        );
        let bench_only = |component| BuildArgs {
            ktest_bench_only: true,
            ..build_args(component, None)
        };
        check_ktest_options(&bench_only(ktest)).unwrap();
        let error = check_ktest_options(&bench_only(kernel)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("--ktest-bench-only builds ktest"),
            "{error}"
        );
        let both = BuildArgs {
            ktest_bench_only: true,
            ..build_args(ktest, Some("cap::"))
        };
        let error = check_ktest_options(&both).unwrap_err();
        assert!(error.to_string().contains("--ktest-bench-only"), "{error}");
        let stages = |component| BuildArgs {
            sched_stages: true,
            ..build_args(component, None)
        };
        check_ktest_options(&stages(kernel)).unwrap();
        check_ktest_options(&stages(BuildComponent::All)).unwrap();
        let error = check_ktest_options(&stages(ktest)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("--sched-stages builds the kernel"),
            "{error}"
        );
    }

    // Defect caught: `--ktest-bench-only` building ktest without its
    // `bench-only` feature, or passing the feature to a build without ktest,
    // where cargo refuses a feature of a package it does not build.
    #[test]
    fn the_bench_only_feature_goes_to_ktest_builds_only()
    {
        let build = |ktest_bench_only| BuildArgs {
            ktest_bench_only,
            ..build_args(BuildComponent::All, None)
        };
        let none: [String; 0] = [];
        assert_eq!(
            feature_flags(&build(true), &["init", "ktest"]),
            ["--features", "ktest/bench-only"]
        );
        assert_eq!(feature_flags(&build(true), &["init", "procmgr"]), none);
        assert_eq!(feature_flags(&build(false), &["ktest"]), none);
    }

    // Defect caught: `--sched-stages` building the kernel without its
    // feature, passing it to a group without the kernel, where cargo refuses
    // a feature of a package it does not build, or a build with both feature
    // options dropping one of them.
    #[test]
    fn the_sched_stages_feature_goes_to_kernel_builds_only()
    {
        let build = |ktest_bench_only, sched_stages| BuildArgs {
            ktest_bench_only,
            sched_stages,
            ..build_args(BuildComponent::All, None)
        };
        let none: [String; 0] = [];
        assert_eq!(
            feature_flags(&build(false, true), &["kernel"]),
            ["--features", "kernel/sched-stages"]
        );
        assert_eq!(feature_flags(&build(false, true), &["init", "ktest"]), none);
        assert_eq!(
            feature_flags(&build(true, true), &["kernel", "ktest"]),
            ["--features", "ktest/bench-only,kernel/sched-stages"]
        );
    }

    /// A build's arguments with `--debug` and `--opt-level` as given.
    fn with_opt_levels(
        profile: Profile,
        debug: Vec<BuildComponent>,
        opt_level: &[(&str, &'static str)],
    ) -> BuildArgs
    {
        BuildArgs {
            arch: Arch::X86_64,
            release: profile == Profile::Release,
            component: BuildComponent::All,
            debug,
            limited_debug: Vec::new(),
            opt_level: opt_level
                .iter()
                .map(|(package, level)| crate::cli::OptLevelOverride {
                    package: (*package).to_owned(),
                    level,
                })
                .collect(),
            skip_lints: true,
            ktest_bench_only: false,
            ktest_only: None,
            sched_stages: false,
            host: crate::cli::HostArgs::default(),
        }
    }

    // Defect caught: an `--opt-level` override written to the other
    // profile's table, or with `s` or `z` unquoted, which Cargo's TOML
    // parser refuses.
    #[test]
    fn an_opt_level_override_sets_its_package_in_the_active_profile()
    {
        let flags = opt_level_config_flags(&with_opt_levels(
            Profile::Release,
            Vec::new(),
            &[("shmem", "3"), ("virtio-blk", "s")],
        ));
        assert_eq!(
            flags,
            [
                "--config",
                "profile.release.package.\"shmem\".opt-level=3",
                "--config",
                "profile.release.package.\"virtio-blk\".opt-level=\"s\"",
            ]
        );
        let dev = opt_level_config_flags(&with_opt_levels(
            Profile::Debug,
            Vec::new(),
            &[("shmem", "z")],
        ));
        assert_eq!(
            dev,
            ["--config", "profile.dev.package.\"shmem\".opt-level=\"z\""]
        );
        let none: [String; 0] = [];
        assert_eq!(
            opt_level_config_flags(&with_opt_levels(Profile::Debug, Vec::new(), &[])),
            none
        );
    }

    // Defect caught: an `--opt-level` override honoured beside the
    // `--debug` that sets the same package to opt-level 1, so the build's
    // level depends on the order of Cargo's `--config` flags; one of a
    // package the workspace lacks, which Cargo passes over with a warning; or
    // two of one package; or a library's override refused beside `--debug
    // all`, which sets the level of components alone.
    #[test]
    fn an_opt_level_override_is_refused_where_the_build_cannot_honour_it()
    {
        let known = |name: &str| ["shmem", "framebuffer", "boot"].contains(&name);
        let refused = |debug: Vec<BuildComponent>, levels: &[(&str, &'static str)]| {
            opt_level_refusal(&with_opt_levels(Profile::Debug, debug, levels), known)
        };
        assert_eq!(
            refused(Vec::new(), &[("shmem", "3"), ("framebuffer", "3")]),
            None
        );
        assert_eq!(
            refused(vec![BuildComponent::Spec("init")], &[("framebuffer", "3")]),
            None
        );
        let reason = refused(
            vec![BuildComponent::Spec("framebuffer")],
            &[("framebuffer", "3")],
        );
        assert!(reason.is_some_and(|r| r.contains("--debug also names framebuffer")));
        let reason = refused(vec![BuildComponent::All], &[("framebuffer", "3")]);
        assert!(reason.is_some_and(|r| r.contains("--debug also names framebuffer")));
        assert_eq!(refused(vec![BuildComponent::All], &[("shmem", "3")]), None);
        let reason = refused(vec![BuildComponent::Boot], &[("boot", "1")]);
        assert!(reason.is_some_and(|r| r.contains("--debug also names boot")));
        let reason = refused(Vec::new(), &[("shmem", "3"), ("shmem", "2")]);
        assert!(reason.is_some_and(|r| r.contains("names shmem twice")));
        let reason = refused(Vec::new(), &[("no-such-crate", "3")]);
        assert!(reason.is_some_and(|r| r.contains("no package no-such-crate")));
    }

    // Defect caught: one cargo invocation building the components of two
    // layers, so a feature a higher layer's manifest turns on for a crate
    // both link changes a lower layer's binary, while the CI selection owes
    // that change no cell of the lower layer; or a component built in no
    // group, or in two.
    #[test]
    fn each_cargo_invocation_builds_one_layer()
    {
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            let groups = spec_groups(arch).unwrap();
            let mut seen = Vec::new();
            for (profile, layer, group) in &groups
            {
                for spec in group
                {
                    assert_eq!(
                        (spec.profile, spec_layer(spec).unwrap()),
                        (*profile, *layer),
                        "{}",
                        spec.name
                    );
                    seen.push(spec.name);
                }
            }
            let mut want: Vec<&str> = SPECS
                .iter()
                .filter(|s| arch_refusal(s, arch).is_none())
                .map(|s| s.name)
                .collect();
            seen.sort_unstable();
            want.sort_unstable();
            assert_eq!(seen, want, "{arch:?}");
            let group_of = |name: &str| {
                groups
                    .iter()
                    .position(|(_, _, g)| g.iter().any(|s| s.name == name))
                    .unwrap()
            };
            assert_ne!(group_of("ktest"), group_of("init"));
            assert_ne!(group_of("usertest"), group_of("svctest"));
        }
    }

    #[test]
    fn every_cargo_command_builds_without_incremental_compilation()
    {
        let cmd = cargo(Path::new("."));
        let incremental = cmd
            .get_envs()
            .find(|(key, _)| *key == "CARGO_INCREMENTAL")
            .and_then(|(_, value)| value);
        assert_eq!(incremental, Some(std::ffi::OsStr::new("0")));
    }

    /// The strip an installed image takes drops its symbol table and its
    /// DWARF and keeps its build-id note, which finds its symbols again.
    #[test]
    fn a_stripped_image_keeps_its_build_id_and_loses_its_symbols()
    {
        use crate::symbolize::fixture::{Architecture, Debug, USER_BASE, fixture};
        let dir = std::env::temp_dir().join(format!("seraph-strip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (linked, installed) = (dir.join("linked"), dir.join("installed"));
        let image = fixture(Architecture::Riscv64, USER_BASE, Debug::Dwarf);
        fs::write(&linked, &image).unwrap();
        strip(&linked, &installed).unwrap();
        let stripped = fs::read(&installed).unwrap();
        assert!(store::has_symbols(&image));
        assert!(!store::has_symbols(&stripped));
        assert!(stripped.len() < image.len());
        assert!(store::build_id(&image).is_some());
        assert_eq!(store::build_id(&stripped), store::build_id(&image));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A riscv64 position-independent executable laid out as lld lays one
    /// out: the ELF header, four program headers (`PT_PHDR`, one `PT_LOAD`
    /// over the headers, the build-id note and `.text`, `PT_NOTE`, and
    /// `PT_RISCV_ATTRIBUTES`), then `.comment` between the `PT_LOAD`'s end
    /// and `.riscv.attributes`, then a symbol table.
    fn linked_pie() -> Vec<u8>
    {
        use crate::symbolize::fixture::{FIXTURE_BUILD_ID, build_id_note};
        fn put(out: &mut Vec<u8>, at: usize, bytes: &[u8])
        {
            if out.len() < at + bytes.len()
            {
                out.resize(at + bytes.len(), 0);
            }
            out[at..at + bytes.len()].copy_from_slice(bytes);
        }
        // (name offset, type, flags, offset, size, link, align, entsize).
        type Header = (u32, u32, u64, u64, u64, u32, u64, u64);
        let note = build_id_note(&FIXTURE_BUILD_ID);
        let (phoff, phnum) = (64u64, 4u16);
        let note_at = phoff + 56 * u64::from(phnum);
        let text_at = (note_at + note.len() as u64).next_multiple_of(4);
        let comment_at = text_at + 0x40;
        let attributes_at = comment_at + 0x10;
        let symtab_at = (attributes_at + 0x10).next_multiple_of(8);
        let strtab_at = symtab_at + 48;
        let shstrtab_at = strtab_at + 3;
        let shstrtab = b"\0.note.gnu.build-id\0.text\0.comment\0.riscv.attributes\0.symtab\0.strtab\0.shstrtab\0";
        let shoff = (shstrtab_at + shstrtab.len() as u64).next_multiple_of(8);

        let mut out = Vec::new();
        put(&mut out, 0, b"\x7fELF\x02\x01\x01");
        put(&mut out, 16, &3u16.to_le_bytes()); // ET_DYN
        put(&mut out, 18, &243u16.to_le_bytes()); // EM_RISCV
        put(&mut out, 20, &1u32.to_le_bytes());
        put(&mut out, 24, &text_at.to_le_bytes());
        put(&mut out, 32, &phoff.to_le_bytes());
        put(&mut out, 40, &shoff.to_le_bytes());
        put(&mut out, 52, &64u16.to_le_bytes());
        put(&mut out, 54, &56u16.to_le_bytes());
        put(&mut out, 56, &phnum.to_le_bytes());
        put(&mut out, 58, &64u16.to_le_bytes());
        put(&mut out, 60, &8u16.to_le_bytes());
        put(&mut out, 62, &7u16.to_le_bytes());
        // (type, flags, offset, address, size, align).
        let segments: [(u32, u32, u64, u64, u64, u64); 4] = [
            (6, 4, phoff, phoff, 56 * u64::from(phnum), 8),
            (1, 5, 0, 0, comment_at, 0x1000),
            (4, 4, note_at, note_at, note.len() as u64, 4),
            (0x7000_0003, 4, attributes_at, 0, 0x10, 1),
        ];
        for (i, (kind, flags, offset, address, size, align)) in segments.into_iter().enumerate()
        {
            let at = usize::try_from(phoff).unwrap() + i * 56;
            put(&mut out, at, &kind.to_le_bytes());
            put(&mut out, at + 4, &flags.to_le_bytes());
            for (field, value) in [offset, address, address, size, size, align]
                .iter()
                .enumerate()
            {
                put(&mut out, at + 8 + field * 8, &value.to_le_bytes());
            }
        }
        put(&mut out, usize::try_from(note_at).unwrap(), &note);
        put(&mut out, usize::try_from(text_at).unwrap(), &[0x13; 0x40]);
        put(
            &mut out,
            usize::try_from(comment_at).unwrap(),
            b"Linker: fixture\0",
        );
        put(
            &mut out,
            usize::try_from(attributes_at).unwrap(),
            &[0x41; 0x10],
        );
        // The null symbol, then `f`, a global function over `.text`.
        let symbol = usize::try_from(symtab_at).unwrap() + 24;
        put(&mut out, symbol, &1u32.to_le_bytes());
        put(&mut out, symbol + 4, &[0x12, 0]);
        put(&mut out, symbol + 6, &2u16.to_le_bytes());
        put(&mut out, symbol + 8, &text_at.to_le_bytes());
        put(&mut out, symbol + 16, &0x40u64.to_le_bytes());
        put(&mut out, usize::try_from(strtab_at).unwrap(), b"\0f\0");
        put(&mut out, usize::try_from(shstrtab_at).unwrap(), shstrtab);
        let sections: [Header; 7] = [
            (1, 7, 2, note_at, note.len() as u64, 0, 4, 0),
            (20, 1, 6, text_at, 0x40, 0, 4, 0),
            (26, 1, 0x30, comment_at, 0x10, 0, 1, 1),
            (35, 0x7000_0003, 0, attributes_at, 0x10, 0, 1, 0),
            (53, 2, 0, symtab_at, 48, 6, 8, 24),
            (61, 3, 0, strtab_at, 3, 0, 1, 0),
            (69, 3, 0, shstrtab_at, shstrtab.len() as u64, 0, 1, 0),
        ];
        let mut at = usize::try_from(shoff).unwrap() + 64;
        for (name, kind, flags, offset, size, link, align, entsize) in sections
        {
            let address = if flags & 2 != 0 { offset } else { 0 };
            put(&mut out, at, &name.to_le_bytes());
            put(&mut out, at + 4, &kind.to_le_bytes());
            put(&mut out, at + 8, &flags.to_le_bytes());
            put(&mut out, at + 16, &address.to_le_bytes());
            put(&mut out, at + 24, &offset.to_le_bytes());
            put(&mut out, at + 32, &size.to_le_bytes());
            put(&mut out, at + 40, &link.to_le_bytes());
            put(&mut out, at + 44, &u32::from(kind == 2).to_le_bytes());
            put(&mut out, at + 48, &align.to_le_bytes());
            put(&mut out, at + 56, &entsize.to_le_bytes());
            at += 64;
        }
        out
    }

    /// The file the symbols store keeps for a stripped image has the image's
    /// program headers and build id and keeps its symbols, where the link
    /// output's `PT_RISCV_ATTRIBUTES` offset differs from the image's, so a
    /// debugger comparing them at `AT_PHDR` would not relocate it.
    #[test]
    fn the_store_file_of_a_stripped_image_has_its_program_headers()
    {
        let dir = std::env::temp_dir().join(format!("seraph-layout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (linked, installed) = (dir.join("linked"), dir.join("installed"));
        let image = linked_pie();
        fs::write(&linked, &image).unwrap();
        let kept = install_stripped(&linked, &installed).unwrap();
        let stripped = fs::read(&installed).unwrap();
        store::same_program_headers(&image, &stripped).unwrap_err();
        assert_eq!(store::same_program_headers(&kept, &stripped), Ok(()));
        assert!(store::has_symbols(&kept));
        assert!(!store::has_symbols(&stripped));
        assert!(store::build_id(&kept).is_some());
        assert_eq!(store::build_id(&kept), store::build_id(&stripped));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The crates only std depends on, which no component's lint pass
    /// reaches, are checked as workspace members on the `StdUser` target.
    #[test]
    fn the_std_member_lint_pass_checks_the_crates_only_std_depends_on()
    {
        let triple = Arch::Riscv64.user_target_triple();
        let flags = std_member_lint_flags(triple, "core,alloc,std,panic_abort", Profile::Release);
        let selected: Vec<&str> = flags
            .windows(2)
            .filter(|pair| pair[0] == "-p")
            .map(|pair| pair[1].as_str())
            .collect();
        for package in [
            "ruststd-argv-env",
            "ruststd-heap-fit",
            "ruststd-spin-wait",
            "registry-client",
        ]
        {
            assert!(selected.contains(&package), "{package} is not checked");
        }
        assert_eq!(
            selected,
            rust_src::std_workspace_packages().collect::<Vec<_>>()
        );
        for flag in [
            "--lib",
            triple,
            "-Zbuild-std=core,alloc,std,panic_abort",
            "--release",
        ]
        {
            assert!(flags.iter().any(|f| f == flag), "{flag} missing");
        }
        assert!(!flags.iter().any(|f| f == "--bin"));
        assert!(
            !std_member_lint_flags(triple, "core,alloc,std,panic_abort", Profile::Debug)
                .iter()
                .any(|f| f == "--release")
        );
    }

    #[test]
    fn an_arch_only_component_is_refused_on_another_arch()
    {
        let spec = |name: &str| SPECS.iter().find(|s| s.name == name).unwrap();
        let refusal = arch_refusal(spec("iommu-vtd"), Arch::Riscv64).expect("a refusal");
        assert!(refusal.contains("iommu-vtd"), "{refusal}");
        assert!(refusal.contains(&Arch::X86_64.to_string()), "{refusal}");
        assert_eq!(arch_refusal(spec("iommu-vtd"), Arch::X86_64), None);
        assert_eq!(arch_refusal(spec("kernel"), Arch::Riscv64), None);
        for s in SPECS
        {
            for arch in [Arch::X86_64, Arch::Riscv64]
            {
                assert_eq!(
                    arch_refusal(s, arch).is_some(),
                    s.arch_only.is_some_and(|only| only != arch),
                    "{}",
                    s.name
                );
            }
        }
    }

    /// The settings of one `clippy.toml`, `key = value` per line, comments and
    /// blank lines skipped.
    fn clippy_settings(path: &Path) -> Vec<(String, String)>
    {
        let text = fs::read_to_string(path).unwrap();
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (key, value) = line.split_once('=').expect("a `key = value` line");
                (key.trim().to_owned(), value.trim().to_owned())
            })
            .collect()
    }

    /// Every `clippy.toml` (or `.clippy.toml`) under `dir`, outside the build
    /// output and hidden directories.
    fn clippy_files(dir: &Path, found: &mut Vec<PathBuf>)
    {
        for entry in fs::read_dir(dir).unwrap()
        {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir()
            {
                if !name.starts_with('.') && name != "target" && name != "sysroot"
                {
                    clippy_files(&path, found);
                }
            }
            else if name == "clippy.toml" || name == ".clippy.toml"
            {
                found.push(path);
            }
        }
    }

    /// Clippy reads only the nearest `clippy.toml` above a crate's manifest and
    /// merges none (docs/coding-standards.md § Clippy), so every other one in
    /// the tree restates each setting of the root file: `stack-size-threshold`
    /// with the value of the stack its crates run on, every other setting with
    /// the root's value.
    #[test]
    fn every_clippy_toml_restates_the_root_settings()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask sits under the project root");
        let base = clippy_settings(&root.join("clippy.toml"));
        assert!(
            base.iter().any(|(key, _)| key == "stack-size-threshold"),
            "the root clippy.toml sets no stack-size-threshold"
        );
        let mut files = Vec::new();
        clippy_files(root, &mut files);
        for known in [
            "core/boot/clippy.toml",
            "shared/clippy.toml",
            "xtask/clippy.toml",
        ]
        {
            assert!(files.contains(&root.join(known)), "{known} not found");
        }
        for file in files.iter().filter(|f| **f != root.join("clippy.toml"))
        {
            let own = clippy_settings(file);
            for (key, value) in &base
            {
                let stated = own.iter().find(|(k, _)| k == key).map(|(_, v)| v);
                assert!(
                    stated.is_some(),
                    "{} does not restate {key}",
                    file.display()
                );
                if key != "stack-size-threshold"
                {
                    assert_eq!(stated, Some(value), "{}: {key}", file.display());
                }
            }
        }
    }

    /// The project root, the parent of xtask's manifest directory.
    fn project_root() -> &'static Path
    {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask sits under the project root")
    }

    /// Every manifest directory under `dir`, outside the build output and
    /// hidden directories.
    fn manifest_dirs(dir: &Path, found: &mut Vec<PathBuf>)
    {
        if dir.join("Cargo.toml").is_file()
        {
            found.push(dir.to_owned());
        }
        for entry in fs::read_dir(dir).unwrap()
        {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() && !name.starts_with('.') && name != "target" && name != "sysroot"
            {
                manifest_dirs(&path, found);
            }
        }
    }

    // Defect caught: a package of the tree with a build script. Cargo judges
    // a build script's `rerun-if-changed` files by modification time, which a
    // fresh checkout resets, so CI's carried build would rerun the script and
    // recompile its package and every dependent on each run
    // (docs/build-system.md § Continuous Integration).
    #[test]
    fn no_package_of_the_tree_has_a_build_script()
    {
        let mut dirs = Vec::new();
        manifest_dirs(project_root(), &mut dirs);
        assert!(dirs.len() > 50, "found only {} manifests", dirs.len());
        for dir in dirs
        {
            assert!(
                !dir.join("build.rs").exists(),
                "{} has a build.rs",
                dir.display()
            );
            let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
            assert!(
                !manifest
                    .lines()
                    .any(|l| l.trim_start().starts_with("build =")),
                "{} names a build script",
                dir.display()
            );
        }
    }

    // Defect caught: a kernel or bootloader linked without its linker script,
    // or with one its crate does not include, whose change would then leave
    // the linked image as it was (docs/build-system.md § Custom Targets); or
    // a script named by a path of the checkout, which makes every unit of the
    // build stale in another checkout (a CI cell, a test lane).
    #[test]
    fn each_linker_script_is_passed_to_the_link_and_included_by_its_crate()
    {
        let root = project_root();
        let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
        let cases = [Arch::X86_64, Arch::Riscv64].into_iter().flat_map(|arch| {
            [
                (arch, Some(arch.kernel_linker_script()), "core/kernel"),
                (arch, arch.boot_linker_script(), "core/boot"),
            ]
        });
        for (arch, script, krate) in cases
        {
            let base = "-Zunstable-options";
            let flags = with_linker_script(base, script);
            let Some(script) = script
            else
            {
                assert_eq!(flags, base, "{arch}: {krate}");
                continue;
            };
            assert!(Path::new(script).is_relative(), "{script}");
            assert!(root.join(script).is_file(), "{script}");
            assert!(
                !script.contains(char::is_whitespace),
                "{script}: RUSTFLAGS splits at whitespace"
            );
            assert_eq!(flags, format!("{base} -Clink-arg=-T{script}"));
            // A workspace member, so Cargo runs its rustc, and the link, from
            // the workspace root the path is relative to.
            assert!(
                manifest.contains(&format!("\"{krate}\"")),
                "{krate} is not a workspace member"
            );
            let main = fs::read_to_string(root.join(krate).join("src/main.rs")).unwrap();
            let file = Path::new(script).file_name().unwrap().to_str().unwrap();
            assert!(
                main.contains(&format!("include_bytes!(\"../linker/{file}\")")),
                "{krate}/src/main.rs does not include {file}"
            );
        }
        let kernel = profile_env(Arch::Riscv64, BuildProfile::Kernel);
        assert_eq!(
            kernel,
            vec![
                (
                    "RUSTFLAGS",
                    format!(
                        "{RISCV64_KERNEL_RUSTFLAGS} -Clink-arg=-Tcore/kernel/linker/riscv64.ld"
                    )
                ),
                ("CARGO_PROFILE_DEV_CODEGEN_UNITS", "1".to_owned()),
            ]
        );
        assert_eq!(
            profile_env(Arch::X86_64, BuildProfile::StdUser),
            Vec::<(&str, String)>::new()
        );
    }
}
