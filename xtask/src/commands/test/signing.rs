// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/signing.rs

//! Signature refusal test: each verifier of docs/signing.md refuses an object
//! that does not verify, and the boot reports the refusal it is owed.
//!
//! The case boots the current sysroot sixteen times, each from disk images
//! that carry objects no build makes, written in place of the sysroot's
//! through [`crate::disk::create_disk_image_substituting`]:
//!
//! - `kernel`: the kernel with a body byte flipped; the bootloader refuses
//!   it (`Failed(BodyHash)`).
//! - `bundle`: the `/system/services/drivers/virtio-blk` entry of the bundle with a
//!   body byte flipped; the bootloader refuses it (`Failed(BodyHash)`).
//! - `bundle-added`: the bundle with an entry its signed index does not
//!   name, the serial driver `/system/services/drivers/serial` validly signed under
//!   its install path in the driver and boot-module roles, as a boot-bundle
//!   driver is; the bootloader refuses the bundle before it verifies that
//!   entry, so devmgr is never handed it.
//! - `bundle-mixed`: the bundle's `/system/services/drivers/virtio-blk` entry
//!   validly signed over another body than the one the index names, as an
//!   entry of another signed bundle is; the bootloader refuses the bundle.
//! - `policy-missing`: the bundle without its boot-time policy entry,
//!   `/system/config/boot/policy.conf`, and with its index signed again without it;
//!   the bootloader refuses the bundle.
//! - `revoked`: a bootloader built under the build's trust store with the
//!   intermediate of the signing key's chain revoked (the signing key, for
//!   an identity whose chain has none); it refuses the kernel
//!   (`Failed(Revoked)`), whose record is otherwise valid.
//! - `rootfs`: `/system/services/timed` with a body byte flipped, `/system/services/pwrmgr`
//!   signed with the data role alone, and `/system/services/crashd` signed by a key
//!   no anchor trusts; procmgr refuses each (`Failed(BodyHash)`,
//!   `Failed(Role)`, `Untrusted`) and svcmgr reports the refused launch. The kernel and
//!   `/system/services/terminal` each carry a record of that untrusted key before
//!   their own, which the bootloader and procmgr skip, and the boot reaches
//!   the terminal's READY line. Two drivers of `/system/services/drivers/` that
//!   devmgr creates from no file of the directory are replaced:
//!   `virtio-console`, whose device the launch does not attach, with a byte
//!   of its declaration note flipped, and the directory's copy of
//!   `virtio-blk`, whose one device, the boot disk, the boot pass binds from
//!   its boot module, unsigned; procmgr refuses each at devmgr's verified
//!   read of its declaration (`Failed(BodyHash)`, `Parse(Magic)`), before
//!   devmgr parses a byte of it. The drivers directory's index, validly
//!   signed, does not name one driver whose device the launch does not
//!   attach (`tpm` on x86_64, `framebuffer` on riscv64) and names a
//!   `removed` driver the directory lacks; the directory's copy of the IOMMU
//!   driver (`iommu-vtd`, `iommu-riscv`), which the boot pass binds from
//!   its boot module, is validly signed over another body than the one the
//!   index holds. devmgr reports the driver it does not read, the one the
//!   directory lacks, and the body it refuses. On riscv64 the platform description table
//!   `/system/config/devmgr/platform/qemu-virt.platform` has a body byte flipped
//!   too: procmgr refuses it at devmgr's verified read (`Failed(BodyHash)`),
//!   and devmgr passes it over and adds no platform-table record.
//! - `configuration`: a bootloader built under the build's trust store with
//!   two more anchors, one trusted for every role but configuration and one
//!   for configuration alone. In `/system/config/svcmgr/services/`, `timed.svc` has a
//!   body byte flipped, `pwrmgr.svc` is unsigned, `crashd.svc` is signed by
//!   the first anchor's key, `logdisk.svc` by the build's key in the
//!   machine-configuration role alone and `acpid.svc` in the
//!   boot-configuration role alone, and `oomd.svc` by the second anchor's key, which signs
//!   `/system/services/oomd` as a service too; `entropyd.svc` is validly signed
//!   over another body than the one the index holds, as an older signed copy
//!   is; the directory's index, validly signed, names a `removed.svc` the
//!   directory lacks and omits the `swapd.svc` it holds;
//!   `/system/config/devmgr/classes/rtc.class` has a body byte flipped. procmgr
//!   refuses each configuration file at svcmgr's verified read
//!   (`Failed(BodyHash)`, `Parse(Magic)`, `Failed(KeyUsage)`, `Failed(Role)`) and svcmgr
//!   reports it passed over; svcmgr refuses `entropyd.svc`, whose body does
//!   not match its index line; svcmgr reads `oomd.svc` and procmgr refuses
//!   the service it names (`Failed(KeyUsage)`); svcmgr reports the file the
//!   index names but the directory lacks, and the file it does not name; the
//!   boot reaches the terminal's READY line.
//! - `policy-key`: the `configuration` case's bootloader, and the bundle's
//!   policy entry signed by the key its store trusts for every role but
//!   configuration; the bootloader refuses it (`Failed(KeyUsage)`).
//! - `policy-role`: the bundle's policy entry signed by the build's key in
//!   the machine-configuration role alone, which is not a role the
//!   bootloader reads the policy in (`objsig::RoleSet::BOOT_POLICY`); the
//!   bootloader refuses it (`Failed(Role)`).
//! - `floor-roles`: the bundle's policy entry signed in the
//!   boot-configuration role alone at a security version below the build's
//!   floor, which binds no record of that role
//!   (`objsig::RoleSet::binds_floor`), and `/system/services/timed` signed at
//!   that version too. The bootloader takes the policy, procmgr refuses the
//!   service (`Failed(SecurityFloor)`), svcmgr reports the refused launch,
//!   and the boot reaches the terminal's READY line.
//! - `index`: the indexes of `/system/config/svcmgr/services/`,
//!   `/system/config/devmgr/classes/` and `/system/services/drivers/` each with a body
//!   byte flipped. procmgr refuses each (`Failed(BodyHash)`), svcmgr reports
//!   that it read no recipe and configured no class, devmgr that it read no
//!   driver of the directory, and svcmgr reports every service init
//!   registered as one without a definition.
//! - `chain`: a bootloader built under the build's store with a root added that
//!   may certify, of two intermediates it certifies one revoked
//!   ([`crate::signing::chain`]). The kernel and `/system/services/terminal`
//!   carry one record alone, of a key the root certifies through the other
//!   intermediate, a chain of a version-3 and a version-2 certificate, which
//!   the bootloader and procmgr accept, and the boot reaches the terminal's
//!   READY line. procmgr refuses `/system/services/timed` signed through the
//!   revoked intermediate (`Failed(Revoked)`), `/system/services/pwrmgr` signed
//!   by the root with no certificate (`Failed(SignerCertifies)`),
//!   `/system/services/crashd` signed by an intermediate under its own
//!   certificate (`Parse(CertificateCertify)`), `/system/services/oomd` under a
//!   certificate another key issued (`Failed(IssuerMismatch)`), and
//!   `/system/services/swapd` under a certificate with an identifier prefix
//!   and roles other than app (`Failed(Prefix)`); svcmgr reports each
//!   refused launch.
//! - `prefix-module`: the `chain` case's bootloader, and the bundle's
//!   `/system/services/drivers/virtio-blk` entry signed in its roles under that
//!   prefixed certificate; the bootloader refuses it (`Failed(Prefix)`).
//! - `policy-boot-role`, `policy-machine-role`: sessiond's image policy,
//!   `/system/config/sessiond/policy.conf`, signed by the build's key in the
//!   boot-configuration role alone, and in the machine-configuration role
//!   alone, neither the configuration role sessiond reads it in. procmgr
//!   refuses it at sessiond's verified read (`Failed(Role)`), sessiond
//!   reports that no interface opens a profile, the terminal reports its open
//!   of the console profile refused, and the boot reaches the terminal's
//!   READY line.
//!
//! Every boot packs the default-init harness's bundle, which the pack composes
//! from the installed files; the substitutes are written in the images alone.
//! A boot passes when every line it is owed appears; it fails at once on any
//! other refusal or a fatal marker, and at its deadline naming the lines
//! missing ([`Judge`]). Every boot's serial log is saved under
//! `target/xtask/test/signing/<arch>/`. The sysroot is left as it was, apart
//! from the signing every pack does, and the disk images are packed again in
//! the layout they had, with the recorded harness's bundle.
//!
//! Requires a populated sysroot from `cargo xtask build` whose recorded
//! harness is `init` (`cargo xtask mkdisk --harness init`), as the case
//! registry checks.

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use objsig::{Role, RoleSet, Usage, cert};

use crate::arch::Arch;
use crate::bundle::Harness;
use crate::cli::{BuildArgs, BuildComponent};
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::{DiskLayout, Substitute};
use crate::error::{Context as _, Result, bail, ensure, err};
use crate::guest::{QemuStderr, explain_exit};
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, SecondDisk, X86Paging, X86ShadowStack, build_qemu_argv,
    validate_sysroot_for_launch,
};
use crate::signing::chain::{Grant, Key, replace_certificate};
use crate::signing::{Config, Signer, os_random, prepend_records};
use crate::util::{require_tool, step};

/// The terminal's line once it reads input. Kept in sync with
/// `services/terminal/src/main.rs`.
pub(super) const TERMINAL_READY: &str = "terminal: READY for injection";

/// The prefix of the bootloader's fatal line (`core/boot/src/error.rs`).
pub(super) const BOOT_FATAL: &str = "SERAPH BOOT FATAL: ";

/// Text of every refusal line a verifier logs: the bootloader's and
/// procmgr's of a signed file (`services/procmgr/src/image.rs`) and of an
/// app's seal (`services/procmgr/src/app_read.rs`), and svcmgr's
/// (`services/svcmgr/src/restart.rs`) and init's
/// (`services/init/src/service.rs`) reports of a refused launch; and of devmgr's refusals of DMA under a
/// required confinement (`services/devmgr/src/bind.rs` and `iommu.rs`).
const REFUSAL_MARKERS: [&str; 5] = [
    "signature verification refused",
    "seal verification refused",
    "signature did not verify",
    "signature not verified",
    DMA_REFUSED,
];

/// Text of devmgr's lines refusing a device's driver, and every driver,
/// under the boot policy's required DMA confinement.
pub(super) const DMA_REFUSED: &str = "dma-confinement=required";

/// Text of a line that ends a boot in failure: the fatal markers of
/// `run --runs`'s default fail pattern. A test harness's own verdict is
/// not one: a staged harness may fail its tests of the services this case
/// refuses.
const DEATH_MARKERS: [&str; 6] = [
    "KERNEL EXCEPTION",
    "FATAL:",
    "PANIC at ",
    "PANIC: ",
    "=== WATCHDOG",
    "entropy: SELFTEST FAIL",
];

/// Budget for a boot the bootloader ends.
pub(super) const BOOTLOADER_TIMEOUT: Duration = Duration::from_mins(3);

/// Budget for the boot that reaches the terminal.
pub(super) const ROOTFS_TIMEOUT: Duration = Duration::from_mins(6);

/// The sysroot-relative paths of the objects the cases read or replace: the
/// installed kernel, its ESP copy, the bundle on the ESP, and installed
/// services.
pub(super) const KERNEL: &str = "system/kernel/kernel";
pub(super) const ESP_KERNEL: &str = "esp/EFI/seraph/kernel";
pub(super) const BUNDLE: &str = "esp/EFI/seraph/bootstrap.bundle";
const TAMPERED: &str = "system/services/timed";
const WRONG_ROLE: &str = "system/services/pwrmgr";
const UNTRUSTED: &str = "system/services/crashd";
const EXTRA_RECORD: &str = "system/services/terminal";
/// The drivers-directory driver the `rootfs` case gives a tampered
/// declaration note, and the one it installs unsigned, each in every image:
/// virtio-console, whose device no launch of the case attaches (only
/// `--debug-port` does), and the drivers directory's copy of virtio-blk,
/// whose one device in the case, the boot disk, the boot pass binds from its
/// boot module. devmgr creates neither from the directory, so the only
/// verifier that reaches either file is devmgr's verified read of its
/// declaration.
const TAMPERED_DECLARATION: &str = "system/services/drivers/virtio-console";
const UNSIGNED_DRIVER: &str = "system/services/drivers/virtio-blk";
/// The drivers directory devmgr reads through its signed index, which the
/// `rootfs` case replaces with one that does not name
/// [`unindexed_driver`] and names [`DRIVER_REMOVED`], which the directory
/// lacks, and the `index` case with one with a body byte flipped.
const DRIVERS_DIR: &str = "system/services/drivers";
/// The driver the `rootfs` case's drivers index names that the directory
/// lacks.
const DRIVER_REMOVED: &str = "system/services/drivers/removed";
/// The directory's copy of the IOMMU driver of `arch`, which the `rootfs`
/// case signs validly, in the driver role and under its install path, over
/// a body the drivers index does not hold, as an older signed copy is.
/// devmgr binds the IOMMU from its boot module, so the copy's refusal
/// changes no binding.
fn replayed_driver(arch: Arch) -> &'static str
{
    match arch
    {
        Arch::X86_64 => "system/services/drivers/iommu-vtd",
        Arch::Riscv64 => "system/services/drivers/iommu-riscv",
    }
}
/// The driver of `arch` the `rootfs` case's drivers index does not name,
/// whose device no launch of the case attaches: the TPM on x86_64 (only
/// `test tpm` attaches one), and the framebuffer on riscv64 (a headless
/// riscv64 launch attaches no display).
fn unindexed_driver(arch: Arch) -> &'static str
{
    match arch
    {
        Arch::X86_64 => "system/services/drivers/tpm",
        Arch::Riscv64 => "system/services/drivers/framebuffer",
    }
}
/// The section of a driver's declaration note
/// (`driver_binding::DRIVER_NOTE_SECTION`).
const DRIVER_NOTE_SECTION: &[u8] = b".note.seraph.driver";
/// The platform description table riscv64 installs, which the `rootfs` case
/// tampers with there.
const PLATFORM_TABLE: &str = "system/config/devmgr/platform/qemu-virt.platform";

/// devmgr's lines once procmgr refuses its read of [`PLATFORM_TABLE`] and it
/// has no other table (`services/devmgr/src/platform.rs`).
const TABLE_REFUSED: &str = "platform table /system/config/devmgr/platform/qemu-virt.platform: verified read refused, err=InvalidData";
const NO_TABLE: &str = "no platform description table";

/// The bundle entry the `bundle` case tampers with, and the one the
/// `bundle-mixed` case signs over another body.
const BUNDLE_ENTRY: &str = "/system/services/drivers/virtio-blk";

/// The driver the `bundle-added` case adds to the bundle, which no bundle
/// list names: a console, outside the bootstrap closure
/// (docs/boot-media.md § The Bootstrap Closure), installed on both
/// architectures.
const ADDED_DRIVER: &str = "system/services/drivers/serial";

/// The bootloader's reasons for a bundle entry its signed index does not
/// name, and for one whose body is not the one the index names
/// (`bundle_set_matches` and `verify_bundle` in `core/boot/src/main.rs`).
const NOT_INDEXED: &str = "the index does not name it";
const NOT_INDEXED_BODY: &str = "its body is not the one the index names";

/// The bundle's boot-time policy entry
/// (`boot_protocol::bundle::POLICY_ENTRY_NAME`).
pub(super) const POLICY: &str = "/system/config/boot/policy.conf";

/// The bootloader's fatal line for a bundle without [`POLICY`]
/// (`core/boot/src/error.rs` and `verify_bundle` in `core/boot/src/main.rs`).
const POLICY_MISSING: &str = "SERAPH BOOT FATAL: bootstrap.bundle is malformed or missing: bundle \
                              missing `/system/config/boot/policy.conf` entry";

/// The configuration directories svcmgr reads through their indexes, and
/// the files of them the `configuration` case replaces.
const SERVICES_DIR: &str = "system/config/svcmgr/services";
const CLASSES_DIR: &str = "system/config/devmgr/classes";
const RECIPE_TAMPERED: &str = "timed.svc";
const RECIPE_UNSIGNED: &str = "pwrmgr.svc";
const RECIPE_NOT_CONFIGURATION: &str = "crashd.svc";
const RECIPE_CONFIGURATION_KEY: &str = "oomd.svc";
const RECIPE_MACHINE_CONFIGURATION: &str = "logdisk.svc";
const RECIPE_BOOT_CONFIGURATION: &str = "acpid.svc";
const SERVICE_CONFIGURATION_KEY: &str = "system/services/oomd";
const RECIPE_UNINDEXED: &str = "swapd.svc";
const RECIPE_REPLAYED: &str = "entropyd.svc";
const RECIPE_REMOVED: &str = "removed.svc";
const CLASS_TAMPERED: &str = "rtc.class";

/// The service the `floor-roles` case signs below the build's floor, at
/// [`BELOW_FLOOR_VERSION`].
const BELOW_FLOOR: &str = "system/services/timed";
const BELOW_FLOOR_VERSION: u32 = 1;

/// The services the `chain` case signs with a chain its bootloader's store
/// refuses: through the revoked intermediate, by the root alone, by the
/// intermediate under its own certificate, under a signing key's certificate
/// another key issued, and under a signing key's certificate with an
/// identifier prefix and roles other than app.
const CHAIN_THROUGH_REVOKED: &str = "system/services/timed";
const CHAIN_BY_ROOT: &str = "system/services/pwrmgr";
const CHAIN_BY_INTERMEDIATE: &str = "system/services/crashd";
const CHAIN_MISISSUED: &str = "system/services/oomd";
const CHAIN_PREFIXED: &str = "system/services/swapd";

/// The identifier prefix of the `chain` case's prefixed certificate.
const CHAIN_PREFIX: &[u8] = b"org.example";

/// One boot: the files its images carry in place of the sysroot's, the lines
/// it owes, its deadline, and what it types at the bootloader's console.
pub(super) struct Case
{
    pub(super) name: &'static str,
    pub(super) substitutes: Vec<Substitute>,
    pub(super) expect: Vec<String>,
    pub(super) timeout: Duration,
    /// The line typed, then Enter, once the bootloader asks to confirm a
    /// trust request ([`CONFIRM_PROMPT`]); `None` types nothing, and the
    /// boot's console input is closed.
    pub(super) answer: Option<&'static str>,
}

/// Text of the bootloader's line asking the console to confirm a trust
/// request. Kept in sync with `core/boot/src/enrolment.rs`.
pub(super) const CONFIRM_PROMPT: &str = "type yes and Enter within 60 seconds";

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    let dir = ctx
        .target_dir
        .join("xtask")
        .join("test")
        .join("signing")
        .join(args.arch.to_string());
    match fs::remove_dir_all(&dir)
    {
        Ok(()) =>
        {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
    }
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // Read before anything changes, so a failure cannot change what the
    // restore writes.
    let layout = crate::disk::current_layout(ctx)?;
    // A pack of the default-init bundle signs the sysroot, whose signed
    // objects the cases derive theirs from, and composes the bundle the
    // `bundle` case tampers with.
    let cases = crate::disk::create_disk_image_for(ctx, args.arch, layout, Harness::Init)
        .and_then(|()| prepare(ctx, args, &dir));
    let results = cases.and_then(|cases| {
        // Held until the last boot's QEMU has exited.
        let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
        let firmware = Firmware::prepare(ctx, args.arch)?;
        Ok(cases
            .iter()
            .map(|case| {
                // Each boot on a variable store of its own.
                let booted = firmware.launch_vars().and_then(|vars| {
                    step(&format!("signature test: {}: booting", case.name));
                    boot_case(ctx, args, layout, &dir, case, &firmware, vars.path())
                });
                (case.name, booted)
            })
            .collect::<Vec<_>>())
    });
    // Restore first, and surface its failure ahead of the boots': images
    // carrying refused objects would fail every later boot.
    crate::disk::create_disk_image(ctx, args.arch, layout)
        .context("packing the disk images again from the sysroot")?;
    let mut failed = Vec::new();
    for (name, result) in results?
    {
        match result
        {
            Ok(()) => step(&format!("signature test: {name}: PASS")),
            Err(e) =>
            {
                step(&format!("signature test: {name}: FAIL: {e:#}"));
                failed.push(name);
            }
        }
    }
    if !failed.is_empty()
    {
        bail!(
            "signature test: {} failed (logs under {})",
            failed.join(", "),
            dir.display()
        );
    }
    step("signature test: PASS (every verifier refused what it was owed to refuse)");
    Ok(())
}

/// Build every case's objects under `dir`, from the sysroot a pack of the
/// default-init bundle signed and the bundle it composed.
fn prepare(ctx: &Context, args: &CaseArgs, dir: &Path) -> Result<Vec<Case>>
{
    let signer = Signer::open(ctx, args.arch)?;
    let kernel = read_sysroot(ctx, KERNEL)?;
    let init_bundle = read_sysroot(ctx, BUNDLE)?;
    let kernel_case = Case {
        name: "kernel",
        substitutes: vec![sub(
            ESP_KERNEL,
            stage(dir, "kernel.tampered", &flip_body_byte(&kernel)?)?,
        )],
        expect: vec![boot_refusal("kernel", "Failed(BodyHash)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    };
    let bundle_case = Case {
        name: "bundle",
        substitutes: vec![sub(
            BUNDLE,
            stage(
                dir,
                "bootstrap.bundle.tampered",
                &flip_bundle_entry(&init_bundle, BUNDLE_ENTRY)?,
            )?,
        )],
        expect: vec![boot_refusal(BUNDLE_ENTRY, "Failed(BodyHash)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    };
    let policy_missing = Case {
        name: "policy-missing",
        substitutes: vec![sub(
            BUNDLE,
            bundle_with_policy(
                dir,
                "bootstrap.bundle.no-policy",
                &init_bundle,
                None,
                &signer,
            )?,
        )],
        expect: vec![POLICY_MISSING.to_owned()],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    };
    let scoped = role_scoped(ctx, args, dir, &signer)?;
    Ok([
        kernel_case,
        bundle_case,
        bundle_added_case(ctx, dir, &init_bundle, &signer)?,
        bundle_mixed_case(dir, &init_bundle, &signer)?,
        policy_missing,
        revoked_case(ctx, args, dir, &signer)?,
        rootfs_case(ctx, args.arch, dir, &signer)?,
        configuration_case(ctx, dir, &signer, &scoped)?,
        policy_key_case(dir, &init_bundle, &scoped, &signer)?,
        policy_role_case(dir, &init_bundle, &signer)?,
        floor_roles_case(ctx, dir, &init_bundle, &signer)?,
        index_case(ctx, dir)?,
    ]
    .into_iter()
    .chain(chain_cases(ctx, args, dir, &init_bundle, &signer)?)
    .chain([
        sessiond_policy_case(
            ctx,
            dir,
            &signer,
            "policy-boot-role",
            Role::BootConfiguration,
        )?,
        sessiond_policy_case(
            ctx,
            dir,
            &signer,
            "policy-machine-role",
            Role::MachineConfiguration,
        )?,
    ])
    .collect())
}

/// A bootloader whose store trusts two keys beyond the build's, and those
/// keys' signers.
struct RoleScoped
{
    /// Trusted for every role but configuration.
    others: Signer,
    /// Trusted for configuration alone.
    configuration: Signer,
    /// The bootloader, as the substitute of both ESP copies of the
    /// installed one.
    bootloader: Vec<Substitute>,
}

/// Build the [`RoleScoped`] bootloader under the build's store, whose
/// `signer` signs the store, in `dir`.
fn role_scoped(ctx: &Context, args: &CaseArgs, dir: &Path, signer: &Signer) -> Result<RoleScoped>
{
    let others = untrusted_signer(ctx, args.arch)?;
    let configuration = untrusted_signer(ctx, args.arch)?;
    let all_but: Vec<Role> = Role::ALL
        .into_iter()
        .filter(|&role| role != Role::Configuration)
        .collect();
    let store = signer.store_trusting(&[
        (&others, RoleSet::of(&all_but)),
        (&configuration, RoleSet::of(&[Role::Configuration])),
    ])?;
    step("signature test: building a bootloader under a store with role-scoped anchors");
    let store = stage(dir, "trust-store.role-scoped", &store)?;
    let bootloader = bootloader_under(ctx, args, &store, &dir.join("boot.efi.role-scoped"))?;
    Ok(RoleScoped {
        others,
        configuration,
        bootloader,
    })
}

/// The `bundle-added` case: `bundle` with [`ADDED_DRIVER`] added, signed by
/// `signer` under its install path in the driver and boot-module roles, and
/// its index as it was, which does not name it.
fn bundle_added_case(ctx: &Context, dir: &Path, bundle: &[u8], signer: &Signer) -> Result<Case>
{
    let name = install_name(ADDED_DRIVER);
    let installed = read_sysroot(ctx, ADDED_DRIVER)?;
    let object = signer.sign(
        crate::signing::body_of(&installed)?,
        RoleSet::of(&[Role::Driver, Role::BootModule]),
        &name,
    )?;
    Ok(Case {
        name: "bundle-added",
        substitutes: vec![sub(
            BUNDLE,
            bundle_with_entry(dir, "bootstrap.bundle.added", bundle, &name, &object)?,
        )],
        expect: vec![index_refusal(&name, NOT_INDEXED)],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// The `bundle-mixed` case: `bundle` with its [`BUNDLE_ENTRY`] entry signed
/// by `signer`, in the roles and under the name it was signed with, over its
/// body with one byte appended, and its index as it was.
fn bundle_mixed_case(dir: &Path, bundle: &[u8], signer: &Signer) -> Result<Case>
{
    let entries = crate::bundle::parse_entries(bundle)?;
    let (_, object) = entries
        .iter()
        .find(|(name, _)| name == BUNDLE_ENTRY)
        .with_context(|| format!("the bundle holds no entry {BUNDLE_ENTRY}"))?;
    let roles = objsig::split(object)
        .map_err(|e| err!("the entry {BUNDLE_ENTRY} is not a signed object ({e:?})"))?
        .records()
        .next()
        .with_context(|| format!("the entry {BUNDLE_ENTRY} carries no record"))?
        .attrs
        .roles;
    let mut body = crate::signing::body_of(object)?.to_vec();
    body.push(0);
    let other = signer.sign(&body, roles, BUNDLE_ENTRY)?;
    Ok(Case {
        name: "bundle-mixed",
        substitutes: vec![sub(
            BUNDLE,
            bundle_with_entry(dir, "bootstrap.bundle.mixed", bundle, BUNDLE_ENTRY, &other)?,
        )],
        expect: vec![index_refusal(BUNDLE_ENTRY, NOT_INDEXED_BODY)],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// Write to `dir/file` the bundle `bundle` with its entry `name` replaced by
/// `object`, or, when it has none, `object` added as `name` before its
/// index; every other entry, the index among them, as it was. Returns its
/// path.
///
/// # Errors
/// When `bundle` does not parse, or the write fails.
fn bundle_with_entry(
    dir: &Path,
    file: &str,
    bundle: &[u8],
    name: &str,
    object: &[u8],
) -> Result<PathBuf>
{
    let mut entries: Vec<(String, Vec<u8>)> = crate::bundle::parse_entries(bundle)?
        .into_iter()
        .map(|(entry, body)| (entry, body.to_vec()))
        .collect();
    if let Some(slot) = entries.iter_mut().find(|(entry, _)| entry == name)
    {
        slot.1 = object.to_vec();
    }
    else
    {
        let at = entries
            .iter()
            .position(|(entry, _)| entry == crate::bundle::INDEX_NAME)
            .unwrap_or(entries.len());
        entries.insert(at, (name.to_owned(), object.to_vec()));
    }
    let count = u32::try_from(entries.len()).context("entry count past u32")?;
    let path = dir.join(file);
    crate::bundle::write_bundle(&path, count, &entries)?;
    Ok(path)
}

/// The `policy-key` case: the [`RoleScoped`] bootloader, and `bundle` with
/// its policy entry signed in the configuration role by the key that
/// bootloader's store trusts for every role but configuration, and its index
/// signed again by `signer` ([`bundle_with_policy`]).
fn policy_key_case(dir: &Path, bundle: &[u8], scoped: &RoleScoped, signer: &Signer)
-> Result<Case>
{
    let entries = crate::bundle::parse_entries(bundle)?;
    let (_, policy) = entries
        .iter()
        .find(|(name, _)| name == POLICY)
        .with_context(|| format!("the bundle holds no entry {POLICY}"))?;
    let foreign = scoped.others.sign(
        crate::signing::body_of(policy)?,
        RoleSet::of(&[Role::Configuration]),
        POLICY,
    )?;
    let mut substitutes = scoped.bootloader.clone();
    substitutes.push(sub(
        BUNDLE,
        bundle_with_policy(
            dir,
            "bootstrap.bundle.policy-key",
            bundle,
            Some(&foreign),
            signer,
        )?,
    ));
    Ok(Case {
        name: "policy-key",
        substitutes,
        expect: vec![boot_refusal(POLICY, "Failed(KeyUsage)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// The `policy-role` case: `bundle` with its policy entry signed by
/// `signer` in the machine-configuration role alone, a role the bootloader
/// does not read the policy in (`objsig::RoleSet::BOOT_POLICY`), and its
/// index signed again ([`bundle_with_policy`]); the bootloader refuses it
/// (`Failed(Role)`).
fn policy_role_case(dir: &Path, bundle: &[u8], signer: &Signer) -> Result<Case>
{
    let policy = signer.sign(
        crate::signing::body_of(&entry_of(bundle, POLICY)?)?,
        RoleSet::of(&[Role::MachineConfiguration]),
        POLICY,
    )?;
    Ok(Case {
        name: "policy-role",
        substitutes: vec![sub(
            BUNDLE,
            bundle_with_policy(
                dir,
                "bootstrap.bundle.policy-role",
                bundle,
                Some(&policy),
                signer,
            )?,
        )],
        expect: vec![boot_refusal(POLICY, "Failed(Role)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// The `floor-roles` case: `bundle` with its policy entry signed by
/// `signer` in the boot-configuration role alone at
/// [`BELOW_FLOOR_VERSION`], below the build's floor, and its index signed
/// again ([`bundle_with_policy`]); and [`BELOW_FLOOR`] signed in its
/// installed roles at that version. The floor binds no record of the
/// boot-configuration role alone (`objsig::RoleSet::binds_floor`), so the
/// bootloader takes the policy and the boot reaches the terminal's READY
/// line; it binds a service, so procmgr refuses the service
/// (`Failed(SecurityFloor)`) and svcmgr reports the refused launch.
fn floor_roles_case(ctx: &Context, dir: &Path, bundle: &[u8], signer: &Signer) -> Result<Case>
{
    ensure!(
        BELOW_FLOOR_VERSION < crate::signing::SECURITY_VERSION,
        "the floor-roles case's version {BELOW_FLOOR_VERSION} is not below the build's floor"
    );
    let policy = signer.sign_at(
        crate::signing::body_of(&entry_of(bundle, POLICY)?)?,
        RoleSet::of(&[Role::BootConfiguration]),
        POLICY,
        BELOW_FLOOR_VERSION,
    )?;
    let name = install_name(BELOW_FLOOR);
    let service = read_sysroot(ctx, BELOW_FLOOR)?;
    let older = signer.sign_below_floor(
        crate::signing::body_of(&service)?,
        first_roles(&service, &name)?,
        &name,
        BELOW_FLOOR_VERSION,
    )?;
    let mut expect = refused_launch(&name, "Failed(SecurityFloor)").to_vec();
    expect.push(TERMINAL_READY.to_owned());
    Ok(Case {
        name: "floor-roles",
        substitutes: vec![
            sub(
                BUNDLE,
                bundle_with_policy(
                    dir,
                    "bootstrap.bundle.floor-roles",
                    bundle,
                    Some(&policy),
                    signer,
                )?,
            ),
            sub(BELOW_FLOOR, stage(dir, "timed.below-floor", &older)?),
        ],
        expect,
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    })
}

/// The entry `name` of `bundle`.
///
/// # Errors
/// When `bundle` does not parse or holds no entry `name`.
fn entry_of(bundle: &[u8], name: &str) -> Result<Vec<u8>>
{
    crate::bundle::parse_entries(bundle)?
        .into_iter()
        .find(|(entry, _)| entry == name)
        .map(|(_, object)| object.to_vec())
        .with_context(|| format!("the bundle holds no entry {name}"))
}

/// The roles of the first record of the signed `object`, named `name` in
/// an error.
fn first_roles(object: &[u8], name: &str) -> Result<RoleSet>
{
    Ok(objsig::split(object)
        .map_err(|e| err!("{name}: not a signed object ({e:?})"))?
        .records()
        .next()
        .with_context(|| format!("{name} carries no record"))?
        .attrs
        .roles)
}

/// Write to `dir/name` the bundle `bundle` with its [`POLICY`] entry
/// replaced by `policy`, or left out when `policy` is `None`, every other
/// entry as it was, and, last, the bundle's index of its entries then
/// (`crate::bundle::index_body_of`) signed by `signer` in the
/// configuration role in place of its own, so the bootloader refuses the
/// bundle for the policy alone; returns its path.
///
/// # Errors
/// When `bundle` does not parse or holds no [`POLICY`] entry, the index
/// cannot be signed, or the write fails.
pub(super) fn bundle_with_policy(
    dir: &Path,
    name: &str,
    bundle: &[u8],
    policy: Option<&[u8]>,
    signer: &Signer,
) -> Result<PathBuf>
{
    let entries = crate::bundle::parse_entries(bundle)?;
    ensure!(
        entries.iter().any(|(entry, _)| entry == POLICY),
        "the bundle holds no entry {POLICY}"
    );
    let mut kept: Vec<(String, Vec<u8>)> = entries
        .into_iter()
        .filter(|(entry, _)| entry != crate::bundle::INDEX_NAME)
        .filter_map(|(entry, body)| {
            if entry != POLICY
            {
                return Some((entry, body.to_vec()));
            }
            policy.map(|policy| (entry, policy.to_vec()))
        })
        .collect();
    let index = signer.sign(
        &crate::bundle::index_body_of(&kept)?,
        RoleSet::of(&[Role::Configuration]),
        crate::bundle::INDEX_NAME,
    )?;
    kept.push((crate::bundle::INDEX_NAME.to_owned(), index));
    let count = u32::try_from(kept.len()).context("entry count past u32")?;
    let path = dir.join(name);
    crate::bundle::write_bundle(&path, count, &kept)?;
    Ok(path)
}

/// The `revoked` case: a bootloader built under the build's store with the
/// intermediate of `signer`'s chain revoked, or its signing key when the
/// chain has no intermediate (an identity a deployer provides), in place of
/// both ESP copies of the installed one. The kernel's record is otherwise
/// valid, so the refusal shows that the image verifies through that key.
fn revoked_case(ctx: &Context, args: &CaseArgs, dir: &Path, signer: &Signer) -> Result<Case>
{
    let (id, which) = match signer.intermediate_id()
    {
        Some(id) => (id, "the signing key's intermediate"),
        None => (signer.key_id(), "the signing key"),
    };
    let revoking = stage(dir, "trust-store.revoking", &signer.store_revoking(id)?)?;
    step(&format!(
        "signature test: building a bootloader under a store revoking {which}"
    ));
    Ok(Case {
        name: "revoked",
        substitutes: bootloader_under(ctx, args, &revoking, &dir.join("boot.efi.revoking"))?,
        expect: vec![boot_refusal("kernel", "Failed(Revoked)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// The `chain` case: a bootloader built under the build's store with a
/// chain root added, an anchor of every role that may certify, and one of the
/// two intermediates it certifies revoked ([`Signer::store_adding`]). The
/// kernel and [`EXTRA_RECORD`] each carry one record alone, of a signing key
/// the root certifies through the other intermediate: a three-key chain of a
/// version-3 and a version-2 certificate, which the bootloader and procmgr
/// accept, and the boot reaches the terminal's READY line. procmgr refuses
/// [`CHAIN_THROUGH_REVOKED`] (`Failed(Revoked)`), [`CHAIN_BY_ROOT`]
/// (`Failed(SignerCertifies)`), [`CHAIN_BY_INTERMEDIATE`]
/// (`Parse(CertificateCertify)`), [`CHAIN_MISISSUED`]
/// (`Failed(IssuerMismatch)`) and [`CHAIN_PREFIXED`], under a certificate
/// with a prefix and roles other than app (`Failed(Prefix)`), each
/// signed in its installed roles under its install path, and svcmgr reports
/// each refused launch.
///
/// Then the `prefix-module` case: the same bootloader, and `bundle` with
/// its [`BUNDLE_ENTRY`] entry signed, in its roles, under the prefixed
/// certificate; the bootloader refuses it (`Failed(Prefix)`).
fn chain_cases(
    ctx: &Context,
    args: &CaseArgs,
    dir: &Path,
    bundle: &[u8],
    signer: &Signer,
) -> Result<[Case; 2]>
{
    let arch = crate::signing::objsig_arch(args.arch);
    let [root, intermediate, revoked, leaf, other]: [Key; 5] =
        std::array::from_fn(|_| Key::drawn(&mut os_random));
    let issuing = Grant::issuing(cert::Version::V3);
    let signing = Grant::signing(cert::Version::V2);
    let first = root.certify(&intermediate, issuing)?;
    let chain = [first.clone(), intermediate.certify(&leaf, signing)?].concat();
    let through_revoked = [
        root.certify(&revoked, issuing)?,
        revoked.certify(&leaf, signing)?,
    ]
    .concat();
    let misissued = [first.clone(), other.certify(&leaf, signing)?].concat();
    let prefixed = Grant {
        prefix: CHAIN_PREFIX,
        ..Grant::signing(cert::Version::V3)
    };
    let prefixed = [first.clone(), intermediate.certify(&leaf, prefixed)?].concat();
    let anchors = root.anchor_store(
        Usage {
            roles: RoleSet::ALL,
            certify: true,
        },
        "chain root",
    )?;
    let store = stage(
        dir,
        "trust-store.chain",
        &signer.store_adding(&anchors, &[revoked.id()])?,
    )?;
    let resigned = |object: &[u8], name: &str, key: &Key, certificates: &[u8]| {
        resign(object, name, key, certificates, arch)
    };
    step("signature test: building a bootloader under a store with a chain root");
    let bootloader = bootloader_under(ctx, args, &store, &dir.join("boot.efi.chain"))?;
    let mut substitutes = bootloader.clone();
    let kernel = resigned(&read_sysroot(ctx, KERNEL)?, "kernel", &leaf, &chain)?;
    substitutes.push(sub(ESP_KERNEL, stage(dir, "kernel.chain", &kernel)?));
    let terminal = resigned(
        &read_sysroot(ctx, EXTRA_RECORD)?,
        &install_name(EXTRA_RECORD),
        &leaf,
        &chain,
    )?;
    substitutes.push(sub(EXTRA_RECORD, stage(dir, "terminal.chain", &terminal)?));
    let mut expect = Vec::new();
    for (path, key, certificates, refusal) in [
        (
            CHAIN_THROUGH_REVOKED,
            &leaf,
            &through_revoked[..],
            "Failed(Revoked)",
        ),
        (CHAIN_BY_ROOT, &root, &[][..], "Failed(SignerCertifies)"),
        (
            CHAIN_MISISSUED,
            &leaf,
            &misissued[..],
            "Failed(IssuerMismatch)",
        ),
        (CHAIN_PREFIXED, &leaf, &prefixed[..], "Failed(Prefix)"),
    ]
    {
        let name = install_name(path);
        let object = resigned(&read_sysroot(ctx, path)?, &name, key, certificates)?;
        let file = format!("{}.chain", path.rsplit('/').next().unwrap_or(path));
        substitutes.push(sub(path, stage(dir, &file, &object)?));
        expect.extend(refused_launch(&name, refusal));
    }
    // The encoder writes no record whose lone certificate holds CERTIFY, so
    // the intermediate signs under a stand-in, its key certified without
    // CERTIFY, and its own certificate then takes the stand-in's place.
    let stand_in = root.certify(&intermediate, Grant::signing(cert::Version::V3))?;
    let name = install_name(CHAIN_BY_INTERMEDIATE);
    let object = read_sysroot(ctx, CHAIN_BY_INTERMEDIATE)?;
    let by_intermediate = replace_certificate(
        &resigned(&object, &name, &intermediate, &stand_in)?,
        &stand_in,
        &first,
    )?;
    let staged = stage(dir, "crashd.chain", &by_intermediate)?;
    substitutes.push(sub(CHAIN_BY_INTERMEDIATE, staged));
    expect.extend(refused_launch(&name, "Parse(CertificateCertify)"));
    expect.push(TERMINAL_READY.to_owned());
    let chain = Case {
        name: "chain",
        substitutes,
        expect,
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    };

    let module = resigned(
        &entry_of(bundle, BUNDLE_ENTRY)?,
        BUNDLE_ENTRY,
        &leaf,
        &prefixed,
    )?;
    Ok([chain, prefix_module_case(dir, bundle, bootloader, &module)?])
}

/// The `prefix-module` case: the `chain` case's bootloader, the
/// `substitutes` of its ESP copies, and `bundle` with its [`BUNDLE_ENTRY`]
/// entry replaced by `module`, signed under the prefixed certificate; the
/// bootloader refuses it (`Failed(Prefix)`).
fn prefix_module_case(
    dir: &Path,
    bundle: &[u8],
    mut substitutes: Vec<Substitute>,
    module: &[u8],
) -> Result<Case>
{
    substitutes.push(sub(
        BUNDLE,
        bundle_with_entry(
            dir,
            "bootstrap.bundle.prefixed",
            bundle,
            BUNDLE_ENTRY,
            module,
        )?,
    ));
    Ok(Case {
        name: "prefix-module",
        substitutes,
        expect: vec![boot_refusal(BUNDLE_ENTRY, "Failed(Prefix)")],
        timeout: BOOTLOADER_TIMEOUT,
        answer: None,
    })
}

/// `object`'s body signed by `key` with `certificates`, in the roles of its
/// first record, under `name` for `arch`.
fn resign(
    object: &[u8],
    name: &str,
    key: &Key,
    certificates: &[u8],
    arch: objsig::Arch,
) -> Result<Vec<u8>>
{
    let roles = objsig::split(object)
        .map_err(|e| err!("{name}: not a signed object ({e:?})"))?
        .records()
        .next()
        .with_context(|| format!("{name} carries no record"))?
        .attrs
        .roles;
    key.sign(
        crate::signing::body_of(object)?,
        certificates,
        roles,
        name,
        arch,
    )
}

/// The lines a boot logs when procmgr refuses `name`'s signature with
/// `refusal` and svcmgr reports the refused launch.
fn refused_launch(name: &str, refusal: &str) -> [String; 2]
{
    [
        format!("signature verification refused: {name}: {refusal}"),
        format!("create: {name:?} refused: its signature did not verify"),
    ]
}

/// Build a bootloader embedding the trust store at `store` into `boot`, and
/// return it as the substitute of both ESP copies of the installed one.
pub(super) fn bootloader_under(
    ctx: &Context,
    args: &CaseArgs,
    store: &Path,
    boot: &Path,
) -> Result<Vec<Substitute>>
{
    let build = BuildArgs {
        arch: args.arch,
        release: args.release,
        component: BuildComponent::Boot,
        debug: Vec::new(),
        limited_debug: Vec::new(),
        opt_level: Vec::new(),
        // The lint pass is the build's; this compiles the tree it checked.
        skip_lints: true,
        ktest_bench_only: false,
        ktest_only: None,
        sched_stages: false,
        host: args.host.common.clone(),
    };
    // The case boots, so `main` admitted no build: the compile is admitted
    // here, as a build.
    let compile = crate::host_lock::admit_build(ctx, &args.host.common)?;
    crate::run_record::compiled_from_tree();
    crate::commands::build::compile_boot(ctx, &build, store, boot)?;
    drop(compile);
    let mut substitutes = Vec::new();
    for image in crate::esp::bootloader_copies(ctx, args.arch)
    {
        let relative = image
            .strip_prefix(&ctx.sysroot)
            .with_context(|| format!("{} is outside the sysroot", image.display()))?;
        substitutes.push(Substitute {
            path: relative.to_path_buf(),
            source: boot.to_path_buf(),
        });
    }
    Ok(substitutes)
}

/// The `configuration` case: a bootloader whose store trusts two more keys,
/// one for every role but configuration and one for configuration alone;
/// recipes and a class file refused for a tampered body, no signature, or a
/// key not trusted for configuration; a recipe signed by the
/// configuration-only key, accepted, naming a service that key signed,
/// refused; a recipe signed by `signer` in the machine-configuration role
/// alone, and one in the boot-configuration role alone, each refused; a
/// recipe signed by `signer` over a body other than the one the index holds,
/// refused; and the services directory's index, signed by
/// `signer`, naming a file the directory lacks and omitting one it holds.
fn configuration_case(
    ctx: &Context,
    dir: &Path,
    signer: &Signer,
    scoped: &RoleScoped,
) -> Result<Case>
{
    let RoleScoped {
        others,
        configuration,
        bootloader,
    } = scoped;
    let config_only = RoleSet::of(&[Role::Configuration]);
    let mut substitutes = bootloader.clone();

    let config_path = |tree: &str, file: &str| format!("{tree}/{file}");
    let resign = |by: &Signer, relative: &str, roles: RoleSet| -> Result<Vec<u8>> {
        let object = read_sysroot(ctx, relative)?;
        by.sign(
            crate::signing::body_of(&object)?,
            roles,
            &install_name(relative),
        )
    };
    let tampered = config_path(SERVICES_DIR, RECIPE_TAMPERED);
    let unsigned = config_path(SERVICES_DIR, RECIPE_UNSIGNED);
    let not_configuration = config_path(SERVICES_DIR, RECIPE_NOT_CONFIGURATION);
    let by_configuration = config_path(SERVICES_DIR, RECIPE_CONFIGURATION_KEY);
    let machine = config_path(SERVICES_DIR, RECIPE_MACHINE_CONFIGURATION);
    let boot = config_path(SERVICES_DIR, RECIPE_BOOT_CONFIGURATION);
    let class = config_path(CLASSES_DIR, CLASS_TAMPERED);
    let replayed = config_path(SERVICES_DIR, RECIPE_REPLAYED);
    let index = config_path(SERVICES_DIR, "index");
    let services = ctx.sysroot.join(SERVICES_DIR);
    let mut names = crate::signing::config_files(&services, ".svc")?
        .context("the sysroot holds no service recipes")?;
    for required in [
        RECIPE_UNINDEXED,
        RECIPE_REPLAYED,
        RECIPE_MACHINE_CONFIGURATION,
        RECIPE_BOOT_CONFIGURATION,
    ]
    {
        ensure!(
            names.iter().any(|name| name == required),
            "the sysroot holds no {SERVICES_DIR}/{required}"
        );
    }
    names.retain(|name| name != RECIPE_UNINDEXED);
    let mut entries = crate::signing::index_entries(&services, &names)?;
    // The digest of a file the directory lacks is never compared.
    entries.push((RECIPE_REMOVED.to_owned(), objsig::index::body_digest(b"")));
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let index_object = signer.sign(
        &crate::signing::index_body(&entries)?,
        config_only,
        &install_name(&index),
    )?;
    // Validly signed, in the configuration role and under its install path,
    // over a body the index does not hold: an older or altered signed copy.
    let replayed_object = {
        let mut body = crate::signing::body_of(&read_sysroot(ctx, &replayed)?)?.to_vec();
        body.extend_from_slice(b"# a body the index was not signed with\n");
        signer.sign(&body, config_only, &install_name(&replayed))?
    };
    let unsigned_body = crate::signing::body_of(&read_sysroot(ctx, &unsigned)?)?.to_vec();
    let staged = [
        (&tampered, flip_body_byte(&read_sysroot(ctx, &tampered)?)?),
        (&unsigned, unsigned_body),
        (
            &not_configuration,
            resign(others, &not_configuration, config_only)?,
        ),
        (
            &by_configuration,
            resign(configuration, &by_configuration, config_only)?,
        ),
        (
            &SERVICE_CONFIGURATION_KEY.to_owned(),
            resign(
                configuration,
                SERVICE_CONFIGURATION_KEY,
                RoleSet::of(&[Role::Service]),
            )?,
        ),
        (
            &machine,
            resign(signer, &machine, RoleSet::of(&[Role::MachineConfiguration]))?,
        ),
        (
            &boot,
            resign(signer, &boot, RoleSet::of(&[Role::BootConfiguration]))?,
        ),
        (&replayed, replayed_object),
        (&class, flip_body_byte(&read_sysroot(ctx, &class)?)?),
        (&index, index_object),
    ];
    for (relative, bytes) in &staged
    {
        // Named for the case: the `index` case stages its own index of the
        // same directory in `dir`.
        let tag = format!("configuration_{}", relative.replace('/', "_"));
        substitutes.push(sub(relative, stage(dir, &tag, bytes)?));
    }

    Ok(Case {
        name: "configuration",
        substitutes,
        expect: configuration_owed(),
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    })
}

/// The `policy-boot-role` or `policy-machine-role` case, `name`: sessiond's
/// image policy signed by `signer` in `role` alone, which is not the
/// configuration role sessiond reads it in. procmgr refuses it at sessiond's
/// verified read (`Failed(Role)`); sessiond runs on the empty policy, which
/// binds no profile to an interface, so the terminal's open of the console
/// profile is refused, and the terminal still reaches its READY line.
fn sessiond_policy_case(
    ctx: &Context,
    dir: &Path,
    signer: &Signer,
    name: &'static str,
    role: Role,
) -> Result<Case>
{
    let policy = sessiond_config::POLICY_PATH;
    let relative = policy.trim_start_matches('/');
    let object = read_sysroot(ctx, relative)?;
    let resigned = signer.sign(
        crate::signing::body_of(&object)?,
        RoleSet::of(&[role]),
        policy,
    )?;
    Ok(Case {
        name,
        substitutes: vec![sub(relative, stage(dir, name, &resigned)?)],
        expect: vec![
            format!("signature verification refused: {policy}: Failed(Role)"),
            format!("{policy} not read, no interface opens a profile"),
            "OPEN_SESSION of the console profile refused".to_owned(),
            TERMINAL_READY.to_owned(),
        ],
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    })
}

/// The lines the `configuration` case owes.
fn configuration_owed() -> Vec<String>
{
    let config_path = |tree: &str, file: &str| format!("{tree}/{file}");
    let tampered = config_path(SERVICES_DIR, RECIPE_TAMPERED);
    let unsigned = config_path(SERVICES_DIR, RECIPE_UNSIGNED);
    let not_configuration = config_path(SERVICES_DIR, RECIPE_NOT_CONFIGURATION);
    let machine = config_path(SERVICES_DIR, RECIPE_MACHINE_CONFIGURATION);
    let boot = config_path(SERVICES_DIR, RECIPE_BOOT_CONFIGURATION);
    let class = config_path(CLASSES_DIR, CLASS_TAMPERED);
    let refused = |relative: &str, refusal: &str| {
        format!(
            "signature verification refused: {}: {refusal}",
            install_name(relative)
        )
    };
    let recipe_dropped = |relative: &str, kind: &str| {
        format!(
            "{}: named by the index, not read, err={kind}",
            install_name(relative)
        )
    };
    let service = install_name(SERVICE_CONFIGURATION_KEY);
    vec![
        refused(&tampered, "Failed(BodyHash)"),
        recipe_dropped(&tampered, "InvalidData"),
        refused(&unsigned, "Parse(Magic)"),
        recipe_dropped(&unsigned, "InvalidData"),
        refused(&not_configuration, "Failed(KeyUsage)"),
        recipe_dropped(&not_configuration, "InvalidData"),
        refused(&machine, "Failed(Role)"),
        recipe_dropped(&machine, "InvalidData"),
        refused(&boot, "Failed(Role)"),
        recipe_dropped(&boot, "InvalidData"),
        refused(SERVICE_CONFIGURATION_KEY, "Failed(KeyUsage)"),
        format!("create: {service:?} refused: its signature did not verify"),
        format!(
            "{}: body does not match the signed index",
            install_name(&config_path(SERVICES_DIR, RECIPE_REPLAYED))
        ),
        recipe_dropped(&config_path(SERVICES_DIR, RECIPE_REPLAYED), "InvalidData"),
        recipe_dropped(&config_path(SERVICES_DIR, RECIPE_REMOVED), "NotFound"),
        format!(
            "{}: not named by the index",
            install_name(&config_path(SERVICES_DIR, RECIPE_UNINDEXED))
        ),
        refused(&class, "Failed(BodyHash)"),
        format!(
            "{}: named by the index, not read, err=InvalidData",
            install_name(&class)
        ),
        TERMINAL_READY.to_owned(),
    ]
}

/// The `index` case: the index of each configuration directory svcmgr reads,
/// and of the drivers directory devmgr reads, with a body byte flipped, so
/// svcmgr and devmgr read none of their files and report so, and svcmgr
/// reports every service init registered as one without a definition.
fn index_case(ctx: &Context, dir: &Path) -> Result<Case>
{
    let mut substitutes = Vec::new();
    let mut expect = Vec::new();
    for tree in [SERVICES_DIR, CLASSES_DIR, DRIVERS_DIR]
    {
        let index = format!("{tree}/index");
        let tampered = flip_body_byte(&read_sysroot(ctx, &index)?)?;
        substitutes.push(sub(
            &index,
            stage(
                dir,
                &format!("index_{}", index.replace('/', "_")),
                &tampered,
            )?,
        ));
        let name = install_name(&index);
        expect.push(format!(
            "signature verification refused: {name}: Failed(BodyHash)"
        ));
        expect.push(format!("{name} not read, err=InvalidData"));
    }
    expect.push("registered without definition: ".to_owned());
    Ok(Case {
        name: "index",
        substitutes,
        expect,
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    })
}

/// The `rootfs` case: three services procmgr refuses, and the kernel and
/// the terminal each with an untrusted record before their own; two drivers
/// of the drivers directory, one with its declaration note tampered and one
/// unsigned, which procmgr refuses at devmgr's verified read of the
/// declaration; the drivers directory's index, validly signed, not naming
/// one driver and naming one the directory lacks, and a driver signed over
/// another body than the one the index holds, each of which devmgr reports;
/// on riscv64 also the platform description table, tampered, which procmgr
/// refuses at devmgr's verified read.
fn rootfs_case(ctx: &Context, arch: Arch, dir: &Path, signer: &Signer) -> Result<Case>
{
    let untrusted = untrusted_signer(ctx, arch)?;
    let foreign_record = |relative: &str, object: &[u8], role: Role| -> Result<Vec<u8>> {
        let body = crate::signing::body_of(object)?;
        let theirs = untrusted.sign(body, RoleSet::of(&[role]), &install_name(relative))?;
        prepend_records(object, &theirs)
    };
    let tampered = flip_body_byte(&read_sysroot(ctx, TAMPERED)?)?;
    let pwrmgr = read_sysroot(ctx, WRONG_ROLE)?;
    let as_data = signer.sign(
        crate::signing::body_of(&pwrmgr)?,
        RoleSet::of(&[Role::Data]),
        &install_name(WRONG_ROLE),
    )?;
    let crashd = read_sysroot(ctx, UNTRUSTED)?;
    let foreign = untrusted.sign(
        crate::signing::body_of(&crashd)?,
        RoleSet::of(&[Role::Service]),
        &install_name(UNTRUSTED),
    )?;
    let kernel = foreign_record("kernel", &read_sysroot(ctx, KERNEL)?, Role::Kernel)?;
    let terminal = foreign_record(
        EXTRA_RECORD,
        &read_sysroot(ctx, EXTRA_RECORD)?,
        Role::Service,
    )?;
    let mut expect = Vec::new();
    for (path, refusal) in [
        (TAMPERED, "Failed(BodyHash)"),
        (WRONG_ROLE, "Failed(Role)"),
        (UNTRUSTED, "Untrusted"),
    ]
    {
        let name = install_name(path);
        expect.push(format!("signature verification refused: {name}: {refusal}"));
        expect.push(format!(
            "create: {name:?} refused: its signature did not verify"
        ));
    }
    let note_tampered = flip_note_byte(&read_sysroot(ctx, TAMPERED_DECLARATION)?)?;
    let unsigned_driver = crate::signing::body_of(&read_sysroot(ctx, UNSIGNED_DRIVER)?)?.to_vec();
    for (path, refusal) in [
        (TAMPERED_DECLARATION, "Failed(BodyHash)"),
        (UNSIGNED_DRIVER, "Parse(Magic)"),
    ]
    {
        let name = install_name(path);
        expect.push(format!("signature verification refused: {name}: {refusal}"));
    }
    let (drivers_index, replayed) = drivers_index_substitutes(ctx, arch, signer, &mut expect)?;
    expect.push(TERMINAL_READY.to_owned());
    let mut substitutes = vec![
        sub(ESP_KERNEL, stage(dir, "kernel.two-records", &kernel)?),
        sub(TAMPERED, stage(dir, "timed.tampered", &tampered)?),
        sub(WRONG_ROLE, stage(dir, "pwrmgr.data", &as_data)?),
        sub(UNTRUSTED, stage(dir, "crashd.untrusted", &foreign)?),
        sub(EXTRA_RECORD, stage(dir, "terminal.two-records", &terminal)?),
        sub(
            TAMPERED_DECLARATION,
            stage(dir, "virtio-console.note-tampered", &note_tampered)?,
        ),
        sub(
            UNSIGNED_DRIVER,
            stage(dir, "virtio-blk.unsigned", &unsigned_driver)?,
        ),
        sub(
            &format!("{DRIVERS_DIR}/index"),
            stage(dir, "drivers-index.rootfs", &drivers_index)?,
        ),
        sub(
            replayed_driver(arch),
            stage(dir, "iommu.replayed", &replayed)?,
        ),
    ];
    if arch == Arch::Riscv64
    {
        let table = flip_body_byte(&read_sysroot(ctx, PLATFORM_TABLE)?)?;
        substitutes.push(sub(
            PLATFORM_TABLE,
            stage(dir, "platform-table.tampered", &table)?,
        ));
        expect.push(format!(
            "signature verification refused: {}: Failed(BodyHash)",
            install_name(PLATFORM_TABLE)
        ));
        expect.push(TABLE_REFUSED.to_owned());
        expect.push(NO_TABLE.to_owned());
    }
    Ok(Case {
        name: "rootfs",
        substitutes,
        expect,
        timeout: ROOTFS_TIMEOUT,
        answer: None,
    })
}

/// The `rootfs` case's drivers index, signed by `signer` in the
/// configuration role under its install path: the index the pack writes for
/// the default image (`crate::signing::driver_files`), less
/// [`unindexed_driver`] and with [`DRIVER_REMOVED`]; and
/// [`replayed_driver`] signed by `signer` in its roles over its body with
/// bytes appended. The lines devmgr owes for them go to `expect`.
fn drivers_index_substitutes(
    ctx: &Context,
    arch: Arch,
    signer: &Signer,
    expect: &mut Vec<String>,
) -> Result<(Vec<u8>, Vec<u8>)>
{
    let (unindexed, replayed) = (unindexed_driver(arch), replayed_driver(arch));
    let mut names =
        crate::signing::driver_files(&ctx.sysroot, DRIVERS_DIR, crate::layers::Image::Default)?
            .context("the sysroot holds no drivers directory")?;
    for required in [unindexed, replayed]
    {
        ensure!(
            names
                .iter()
                .any(|name| format!("{DRIVERS_DIR}/{name}") == required),
            "the sysroot holds no {required}"
        );
    }
    names.retain(|name| format!("{DRIVERS_DIR}/{name}") != unindexed);
    let mut entries = crate::signing::index_entries(&ctx.sysroot.join(DRIVERS_DIR), &names)?;
    // The digest of a file the directory lacks is never compared.
    let removed = DRIVER_REMOVED.trim_start_matches(&format!("{DRIVERS_DIR}/") as &str);
    entries.push((removed.to_owned(), objsig::index::body_digest(b"")));
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let index = signer.sign(
        &crate::signing::index_body(&entries)?,
        RoleSet::of(&[Role::Configuration]),
        &install_name(&format!("{DRIVERS_DIR}/index")),
    )?;
    // Validly signed, in the roles and under the name of the installed copy,
    // over a body the index does not hold: an older or altered signed copy.
    let installed = read_sysroot(ctx, replayed)?;
    let roles = objsig::split(&installed)
        .map_err(|e| err!("{replayed}: not a signed object: {e:?}"))?
        .records()
        .next()
        .context("the installed IOMMU driver carries no record")?
        .attrs
        .roles;
    let mut body = crate::signing::body_of(&installed)?.to_vec();
    body.extend_from_slice(b"a body the index was not signed with");
    let replayed_object = signer.sign(&body, roles, &install_name(replayed))?;
    expect.push(format!(
        "{}: not named by the index",
        install_name(unindexed)
    ));
    expect.push(format!(
        "{}: named by the index, not read, err=NotFound",
        install_name(DRIVER_REMOVED)
    ));
    expect.push(format!(
        "{}: body does not match the signed index",
        install_name(replayed)
    ));
    Ok((index, replayed_object))
}

/// The bytes of the sysroot file at `relative`.
pub(super) fn read_sysroot(ctx: &Context, relative: &str) -> Result<Vec<u8>>
{
    let path = ctx.sysroot.join(relative);
    fs::read(&path).with_context(|| format!("reading {}", path.display()))
}

/// Write `bytes` to `dir/name`; returns its path.
pub(super) fn stage(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf>
{
    let path = dir.join(name);
    fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// The substitute of `source` for the sysroot file at `path`.
pub(super) fn sub(path: &str, source: PathBuf) -> Substitute
{
    Substitute {
        path: PathBuf::from(path),
        source,
    }
}

/// A signer of a local identity no anchor of the build's store holds,
/// generated in a fresh directory outside the work tree, which a signing
/// identity may not be under, and removed again.
pub(super) fn untrusted_signer(ctx: &Context, arch: Arch) -> Result<Signer>
{
    let dir = std::env::temp_dir().join(format!("seraph-test-signing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let config = Config {
        dir: dir.clone(),
        signer: None,
        deployer_store: None,
    };
    let signer = Signer::new(&config, &ctx.root, arch, &mut os_random);
    let _ = fs::remove_dir_all(&dir);
    signer
}

/// The name the object at the sysroot-relative `path` is signed under: its
/// install path.
fn install_name(path: &str) -> String
{
    if path == "kernel"
    {
        return path.to_owned();
    }
    format!("/{path}")
}

/// The bootloader's fatal line for `object` refused with `refusal`.
fn boot_refusal(object: &str, refusal: &str) -> String
{
    format!("{BOOT_FATAL}signature verification refused: {object}: {refusal}")
}

/// The bootloader's fatal line for the bundle entry `object` refused by the
/// bundle's signed index for `reason` (`BootError::BundleIndex` in
/// `core/boot/src/error.rs`).
fn index_refusal(object: &str, reason: &str) -> String
{
    format!("{BOOT_FATAL}bootstrap.bundle does not match its signed index: {object}: {reason}")
}

/// `object`, a signed object, with the middle byte of its body inverted and
/// its trailer as it was.
///
/// # Errors
/// When `object` is not a signed object or its body is empty.
fn flip_body_byte(object: &[u8]) -> Result<Vec<u8>>
{
    let body = crate::signing::body_of(object)?.len();
    ensure!(body > 0, "the object's body is empty");
    let mut out = object.to_vec();
    if let Some(byte) = out.get_mut(body / 2)
    {
        *byte ^= 0xFF;
    }
    Ok(out)
}

/// `object`, a signed driver image, with the first byte of its declaration
/// note's descriptor (in the [`DRIVER_NOTE_SECTION`] section) flipped: the
/// declaration devmgr would read, tampered with after signing.
///
/// # Errors
/// When the body is not a 64-bit little-endian ELF file whose section
/// headers, section name table and declaration note lie within it.
fn flip_note_byte(object: &[u8]) -> Result<Vec<u8>>
{
    let body = crate::signing::body_of(object)?;
    let at = note_desc_offset(body).context("the driver image carries no declaration note")?;
    let mut out = object.to_vec();
    if let Some(byte) = out.get_mut(at)
    {
        *byte ^= 0xFF;
    }
    Ok(out)
}

/// The offset in the ELF image `elf` of the first descriptor byte of the
/// first note in its [`DRIVER_NOTE_SECTION`] section; `None` when a header,
/// the section, or the note lies outside `elf`, or the image has no such
/// section or a note with an empty descriptor.
fn note_desc_offset(elf: &[u8]) -> Option<usize>
{
    let bytes = |at: usize, len: usize| elf.get(at..at.checked_add(len)?);
    let word = |at: usize| {
        let b: [u8; 4] = bytes(at, 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(b)).ok()
    };
    let half = |at: usize| {
        let b: [u8; 2] = bytes(at, 2)?.try_into().ok()?;
        Some(usize::from(u16::from_le_bytes(b)))
    };
    let quad = |at: usize| {
        let b: [u8; 8] = bytes(at, 8)?.try_into().ok()?;
        usize::try_from(u64::from_le_bytes(b)).ok()
    };
    if bytes(0, 5)? != b"\x7fELF\x02"
    {
        return None;
    }
    let (shoff, shentsize, shnum, shstrndx) = (quad(0x28)?, half(0x3A)?, half(0x3C)?, half(0x3E)?);
    let header = |index: usize| shoff.checked_add(index.checked_mul(shentsize)?);
    let names = quad(header(shstrndx)?.checked_add(0x18)?)?;
    (0..shnum).find_map(|index| {
        let at = header(index)?;
        let name = names.checked_add(word(at)?)?;
        let section = bytes(name, DRIVER_NOTE_SECTION.len().checked_add(1)?)?;
        if section.strip_suffix(b"\0")? != DRIVER_NOTE_SECTION
        {
            return None;
        }
        let (offset, size) = (quad(at.checked_add(0x18)?)?, quad(at.checked_add(0x20)?)?);
        let (namesz, descsz) = (word(offset)?, word(offset.checked_add(4)?)?);
        let desc = offset
            .checked_add(12)?
            .checked_add(namesz.checked_next_multiple_of(4)?)?;
        (descsz > 0 && desc.checked_add(descsz)? <= offset.checked_add(size)?).then_some(desc)
    })
}

/// `bundle` with the body of its entry `name`, a signed object, tampered as
/// [`flip_body_byte`] does.
///
/// # Errors
/// When `bundle` does not parse, holds no entry `name`, or that entry is
/// not a signed object.
fn flip_bundle_entry(bundle: &[u8], name: &str) -> Result<Vec<u8>>
{
    use boot_protocol::bundle as fmt;
    let header =
        fmt::parse_header(bundle).map_err(|e| err!("the bundle does not parse ({e:?})"))?;
    let entry = (0..header.entry_count)
        .filter_map(|index| fmt::entry_at(bundle, index))
        .find(|entry| fmt::name_str(&entry.name) == name.as_bytes())
        .with_context(|| format!("the bundle holds no entry {name}"))?;
    let start = usize::try_from(entry.offset).context("entry offset past usize")?;
    let end = start
        .checked_add(usize::try_from(entry.size).context("entry size past usize")?)
        .context("entry end past usize")?;
    let object = bundle
        .get(start..end)
        .with_context(|| format!("the entry {name} runs past the bundle"))?;
    let flipped = flip_body_byte(object)?;
    let mut out = bundle.to_vec();
    if let Some(slot) = out.get_mut(start..end)
    {
        slot.copy_from_slice(&flipped);
    }
    Ok(out)
}

/// What a boot's serial lines show so far.
#[derive(Debug)]
struct Judge
{
    /// The lines owed, and whether each has appeared.
    owed: Vec<(String, bool)>,
}

/// What a line decides.
#[derive(Debug, PartialEq, Eq)]
enum Verdict
{
    /// Lines are still owed.
    Pending,
    /// Every owed line has appeared.
    Pass,
    /// The line is a refusal not owed, or a fatal marker.
    Fail(String),
}

impl Judge
{
    fn new(owed: &[String]) -> Self
    {
        Self {
            owed: owed.iter().map(|line| (line.clone(), false)).collect(),
        }
    }

    /// Judge the next serial line. A line that holds an owed one counts
    /// before the markers are read, so an owed fatal line is not a death.
    fn line(&mut self, line: &str) -> Verdict
    {
        let mut owed_here = false;
        for (want, seen) in &mut self.owed
        {
            if line.contains(want.as_str())
            {
                *seen = true;
                owed_here = true;
            }
        }
        if !owed_here
        {
            if REFUSAL_MARKERS.iter().any(|m| line.contains(m))
            {
                return Verdict::Fail(format!("a refusal not owed: {}", line.trim()));
            }
            if DEATH_MARKERS.iter().any(|m| line.contains(m))
            {
                return Verdict::Fail(format!("a fatal line: {}", line.trim()));
            }
        }
        if self.owed.iter().all(|(_, seen)| *seen)
        {
            Verdict::Pass
        }
        else
        {
            Verdict::Pending
        }
    }

    /// The owed lines that have not appeared.
    fn missing(&self) -> Vec<&str>
    {
        self.owed
            .iter()
            .filter(|(_, seen)| !seen)
            .map(|(line, _)| line.as_str())
            .collect()
    }
}

/// Pack `case`'s images, boot them on `firmware` with the variable store
/// `vars`, judge the serial lines, and kill QEMU.
pub(super) fn boot_case(
    ctx: &Context,
    args: &CaseArgs,
    layout: DiskLayout,
    dir: &Path,
    case: &Case,
    firmware: &Firmware,
    vars: &Path,
) -> Result<()>
{
    boot_case_on(
        ctx,
        args,
        layout,
        dir,
        case,
        firmware,
        vars,
        Iommu::Attached,
    )
}

/// [`boot_case`] on a machine with the IOMMU `iommu`.
#[expect(
    clippy::too_many_arguments,
    reason = "boot_case's arguments and the machine's IOMMU, each a separate input of the launch"
)]
pub(super) fn boot_case_on(
    ctx: &Context,
    args: &CaseArgs,
    layout: DiskLayout,
    dir: &Path,
    case: &Case,
    firmware: &Firmware,
    vars: &Path,
    iommu: Iommu,
) -> Result<()>
{
    crate::disk::create_disk_image_substituting(
        ctx,
        args.arch,
        layout,
        Harness::Init,
        &case.substitutes,
    )?;
    let log_path = dir.join(format!("{}.log", case.name));
    let mut log =
        fs::File::create(&log_path).with_context(|| format!("creating {}", log_path.display()))?;
    let input = if case.answer.is_some()
    {
        Stdio::piped()
    }
    else
    {
        Stdio::null()
    };
    let mut child = launch(ctx, args, layout, firmware, vars, input, iommu)?;
    let mut stderr = QemuStderr::take(&mut child);
    let stdout = child.stdout.take().context("QEMU stdout unavailable")?;
    // The serial console's input, held open until QEMU is killed: the judge
    // writes the answer once the prompt appears.
    let mut console = child.stdin.take().zip(case.answer);
    // Serial lines on a worker thread, so the judge has a deadline. Bytes
    // that are not UTF-8 are read lossily rather than ending the stream.
    let (tx, rx) = mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        let mut serial = BufReader::new(stdout);
        let mut raw = Vec::new();
        loop
        {
            raw.clear();
            match serial.read_until(b'\n', &mut raw)
            {
                Ok(0) | Err(_) => break,
                Ok(_) =>
                {
                    if tx.send(String::from_utf8_lossy(&raw).into_owned()).is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    let result = judge_serial(&rx, &mut log, case, &mut console)
        .map_err(|e| explain_exit(e, &mut child, stderr.as_mut()));
    let _ = child.kill();
    let _ = child.wait();
    // The rest of the stream, after the kill, still goes to the log.
    for line in &rx
    {
        let _ = log.write_all(line.as_bytes());
    }
    let _ = reader.join();
    result.with_context(|| format!("serial log {}", log_path.display()))
}

/// Judge the lines `rx` delivers against `case`, copying each to `log`,
/// until it passes, fails, its deadline passes, or the stream ends. On the
/// bootloader's confirmation prompt, write the answer of `console` to its
/// input, then Enter.
fn judge_serial(
    rx: &mpsc::Receiver<String>,
    log: &mut fs::File,
    case: &Case,
    console: &mut Option<(std::process::ChildStdin, &str)>,
) -> Result<()>
{
    let mut judge = Judge::new(&case.expect);
    let deadline = Instant::now()
        .checked_add(case.timeout)
        .context("a deadline past the clock's range")?;
    loop
    {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left)
        {
            Ok(line) =>
            {
                let _ = log.write_all(line.as_bytes());
                if line.contains(CONFIRM_PROMPT)
                    && let Some((input, answer)) = console.as_mut()
                {
                    // A failed write leaves the prompt unanswered, which the
                    // judge reports as the line it is then owed.
                    let _ = input
                        .write_all(format!("{answer}\r").as_bytes())
                        .and_then(|()| input.flush());
                }
                match judge.line(&line)
                {
                    Verdict::Pending =>
                    {}
                    Verdict::Pass => return Ok(()),
                    Verdict::Fail(why) => bail!("{why}"),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) =>
            {
                bail!(
                    "missing after {}s: {:?}",
                    case.timeout.as_secs(),
                    judge.missing()
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) =>
            {
                bail!("QEMU exited; missing: {:?}", judge.missing());
            }
        }
    }
}

/// Start QEMU on the images of `layout`, `firmware`, the variable store
/// `vars` and the IOMMU `iommu`, its serial stream on its stdout and its
/// serial input `input`.
fn launch(
    ctx: &Context,
    args: &CaseArgs,
    layout: DiskLayout,
    firmware: &Firmware,
    vars: &Path,
    input: Stdio,
    iommu: Iommu,
) -> Result<std::process::Child>
{
    let disk_path = ctx.disk_image();
    let data_image = layout.second_image(ctx);
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: data_image
            .as_deref()
            .map(SecondDisk::of_image)
            .transpose()?,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars,
        smm: firmware.smm,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        riscv_zicfiss: RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn owed(lines: &[&str]) -> Vec<String>
    {
        lines.iter().map(|&line| line.to_owned()).collect()
    }

    // Defect caught: a judge that passes before every owed line appears, or
    // that needs them in one order when the services' logs interleave.
    #[test]
    fn every_owed_line_in_any_order_passes()
    {
        let mut judge = Judge::new(&owed(&["b refused", "a ready"]));
        assert_eq!(judge.line("boot noise"), Verdict::Pending);
        assert_eq!(judge.line("[x] a ready\n"), Verdict::Pending);
        assert_eq!(judge.missing(), ["b refused"]);
        assert_eq!(judge.line("[y] b refused"), Verdict::Pass);
    }

    // Defect caught: a refusal of an object the case left intact passed over,
    // which would hide a verifier refusing a good object.
    #[test]
    fn a_refusal_not_owed_fails()
    {
        let mut judge = Judge::new(&owed(&[&boot_refusal("kernel", "Failed(BodyHash)")]));
        let Verdict::Fail(why) =
            judge.line("signature verification refused: /system/services/vfsd: Untrusted")
        else
        {
            panic!("an unowed refusal passed");
        };
        assert!(why.contains("/system/services/vfsd"));
        for line in [
            "create: \"/system/services/logd\" refused: its signature did not verify",
            "/system/services/logd: CREATE_PROCESS refused, signature not verified",
            "seal verification refused: seraph.shell: Failed(Revoked)",
        ]
        {
            let mut judge = Judge::new(&owed(&["x"]));
            assert!(matches!(judge.line(line), Verdict::Fail(_)), "{line}");
        }
    }

    // Defect caught: the owed fatal line of the bootloader judged a death, or
    // another fatal line or a panic passed over.
    #[test]
    fn an_owed_fatal_line_passes_and_any_other_fails()
    {
        let fatal = boot_refusal("kernel", "Failed(Revoked)");
        assert_eq!(Judge::new(&owed(&[&fatal])).line(&fatal), Verdict::Pass);
        for line in [
            "SERAPH BOOT FATAL: no supported RISC-V paging mode",
            "KERNEL PANIC at core/kernel/src/mm.rs:10",
            "KERNEL EXCEPTION: page fault",
        ]
        {
            assert!(
                matches!(Judge::new(&owed(&[&fatal])).line(line), Verdict::Fail(_)),
                "{line}"
            );
        }
    }

    // Defect caught: a death marker of the default fail pattern missing from
    // the list (or one the pattern lacks), so a fatal boot is not judged one.
    #[test]
    fn death_markers_agree_with_the_default_fail_pattern()
    {
        let fail = crate::regex::Regex::new(crate::cli::DEFAULT_FAIL_REGEX).unwrap();
        for marker in DEATH_MARKERS
        {
            assert!(fail.is_match(marker), "{marker}");
        }
        // `PANIC( at |: )` stands for two markers, which the list holds.
        let plain = crate::cli::DEFAULT_FAIL_REGEX.replace("PANIC( at |: )", "PANIC at ");
        assert!(DEATH_MARKERS.contains(&"PANIC: "));
        for alternative in plain.split('|')
        {
            assert!(
                alternative.starts_with("SOME TESTS") || DEATH_MARKERS.contains(&alternative),
                "{alternative}"
            );
        }
    }

    /// A signed object of `body`, signed by a throwaway identity.
    fn signed(body: &[u8]) -> Vec<u8>
    {
        let root = crate::signing::testing::scratch("test-signing");
        let signer = crate::signing::testing::signer(&root.join("keys"), Arch::X86_64);
        let object = signer
            .sign(body, RoleSet::of(&[Role::Service]), "/system/services/x")
            .unwrap();
        let _ = fs::remove_dir_all(&root);
        object
    }

    // Defect caught: a tamper that touches the trailer, so the boot refuses
    // for a parse error rather than the body hash the case owes, or one that
    // changes nothing.
    #[test]
    fn a_flipped_body_byte_leaves_the_trailer_alone()
    {
        let object = signed(b"\x7fELF body bytes");
        let flipped = flip_body_byte(&object).unwrap();
        let (body, before) = object.split_at(17);
        let (new_body, after) = flipped.split_at(17);
        assert_eq!(before, after);
        assert_ne!(body, new_body);
        assert_eq!(body.iter().zip(new_body).filter(|(a, b)| a != b).count(), 1);
    }

    // Defect caught: the tamper landing on another entry or on the bundle's
    // headers, so the bootloader refuses another object or the bundle's
    // format.
    #[test]
    fn a_tampered_bundle_entry_changes_that_entry_alone()
    {
        use boot_protocol::bundle as fmt;
        let first = signed(b"\x7fELF first");
        let second = signed(b"\x7fELF second");
        let align = usize::try_from(fmt::BODY_ALIGNMENT).unwrap();
        // Each body in its own aligned slot, after the headers' slot.
        let slot = first.len().max(second.len()).next_multiple_of(align);
        let mut bundle = vec![0u8; align + 2 * slot];
        bundle[..8].copy_from_slice(&fmt::MAGIC);
        bundle[8..12].copy_from_slice(&fmt::VERSION.to_le_bytes());
        bundle[12..16].copy_from_slice(&2u32.to_le_bytes());
        for (index, (name, object)) in [("init", &first), (BUNDLE_ENTRY, &second)]
            .into_iter()
            .enumerate()
        {
            let at = fmt::HEADER_SIZE + index * fmt::ENTRY_HEADER_SIZE;
            bundle[at..at + name.len()].copy_from_slice(name.as_bytes());
            let offset = align + index * slot;
            let fields = at + fmt::ENTRY_NAME_LEN;
            bundle[fields..fields + 8].copy_from_slice(&(offset as u64).to_le_bytes());
            bundle[fields + 8..fields + 16].copy_from_slice(&(object.len() as u64).to_le_bytes());
            bundle[offset..offset + object.len()].copy_from_slice(object);
        }
        let tampered = flip_bundle_entry(&bundle, BUNDLE_ENTRY).unwrap();
        let entry = fmt::entry_at(&tampered, 1).unwrap();
        let start = usize::try_from(entry.offset).unwrap();
        let end = start + usize::try_from(entry.size).unwrap();
        assert_eq!(tampered[start..end], flip_body_byte(&second).unwrap());
        assert_eq!(tampered[..start], bundle[..start]);
        assert_eq!(tampered[end..], bundle[end..]);
        flip_bundle_entry(&bundle, "absent").unwrap_err();
    }

    // Defect caught: the case's policy name drifting from the one the
    // bootloader requires, so `policy-missing` drops another entry and
    // `policy-key` signs one the bootloader does not check as the policy.
    #[test]
    fn the_policy_name_is_the_bootloader_s()
    {
        assert_eq!(POLICY.as_bytes(), boot_protocol::bundle::POLICY_ENTRY_NAME);
        assert!(POLICY_MISSING.starts_with(BOOT_FATAL));
        assert!(POLICY_MISSING.ends_with(&format!("bundle missing `{POLICY}` entry")));
    }

    // Defect caught: a rewritten bundle that loses, reorders or alters an
    // entry other than the policy and the index, keeps the policy it was told
    // to drop, or keeps an index that names the entries it held before, so
    // the bootloader refuses it for the index rather than the policy; or an
    // entry added or replaced elsewhere than asked, or the index changed.
    #[test]
    fn a_bundle_with_another_policy_or_entry_changes_that_entry_alone()
    {
        let root = crate::signing::testing::scratch("test-signing-policy");
        fs::create_dir_all(&root).unwrap();
        let signer = crate::signing::testing::signer(&root.join("keys"), Arch::X86_64);
        let sign = |body: &[u8]| {
            signer
                .sign(body, RoleSet::of(&[Role::Service]), "/system/services/x")
                .unwrap()
        };
        let mut entries = vec![
            ("init".to_owned(), sign(b"\x7fELF init")),
            (
                POLICY.to_owned(),
                sign(b"dma-confinement = opportunistic\n"),
            ),
            (BUNDLE_ENTRY.to_owned(), sign(b"\x7fELF blk")),
        ];
        let index = sign(&crate::bundle::index_body_of(&entries).unwrap());
        entries.push((crate::bundle::INDEX_NAME.to_owned(), index));
        let path = root.join("bundle");
        crate::bundle::write_bundle(&path, 4, &entries).unwrap();
        let bundle = fs::read(&path).unwrap();
        let owned = |bytes: &[u8]| -> Vec<(String, Vec<u8>)> {
            crate::bundle::parse_entries(bytes)
                .unwrap()
                .into_iter()
                .map(|(name, body)| (name, body.to_vec()))
                .collect()
        };
        // The entries but the index, and the index's body, which names them.
        let split = |bytes: &[u8]| {
            let mut all = owned(bytes);
            let (name, index) = all.pop().unwrap();
            assert_eq!(name, crate::bundle::INDEX_NAME);
            let body = crate::signing::body_of(&index).unwrap().to_vec();
            assert_eq!(body, crate::bundle::index_body_of(&all).unwrap());
            (all, body)
        };

        let dropped =
            fs::read(bundle_with_policy(&root, "dropped", &bundle, None, &signer).unwrap())
                .unwrap();
        let mut without = entries[..3].to_vec();
        without.remove(1);
        assert_eq!(split(&dropped).0, without);

        let other = sign(b"dma-confinement = required\n");
        let replaced = fs::read(
            bundle_with_policy(&root, "replaced", &bundle, Some(&other), &signer).unwrap(),
        )
        .unwrap();
        let mut with = entries[..3].to_vec();
        with[1].1.clone_from(&other);
        assert_eq!(split(&replaced).0, with);

        bundle_with_policy(&root, "none", &dropped, None, &signer).unwrap_err();

        // An entry added before the index, and one replaced in its place,
        // the index as it was.
        let added = sign(b"\x7fELF serial");
        let with_added = fs::read(
            bundle_with_entry(
                &root,
                "added",
                &bundle,
                "/system/services/drivers/serial",
                &added,
            )
            .unwrap(),
        )
        .unwrap();
        let mut want = entries.clone();
        want.insert(3, ("/system/services/drivers/serial".to_owned(), added));
        assert_eq!(owned(&with_added), want);
        let mixed = sign(b"\x7fELF blk\0");
        let with_mixed =
            fs::read(bundle_with_entry(&root, "mixed", &bundle, BUNDLE_ENTRY, &mixed).unwrap())
                .unwrap();
        let mut want = entries.clone();
        want[2].1.clone_from(&mixed);
        assert_eq!(owned(&with_mixed), want);
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: an index refusal line the case owes that the bootloader
    // does not print, so the case fails a bootloader that refuses as owed.
    #[test]
    fn the_index_refusal_is_the_bootloader_s()
    {
        assert_eq!(
            index_refusal(BUNDLE_ENTRY, NOT_INDEXED_BODY),
            "SERAPH BOOT FATAL: bootstrap.bundle does not match its signed index: \
             /system/services/drivers/virtio-blk: its body is not the one the index names"
        );
        assert_eq!(
            format!("/{ADDED_DRIVER}").as_bytes(),
            b"/system/services/drivers/serial".as_slice()
        );
    }

    /// A 64-bit ELF image holding a section name table and, as its second
    /// section, a note section named `section` with one note of the
    /// `seraph` owner and the descriptor `desc`.
    fn elf_with_note(section: &[u8], desc: &[u8]) -> Vec<u8>
    {
        let mut names = vec![0u8];
        names.extend_from_slice(b".shstrtab\0");
        let note_name = names.len();
        names.extend_from_slice(section);
        names.push(0);
        let mut note = Vec::new();
        for word in [7u32, u32::try_from(desc.len()).unwrap(), 2]
        {
            note.extend_from_slice(&word.to_le_bytes());
        }
        note.extend_from_slice(b"seraph\0\0");
        note.extend_from_slice(desc);
        let names_at = 64;
        let note_at = names_at + names.len();
        let shoff = note_at + note.len();
        let mut elf = vec![0u8; 64];
        elf[..5].copy_from_slice(b"\x7fELF\x02");
        elf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3C..0x3E].copy_from_slice(&3u16.to_le_bytes());
        elf[0x3E..0x40].copy_from_slice(&1u16.to_le_bytes());
        elf.extend_from_slice(&names);
        elf.extend_from_slice(&note);
        let header = |name: usize, offset: usize, size: usize| {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(&u32::try_from(name).unwrap().to_le_bytes());
            h[0x18..0x20].copy_from_slice(&(offset as u64).to_le_bytes());
            h[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
            h
        };
        elf.extend(header(0, 0, 0));
        elf.extend(header(1, names_at, names.len()));
        elf.extend(header(note_name, note_at, note.len()));
        elf
    }

    // Defect caught: the `rootfs` case flipping a byte outside the
    // declaration note's descriptor (its header, its owner, another
    // section), so the boot no longer shows a tampered declaration refused;
    // or a section whose name only starts with the note's taken for it.
    #[test]
    fn the_flipped_byte_is_the_declaration_notes_first_descriptor_byte()
    {
        let elf = elf_with_note(DRIVER_NOTE_SECTION, b"DECLARATION");
        let at = note_desc_offset(&elf).unwrap();
        assert_eq!(elf.get(at..at + 11), Some(&b"DECLARATION"[..]));
        let flipped = flip_note_byte(&elf).unwrap();
        let changed: Vec<usize> = (0..elf.len()).filter(|&i| elf[i] != flipped[i]).collect();
        assert_eq!(changed, [at]);
        let mut longer = DRIVER_NOTE_SECTION.to_vec();
        longer.extend_from_slice(b".x");
        assert_eq!(note_desc_offset(&elf_with_note(&longer, b"D")), None);
        assert_eq!(
            note_desc_offset(&elf_with_note(DRIVER_NOTE_SECTION, b"")),
            None
        );
        assert_eq!(note_desc_offset(&elf[..elf.len() - 64]), None);
    }
}
