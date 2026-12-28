// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/sleep_launch.rs

//! The launch of a machine that can sleep (`cargo xtask run --suspend`,
//! docs/power-management.md): what a launch adds to the argv of
//! [`crate::qemu`] so that its guest can enter S3 on `x86_64` and SBI System
//! Suspend on riscv64.
//!
//! On `x86_64` q35 offers S3, and the launch pins the property that says so.
//! On riscv64 the bundled `OpenSBI` offers System Suspend only when the machine's
//! device tree holds `/chosen/opensbi-config` with `system-suspend-test`,
//! which QEMU's own tree does not. The launch therefore has QEMU write the
//! tree of the very machine it is about to start (`-machine dumpdtb=`), adds
//! the node, and passes the result with `-dtb`. The rest of the tree is
//! QEMU's: its CPUs, memory and boot seed are the launch's own, and QEMU adds
//! the IOMMU's node to it as it adds it to its own tree.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use firmware_tables::fdt::{self, Fdt, FdtEvent};

use crate::arch::Arch;
use crate::error::{Context as _, Result, bail};
use crate::qemu::{
    Execution, GdbMode, Iommu, QemuDisplay, QemuLaunchSpec, build_qemu_argv_for, probe_monitor_args,
};
use crate::util::require_tool;

/// The `x86_64` property that has q35's firmware tables offer S3, pinned so
/// that a QEMU built or configured with another default does not decide it.
const X86_S3_OFFERED: &str = "ICH9-LPC.disable_s3=0";

/// The node `OpenSBI` reads its options from, a child of `/chosen`.
const OPENSBI_NODE: &str = "opensbi-config";

/// The `compatible` string `OpenSBI` finds [`OPENSBI_NODE`] by.
const OPENSBI_COMPATIBLE: &str = "opensbi,config";

/// The property of [`OPENSBI_NODE`] that turns on `OpenSBI`'s suspend device.
const OPENSBI_SUSPEND: &str = "system-suspend-test";

/// What one launch adds to its argv so that its guest can sleep. Held until
/// QEMU has exited: dropping it removes the device tree the argv names.
pub struct SleepLaunch
{
    args: Vec<String>,
    tree: Option<PathBuf>,
}

impl SleepLaunch
{
    /// Prepare the launch of `spec`'s machine run as `execution` says, its
    /// host end of a wake request at `wake_socket` where the machine takes one
    /// ([`takes_wake_request`]). On riscv64 this starts QEMU once to write the
    /// machine's device tree; that QEMU runs no guest and exits before this
    /// returns.
    ///
    /// # Errors
    /// Fails when `spec` runs with SMM: the firmware built for it changes a
    /// page of usable memory on a wake (docs/power-management.md § Evidence).
    /// Fails when QEMU writes no device tree, or one this cannot extend.
    pub fn prepare(
        spec: &QemuLaunchSpec,
        execution: Execution,
        wake_socket: Option<&Path>,
    ) -> Result<Self>
    {
        if spec.smm
        {
            bail!(
                "a launch on the Secure Boot firmware cannot sleep: that firmware changes a page \
                 of usable memory on a wake"
            );
        }
        // Beside the launch's variable store, whose name no other launch uses.
        let path = spec.firmware_vars_path.with_extension("dtb");
        let mut launch = Self {
            args: sleep_args(spec.arch, &path, wake_socket),
            tree: None,
        };
        if spec.arch == Arch::Riscv64
        {
            launch.tree = Some(path.clone());
            dump_device_tree(spec, execution, &path)?;
            let tree = std::fs::read(&path)
                .with_context(|| format!("reading the device tree {}", path.display()))?;
            let tree = with_suspend_node(&tree)
                .with_context(|| format!("extending the device tree {}", path.display()))?;
            std::fs::write(&path, tree)
                .with_context(|| format!("writing the device tree {}", path.display()))?;
        }
        Ok(launch)
    }

    /// The arguments to append to the launch's argv.
    pub fn args(&self) -> &[String]
    {
        &self.args
    }
}

impl Drop for SleepLaunch
{
    fn drop(&mut self)
    {
        if let Some(path) = &self.tree
        {
            // Left behind, it is overwritten or removed as a variable store
            // is (`crate::qemu::LaunchVars`).
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Whether `arch`'s machine wakes on a request of the host's (QMP
/// `system_wakeup`, `cargo xtask wake`). QEMU's riscv64 `virt` does not: an
/// interrupt the guest armed is all that wakes it.
#[must_use]
pub fn takes_wake_request(arch: Arch) -> bool
{
    arch == Arch::X86_64
}

/// What a launch that can sleep adds to its argv: on `x86_64` S3, on riscv64
/// the device tree at `tree`, and the QMP monitor of the wake request at
/// `wake_socket` on a machine that takes one.
fn sleep_args(arch: Arch, tree: &Path, wake_socket: Option<&Path>) -> Vec<String>
{
    let mut args: Vec<String> = match arch
    {
        Arch::X86_64 => vec!["-global".into(), X86_S3_OFFERED.into()],
        Arch::Riscv64 => vec!["-dtb".into(), tree.display().to_string()],
    };
    if takes_wake_request(arch)
        && let Some(socket) = wake_socket
    {
        args.extend(probe_monitor_args(socket));
    }
    args
}

/// The argv that has QEMU write the device tree of `spec`'s machine to `path`
/// and exit: the launch's own, less what would wait for or take a client, less
/// the display, none of which is in the tree, and less the IOMMU. QEMU adds
/// the IOMMU's node to the tree it was given as the launch attaches the
/// device, and refuses to start on a tree that holds the node already.
fn dump_argv(spec: &QemuLaunchSpec, execution: Execution, path: &Path) -> Result<Vec<String>>
{
    let machine = QemuLaunchSpec {
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: None,
        qmp_wait: false,
        debug_port: None,
        iommu: Iommu::Absent,
        ..*spec
    };
    let mut args = build_qemu_argv_for(&machine, execution)?;
    args.extend(["-machine".into(), format!("dumpdtb={}", path.display())]);
    Ok(args)
}

/// Have QEMU write the device tree of `spec`'s machine to `path`.
fn dump_device_tree(spec: &QemuLaunchSpec, execution: Execution, path: &Path) -> Result<()>
{
    let binary = spec.arch.qemu_binary();
    let output = Command::new(require_tool(binary)?)
        .args(dump_argv(spec, execution, path)?)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("starting {binary} to write its device tree"))?;
    if !output.status.success()
    {
        bail!(
            "{binary} wrote no device tree ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// `tree` with [`OPENSBI_NODE`] added as the last child of `/chosen`.
///
/// # Errors
/// Fails when `tree` is no flattened device tree, has no `/chosen`, or has the
/// node already, whose properties would then be QEMU's to state.
fn with_suspend_node(tree: &[u8]) -> Result<Vec<u8>>
{
    let fdt = Fdt::new(tree).context("not a flattened device tree")?;
    let at = chosen_end(&fdt)?;
    let structure = tree
        .get(fdt.struct_off()..fdt.struct_end())
        .context("the structure block is outside the tree")?;
    let (before, after) = structure
        .split_at_checked(at.saturating_sub(fdt.struct_off()))
        .context("/chosen ends outside the structure block")?;
    let strings_end = fdt.strings_off().saturating_add(fdt.strings_len());
    let mut strings = tree
        .get(fdt.strings_off()..strings_end)
        .context("the strings block is outside the tree")?
        .to_vec();

    let mut structure = before.to_vec();
    push_u32(&mut structure, fdt::FDT_BEGIN_NODE);
    push_padded(&mut structure, &nul_terminated(OPENSBI_NODE));
    push_property(
        &mut structure,
        &mut strings,
        "compatible",
        &nul_terminated(OPENSBI_COMPATIBLE),
    )?;
    push_property(&mut structure, &mut strings, OPENSBI_SUSPEND, &[])?;
    push_u32(&mut structure, fdt::FDT_END_NODE);
    structure.extend_from_slice(after);

    assemble(tree, &structure, &strings)
}

/// The offset in the tree of the token that closes `/chosen`.
fn chosen_end(fdt: &Fdt) -> Result<usize>
{
    let end = fdt.struct_end();
    let mut off = fdt.struct_off();
    let mut depth = 0usize;
    let mut in_chosen = false;
    while let Some((event, next)) = fdt::next_event(fdt, off, end)
    {
        match event
        {
            FdtEvent::BeginNode { start } =>
            {
                depth = depth.saturating_add(1);
                let name = node_name(fdt, start);
                if depth == 2 && name == b"chosen"
                {
                    in_chosen = true;
                }
                if in_chosen && depth == 3 && name == OPENSBI_NODE.as_bytes()
                {
                    bail!("the machine's device tree has /chosen/{OPENSBI_NODE} already");
                }
            }
            FdtEvent::EndNode =>
            {
                if in_chosen && depth == 2
                {
                    // The event's token is the last word before `next`.
                    return Ok(next.saturating_sub(4));
                }
                depth = depth.saturating_sub(1);
            }
            FdtEvent::Prop { .. } =>
            {}
        }
        off = next;
    }
    bail!("the machine's device tree has no /chosen")
}

/// The name of the node whose opening token is at `start`.
fn node_name<'a>(fdt: &Fdt<'a>, start: usize) -> &'a [u8]
{
    fdt.blob()
        .get(start.saturating_add(4)..)
        .and_then(|rest| rest.split(|&b| b == 0).next())
        .unwrap_or_default()
}

/// Offset in the header of the memory reservation block's offset.
const HDR_OFF_MEM_RSVMAP: usize = 16;
/// Offset in the header of the first of the three words the new tree keeps:
/// the version, the last compatible version and the boot CPU.
const HDR_VERSION: usize = 20;

/// A tree of `structure` and `strings` with the version, the boot CPU and the
/// memory reservations of `tree`: the header, the reservations, the structure
/// block and the strings block, in that order, each at its alignment.
fn assemble(tree: &[u8], structure: &[u8], strings: &[u8]) -> Result<Vec<u8>>
{
    let kept = tree
        .get(HDR_VERSION..HDR_VERSION.saturating_add(12))
        .context("the header is cut short")?;
    let reservations = reservations(tree)?;
    let struct_off = fdt::HDR_LEN.saturating_add(reservations.len());
    let strings_off = struct_off.saturating_add(structure.len());
    let total = strings_off.saturating_add(strings.len());

    let mut out = Vec::with_capacity(total);
    push_u32(&mut out, fdt::FDT_MAGIC);
    for word in [total, struct_off, strings_off, fdt::HDR_LEN]
    {
        push_u32(&mut out, word32(word)?);
    }
    out.extend_from_slice(kept);
    push_u32(&mut out, word32(strings.len())?);
    push_u32(&mut out, word32(structure.len())?);
    out.extend_from_slice(reservations);
    out.extend_from_slice(structure);
    out.extend_from_slice(strings);
    Ok(out)
}

/// The memory reservation block of `tree`, its all-zero last entry included.
fn reservations(tree: &[u8]) -> Result<&[u8]>
{
    let at = tree
        .get(HDR_OFF_MEM_RSVMAP..)
        .and_then(|rest| rest.first_chunk::<4>())
        .map(|&word| u32::from_be_bytes(word) as usize)
        .context("the header is cut short")?;
    let block = tree.get(at..).unwrap_or_default();
    let entries = block
        .as_chunks::<16>()
        .0
        .iter()
        .position(|entry| entry.iter().all(|&b| b == 0))
        .context("the memory reservation block has no end")?;
    block
        .get(..entries.saturating_add(1).saturating_mul(16))
        .context("the memory reservation block is cut short")
}

/// Append a property token to `structure`, its name to `strings`.
fn push_property(
    structure: &mut Vec<u8>,
    strings: &mut Vec<u8>,
    name: &str,
    value: &[u8],
) -> Result<()>
{
    push_u32(structure, fdt::FDT_PROP);
    push_u32(structure, word32(value.len())?);
    push_u32(structure, word32(strings.len())?);
    push_padded(structure, value);
    strings.extend_from_slice(&nul_terminated(name));
    Ok(())
}

/// `text` and its terminating NUL.
fn nul_terminated(text: &str) -> Vec<u8>
{
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// Append `bytes` and the zeros that bring the block to a token's alignment.
fn push_padded(block: &mut Vec<u8>, bytes: &[u8])
{
    block.extend_from_slice(bytes);
    block.resize(block.len().next_multiple_of(4), 0);
}

fn push_u32(block: &mut Vec<u8>, word: u32)
{
    block.extend_from_slice(&word.to_be_bytes());
}

fn word32(value: usize) -> Result<u32>
{
    u32::try_from(value).context("the device tree is past 4 GiB")
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A tree with a reservation, a node named `chosen` that is not
    /// `/chosen`, and `/chosen` holding a property, `chosen_children` and
    /// nothing else, followed by a further node.
    fn tree(chosen: &str, chosen_children: &[&str]) -> Vec<u8>
    {
        let mut structure = Vec::new();
        let mut strings = Vec::new();
        let open = |block: &mut Vec<u8>, name: &str| {
            push_u32(block, fdt::FDT_BEGIN_NODE);
            push_padded(block, &nul_terminated(name));
        };
        open(&mut structure, "");
        open(&mut structure, "soc");
        open(&mut structure, "chosen");
        push_u32(&mut structure, fdt::FDT_END_NODE);
        push_u32(&mut structure, fdt::FDT_END_NODE);
        open(&mut structure, chosen);
        push_property(&mut structure, &mut strings, "rng-seed", &[1, 2, 3, 4, 5]).unwrap();
        for child in chosen_children
        {
            open(&mut structure, child);
            push_u32(&mut structure, fdt::FDT_END_NODE);
        }
        push_u32(&mut structure, fdt::FDT_END_NODE);
        open(&mut structure, "memory");
        push_property(&mut structure, &mut strings, "reg", &[9; 8]).unwrap();
        push_u32(&mut structure, fdt::FDT_END_NODE);
        push_u32(&mut structure, fdt::FDT_END_NODE);
        push_u32(&mut structure, 9);

        let mut source = vec![0; fdt::HDR_LEN];
        source[HDR_OFF_MEM_RSVMAP + 3] = 40;
        source[HDR_VERSION + 3] = 17;
        source[HDR_VERSION + 7] = 16;
        source[HDR_VERSION + 11] = 2;
        source.extend_from_slice(&[0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0]);
        source.extend_from_slice(&[0; 16]);
        assemble(&source, &structure, &strings).unwrap()
    }

    /// Each property of the tree with the path of its node, and each node.
    fn listing(tree: &[u8]) -> Vec<String>
    {
        let fdt = Fdt::new(tree).unwrap();
        let mut path: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for event in fdt.events()
        {
            match event
            {
                FdtEvent::BeginNode { start } =>
                {
                    path.push(String::from_utf8(node_name(&fdt, start).to_vec()).unwrap());
                    out.push(path.join("/"));
                }
                FdtEvent::EndNode =>
                {
                    path.pop();
                }
                FdtEvent::Prop { name, data, .. } => out.push(format!(
                    "{}:{}={data:?}",
                    path.join("/"),
                    String::from_utf8_lossy(name)
                )),
            }
        }
        assert!(path.is_empty(), "a node is left open");
        out
    }

    // Defect caught: an `x86_64` launch that leaves S3 to QEMU's default or
    // serves no wake request, and a riscv64 one without its device tree or
    // with a wake request the machine refuses.
    #[test]
    fn a_launch_that_can_sleep_adds_what_its_machine_needs()
    {
        let (tree, socket) = (Path::new("/v/1.dtb"), Path::new("/s/wake.qmp"));
        assert_eq!(
            sleep_args(Arch::X86_64, tree, Some(socket)),
            [
                "-global",
                "ICH9-LPC.disable_s3=0",
                "-qmp",
                "unix:/s/wake.qmp,server=on,wait=off"
            ]
        );
        assert_eq!(
            sleep_args(Arch::Riscv64, tree, Some(socket)),
            ["-dtb", "/v/1.dtb"]
        );
    }

    // Defect caught: a dump that waits for a QMP client or a debugger, which
    // hangs the launch, that describes another machine than the one booted, or
    // that holds the IOMMU's node, on which the launch's QEMU does not start.
    #[test]
    fn the_dumping_qemu_takes_no_client_and_is_the_launch_s_machine()
    {
        let plain = crate::qemu::tests::riscv_spec(6, 768);
        let launched = QemuLaunchSpec {
            gdb: GdbMode::Freeze,
            qmp_socket: Some(Path::new("/s/run.qmp")),
            qmp_wait: true,
            debug_port: Some(4444),
            ..plain
        };
        assert_eq!(launched.iommu, Iommu::Attached);
        let execution = Execution::Standard;
        let bare = QemuLaunchSpec {
            iommu: Iommu::Absent,
            ..plain
        };
        let mut expected = build_qemu_argv_for(&bare, execution).unwrap();
        expected.extend(["-machine".to_owned(), "dumpdtb=/v/1.dtb".to_owned()]);
        assert_eq!(
            dump_argv(&launched, execution, Path::new("/v/1.dtb")).unwrap(),
            expected
        );
    }

    // Defect caught: a node OpenSBI does not find (another parent, another
    // `compatible`, a property under another name), or a tree whose other
    // nodes, properties, reservations or boot CPU changed with it.
    #[test]
    fn the_suspend_node_is_added_to_chosen_and_nothing_else_changes()
    {
        let before = tree("chosen", &["module"]);
        let after = with_suspend_node(&before).unwrap();

        let mut expected = listing(&before);
        let at = expected.iter().position(|l| l == "/memory").unwrap();
        expected.splice(
            at..at,
            [
                "/chosen/opensbi-config".to_owned(),
                format!(
                    "/chosen/opensbi-config:compatible={:?}",
                    b"opensbi,config\0"
                ),
                "/chosen/opensbi-config:system-suspend-test=[]".to_owned(),
            ],
        );
        assert_eq!(listing(&after), expected);
        assert_eq!(
            reservations(&after).unwrap(),
            reservations(&before).unwrap()
        );
        assert_eq!(after[HDR_VERSION..32], before[HDR_VERSION..32]);
        assert_eq!(
            u32::from_be_bytes(*after[fdt::HDR_TOTALSIZE..].first_chunk().unwrap()) as usize,
            after.len()
        );
    }

    // Defect caught: a launch that boots on a tree without the node, or with
    // two, in place of a failure that names the tree's shape.
    #[test]
    fn a_tree_the_node_cannot_be_added_to_is_refused()
    {
        let refusal = |tree: &[u8]| format!("{:#}", with_suspend_node(tree).unwrap_err());
        assert!(refusal(b"no tree").contains("not a flattened device tree"));
        assert!(refusal(&tree("other", &[])).contains("no /chosen"));
        assert!(refusal(&tree("chosen", &["opensbi-config"])).contains("already"));
    }
}
