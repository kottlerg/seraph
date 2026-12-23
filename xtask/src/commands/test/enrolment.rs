// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/enrolment.rs

//! Root enrolment test: the bootloader enrols, rotates and revokes roots
//! through trust requests on the ESP, keeping their pins and its lock in
//! firmware storage and their keys in key files, with no rebuild of the
//! bootloader (docs/signing.md § Trust Store).
//!
//! The case boots twenty-three times on one variable store, the firmware's
//! template copied once and given an enrolled store of version 1 holding
//! `G`'s root, so each boot sees the enrolled store the one before it left.
//! `R` is the build's identity, whose roots the bootloader carries; `G`, `E`,
//! `F` and `H` are local identities generated for the case, which no
//! built-in anchor trusts. `F` is enrolled as the machine's local root
//! (`MACHINE_LOCAL`), its usage the machine-local roles
//! (`objsig::RoleSet::MACHINE_LOCAL`) and `CERTIFY`. Each boot's image is packed from the sysroot, so the
//! case stages in the sysroot's ESP the key file of each enrolled root a boot
//! should find, and leaves out the one a boot should miss.
//!
//! - `migrated`: no request; the version-1 store migrates to version 2,
//!   `G`'s key file written, after the kernel and every bundle entry
//!   verified.
//! - `restored`: `G`'s key file missing, so `G` is unusable with a warning;
//!   an unsigned request carrying `G`'s key alone restores its key file with
//!   no one asked.
//! - `signed`: a request adding `E`'s root, signed by `R` in the enrolment
//!   role; applied with no one present.
//! - `unanswered`: an unsigned request adding `F`'s root; the bootloader asks
//!   the console, no answer comes, and it refuses the request at the timeout.
//! - `confirmed`: the same request, answered `yes`; applied.
//! - `commit-refused`: an unsigned request revoking `R`'s roots, with the
//!   sysroot's images, which `R` signed; the kernel would not verify under the
//!   store it gives, so the bootloader refuses it before asking.
//! - `machine-local`: a request adding `H`'s root as a second machine's
//!   local root, signed by `R`; refused.
//! - `both-flags`: an unsigned request adding `H`'s root marked both
//!   `LOCAL` and `MACHINE_LOCAL`; refused as malformed.
//! - `machine-local-usage`: an unsigned request adding `H`'s root marked
//!   `MACHINE_LOCAL` with the service role in its usage beside the
//!   machine-local roles; refused as malformed
//!   (`Anchor(MachineLocalUsage)`).
//! - `not-alone`: an unsigned request tightening the lock and adding `H`'s
//!   root; the console may tighten only alone, so it is refused unasked.
//! - `tightened`: an unsigned request setting `enrolment = signed` and
//!   `debug_knobs_refused`, alone; confirmed and applied.
//! - `knobs-refused`: the `nokaslr` knob staged, which the lock refuses, so
//!   the kernel still logs its image randomized; and an unsigned request adding
//!   `H`'s root, which `enrolment = signed` refuses unasked.
//! - `lock-root`: a request naming `E`'s root as `lock_root`, signed by `R`;
//!   applied.
//! - `closed`: a request setting `enrolment = closed`, signed by `R`;
//!   applied.
//! - `closed-add`: a request adding `H`'s root signed by `R`, refused under
//!   `closed`; and `G`'s key file holding another key, so `G` is unusable
//!   with a warning.
//! - `loosen-unrooted`: a loosening naming this machine's `machine_id` and
//!   `generation`, signed by `R`, not `lock_root`; refused.
//! - `loosen-elsewhere`: the loosening signed by `E` naming another
//!   `machine_id`; refused.
//! - `loosened`: the loosening signed by `E` naming this machine; applied,
//!   and `generation` rises.
//! - `replayed`: the loosening again, on the boot after it applied; it
//!   changes nothing and is skipped (docs/signing.md § Trust Store), and the
//!   lock and `generation` stay as it left them.
//! - `retightened`: the `lock-root` request again, setting
//!   `enrolment = signed`; applied, and `generation` stays.
//! - `replayed-stale`: the loosening again; it names the old `generation`,
//!   and is refused.
//! - `revoked`: `F`'s key file deleted; a request revoking `R`'s roots,
//!   signed by `E`, with the kernel and every bundle entry signed again by
//!   `E`; applied.
//! - `holds`: the same request again, with the sysroot's images; the request
//!   changes nothing and is skipped, and the bootloader refuses the kernel
//!   (`Failed(Revoked)`).
//!
//! Every boot owes the line of each anchor with its source, the store's
//! counts, and what it did with the request; a boot that loads owes the
//! bundle's verification. A boot passes as the `signing` case judges one; a
//! boot after a failed one is not made. Every boot's serial log is saved
//! under `target/xtask/test/enrolment/<arch>/`. The sysroot is left as it
//! was, apart from the signing every pack does: a request, the key files and
//! the `nokaslr` knob it staged are restored, and the disk images are packed
//! again in the layout they had.
//!
//! Requires a populated sysroot from `cargo xtask build` whose recorded
//! harness is `init`, as the case registry checks, and virt-firmware's
//! `virt-fw-vars` on the host, which writes the version-1 store.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use objsig::enrol::{EnrolledStore, Lock, MACHINE_ID_LEN, MachineId, Pin};
use objsig::{AnchorSpec, BuiltinLock, Enrolment, KeyId, PublicKey, TrustStore};

use crate::argparse::ValueEnum as _;
use crate::bundle::Harness;
use crate::commands::test::cases::CaseArgs;
use crate::commands::test::rollback::{bundle_signed_again, sign_again};
use crate::commands::test::signing::{
    BOOT_FATAL, BOOTLOADER_TIMEOUT, BUNDLE, CONFIRM_PROMPT, Case, ESP_KERNEL, KERNEL, boot_case,
    read_sysroot, stage, sub, untrusted_signer,
};
use crate::context::Context;
use crate::disk::Substitute;
use crate::error::{Context as _, Result, bail, err};
use crate::esp::Knob;
use crate::qemu::{Firmware, validate_sysroot_for_launch};
use crate::signing::store::hex;
use crate::signing::{SECURITY_VERSION, Signer, request};
use crate::util::step;

/// The bootloader's line once the bundle has verified (`core/boot/src/main.rs`).
const BUNDLE_VERIFIED: &str = "entries verified";

/// The bootloader's line when a request changes nothing, as every replay of
/// an applied request does.
const SKIPPED: &str = "boot: trust request: changes nothing (already applied); skipped";

/// The sysroot-relative directory of the bootloader's files on the ESP, where
/// a boot's substituted request and key files land.
const ESP_VENDOR: &str = "esp/EFI/seraph";

/// The kernel's line of its layout, the last of its KASLR report
/// (`report_kaslr` in `core/kernel/src/main.rs`), so a log that holds it
/// holds the report's other lines.
const KASLR_LINE: &str = "kaslr: slide=";

/// The start of the kernel's line of where its image is: randomized, or at
/// its link base and why.
const KASLR_IMAGE: &str = "kaslr: image ";

/// The kernel's line when its image took the bootloader's drawn slide,
/// whichever slot the draw selected, slot 0 among them.
const KASLR_RANDOMIZED: &str = "kaslr: image randomized";

/// The kernel's line when the `nokaslr` knob disabled its layout's
/// randomization.
const KASLR_DISABLED: &str = "kaslr: disabled by knob";

/// What an owed line holds in place of this machine's `machine_id`, which
/// the `migrated` boot's log gives.
const MACHINE_ID: &str = "<machine_id>";

/// The `TrustStore` variable's attributes, `NON_VOLATILE | BOOTSERVICE_ACCESS`
/// (`STORE_ATTRIBUTES` in `core/boot/src/enrolment.rs`).
const STORE_ATTRIBUTES: u32 = 3;

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    let dir = ctx
        .target_dir
        .join("xtask")
        .join("test")
        .join("enrolment")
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
    let staged = match fs::read(request::staged_path(ctx))
    {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("reading the staged trust request"),
    };
    let keys_before = read_keys(&keys_dir(ctx))?;
    let knob_before = ctx.sysroot_efi_seraph().join(Knob::NoKaslr.name()).exists();
    let booted = request::clear(ctx)
        .and_then(|()| crate::esp::remove_knob(ctx, Knob::NoKaslr))
        .and_then(|()| crate::disk::create_disk_image_for(ctx, args.arch, layout, Harness::Init))
        .and_then(|()| Identities::new(ctx, args))
        .and_then(|ids| {
            let boots = prepare(ctx, &ids, &dir)?;
            // Held until the last boot's QEMU has exited.
            let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
            let firmware = Firmware::prepare(ctx, args.arch)?;
            // One store for the boots, removed after the last.
            let vars = firmware.launch_vars()?;
            seed_version_1(&dir, vars.path(), &ids.g)?;
            let mut machine_id = None;
            let mut loosening = None;
            for boot in &boots
            {
                step(&format!("enrolment test: {}: booting", boot.name));
                run_boot(
                    ctx,
                    args,
                    layout,
                    &dir,
                    boot,
                    &firmware,
                    vars.path(),
                    &ids,
                    machine_id,
                    &mut loosening,
                )
                .with_context(|| format!("enrolment test: {}", boot.name))?;
                if machine_id.is_none()
                {
                    machine_id = Some(logged_machine_id(&dir.join(format!("{}.log", boot.name)))?);
                }
                step(&format!("enrolment test: {}: PASS", boot.name));
            }
            Ok(())
        });
    // Restore first, and surface its failure ahead of the boots': an image
    // carrying a request would apply it on every later boot.
    match &staged
    {
        Some(bytes) => request::stage(ctx, bytes).map(|_| ()),
        None => request::clear(ctx),
    }
    .context("restoring the staged trust request")?;
    write_keys(&keys_dir(ctx), &keys_before).context("restoring the staged key files")?;
    if knob_before
    {
        crate::esp::stage_knob(ctx, Knob::NoKaslr)
    }
    else
    {
        crate::esp::remove_knob(ctx, Knob::NoKaslr)
    }
    .context("restoring the nokaslr knob")?;
    crate::disk::create_disk_image(ctx, args.arch, layout)
        .context("packing the disk images again from the sysroot")?;
    booted.with_context(|| format!("enrolment test: FAIL (logs under {})", dir.display()))?;
    step(
        "enrolment test: PASS (a version-1 store migrated and a key file restored, roots \
         enrolled signed and confirmed, requests refused at the timeout, by the commit rule and \
         under the lock, the lock tightened, rooted, loosened, its replay skipped and, tightened again, refused, the \
         build's roots revoked and the revocation held)",
    );
    Ok(())
}

/// The sysroot's directory of key files, packed as `\EFI\seraph\keys\`.
fn keys_dir(ctx: &Context) -> PathBuf
{
    ctx.sysroot_efi_seraph().join("keys")
}

/// The files of `dir` by name, none when it does not exist.
fn read_keys(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>>
{
    let mut files = BTreeMap::new();
    let entries = match fs::read_dir(dir)
    {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries
    {
        let path = entry
            .with_context(|| format!("reading {}", dir.display()))?
            .path();
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .with_context(|| format!("{} has a name that is not UTF-8", path.display()))?
            .to_owned();
        files.insert(
            name,
            fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
        );
    }
    Ok(files)
}

/// Make `dir` hold exactly `files`, by name; with none, remove it.
fn write_keys(dir: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()>
{
    match fs::remove_dir_all(dir)
    {
        Ok(()) =>
        {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
    }
    if files.is_empty()
    {
        return Ok(());
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for (name, bytes) in files
    {
        let path = dir.join(name);
        fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Give the variable store `vars` an enrolled store of version 1 holding
/// `root`'s anchor, through `virt-fw-vars` and a file under `dir`.
fn seed_version_1(dir: &Path, vars: &Path, root: &Root) -> Result<()>
{
    let anchor = root.spec();
    let mut store = vec![
        0u8;
        EnrolledStore::encoded_len(objsig::enrol::VERSION_1, 1, 0)
            .map_err(|e| err!("sizing the version-1 store ({e:?})"))?
    ];
    EnrolledStore::encode_v1(&[anchor], &[], &mut store)
        .map_err(|e| err!("encoding the version-1 store ({e:?})"))?;
    let json = format!(
        "{{\"version\": 2, \"variables\": [{{\"name\": \"TrustStore\", \"guid\": \"{}\", \
         \"attr\": {STORE_ATTRIBUTES}, \"data\": \"{}\"}}]}}",
        crate::secure_boot::OWNER_GUID,
        hex(&store)
    );
    let path = stage(dir, "version-1-store.json", json.as_bytes())?;
    crate::secure_boot::edit_store(vars, &[OsStr::new("--set-json"), path.as_os_str()])
        .context("writing the enrolled store of version 1")
}

/// The `machine_id` the bootloader logged in the serial log `log`, as it
/// migrated the store.
fn logged_machine_id(log: &Path) -> Result<MachineId>
{
    let text = fs::read_to_string(log).with_context(|| format!("reading {}", log.display()))?;
    let digits = text
        .lines()
        .find(|line| line.contains(MIGRATED))
        .and_then(|line| line.split("machine_id ").nth(1))
        .and_then(|rest| rest.get(..2 * MACHINE_ID_LEN))
        .with_context(|| format!("{} logs no migration with its machine_id", log.display()))?;
    crate::signing::store::machine_id(digits)
        .with_context(|| format!("the machine_id {digits:?} {} logs", log.display()))
}

/// One root of an identity: its anchor as the bootloader logs it, its key,
/// and the usage the identity's store trusts it for.
#[derive(Clone)]
struct Root
{
    label: String,
    key: PublicKey,
    usage: objsig::Usage,
    local: bool,
    machine_local: bool,
}

impl Root
{
    /// The one root of the trust store `bytes`, not marked the machine's
    /// local root.
    fn of(bytes: &[u8]) -> Result<Self>
    {
        let store =
            TrustStore::parse(bytes).map_err(|e| err!("a trust store does not parse ({e:?})"))?;
        let mut anchors = store.anchors();
        let (Some(anchor), None) = (anchors.next(), anchors.next())
        else
        {
            bail!("an identity's trust store holds other than one anchor");
        };
        Ok(Self {
            label: anchor.label.to_owned(),
            key: *anchor.key,
            usage: anchor.usage,
            local: anchor.local,
            machine_local: false,
        })
    }

    /// The root marked the machine's local root, which no anchor marks
    /// `LOCAL` too, its usage narrowed to the roles such a root may hold
    /// (`objsig::RoleSet::MACHINE_LOCAL`): a store or request of an anchor
    /// with both flags, or with another role, is refused.
    fn machine_local(self) -> Self
    {
        Self {
            usage: objsig::Usage {
                roles: self
                    .usage
                    .roles
                    .intersection(objsig::RoleSet::MACHINE_LOCAL),
                certify: self.usage.certify,
            },
            local: false,
            machine_local: true,
            ..self
        }
    }

    fn id(&self) -> KeyId
    {
        objsig::key_id(&self.key)
    }

    fn pin(&self) -> Pin
    {
        objsig::enrol::pin(&self.key)
    }

    /// Its anchor, trusted for the usage its identity's store trusts it for,
    /// so what the identity signs (the kernel, every bundle entry and the
    /// bundle's index among them) verifies under a store that enrols it.
    fn spec(&self) -> AnchorSpec<'_>
    {
        AnchorSpec {
            key: &self.key,
            usage: self.usage,
            local: self.local,
            machine_local: self.machine_local,
            label: &self.label,
        }
    }

    /// A trust store of its anchor alone, as `trust-request --add` reads one.
    fn store(&self) -> Result<Vec<u8>>
    {
        crate::signing::store::encode(0, BuiltinLock::NONE, &[self.spec()], &[])
    }

    /// Its key file's name under `\EFI\seraph\keys\`.
    fn key_file(&self) -> String
    {
        hex(&self.pin())
    }
}

/// The identities of the case: `R`, the build's, and the local `G`, `E`,
/// `F` and `H`, each with its one root.
struct Identities
{
    build: Signer,
    roots: Vec<Root>,
    revoked_before: usize,
    floor: u32,
    g: Root,
    e_signer: Signer,
    e: Root,
    f: Root,
    h: Root,
}

impl Identities
{
    fn new(ctx: &Context, args: &CaseArgs) -> Result<Self>
    {
        let build = Signer::open(ctx, args.arch)?;
        let builtin = TrustStore::parse(build.store())
            .map_err(|e| err!("the build's trust store does not parse ({e:?})"))?;
        let roots = builtin
            .anchors()
            .map(|anchor| Root {
                label: anchor.label.to_owned(),
                key: *anchor.key,
                usage: anchor.usage,
                local: anchor.local,
                machine_local: anchor.machine_local,
            })
            .collect::<Vec<_>>();
        let revoked_before = builtin.revoked().len();
        let floor = builtin.security_floor();
        let g = Root::of(untrusted_signer(ctx, args.arch)?.store())?;
        let e_signer = untrusted_signer(ctx, args.arch)?;
        let e = Root::of(e_signer.store())?;
        let f = Root::of(untrusted_signer(ctx, args.arch)?.store())?.machine_local();
        let h = Root::of(untrusted_signer(ctx, args.arch)?.store())?;
        Ok(Self {
            build,
            roots,
            revoked_before,
            floor,
            g,
            e_signer,
            e,
            f,
            h,
        })
    }
}

/// The request a boot stages.
enum Request
{
    /// None.
    None,
    /// These bytes.
    Bytes(Vec<u8>),
    /// A loosening to the least lock that keeps `E`'s root as `lock_root`,
    /// naming `generation` 0 and this machine's `machine_id`, or another one
    /// when `elsewhere`, signed by `E` when `by_root`, else by `R`.
    Loosen
    {
        by_root: bool, elsewhere: bool
    },
    /// The last [`Request::Loosen`] staged, again.
    Replay,
    /// These bytes, which do not parse as a trust request, in the image
    /// alone: staging and the image check refuse them, so the sysroot stages
    /// a request that parses in their place and the image substitutes them.
    Malformed(Vec<u8>),
}

/// The key file a boot finds for a root.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFile
{
    /// Its key.
    Right,
    /// Another root's key, in the image alone: the composition and the
    /// image check refuse a key file whose SHA-512 is not its name, so the
    /// sysroot holds the root's own key file and the image substitutes it.
    Wrong,
}

/// One boot of the case.
struct Boot
{
    name: &'static str,
    request: Request,
    /// The key files the sysroot's ESP holds for it, by root.
    keys: Vec<(Root, KeyFile)>,
    /// Whether the `nokaslr` knob is staged.
    knob: bool,
    substitutes: Vec<Substitute>,
    /// The lines it owes, [`MACHINE_ID`] in place of this machine's.
    expect: Vec<String>,
    answer: Option<&'static str>,
}

/// Stage `boot`'s request, key files and knob, and make it, then judge what
/// a boot owes beyond its lines.
#[expect(
    clippy::too_many_arguments,
    reason = "one boot takes the case's state (the store, the identities, the machine_id and \
              the last loosening) beside what `boot_case` takes"
)]
fn run_boot(
    ctx: &Context,
    args: &CaseArgs,
    layout: crate::disk::DiskLayout,
    dir: &Path,
    boot: &Boot,
    firmware: &Firmware,
    vars: &Path,
    ids: &Identities,
    machine_id: Option<MachineId>,
    loosening: &mut Option<Vec<u8>>,
) -> Result<()>
{
    let mut substitutes = boot.substitutes.clone();
    let bytes = match &boot.request
    {
        Request::None => None,
        Request::Bytes(bytes) => Some(bytes.clone()),
        Request::Malformed(bytes) =>
        {
            substitutes.push(sub(
                &format!("{ESP_VENDOR}/{}", request::FILE_NAME),
                stage(dir, &format!("{}.request", boot.name), bytes)?,
            ));
            let in_its_place = request::Contents {
                keys: vec![ids.g.key],
                ..request::Contents::default()
            };
            Some(request::build(&in_its_place, None)?)
        }
        Request::Loosen { by_root, elsewhere } =>
        {
            let mut id = machine_id.context("no machine_id was logged before a loosening")?;
            if *elsewhere
            {
                id[0] ^= 1;
            }
            let lock = Lock {
                level: BuiltinLock::NONE,
                lock_root: Some(ids.e.pin()),
                machine_id: id,
                generation: 0,
            };
            let signer = if *by_root { &ids.e_signer } else { &ids.build };
            let contents = request::Contents {
                lock: Some(lock),
                keys: vec![ids.e.key],
                ..request::Contents::default()
            };
            let bytes = request::build(&contents, Some(signer))?;
            if *by_root && !*elsewhere
            {
                *loosening = Some(bytes.clone());
            }
            Some(bytes)
        }
        Request::Replay => Some(
            loosening
                .clone()
                .context("no loosening was staged before its replay")?,
        ),
    };
    match bytes
    {
        Some(bytes) => request::stage(ctx, &bytes).map(|_| ())?,
        None => request::clear(ctx)?,
    }
    let keys = boot
        .keys
        .iter()
        .map(|(root, file)| {
            if *file == KeyFile::Wrong
            {
                substitutes.push(sub(
                    &format!("{ESP_VENDOR}/keys/{}", root.key_file()),
                    stage(dir, &format!("{}.key", boot.name), &ids.h.key)?,
                ));
            }
            Ok((root.key_file(), root.key.to_vec()))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    write_keys(&keys_dir(ctx), &keys)?;
    if boot.knob
    {
        crate::esp::stage_knob(ctx, Knob::NoKaslr)?;
    }
    else
    {
        crate::esp::remove_knob(ctx, Knob::NoKaslr)?;
    }
    let machine = machine_id.map_or_else(String::new, |id| hex(&id));
    let case = Case {
        name: boot.name,
        substitutes,
        expect: boot
            .expect
            .iter()
            .map(|line| line.replace(MACHINE_ID, &machine))
            .collect(),
        timeout: BOOTLOADER_TIMEOUT,
        answer: boot.answer,
    };
    boot_case(ctx, args, layout, dir, &case, firmware, vars)?;
    if boot.knob
    {
        let log = dir.join(format!("{}.log", boot.name));
        let text =
            fs::read_to_string(&log).with_context(|| format!("reading {}", log.display()))?;
        image_randomized(&text)?;
    }
    Ok(())
}

/// That the kernel's log `text` shows a randomized image: no line of the
/// `nokaslr` knob, and the kernel's line that its image took the drawn slide.
/// The slide itself is not judged: 0 is one of the slots a draw can select.
fn image_randomized(text: &str) -> Result<()>
{
    if text.contains(KASLR_DISABLED)
    {
        bail!("the kernel logged {KASLR_DISABLED:?} under a lock that refuses the knob");
    }
    if text.contains(KASLR_RANDOMIZED)
    {
        return Ok(());
    }
    let image = text
        .lines()
        .find_map(|line| line.split_once(KASLR_IMAGE))
        .map(|(_, rest)| rest.trim_end())
        .context("the kernel logged no line of where its image is")?;
    bail!(
        "the kernel logged \"{KASLR_IMAGE}{image}\", not {KASLR_RANDOMIZED:?}, under a lock that \
         refuses the nokaslr knob"
    );
}

/// The case's boots, their objects built under `dir` from the sysroot a pack
/// of the default-init bundle signed.
#[expect(
    clippy::too_many_lines,
    reason = "the twenty-three boots are one sequence on one variable store, each with its request, \
              key files and owed lines, read in their order"
)]
fn prepare(ctx: &Context, ids: &Identities, dir: &Path) -> Result<Vec<Boot>>
{
    let root_ids: Vec<KeyId> = ids.roots.iter().map(Root::id).collect();
    let signing_root = *root_ids
        .first()
        .context("the build's trust store holds no anchor")?;
    let adding = |root: &Root| -> Result<request::Contents> {
        Ok(request::Contents {
            add: vec![root.store()?],
            ..request::Contents::default()
        })
    };
    let revoking = request::Contents {
        revoke: root_ids.clone(),
        ..request::Contents::default()
    };
    let tighten = |enrolment, lock_root: Option<&Root>| request::Contents {
        lock: Some(Lock {
            level: BuiltinLock {
                secure_boot_required: false,
                enrolment,
                debug_knobs_refused: true,
            },
            lock_root: lock_root.map(Root::pin),
            machine_id: [0; MACHINE_ID_LEN],
            generation: 0,
        }),
        keys: lock_root.map(|root| root.key).into_iter().collect(),
        ..request::Contents::default()
    };
    let restore = request::build(
        &request::Contents {
            keys: vec![ids.g.key],
            ..request::Contents::default()
        },
        None,
    )?;
    let add_e = request::build(&adding(&ids.e)?, Some(&ids.build))?;
    let add_f = request::build(&adding(&ids.f)?, None)?;
    let revoke_unsigned = request::build(&revoking, None)?;
    let h_local = ids.h.clone().machine_local();
    let add_h_machine_local = request::build(&adding(&h_local)?, Some(&ids.build))?;
    let add_h_both_flags = both_flags(&ids.h)?;
    let add_h_machine_local_usage = machine_local_usage(&ids.h)?;
    let mut not_alone = tighten(Enrolment::Signed, None);
    not_alone.add = vec![ids.h.store()?];
    let not_alone = request::build(&not_alone, None)?;
    let tightened = request::build(&tighten(Enrolment::Signed, None), None)?;
    let add_h_unsigned = request::build(&adding(&ids.h)?, None)?;
    let rooted = request::build(&tighten(Enrolment::Signed, Some(&ids.e)), Some(&ids.build))?;
    let closed = request::build(&tighten(Enrolment::Closed, Some(&ids.e)), Some(&ids.build))?;
    let add_h_signed = request::build(&adding(&ids.h)?, Some(&ids.build))?;
    let revoke_by_e = request::build(&revoking, Some(&ids.e_signer))?;

    // The kernel and every bundle entry signed again by E, for the boot
    // that revokes R.
    let resigned = vec![
        sub(
            ESP_KERNEL,
            stage(
                dir,
                "kernel.enrolled",
                &sign_again(&read_sysroot(ctx, KERNEL)?, &ids.e_signer, SECURITY_VERSION)?,
            )?,
        ),
        sub(
            BUNDLE,
            stage(
                dir,
                "bootstrap.bundle.enrolled",
                &bundle_signed_again(&read_sysroot(ctx, BUNDLE)?, &ids.e_signer, SECURITY_VERSION)?,
            )?,
        ),
    ];

    let owed = Owed { ids };
    let (g, e, f) = (&ids.g, &ids.e, &ids.f);
    let right = |roots: &[&Root]| -> Vec<(Root, KeyFile)> {
        roots
            .iter()
            .map(|root| ((*root).clone(), KeyFile::Right))
            .collect()
    };
    let boot = |name, request, keys, expect| Boot {
        name,
        request,
        keys,
        knob: false,
        substitutes: Vec::new(),
        expect,
        answer: None,
    };
    let lock_signed = lock_line(Enrolment::Signed);
    let lock_closed = lock_line(Enrolment::Closed);
    let lock_least = lock_line(Enrolment::Console);
    let e_rooted = |generation| {
        format!(
            "boot: lock: lock_root key id {}, machine_id {MACHINE_ID}, generation {generation}",
            hex(&e.id())
        )
    };
    let enrolled_3 = [g, e, f];
    let mut boots =
        vec![
        boot(
            "migrated",
            Request::None,
            Vec::new(),
            owed.lines(
                &[g],
                Status::Trusted,
                [version_line(1, 1), MIGRATED.to_owned(), BUNDLE_VERIFIED.to_owned()],
            ),
        ),
        boot(
            "restored",
            Request::Bytes(restore),
            Vec::new(),
            owed.lines(
                &[g],
                Status::Trusted,
                [
                    version_line(2, 1),
                    key_file_line(g, "is missing"),
                    "boot: trust request: applied, restoring key files alone: 0 anchors added, 0 \
                     removed, 0 key ids revoked, lock unchanged, 1 key files restored"
                        .to_owned(),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "signed",
            Request::Bytes(add_e),
            right(&[g]),
            owed.lines(
                &[g, e],
                Status::Trusted,
                [applied_signed_line(&signing_root, 1, 0), BUNDLE_VERIFIED.to_owned()],
            ),
        ),
        boot(
            "unanswered",
            Request::Bytes(add_f.clone()),
            right(&[g, e]),
            owed.lines(
                &[g, e],
                Status::Trusted,
                [
                    "boot: trust request: \\EFI\\seraph\\trust-request is unsigned".to_owned(),
                    anchor_request_line(f),
                    CONFIRM_PROMPT.to_owned(),
                    refused_line("no confirmation came within 60 seconds"),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        Boot {
            answer: Some("yes"),
            ..boot(
                "confirmed",
                Request::Bytes(add_f),
                right(&[g, e]),
                owed.lines(
                    &enrolled_3,
                    Status::Trusted,
                    [
                        "boot: trust request: applied, confirmed at the console: 1 anchors \
                         added, 0 removed, 0 key ids revoked"
                            .to_owned(),
                        BUNDLE_VERIFIED.to_owned(),
                    ],
                ),
            )
        },
        Boot {
            answer: Some("yes"),
            ..boot(
                "commit-refused",
                Request::Bytes(revoke_unsigned),
                right(&enrolled_3),
                owed.lines(
                    &enrolled_3,
                    Status::Trusted,
                    [
                        refused_line(
                            "the boot set does not verify under the trust store it would give: \
                             signature verification refused: kernel: Failed(Revoked)",
                        ),
                        BUNDLE_VERIFIED.to_owned(),
                    ],
                ),
            )
        },
        boot(
            "machine-local",
            Request::Bytes(add_h_machine_local),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    refused_line(
                        "the trust store would hold a second anchor marked as the machine's \
                         local root",
                    ),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "both-flags",
            Request::Malformed(add_h_both_flags),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    "boot: trust request: refused: it does not parse (Anchor(AnchorFlags))"
                        .to_owned(),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "machine-local-usage",
            Request::Malformed(add_h_machine_local_usage),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    "boot: trust request: refused: it does not parse (Anchor(MachineLocalUsage))"
                        .to_owned(),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "not-alone",
            Request::Bytes(not_alone),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [unauthorized_line("NotAlone"), BUNDLE_VERIFIED.to_owned()],
            ),
        ),
        Boot {
            answer: Some("yes"),
            ..boot(
                "tightened",
                Request::Bytes(tightened),
                right(&enrolled_3),
                owed.lines(
                    &enrolled_3,
                    Status::Trusted,
                    [
                        lock_least.clone(),
                        "boot: trust request: applied, confirmed at the console: 0 anchors \
                         added, 0 removed, 0 key ids revoked, lock tightened"
                            .to_owned(),
                        BUNDLE_VERIFIED.to_owned(),
                    ],
                ),
            )
        },
        Boot {
            knob: true,
            ..boot(
                "knobs-refused",
                Request::Bytes(add_h_unsigned),
                right(&enrolled_3),
                owed.lines(
                    &enrolled_3,
                    Status::Trusted,
                    [
                        lock_signed.clone(),
                        "boot: knob \\EFI\\seraph\\nokaslr present; not applied: the lock \
                         sets debug_knobs_refused"
                            .to_owned(),
                        unauthorized_line("Signature"),
                        BUNDLE_VERIFIED.to_owned(),
                        KASLR_LINE.to_owned(),
                    ],
                ),
            )
        },
        boot(
            "lock-root",
            Request::Bytes(rooted.clone()),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [applied_signed_line(&signing_root, 0, 0), BUNDLE_VERIFIED.to_owned()],
            ),
        ),
        boot(
            "closed",
            Request::Bytes(closed),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    e_rooted(0),
                    applied_signed_line(&signing_root, 0, 0),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "closed-add",
            Request::Bytes(add_h_signed),
            vec![
                (g.clone(), KeyFile::Wrong),
                (e.clone(), KeyFile::Right),
                (f.clone(), KeyFile::Right),
            ],
            owed.lines(
                &[e, f],
                Status::Trusted,
                [
                    lock_closed.clone(),
                    key_file_line(g, "does not match its pin"),
                    unauthorized_line("Closed"),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "loosen-unrooted",
            Request::Loosen {
                by_root: false,
                elsewhere: false,
            },
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [unauthorized_line("LockRoot"), BUNDLE_VERIFIED.to_owned()],
            ),
        ),
        boot(
            "loosen-elsewhere",
            Request::Loosen {
                by_root: true,
                elsewhere: true,
            },
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    refused_line("its lock field cannot apply (Stale)"),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "loosened",
            Request::Loosen {
                by_root: true,
                elsewhere: false,
            },
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    e_rooted(0),
                    format!(
                        "boot: trust request: applied, signed under lock_root key id {}: 0 \
                         anchors added, 0 removed, 0 key ids revoked, lock loosened",
                        hex(&e.id())
                    ),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "replayed",
            Request::Replay,
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    lock_least.clone(),
                    e_rooted(1),
                    SKIPPED.to_owned(),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "retightened",
            Request::Bytes(rooted),
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    lock_least,
                    e_rooted(1),
                    applied_signed_line(&signing_root, 0, 0),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
        boot(
            "replayed-stale",
            Request::Replay,
            right(&enrolled_3),
            owed.lines(
                &enrolled_3,
                Status::Trusted,
                [
                    lock_line(Enrolment::Signed),
                    e_rooted(1),
                    refused_line("its lock field cannot apply (Stale)"),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        ),
    ];
    let roots_revoked = ids.roots.len();
    boots.push(Boot {
        substitutes: resigned,
        ..boot(
            "revoked",
            Request::Bytes(revoke_by_e.clone()),
            right(&[g, e]),
            owed.revoked(
                &[g, e],
                [
                    key_file_line(f, "is missing"),
                    applied_signed_line(&e.id(), 0, roots_revoked),
                    BUNDLE_VERIFIED.to_owned(),
                ],
            ),
        )
    });
    boots.push(boot(
        "holds",
        Request::Bytes(revoke_by_e),
        right(&[g, e]),
        owed.revoked(
            &[g, e],
            [
                key_file_line(f, "is missing"),
                SKIPPED.to_owned(),
                format!("{BOOT_FATAL}signature verification refused: kernel: Failed(Revoked)"),
            ],
        ),
    ));
    Ok(boots)
}

/// An unsigned request adding `root` marked both `LOCAL` and
/// `MACHINE_LOCAL`, which no encoder writes: the request adding it marked
/// `LOCAL` with the usage [`Root::machine_local`] narrows it to, which either
/// mark allows, its flags word then given both bits, its only malformation.
fn both_flags(root: &Root) -> Result<Vec<u8>>
{
    let local = Root {
        local: true,
        machine_local: false,
        ..root.clone().machine_local()
    };
    let mut bytes = request::build(
        &request::Contents {
            add: vec![local.store()?],
            ..request::Contents::default()
        },
        None,
    )?;
    let at = objsig::enrol::REQUEST_HEADER_LEN + objsig::composite::PUBLIC_KEY_LEN + 4;
    let flags = objsig::store::FLAG_LOCAL | objsig::store::FLAG_MACHINE_LOCAL;
    bytes
        .get_mut(at..at + 4)
        .context("the request is shorter than its anchor")?
        .copy_from_slice(&flags.to_le_bytes());
    Ok(bytes)
}

/// An unsigned request adding `root` marked `MACHINE_LOCAL` with the
/// service role in its usage beside the machine-local roles, which no
/// encoder writes: the request adding it as [`Root::machine_local`] marks
/// it, its usage word then given the service role too.
fn machine_local_usage(root: &Root) -> Result<Vec<u8>>
{
    let machine = root.clone().machine_local();
    let mut bytes = request::build(
        &request::Contents {
            add: vec![machine.store()?],
            ..request::Contents::default()
        },
        None,
    )?;
    let wider = objsig::Usage {
        roles: machine
            .usage
            .roles
            .union(objsig::RoleSet::of(&[objsig::Role::Service])),
        certify: machine.usage.certify,
    };
    let at = objsig::enrol::REQUEST_HEADER_LEN + objsig::composite::PUBLIC_KEY_LEN;
    bytes
        .get_mut(at..at + 4)
        .context("the request is shorter than its anchor")?
        .copy_from_slice(&wider.to_bits().to_le_bytes());
    Ok(bytes)
}

/// The text of the bootloader's line once it migrated the store
/// (`core/boot/src/enrolment.rs`).
const MIGRATED: &str =
    "boot: enrolled trust store: migrated to version 2, 1 key files written, machine_id ";

/// Whether a logged anchor is revoked.
#[derive(Clone, Copy)]
enum Status
{
    Trusted,
    Revoked,
}

/// The lines every boot owes from what the case knows of the stores.
struct Owed<'a>
{
    ids: &'a Identities,
}

impl Owed<'_>
{
    /// The lines of a boot whose effective store holds the built-in roots,
    /// as `status` says, and the enrolled roots `enrolled`; its counts; then
    /// `more`.
    fn lines<const N: usize>(
        &self,
        enrolled: &[&Root],
        status: Status,
        more: [String; N],
    ) -> Vec<String>
    {
        let revoked = match status
        {
            Status::Trusted => self.ids.revoked_before,
            Status::Revoked => self.ids.revoked_before.saturating_add(self.ids.roots.len()),
        };
        let mut lines: Vec<String> = self
            .ids
            .roots
            .iter()
            .map(|root| anchor_line(root, "built in", status))
            .collect();
        lines.extend(
            enrolled
                .iter()
                .map(|root| anchor_line(root, "enrolled", Status::Trusted)),
        );
        lines.push(summary_line(
            self.ids.roots.len().saturating_add(enrolled.len()),
            enrolled.len(),
            revoked,
            self.ids.floor,
        ));
        lines.extend(more);
        lines
    }

    /// [`Self::lines`] with the build's roots revoked.
    fn revoked<const N: usize>(&self, enrolled: &[&Root], more: [String; N]) -> Vec<String>
    {
        self.lines(enrolled, Status::Revoked, more)
    }
}

/// The bootloader's line of the enrolled store it read.
fn version_line(version: u16, anchors: usize) -> String
{
    format!("boot: enrolled trust store: version {version}, {anchors} anchors, 0 revoked key ids")
}

/// The bootloader's line of the effective lock under `enrolment`: a rule
/// above the least comes from the variable with `debug_knobs_refused`, as
/// every lock this case writes sets them together.
fn lock_line(enrolment: Enrolment) -> String
{
    let (name, source, knobs) = match enrolment
    {
        Enrolment::Console => ("console", "unset", 0),
        Enrolment::Signed => ("signed", "enrolled", 1),
        Enrolment::Closed => ("closed", "enrolled", 1),
    };
    let knobs_source = source;
    format!(
        "boot: lock: secure_boot_required 0 (unset), enrolment {name} ({source}), \
         debug_knobs_refused {knobs} ({knobs_source})"
    )
}

/// The bootloader's warning that `root`'s key file is unusable, `why`.
fn key_file_line(root: &Root, why: &str) -> String
{
    format!(
        "boot: WARNING: key file \\EFI\\seraph\\keys\\{} of root \"{}\" key id {} {why}; the root \
         is unusable this boot",
        root.key_file(),
        root.label,
        hex(&root.id())
    )
}

/// The bootloader's line of `anchor` of the store it runs on, from `source`
/// (`core/boot/src/enrolment.rs`).
fn anchor_line(anchor: &Root, source: &str, status: Status) -> String
{
    format!(
        "boot: trust anchor \"{}\" key id {}: {source}{}{}",
        anchor.label,
        hex(&anchor.id()),
        if anchor.local
        {
            ", locally generated"
        }
        else if anchor.machine_local
        {
            ", the machine's local root"
        }
        else
        {
            ""
        },
        match status
        {
            Status::Trusted => "",
            Status::Revoked => ", revoked",
        },
    )
}

/// The bootloader's line of an anchor an unconfirmed request adds, up to its
/// roles.
fn anchor_request_line(anchor: &Root) -> String
{
    format!(
        "boot: trust request: add root \"{}\" key id {}, roles ",
        anchor.label,
        hex(&anchor.id())
    )
}

/// The bootloader's line of the store it runs on.
fn summary_line(anchors: usize, enrolled: usize, revoked: usize, floor: u32) -> String
{
    format!(
        "boot: trust store: {anchors} anchors ({enrolled} enrolled), {revoked} revoked key ids, \
         security floor {floor}"
    )
}

/// The bootloader's line once it applied a request signed for enrolment
/// under the anchor `by`.
fn applied_signed_line(by: &KeyId, added: usize, revoked: usize) -> String
{
    format!(
        "boot: trust request: applied, signed for enrolment by key id {}: {added} anchors \
         added, 0 removed, {revoked} key ids revoked",
        hex(by)
    )
}

/// The bootloader's line refusing a request no authority may authorize
/// under the lock, the refusal named `why`.
fn unauthorized_line(why: &str) -> String
{
    refused_line(&format!(
        "nothing it carries, nor the console, authorizes each of its changes under the lock \
         ({why})"
    ))
}

/// The bootloader's line refusing a request, `why`.
fn refused_line(why: &str) -> String
{
    format!("boot: trust request: refused: {why}; this boot runs on the current trust store")
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn root(label: &str) -> Root
    {
        Root {
            label: label.to_owned(),
            key: objsig::composite::public_key(&[3; objsig::composite::SEED_LEN]),
            usage: objsig::Usage {
                roles: objsig::RoleSet::ALL,
                certify: true,
            },
            local: false,
            machine_local: false,
        }
    }

    // Defect caught: an owed line that differs from the bootloader's, so a
    // boot that did what it should fails at its deadline.
    #[test]
    fn the_owed_lines_are_the_bootloaders()
    {
        let anchor = Root {
            local: true,
            ..root("local build root")
        };
        let id = hex(&anchor.id());
        assert_eq!(
            anchor_line(&anchor, "built in", Status::Revoked),
            format!(
                "boot: trust anchor \"local build root\" key id {id}: built in, locally generated, revoked"
            )
        );
        assert_eq!(
            anchor_line(&root("m").machine_local(), "enrolled", Status::Trusted),
            format!("boot: trust anchor \"m\" key id {id}: enrolled, the machine's local root")
        );
        assert_eq!(
            summary_line(3, 2, 1, 1),
            "boot: trust store: 3 anchors (2 enrolled), 1 revoked key ids, security floor 1"
        );
        assert_eq!(
            applied_signed_line(&[1; objsig::KEY_ID_LEN], 1, 0),
            "boot: trust request: applied, signed for enrolment by key id \
             01010101010101010101010101010101: 1 anchors added, 0 removed, 0 key ids revoked"
        );
        assert_eq!(
            refused_line("why"),
            "boot: trust request: refused: why; this boot runs on the current trust store"
        );
        assert_eq!(
            lock_line(Enrolment::Signed),
            "boot: lock: secure_boot_required 0 (unset), enrolment signed (enrolled), \
             debug_knobs_refused 1 (enrolled)"
        );
        assert_eq!(
            key_file_line(&root("g"), "is missing"),
            format!(
                "boot: WARNING: key file \\EFI\\seraph\\keys\\{} of root \"g\" key id {id} is \
                 missing; the root is unusable this boot",
                hex(&root("g").pin())
            )
        );
    }

    // Defect caught: a machine_id read from another line or cut short, so
    // every loosening names another machine and the case fails where the
    // bootloader is right; a knob boot passed with the knob applied; or one
    // failed because its drawn slide was slot 0.
    #[test]
    fn the_logs_are_read_as_the_bootloader_and_kernel_write_them()
    {
        let dir = crate::signing::testing::scratch("enrolment-machine-id");
        let log = dir.join("migrated.log");
        let id = "00112233445566778899aabbccddeeff";
        fs::write(
            &log,
            format!("[--------] {MIGRATED}{id}\n[--------] boot: other machine_id ffff\n"),
        )
        .unwrap();
        let read = logged_machine_id(&log).unwrap();
        assert_eq!((read[0], read[15]), (0x00, 0xff));
        fs::write(&log, "[--------] boot: lock: no lock_root, machine_id 00\n").unwrap();
        logged_machine_id(&log).unwrap_err();
        fs::remove_dir_all(&dir).unwrap();

        image_randomized(
            "[kernel] kaslr: image randomized, entropy=fw-rng\n[kernel] kaslr: slide=0x1f200000",
        )
        .unwrap();
        // Slot 0 is a draw like any other.
        image_randomized(
            "[kernel] kaslr: image randomized, entropy=fw-rng\n[kernel] kaslr: slide=0x0",
        )
        .unwrap();
        let unrandomized = image_randomized(
            "[kernel] kaslr: image at link base, reason=no-entropy\n[kernel] kaslr: slide=0x0",
        )
        .unwrap_err();
        assert!(
            unrandomized.to_string().contains("reason=no-entropy"),
            "{unrandomized}"
        );
        assert!(
            image_randomized("kaslr: disabled by knob\nkaslr: image randomized, entropy=fw-rng")
                .is_err()
        );
        assert!(image_randomized("no layout").is_err());
    }

    // Defect caught: an enrolled root trusted for fewer roles than its
    // identity's store trusts it for, so the bundle's index, signed in the
    // configuration role by the identity, does not verify under the store
    // that revokes the build's roots, and the bootloader refuses the request.
    #[test]
    fn a_root_keeps_the_usage_of_its_identitys_anchor()
    {
        let usage = objsig::Usage {
            roles: objsig::RoleSet::of(&[objsig::Role::Configuration, objsig::Role::Kernel]),
            certify: false,
        };
        let made = Root { usage, ..root("e") };
        let bytes = made.store().unwrap();
        let store = TrustStore::parse(&bytes).unwrap();
        assert_eq!(store.anchors().next().unwrap().usage, usage);
        assert_eq!(Root::of(&bytes).unwrap().usage, usage);
    }

    // Defect caught: the machine's local root of a key generated on the
    // build machine, as every test identity is, kept `LOCAL` too, so its
    // store and the request adding it fail to encode and the case fails
    // before its first boot.
    #[test]
    fn a_locally_generated_root_made_machine_local_encodes()
    {
        let made = Root {
            local: true,
            ..root("f")
        }
        .machine_local();
        let bytes = made.store().unwrap();
        let store = TrustStore::parse(&bytes).unwrap();
        let anchor = store.anchors().next().unwrap();
        assert!(anchor.machine_local && !anchor.local);
    }

    // Defect caught: the request that should carry both flags carrying
    // another word, or malformed in more than its flags, so the boot refuses
    // it for another reason or applies it.
    #[test]
    fn both_flags_marks_the_anchor_local_and_machine_local()
    {
        let bytes = both_flags(&root("h")).unwrap();
        let at = objsig::enrol::REQUEST_HEADER_LEN + objsig::composite::PUBLIC_KEY_LEN + 4;
        assert_eq!(bytes[at..at + 4], 3u32.to_le_bytes());
        assert_eq!(
            objsig::enrol::TrustRequest::parse(&bytes).unwrap_err(),
            objsig::enrol::EnrolError::Anchor(objsig::StoreError::AnchorFlags)
        );
        for flag in [objsig::store::FLAG_LOCAL, objsig::store::FLAG_MACHINE_LOCAL]
        {
            let mut one = bytes.clone();
            one[at..at + 4].copy_from_slice(&flag.to_le_bytes());
            objsig::enrol::TrustRequest::parse(&one).unwrap();
        }
    }

    // Defect caught: the request the `machine-local-usage` boot stages
    // carrying a usage the mark allows, so the boot applies it, or another
    // word changed, so the boot refuses it for another reason.
    #[test]
    fn machine_local_usage_widens_the_usage_alone()
    {
        let bytes = machine_local_usage(&root("h")).unwrap();
        assert_eq!(
            objsig::enrol::TrustRequest::parse(&bytes).unwrap_err(),
            objsig::enrol::EnrolError::Anchor(objsig::StoreError::MachineLocalUsage)
        );
        let at = objsig::enrol::REQUEST_HEADER_LEN + objsig::composite::PUBLIC_KEY_LEN;
        let mut narrowed = bytes.clone();
        narrowed[at..at + 4]
            .copy_from_slice(&root("h").machine_local().usage.to_bits().to_le_bytes());
        objsig::enrol::TrustRequest::parse(&narrowed).unwrap();
    }
}
