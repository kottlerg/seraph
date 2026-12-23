// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/trust_request.rs

//! `cargo xtask trust-request`: write a trust request, which the bootloader
//! applies to the trust store it keeps in firmware storage
//! (docs/signing.md § Trust Store), into the sysroot's ESP for the next pack,
//! or to a file to copy onto a machine's ESP as `\EFI\seraph\trust-request`.

use std::fs;

use objsig::enrol::{Lock, MACHINE_ID_LEN};
use objsig::{BuiltinLock, Enrolment};

use crate::cli::{EnrolmentRule, TrustRequestArgs};
use crate::context::Context;
use crate::error::{Context as _, Result, bail, ensure};
use crate::signing::{Signer, request};
use crate::sysroot;
use crate::util::step;

pub fn run(ctx: &Context, args: &TrustRequestArgs) -> Result<()>
{
    if args.clear
    {
        ensure!(
            args.add.is_empty()
                && args.revoke.is_empty()
                && args.key.is_empty()
                && !lock_asked(args)
                && !args.sign
                && args.out.is_none(),
            "--clear takes no other option"
        );
        request::clear(ctx)?;
        step(&format!(
            "trust request: none staged in {}",
            ctx.sysroot_efi_seraph().display()
        ));
        return Ok(());
    }
    let mut stores = Vec::new();
    for path in &args.add
    {
        stores.push(fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    }
    let revoke = args
        .revoke
        .iter()
        .map(|hex| request::parse_key_id(hex))
        .collect::<Result<Vec<_>>>()?;
    let mut keys = Vec::new();
    for (index, path) in args.key.iter().enumerate()
    {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        keys.extend(request::anchor_keys(&bytes, index.saturating_add(1))?);
    }
    let lock = lock(args, &mut keys)?;
    // A staged signed request is for the sysroot's bootloader, which refuses
    // a signature for another architecture and falls back to the console:
    // its `--arch` is checked as every command that writes into the sysroot
    // checks its own. An unsigned request names no architecture, and one
    // written with `--out` is for whatever machine `--arch` names.
    if args.sign && args.out.is_none()
    {
        sysroot::check_arch(ctx, args.arch)?;
    }
    let signer = if args.sign
    {
        Some(Signer::open(ctx, args.arch)?)
    }
    else
    {
        None
    };
    let contents = request::Contents {
        add: stores,
        revoke,
        lock,
        keys,
    };
    let bytes = request::build(&contents, signer.as_ref())?;
    let how = if signer.is_some()
    {
        "signed in the enrolment role"
    }
    else
    {
        "unsigned: the console confirms it"
    };
    let path = match &args.out
    {
        Some(out) =>
        {
            fs::write(out, &bytes).with_context(|| format!("writing {}", out.display()))?;
            out.clone()
        }
        None => request::stage(ctx, &bytes)?,
    };
    step(&format!(
        "trust request: {} ({} bytes, {how})",
        path.display(),
        bytes.len()
    ));
    Ok(())
}

/// Whether `args` names a lock option.
fn lock_asked(args: &TrustRequestArgs) -> bool
{
    args.secure_boot_required
        || args.enrolment.is_some()
        || args.debug_knobs_refused
        || args.lock_root.is_some()
        || args.machine_id.is_some()
        || args.generation.is_some()
}

/// The lock field `args` asks for, or `None` when it names no lock option;
/// `lock_root`'s key is added to `keys`.
///
/// # Errors
/// When the `--lock-root` store does not parse or holds other than one
/// anchor, or `--machine-id` is not 32 hex digits.
fn lock(args: &TrustRequestArgs, keys: &mut Vec<objsig::PublicKey>) -> Result<Option<Lock>>
{
    if !lock_asked(args)
    {
        return Ok(None);
    }
    let lock_root = match &args.lock_root
    {
        Some(path) =>
        {
            let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            let root = request::anchor_keys(&bytes, 1)?;
            let [key] = root.as_slice()
            else
            {
                bail!(
                    "--lock-root {} holds {} anchors; it names one",
                    path.display(),
                    root.len()
                );
            };
            keys.push(*key);
            Some(objsig::enrol::pin(key))
        }
        None => None,
    };
    let machine_id = match &args.machine_id
    {
        Some(hex) => parse_machine_id(hex)?,
        None => [0; MACHINE_ID_LEN],
    };
    Ok(Some(Lock {
        level: BuiltinLock {
            secure_boot_required: args.secure_boot_required,
            enrolment: match args.enrolment
            {
                None | Some(EnrolmentRule::Console) => Enrolment::Console,
                Some(EnrolmentRule::Signed) => Enrolment::Signed,
                Some(EnrolmentRule::Closed) => Enrolment::Closed,
            },
            debug_knobs_refused: args.debug_knobs_refused,
        },
        lock_root,
        machine_id,
        generation: args.generation.unwrap_or(0),
    }))
}

/// The `machine_id` the 32 hex digits `hex` name.
///
/// # Errors
/// When `hex` is not 32 hex digits.
fn parse_machine_id(hex: &str) -> Result<[u8; MACHINE_ID_LEN]>
{
    crate::signing::store::machine_id(hex).context("--machine-id")
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arch::Arch;
    use objsig::composite;

    use crate::signing::testing::scratch;

    /// Defect caught: a signed request staged for an architecture other than
    /// the sysroot's, `--arch`'s default on a riscv64 sysroot, which that
    /// bootloader does not apply unattended as `--sign` promises.
    #[test]
    fn a_signed_request_for_another_architecture_is_refused_before_staging()
    {
        let dir = scratch("trust-request-arch");
        let ctx = Context {
            root: dir.clone(),
            sysroot: dir.join("sysroot"),
            target_dir: dir.join("target"),
        };
        sysroot::record_arch(&ctx, Arch::Riscv64).unwrap();
        let args = TrustRequestArgs {
            arch: Arch::X86_64,
            add: Vec::new(),
            revoke: vec!["00112233445566778899aabbccddeeff".to_owned()],
            sign: true,
            key: Vec::new(),
            secure_boot_required: false,
            enrolment: None,
            debug_knobs_refused: false,
            lock_root: None,
            machine_id: None,
            generation: None,
            out: None,
            clear: false,
        };
        let err = run(&ctx, &args).unwrap_err().to_string();
        assert!(err.contains("sysroot was built for 'riscv64'"), "{err}");
        assert!(!request::staged_path(&ctx).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    fn args() -> TrustRequestArgs
    {
        TrustRequestArgs {
            arch: Arch::X86_64,
            add: Vec::new(),
            revoke: Vec::new(),
            sign: false,
            key: Vec::new(),
            secure_boot_required: false,
            enrolment: None,
            debug_knobs_refused: false,
            lock_root: None,
            machine_id: None,
            generation: None,
            out: None,
            clear: false,
        }
    }

    /// Defect caught: a lock option dropped or mistranslated, so the request
    /// asks for another lock than the command line names, or a request with
    /// no lock option carrying a lock field of all zeros, which would read as
    /// a loosening to the least lock.
    #[test]
    fn the_lock_options_give_the_lock_field()
    {
        let mut keys = Vec::new();
        assert_eq!(lock(&args(), &mut keys).unwrap(), None);
        let id = "00112233445566778899aabbccddeeff";
        let asked = TrustRequestArgs {
            secure_boot_required: true,
            enrolment: Some(EnrolmentRule::Closed),
            debug_knobs_refused: true,
            machine_id: Some(id.to_owned()),
            generation: Some(7),
            ..args()
        };
        let lock = lock(&asked, &mut keys).unwrap().unwrap();
        assert_eq!(
            lock.level,
            BuiltinLock {
                secure_boot_required: true,
                enrolment: Enrolment::Closed,
                debug_knobs_refused: true,
            }
        );
        assert_eq!(lock.machine_id, parse_machine_id(id).unwrap());
        assert_eq!(lock.machine_id[0], 0x00);
        assert_eq!(lock.machine_id[15], 0xff);
        assert_eq!((lock.generation, lock.lock_root), (7, None));
        assert_eq!(keys.len(), 0);
        for bad in ["00", &"0".repeat(31), &"g".repeat(32), &"+f".repeat(16)]
        {
            assert!(parse_machine_id(bad).is_err(), "{bad}");
        }
    }

    /// Defect caught: `--lock-root` naming a root whose key the request does
    /// not carry, so the bootloader writes no key file for it and no
    /// loosening can ever verify.
    #[test]
    fn the_lock_root_is_pinned_and_its_key_carried()
    {
        let dir = scratch("trust-request-lock-root");
        let root = composite::public_key(&[5; composite::SEED_LEN]);
        let store = crate::signing::store::encode(
            0,
            BuiltinLock::NONE,
            &[objsig::AnchorSpec {
                key: &root,
                usage: objsig::Usage {
                    roles: objsig::RoleSet::of(&[objsig::Role::Enrolment]),
                    certify: true,
                },
                local: false,
                machine_local: false,
                label: "lock root",
            }],
            &[],
        )
        .unwrap();
        let path = dir.join("root.store");
        fs::write(&path, &store).unwrap();
        let asked = TrustRequestArgs {
            lock_root: Some(path.clone()),
            ..args()
        };
        let mut keys = Vec::new();
        let lock = lock(&asked, &mut keys).unwrap().unwrap();
        assert_eq!(lock.lock_root, Some(objsig::enrol::pin(&root)));
        assert_eq!(keys, vec![root]);
        assert_eq!(lock.level, BuiltinLock::NONE);
        fs::remove_dir_all(&dir).unwrap();
    }
}
