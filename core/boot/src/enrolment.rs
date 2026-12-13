// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/enrolment.rs

//! The trust store enrolled in firmware storage, its lock and key files, and
//! the change requests that alter it without a rebuild of the bootloader
//! ([docs/signing.md](../../../docs/signing.md) § Trust Store).
//!
//! The enrolled store (`objsig::enrol::EnrolledStore`) is one UEFI
//! variable, [`STORE_VARIABLE`] under [`SERAPH_VENDOR_GUID`], non-volatile and
//! reachable by boot services alone. [`read_enrolled`] reads it once the floor
//! check has passed, and refuses the boot when it is malformed: a boot past
//! it would drop the revocations it holds. [`settle_lock`] then takes the
//! effective lock, the stricter of the built-in store's and the variable's,
//! and refuses a boot whose Secure Boot state the lock requires and which
//! lacks it. Of version 2, the variable pins each enrolled root by the
//! SHA-512 of its key, and [`resolve_keys`] reads each root's key file,
//! `\EFI\seraph\keys\<pin>`, warning of one missing or differing. The
//! boot verifies with, and hands procmgr, the built-in store merged with the
//! enrolled roots whose keys it holds (`objsig::enrol::merge`), and
//! [`log_store`] logs every anchor of that store with its source.
//!
//! A change request on the ESP, `\EFI\seraph\trust-request`, is decided by
//! [`decide`] once the kernel and the bundle are read and before either is
//! verified for loading. A request that would change nothing is skipped; one
//! whose lock field cannot apply, that would pass the enrolled store's
//! bound, or under whose resulting store the kernel or a bundle entry does
//! not verify, is refused. Otherwise each change needs the authorization the
//! effective lock gives it (`objsig::enrol::authorize`): a signature the
//! current store verifies in the enrolment role, one `lock_root` alone verifies,
//! or a confirmation typed at the console after each change is shown. The
//! key files a request adds or restores are written through [`EspFiles`]
//! before the store, and the new store through [`VariableServices`] before the
//! security floor, but for a store first written at version 2, which follows
//! the raised floor. [`migrate_store`] migrates a store of version 1 once the
//! kernel and every bundle entry have verified: its key files, then the
//! floor, then the variable. No variable call follows the memory-map reads
//! ([core/boot/docs/uefi-environment.md](../docs/uefi-environment.md)
//! § Variable Services).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use objsig::composite::PUBLIC_KEY_LEN;
use objsig::enrol::{
    self, Applied, ApplyError, Authority, Boot, EnrolError, EnrolledStore, HeldKey, KEY_FILE_LEN,
    Lock, LockError, MAX_ANCHORS, MAX_KEYS, MAX_REVOKED, MachineId, PIN_LEN, Pin, REQUEST_NAME,
    TrustRequest, V1_MAX_ANCHORS, V1_MAX_REVOKED, VERSION, VERSION_1, apply, authorize, merge,
    migrate,
};
use objsig::{
    AnchorSpec, BuiltinLock, EncodeError, Enrolment, Expectation, KeyId, ParseError, PublicKey,
    Refusal, Role, RoleSet, TrustStore, Usage, split, verify,
};

use crate::bprintln;
use crate::error::BootError;
use crate::rollback::Floor;
use crate::secure_boot::State;
use crate::signing::{ARCH, KeyIdHex, LabelText};
use crate::uefi::{
    ConsoleInput, EFI_VARIABLE_BOOTSERVICE_ACCESS, EFI_VARIABLE_NON_VOLATILE, EfiStatus, EspFiles,
    FileRead, LineRead, SERAPH_VENDOR_GUID, VariableInfo, VariableRead, VariableServices,
};

/// `TrustStore` as a NUL-terminated UTF-16 variable name.
// rustfmt::skip keeps the UTF-16 code units in rows of five, which rustfmt would
// spread one per line.
#[rustfmt::skip]
pub static STORE_VARIABLE: [u16; 11] = [
    b'T' as u16, b'r' as u16, b'u' as u16, b's' as u16, b't' as u16,
    b'S' as u16, b't' as u16, b'o' as u16, b'r' as u16, b'e' as u16,
    0u16,
];

/// The enrolled store variable's attributes, exactly: kept across resets,
/// reachable before `ExitBootServices` alone. A variable that carries any
/// other set was not written by a bootloader, and is malformed.
pub const STORE_ATTRIBUTES: u32 = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;

/// The seconds the console waits for a confirmation; the timeout is a no.
pub const CONFIRM_SECONDS: u64 = 60;

/// The answer that confirms a request, typed and followed by Enter.
pub const CONFIRMATION: &[u8] = b"yes";

/// The directory of the key files, as written in a path.
const KEYS_DIR_TEXT: &[u8] = b"\\EFI\\seraph\\keys";

/// The length of [`KEYS_DIR`], its NUL included.
const KEYS_DIR_LEN: usize = KEYS_DIR_TEXT.len() + 1;

/// `\EFI\seraph\keys`, the directory of the key files, as NUL-terminated
/// UTF-16.
pub static KEYS_DIR: [u16; KEYS_DIR_LEN] = ascii_path(KEYS_DIR_TEXT);

/// The length of a key file's path ([`key_path`]): the directory, a
/// backslash, the pin's 128 hex digits and a NUL.
pub const KEY_PATH_LEN: usize = KEYS_DIR_TEXT.len() + 1 + 2 * PIN_LEN + 1;

/// `text`, ASCII, as NUL-terminated UTF-16 of `N` units.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "the loop bounds `i` by both lengths, and the function initializes a static \
              only, so an index out of range or an overflow fails the build; a `const fn` \
              has no iterator to write it without them"
)]
const fn ascii_path<const N: usize>(text: &[u8]) -> [u16; N]
{
    let mut out = [0u16; N];
    let mut i = 0;
    while i < text.len() && i + 1 < N
    {
        out[i] = text[i] as u16;
        i += 1;
    }
    out
}

/// The path of the key file of the root `pin` pins,
/// `\EFI\seraph\keys\<pin>`, the pin in 128 lowercase hex digits, as
/// NUL-terminated UTF-16.
#[must_use]
pub fn key_path(pin: &Pin) -> [u16; KEY_PATH_LEN]
{
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let hex = |nibble: u8| {
        DIGITS
            .get(usize::from(nibble))
            .map_or(0, |digit| u16::from(*digit))
    };
    let mut path = [0u16; KEY_PATH_LEN];
    let (dir, rest) = path.split_at_mut(KEYS_DIR_TEXT.len());
    for (unit, byte) in dir.iter_mut().zip(KEYS_DIR_TEXT)
    {
        *unit = u16::from(*byte);
    }
    if let Some((separator, digits)) = rest.split_first_mut()
    {
        *separator = u16::from(b'\\');
        for (pair, byte) in digits.as_chunks_mut::<2>().0.iter_mut().zip(pin)
        {
            *pair = [hex(byte >> 4), hex(byte & 0xf)];
        }
    }
    path
}

/// A pin written as its 128 lowercase hex digits.
pub struct PinHex<'a>(pub &'a Pin);

impl core::fmt::Display for PinHex<'_>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        for byte in self.0
        {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The longest trust request file the bootloader reads: a request of
/// version 2 at every bound (`objsig::enrol::MAX_REQUEST_BODY_LEN`: 16 anchors,
/// 396 key ids and 17 keys), signed with `MAX_RECORDS` records, each of the
/// longest attributes and two certificates of the longest version.
pub const REQUEST_MAX_LEN: usize = enrol::MAX_REQUEST_BODY_LEN
    + objsig::trailer::MAX_RECORDS as usize
        * (objsig::trailer::RECORD_HEADER_LEN
            + objsig::attrs::FIXED_LEN
            + objsig::NAME_MAX
            + objsig::trailer::MAX_CERTIFICATES * objsig::cert::MAX_LEN
            + objsig::trailer::SIGNATURE_LEN)
    + objsig::trailer::FOOTER_LEN;

/// How the enrolled store variable is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed
{
    /// It carries these attributes, not [`STORE_ATTRIBUTES`].
    Attributes(u32),
    /// It holds this many bytes, more than the longest enrolled store.
    Length(usize),
    /// Its bytes are no enrolled store.
    Format(EnrolError),
    /// It does not merge with the built-in store into a trust store.
    Merge,
}

impl core::fmt::Display for Malformed
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Malformed::Attributes(attributes) => write!(
                f,
                "attributes {attributes:#x}, not {STORE_ATTRIBUTES:#x} (non-volatile, boot services alone)"
            ),
            Malformed::Length(len) => write!(
                f,
                "{len} bytes, more than the {} of the longest enrolled store",
                enrol::MAX_STORE_LEN
            ),
            Malformed::Format(err) => write!(f, "{err:?}"),
            Malformed::Merge => f.write_str("it does not merge with the built-in trust store"),
        }
    }
}

/// The enrolled store, as the variable gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enrolled<'a>
{
    /// The variable holds this store; an absent one is the empty store.
    Store(EnrolledStore<'a>),
    /// The firmware failed the read with this status: the boot runs on the
    /// built-in store and applies no request.
    Unavailable(EfiStatus),
}

impl<'a> Enrolled<'a>
{
    /// The store the boot merges: an unreadable one is the empty store.
    #[must_use]
    pub const fn store(&self) -> EnrolledStore<'a>
    {
        match self
        {
            Enrolled::Store(store) => *store,
            Enrolled::Unavailable(_) => EnrolledStore::EMPTY,
        }
    }
}

/// The enrolled store from what `GetVariable` returned into `buffer`.
///
/// # Errors
/// [`Malformed`] when the variable carries other attributes than
/// [`STORE_ATTRIBUTES`], is longer than `buffer`, or does not parse.
pub fn decode(read: VariableRead, buffer: &[u8]) -> Result<Enrolled<'_>, Malformed>
{
    match read
    {
        VariableRead::NotFound => Ok(Enrolled::Store(EnrolledStore::EMPTY)),
        VariableRead::Failed(status) => Ok(Enrolled::Unavailable(status)),
        VariableRead::TooLarge { len } => Err(Malformed::Length(len)),
        VariableRead::Found { attributes, .. } if attributes != STORE_ATTRIBUTES =>
        {
            Err(Malformed::Attributes(attributes))
        }
        VariableRead::Found { len, .. } =>
        {
            let bytes = buffer.get(..len).ok_or(Malformed::Length(len))?;
            EnrolledStore::parse(bytes)
                .map(Enrolled::Store)
                .map_err(Malformed::Format)
        }
    }
}

/// Read the enrolled store from `vars` into `buffer`, [`MAX_STORE_LEN`] bytes,
/// and log what was read, or the one warning of a read the firmware failed.
///
/// [`MAX_STORE_LEN`]: objsig::enrol::MAX_STORE_LEN
///
/// # Errors
/// [`BootError::EnrolledMalformed`] for a malformed variable.
pub fn read_enrolled<'b>(
    vars: &mut impl VariableServices,
    buffer: &'b mut [u8],
) -> Result<Enrolled<'b>, BootError>
{
    let read = vars.get(&STORE_VARIABLE, &SERAPH_VENDOR_GUID, buffer);
    let enrolled = decode(read, buffer).map_err(BootError::EnrolledMalformed)?;
    match enrolled
    {
        Enrolled::Store(store) => bprintln!(
            "[--------] boot: enrolled trust store: version {}, {} anchors, {} revoked key ids",
            store.version(),
            store.len(),
            store.revoked().len()
        ),
        Enrolled::Unavailable(status) => bprintln!(
            "[--------] boot: WARNING: the firmware did not read the enrolled trust store \
             (status={status:#018x}); this boot runs on the built-in trust store and applies \
             no trust request"
        ),
    }
    Ok(enrolled)
}

/// The buffer [`read_enrolled`] reads the boot's enrolled store into: static,
/// so that neither the boot's stack nor an allocation holds it, and handed
/// out once ([`read_buffer`]).
struct ReadBuffer
{
    taken: AtomicBool,
    bytes: UnsafeCell<[u8; objsig::enrol::MAX_STORE_LEN]>,
}

// SAFETY: `bytes` is reached only through `read_buffer`, which hands out
// one reference to it for the program's life, so no two references to it
// exist on any thread.
unsafe impl Sync for ReadBuffer {}

/// The one [`ReadBuffer`].
static READ_BUFFER: ReadBuffer = ReadBuffer {
    taken: AtomicBool::new(false),
    bytes: UnsafeCell::new([0; objsig::enrol::MAX_STORE_LEN]),
};

/// The static buffer the boot reads its enrolled store into,
/// [`objsig::enrol::MAX_STORE_LEN`] bytes, on the first call; `None` on every
/// later one.
pub fn read_buffer() -> Option<&'static mut [u8]>
{
    if READ_BUFFER.taken.swap(true, Ordering::AcqRel)
    {
        return None;
    }
    // SAFETY: the swap above returned false on this call alone, so this is
    // the only reference to the buffer ever made (`ReadBuffer`'s `Sync`).
    Some(unsafe { &mut *READ_BUFFER.bytes.get() })
}

/// Where a field of the effective lock comes from.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`builtin` and `variable` are data: whether each store sets the field"
)]
const fn source(builtin: bool, variable: bool) -> &'static str
{
    match (builtin, variable)
    {
        (true, true) => "built in and enrolled",
        (true, false) => "built in",
        (false, true) => "enrolled",
        (false, false) => "unset",
    }
}

/// The name of an `enrolment` setting.
const fn enrolment_name(enrolment: Enrolment) -> &'static str
{
    match enrolment
    {
        Enrolment::Console => "console",
        Enrolment::Signed => "signed",
        Enrolment::Closed => "closed",
    }
}

/// The effective lock of `builtin` and `enrolled` (the stricter of the two),
/// logged with the store that set each field; then the boot refused when
/// the lock requires Secure Boot and `secure_boot`, the firmware's state, is not
/// on (docs/signing.md § Trust Store, The effective lock).
///
/// # Errors
/// [`BootError::SecureBootRequired`] when the lock requires Secure Boot and
/// it is not on.
pub fn settle_lock(
    builtin: &TrustStore<'_>,
    enrolled: &EnrolledStore<'_>,
    secure_boot: State,
) -> Result<BuiltinLock, BootError>
{
    let image_lock = builtin.lock();
    let variable = enrolled.lock();
    let variable_level = variable.map_or(BuiltinLock::NONE, |lock| lock.level);
    let lock = Lock::effective(image_lock, variable.as_ref());
    let enrolment_source = source(
        image_lock.enrolment == lock.enrolment && lock.enrolment != Enrolment::Console,
        variable_level.enrolment == lock.enrolment && lock.enrolment != Enrolment::Console,
    );
    bprintln!(
        "[--------] boot: lock: secure_boot_required {} ({}), enrolment {} ({enrolment_source}), \
         debug_knobs_refused {} ({})",
        u8::from(lock.secure_boot_required),
        source(
            image_lock.secure_boot_required,
            variable_level.secure_boot_required
        ),
        enrolment_name(lock.enrolment),
        u8::from(lock.debug_knobs_refused),
        source(
            image_lock.debug_knobs_refused,
            variable_level.debug_knobs_refused
        ),
    );
    if let Some(variable) = variable
    {
        if let Some(root) = variable.lock_root
        {
            bprintln!(
                "[--------] boot: lock: lock_root key id {}, machine_id {}, generation {}",
                KeyIdHex(&enrol::pin_key_id(&root)),
                MachineIdHex(&variable.machine_id),
                variable.generation
            );
        }
        else
        {
            bprintln!(
                "[--------] boot: lock: no lock_root, machine_id {}, generation {}",
                MachineIdHex(&variable.machine_id),
                variable.generation
            );
        }
    }
    if lock.secure_boot_required && secure_boot != State::On
    {
        return Err(BootError::SecureBootRequired);
    }
    Ok(lock)
}

/// A `machine_id` written as its 32 lowercase hex digits.
pub struct MachineIdHex<'a>(pub &'a MachineId);

impl core::fmt::Display for MachineIdHex<'_>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        for byte in self.0
        {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The key a [`HeldKey`] slot holds while it is unused.
static NO_KEY: PublicKey = [0; PUBLIC_KEY_LEN];

/// An unused [`HeldKey`] slot.
const NO_HELD_KEY: HeldKey<'static> = HeldKey {
    pin: [0; PIN_LEN],
    key: &NO_KEY,
};

/// The keys of the enrolled store's pinned roots, and of its `lock_root`,
/// that this boot read from their key files and matched to their pins
/// ([`resolve_keys`]).
pub struct Resolved<'k>
{
    held: [HeldKey<'k>; MAX_KEYS],
    pins: [Pin; MAX_KEYS],
    count: usize,
}

impl<'k> Resolved<'k>
{
    /// The keys resolved, each with its pin.
    #[must_use]
    pub fn held(&self) -> &[HeldKey<'k>]
    {
        self.held.get(..self.count).unwrap_or_default()
    }

    /// The pins whose key file matched.
    #[must_use]
    pub fn pins(&self) -> &[Pin]
    {
        self.pins.get(..self.count).unwrap_or_default()
    }

    /// Whether the key file of `pin` matched.
    #[must_use]
    pub fn holds(&self, pin: &Pin) -> bool
    {
        self.pins().contains(pin)
    }
}

/// Read the key file of each pinned root of `enrolled`, and of its
/// `lock_root` when no pinned root is that root, from `files` into its slot
/// of `buffer`, [`MAX_KEYS`] key files long, once, and keep each whose
/// SHA-512 equals its pin. Each root whose key file is missing or differs is
/// logged with its pin and label: it is unusable for the boot.
pub fn resolve_keys<'k>(
    enrolled: &EnrolledStore<'_>,
    files: &mut impl EspFiles,
    buffer: &'k mut [u8],
) -> Resolved<'k>
{
    let mut resolved = Resolved {
        held: [NO_HELD_KEY; MAX_KEYS],
        pins: [[0; PIN_LEN]; MAX_KEYS],
        count: 0,
    };
    let is_pinned = |pin: &Pin| {
        enrolled
            .entries()
            .any(|entry| entry.key.is_none() && entry.pin == *pin)
    };
    let pinned = enrolled
        .entries()
        .filter(|entry| entry.key.is_none())
        .map(|entry| (entry.pin, entry.key_id, entry.label));
    // A parsed store pins at most `MAX_ANCHORS` roots, so with `lock_root`
    // every key file has its slot of the `MAX_KEYS`.
    let lock_root = enrolled
        .lock()
        .and_then(|lock| lock.lock_root)
        .filter(|root| !is_pinned(root))
        .map(|root| (root, enrol::pin_key_id(&root), "lock_root"));
    let roots = pinned.chain(lock_root);
    for ((root, key_id, label), slot) in
        roots.zip(buffer.as_chunks_mut::<KEY_FILE_LEN>().0.iter_mut())
    {
        let read = files.read(&key_path(&root), slot);
        let slot: &'k [u8] = slot;
        let why = match read
        {
            FileRead::Read => match enrol::key_file_key(&root, slot)
            {
                Some(key) =>
                {
                    if let (Some(held), Some(pin)) = (
                        resolved.held.get_mut(resolved.count),
                        resolved.pins.get_mut(resolved.count),
                    )
                    {
                        *held = HeldKey { pin: root, key };
                        *pin = root;
                        resolved.count = resolved.count.saturating_add(1);
                    }
                    continue;
                }
                None => KeyFileProblem::Differs,
            },
            FileRead::Missing => KeyFileProblem::Missing,
            FileRead::Length(len) => KeyFileProblem::Length(len),
            FileRead::Failed(status) => KeyFileProblem::Unread(status),
        };
        bprintln!(
            "[--------] boot: WARNING: key file \\EFI\\seraph\\keys\\{} of root \"{}\" key id {} \
             {why}; the root is unusable this boot",
            PinHex(&root),
            LabelText(label),
            KeyIdHex(&key_id),
        );
    }
    resolved
}

/// Why a key file was not used.
enum KeyFileProblem
{
    Missing,
    Length(u64),
    Differs,
    Unread(EfiStatus),
}

impl core::fmt::Display for KeyFileProblem
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            KeyFileProblem::Missing => f.write_str("is missing"),
            KeyFileProblem::Length(len) => write!(f, "holds {len} bytes, not {KEY_FILE_LEN}"),
            KeyFileProblem::Differs => f.write_str("does not match its pin"),
            KeyFileProblem::Unread(status) => write!(f, "was not read (status={status:#018x})"),
        }
    }
}

/// The length of the longest trust store `builtin` merged with an enrolled
/// store gives: the buffer [`merge_current`] and [`Scratch::effective`]
/// each need. Counts past a trust store's fields saturate the length, which
/// no allocation then meets.
#[must_use]
pub fn merged_capacity(builtin: &TrustStore<'_>) -> usize
{
    TrustStore::encoded_len(
        builtin.anchors().count().saturating_add(MAX_ANCHORS),
        builtin.revoked().len().saturating_add(MAX_REVOKED),
    )
    .unwrap_or(usize::MAX)
}

/// The length of the store of `lock_root` alone that [`decide`] verifies a
/// loosening against, with the revoked key ids of the longest effective
/// store: the buffer [`Scratch::lock_root`] needs.
#[must_use]
pub fn lock_root_capacity(builtin: &TrustStore<'_>) -> usize
{
    TrustStore::encoded_len(1, builtin.revoked().len().saturating_add(MAX_REVOKED))
        .unwrap_or(usize::MAX)
}

/// Merge `builtin` with `enrolled` and the keys `held` for its pinned roots,
/// under the effective `lock`, into `out`, [`merged_capacity`] bytes: the
/// store the boot runs on unless a request is applied.
///
/// # Errors
/// [`BootError::EnrolledMalformed`] when the two do not merge into a trust
/// store.
pub fn merge_current<'o>(
    builtin: &TrustStore<'_>,
    enrolled: &EnrolledStore<'_>,
    lock: BuiltinLock,
    held: &[HeldKey<'_>],
    out: &'o mut [u8],
) -> Result<(TrustStore<'o>, &'o [u8]), BootError>
{
    let malformed = BootError::EnrolledMalformed(Malformed::Merge);
    let len = merge(builtin, enrolled, lock, held, out).map_err(|_| malformed)?;
    let out: &'o [u8] = out;
    let bytes = out
        .get(..len)
        .ok_or(BootError::EnrolledMalformed(Malformed::Merge))?;
    let store =
        TrustStore::parse(bytes).map_err(|_| BootError::EnrolledMalformed(Malformed::Merge))?;
    Ok((store, bytes))
}

/// Log every anchor of `effective`, the store the boot verifies with, with
/// its source (built in, when `builtin` holds its key id, else enrolled), and
/// mark one generated on the build machine, the machine's local root, and
/// one whose key id is revoked; then the store's counts and floor.
pub fn log_store(effective: &TrustStore<'_>, builtin: &TrustStore<'_>)
{
    let mut enrolled = 0usize;
    for anchor in effective.anchors()
    {
        let source = if builtin.anchor(&anchor.key_id).is_some()
        {
            "built in"
        }
        else
        {
            enrolled = enrolled.saturating_add(1);
            "enrolled"
        };
        let local = if anchor.local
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
        };
        let revoked = if effective.is_revoked(&anchor.key_id)
        {
            ", revoked"
        }
        else
        {
            ""
        };
        bprintln!(
            "[--------] boot: trust anchor \"{}\" key id {}: {source}{local}{revoked}",
            LabelText(anchor.label),
            KeyIdHex(&anchor.key_id),
        );
    }
    bprintln!(
        "[--------] boot: trust store: {} anchors ({enrolled} enrolled), {} revoked key ids, \
         security floor {}",
        effective.anchors().count(),
        effective.revoked().len(),
        effective.security_floor()
    );
}

/// The stores a request is decided against, and what the boot knows beside
/// them.
#[derive(Clone, Copy)]
pub struct Stores<'a>
{
    /// The store built into this bootloader.
    pub builtin: TrustStore<'a>,
    /// The enrolled store.
    pub enrolled: EnrolledStore<'a>,
    /// The two merged: the store the boot runs on unless a request is
    /// applied.
    pub current: TrustStore<'a>,
    /// The keys of the enrolled store's pinned roots, and of its
    /// `lock_root`, this boot resolved.
    pub resolved: &'a Resolved<'a>,
    /// The `machine_id` this boot's entropy gave, or `None` with no draw.
    pub machine_id: Option<MachineId>,
}

/// Where [`decide`] builds the new stores.
pub struct Scratch<'b>
{
    /// The new enrolled store: [`objsig::enrol::MAX_STORE_LEN`] bytes.
    pub enrolled: &'b mut [u8],
    /// The new effective store: [`merged_capacity`] bytes.
    pub effective: &'b mut [u8],
    /// The store of `lock_root` alone: [`lock_root_capacity`] bytes.
    pub lock_root: &'b mut [u8],
}

/// The firmware a request is applied through.
pub struct Firmware<'f, V, C, F>
{
    /// The variable store, which holds the enrolled store.
    pub vars: &'f mut V,
    /// The console, which confirms a request no signature authorizes.
    pub console: &'f mut C,
    /// The ESP, which holds the key files.
    pub files: &'f mut F,
    /// The machine's floor, raised before a store is first written at
    /// version 2.
    pub floor: &'f mut Floor,
}

/// How a request was authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authorized
{
    /// The current store verified it in the enrolment role through the
    /// anchor of this key id.
    Signed(KeyId),
    /// `lock_root` alone verified it in the enrolment role; the root's key id.
    LockRoot(KeyId),
    /// Someone at the console typed the confirmation.
    Confirmed,
    /// It only restores key files, which needs no authorization.
    NotNeeded,
}

/// Why a request was not applied.
#[derive(Debug)]
pub enum Refused
{
    /// The file ends in a trailer that does not parse.
    Trailer(ParseError),
    /// The request does not parse.
    Request(EnrolError),
    /// The enrolled store, written at `version`, would hold these counts, past
    /// that version's bound.
    Bound
    {
        anchors: usize,
        revoked: usize,
        version: u16,
    },
    /// Its lock field cannot apply to the variable's lock.
    Lock(LockError),
    /// The result would hold a second anchor marked `MACHINE_LOCAL`.
    MachineLocal,
    /// A new store could not be built in its buffer.
    Build(EncodeError),
    /// The kernel or a bundle entry does not verify under the store the
    /// request would give.
    Commit(BootError),
    /// No authority it has, or that the console could give, authorizes
    /// each of its changes under the effective lock.
    Unauthorized(enrol::Refusal),
    /// The answer at the console was not the confirmation.
    NotConfirmed,
    /// No answer came within [`CONFIRM_SECONDS`].
    Timeout,
    /// The console could not be read: the status of the failed call.
    NoConsole(EfiStatus),
    /// The key file of the root of this pin could not be written.
    KeyFile
    {
        pin: Pin, status: EfiStatus
    },
    /// The store would first be written at version 2, and the machine's
    /// floor does not stand raised to the trust store's.
    Floor,
    /// The firmware's largest variable is smaller than the new store's
    /// variable, its name and data: `needed` bytes.
    TooLarge
    {
        needed: usize, max_variable: u64
    },
    /// The firmware refused the write with `status`; `info` is what it
    /// reported of its store before the write, when it reported it.
    Write
    {
        status: EfiStatus,
        info: Option<VariableInfo>,
    },
}

impl core::fmt::Display for Refused
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Refused::Trailer(err) => write!(f, "its signature trailer does not parse ({err:?})"),
            Refused::Request(err) => write!(f, "it does not parse ({err:?})"),
            Refused::Bound {
                anchors,
                revoked,
                version,
            } =>
            {
                let (max_anchors, max_revoked) = if *version == VERSION
                {
                    (MAX_ANCHORS, MAX_REVOKED)
                }
                else
                {
                    (V1_MAX_ANCHORS, V1_MAX_REVOKED)
                };
                write!(
                    f,
                    "the enrolled store would hold {anchors} anchors and {revoked} revoked key \
                     ids, past the bound of version {version}, {max_anchors} anchors and \
                     {max_revoked} revoked key ids"
                )
            }
            Refused::Lock(err) => write!(f, "its lock field cannot apply ({err:?})"),
            Refused::MachineLocal => f.write_str(
                "the trust store would hold a second anchor marked as the machine's local root",
            ),
            Refused::Build(err) => write!(f, "the new trust store could not be built ({err:?})"),
            Refused::Commit(err) => write!(
                f,
                "the boot set does not verify under the trust store it would give: {err}"
            ),
            Refused::Unauthorized(why) => write!(
                f,
                "nothing it carries, nor the console, authorizes each of its changes under the \
                 lock ({why:?})"
            ),
            Refused::NotConfirmed => f.write_str("it was not confirmed at the console"),
            Refused::Timeout => write!(f, "no confirmation came within {CONFIRM_SECONDS} seconds"),
            Refused::NoConsole(status) => write!(
                f,
                "it is not signed for enrolment and the console cannot be read \
                 (status={status:#018x})"
            ),
            Refused::KeyFile { pin, status } => write!(
                f,
                "the key file \\EFI\\seraph\\keys\\{} was not written (status={status:#018x})",
                PinHex(pin)
            ),
            Refused::Floor => f.write_str(
                "the store would be written at version 2, and the machine's security floor was \
                 not raised first",
            ),
            Refused::TooLarge {
                needed,
                max_variable,
            } => write!(
                f,
                "the firmware's largest variable is {max_variable} bytes, and the enrolled store \
                 needs {needed}"
            ),
            Refused::Write { status, info } =>
            {
                write!(f, "the firmware refused the write (status={status:#018x})")?;
                if let Some(info) = info
                {
                    write!(
                        f,
                        "; its store reported {} of {} bytes free, largest variable {}",
                        info.remaining, info.max_storage, info.max_variable
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// What [`decide`] did with a request.
#[derive(Debug)]
pub enum Outcome
{
    /// The request would change nothing (a replay): skipped, no prompt.
    Unchanged,
    /// The request was applied: its key files and the new enrolled store
    /// are written, and the boot runs on the new effective store, the first
    /// `len` bytes of [`Scratch::effective`].
    Applied
    {
        /// The new effective store's length.
        len: usize,
        /// What the request changed.
        change: Applied,
        /// How it was authorized.
        by: Authorized,
    },
    /// The request was refused: no store was written, and the boot runs on
    /// the current store.
    Refused(Refused),
}

/// Decide the request `file` against `stores`, and apply it when it passes:
/// parse it, apply it to the enrolled store in `scratch`, skip it when it
/// would change nothing, refuse it when its lock field cannot apply or past
/// the bound, build the new effective store in `scratch` with the keys this
/// boot resolved and those the request carries, refuse it when `commit` (the
/// kernel and every bundle entry verifying) fails under it, then take the
/// authorization each change needs under the effective lock (a signature,
/// else a confirmation at the console where one may authorize it), write
/// the key files it adds or restores, raise the floor before a store first
/// written at version 2, and write the new enrolled store. Log the outcome.
pub fn decide<V: VariableServices, C: ConsoleInput, F: EspFiles>(
    file: &[u8],
    stores: &Stores<'_>,
    scratch: Scratch<'_>,
    firmware: Firmware<'_, V, C, F>,
    commit: impl FnOnce(&TrustStore<'_>) -> Result<(), BootError>,
) -> Outcome
{
    let outcome = decide_quietly(file, stores, scratch, firmware, commit);
    match &outcome
    {
        Outcome::Unchanged =>
        {
            bprintln!("[--------] boot: trust request: changes nothing (already applied); skipped");
        }
        Outcome::Applied { change, by, .. } =>
        {
            let lock = match (change.lock.loosened, change.lock.tightened)
            {
                (true, _) => "loosened",
                (false, true) => "tightened",
                (false, false) => "unchanged",
            };
            bprintln!(
                "[--------] boot: trust request: applied, {by}: {} anchors added, {} removed, {} \
                 key ids revoked, lock {lock}, {} key files restored; enrolled trust store at \
                 version {}",
                change.added,
                change.removed,
                change.revoked,
                change.restored,
                change.version
            );
        }
        Outcome::Refused(why) => bprintln!(
            "[--------] boot: trust request: refused: {why}; this boot runs on the current trust \
             store"
        ),
    }
    outcome
}

impl core::fmt::Display for Authorized
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Authorized::Signed(id) => write!(f, "signed for enrolment by key id {}", KeyIdHex(id)),
            Authorized::LockRoot(id) => write!(f, "signed under lock_root key id {}", KeyIdHex(id)),
            Authorized::Confirmed => f.write_str("confirmed at the console"),
            Authorized::NotNeeded => f.write_str("restoring key files alone"),
        }
    }
}

/// The version the enrolled store is written at after a request.
const fn target_version(stores: &Stores<'_>) -> u16
{
    if stores.enrolled.version() == VERSION || stores.machine_id.is_some()
    {
        VERSION
    }
    else
    {
        VERSION_1
    }
}

/// [`decide`] without its log line.
fn decide_quietly<V: VariableServices, C: ConsoleInput, F: EspFiles>(
    file: &[u8],
    stores: &Stores<'_>,
    scratch: Scratch<'_>,
    firmware: Firmware<'_, V, C, F>,
    commit: impl FnOnce(&TrustStore<'_>) -> Result<(), BootError>,
) -> Outcome
{
    let Scratch {
        enrolled: enrolled_buf,
        effective: effective_buf,
        lock_root: lock_root_buf,
    } = scratch;
    // A file with no trailer is an unsigned request, its whole file the
    // request; one shorter than a footer has none either.
    let (body, signed) = match split(file)
    {
        Ok(object) => (object.body(), true),
        Err(ParseError::Magic | ParseError::TooShort) => (file, false),
        Err(err) => return Outcome::Refused(Refused::Trailer(err)),
    };
    let request = match TrustRequest::parse(body)
    {
        Ok(request) => request,
        Err(err) => return Outcome::Refused(Refused::Request(err)),
    };
    let boot = Boot {
        resolved: stores.resolved.pins(),
        machine_id: stores.machine_id,
    };
    let change = match apply(
        &stores.builtin,
        &stores.enrolled,
        &request,
        boot,
        enrolled_buf,
    )
    {
        Ok(change) => change,
        Err(ApplyError::Bound { anchors, revoked }) =>
        {
            return Outcome::Refused(Refused::Bound {
                anchors,
                revoked,
                version: target_version(stores),
            });
        }
        Err(ApplyError::Lock(err)) => return Outcome::Refused(Refused::Lock(err)),
        Err(ApplyError::MachineLocal) => return Outcome::Refused(Refused::MachineLocal),
        Err(ApplyError::Encode(err)) => return Outcome::Refused(Refused::Build(err)),
    };
    if change.changes_nothing()
    {
        return Outcome::Unchanged;
    }
    let enrolled_buf: &[u8] = enrolled_buf;
    let new_bytes = change.len.and_then(|len| enrolled_buf.get(..len));
    let new_enrolled = match new_bytes.map(EnrolledStore::parse)
    {
        None => stores.enrolled,
        Some(Ok(store)) => store,
        Some(Err(_)) => return Outcome::Refused(Refused::Build(EncodeError::Store)),
    };

    let (effective, effective_len) =
        match effective_after(stores, &request, &new_enrolled, effective_buf)
        {
            Ok(built) => built,
            Err(why) => return Outcome::Refused(why),
        };
    if let Err(err) = commit(&effective)
    {
        return Outcome::Refused(Refused::Commit(err));
    }

    let by = match authorized(file, signed, stores, &request, &change, lock_root_buf)
    {
        Ok(by) => by,
        Err(Unauthorized::Refused(why)) => return Outcome::Refused(Refused::Unauthorized(why)),
        Err(Unauthorized::Console(refusal)) =>
        {
            show(&request, &change, refusal);
            match confirm(firmware.console)
            {
                Ok(()) => Authorized::Confirmed,
                Err(why) => return Outcome::Refused(why),
            }
        }
    };

    match write_applied(stores, &new_enrolled, new_bytes, &request, firmware)
    {
        Ok(()) => Outcome::Applied {
            len: effective_len,
            change,
            by,
        },
        Err(why) => Outcome::Refused(why),
    }
}

/// Write an authorized request's result through `firmware`: the key files
/// of `new_enrolled` when it is of version 2 ([`write_key_files`]), then,
/// when it gives a store (`new_bytes`), the machine's floor before a store
/// first written at version 2, and the store. A request that only restores
/// key files writes no store.
///
/// # Errors
/// The [`Refused`] of the first write that fails; nothing after it is
/// written.
fn write_applied<V: VariableServices, C, F: EspFiles>(
    stores: &Stores<'_>,
    new_enrolled: &EnrolledStore<'_>,
    new_bytes: Option<&[u8]>,
    request: &TrustRequest<'_>,
    firmware: Firmware<'_, V, C, F>,
) -> Result<(), Refused>
{
    let Firmware {
        vars, files, floor, ..
    } = firmware;
    if new_enrolled.version() == VERSION
    {
        write_key_files(stores, new_enrolled, request, files)?;
    }
    let Some(new_bytes) = new_bytes
    else
    {
        return Ok(());
    };
    if new_enrolled.version() == VERSION
        && stores.enrolled.version() != VERSION
        && !floor.ensure(vars)
    {
        return Err(Refused::Floor);
    }
    write_store(vars, new_bytes)
}

/// The new effective store a request gives, built into `out`,
/// [`merged_capacity`] bytes, under the lock of `new_enrolled`: the built-in
/// store and `new_enrolled`, each pinned root of it present whose key this
/// boot resolved or holds to write as its key file ([`key_for`]). Returns
/// the store and its length.
///
/// # Errors
/// [`Refused::Build`] when the store does not build.
fn effective_after<'o>(
    stores: &Stores<'_>,
    request: &TrustRequest<'_>,
    new_enrolled: &EnrolledStore<'_>,
    out: &'o mut [u8],
) -> Result<(TrustStore<'o>, usize), Refused>
{
    // A parsed store pins at most `MAX_ANCHORS` roots, so each pinned root
    // whose key the boot holds has its slot.
    let mut held = [NO_HELD_KEY; MAX_ANCHORS];
    let mut count: usize = 0;
    let keys = new_enrolled
        .entries()
        .filter(|entry| entry.key.is_none())
        .filter_map(|entry| {
            enrol::find_key(stores.resolved.held(), &entry.pin)
                .or_else(|| key_for(stores, request, &entry.pin, &entry.key_id))
                .map(HeldKey::new)
        });
    for (slot, key) in held.iter_mut().zip(keys)
    {
        *slot = key;
        count = count.saturating_add(1);
    }
    let held = held.get(..count).unwrap_or_default();
    let lock = Lock::effective(stores.builtin.lock(), new_enrolled.lock().as_ref());
    let len = merge(&stores.builtin, new_enrolled, lock, held, out).map_err(Refused::Build)?;
    let out: &'o [u8] = out;
    let store = TrustStore::parse(out.get(..len).unwrap_or_default())
        .map_err(|_| Refused::Build(EncodeError::Store))?;
    Ok((store, len))
}

/// Why [`authorized`] found no authority for a request.
enum Unauthorized
{
    /// The console may authorize it: show it, with why the signature did
    /// not verify when it is signed.
    Console(Option<Refusal>),
    /// Nothing may authorize it.
    Refused(enrol::Refusal),
}

/// The authority that authorizes each change of `change` under the current
/// effective lock: a signature of `file` (when `signed`) in the enrolment role
/// that the current store verifies, or for a loosening one that
/// `lock_root` alone verifies, built into `lock_root_buf`; or none needed.
///
/// # Errors
/// [`Unauthorized::Console`] when only the console may authorize it;
/// [`Unauthorized::Refused`] when nothing may.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`signed` is data: whether the file ends in a signature trailer"
)]
fn authorized(
    file: &[u8],
    signed: bool,
    stores: &Stores<'_>,
    request: &TrustRequest<'_>,
    change: &Applied,
    lock_root_buf: &mut [u8],
) -> Result<Authorized, Unauthorized>
{
    let enrolment =
        Lock::effective(stores.builtin.lock(), stores.enrolled.lock().as_ref()).enrolment;
    let expect = Expectation {
        roles: RoleSet::of(&[Role::Enrolment]),
        name: REQUEST_NAME,
        arch: ARCH,
    };
    let (authority, by, refusal) = if !signed
    {
        (Authority::None, None, None)
    }
    else if change.lock.loosened
    {
        match lock_root_verifies(file, stores, request, lock_root_buf, &expect)
        {
            Ok(id) => (Authority::LockRoot, Some(Authorized::LockRoot(id)), None),
            Err(refusal) => (Authority::None, None, refusal),
        }
    }
    else
    {
        match verify(file, &stores.current, &expect)
        {
            Ok(verified) => (
                Authority::Enrolment,
                Some(Authorized::Signed(verified.anchor.key_id)),
                None,
            ),
            Err(refusal) => (Authority::None, None, Some(refusal)),
        }
    };
    match authorize(change, enrolment, authority)
    {
        Ok(()) => Ok(by.unwrap_or(Authorized::NotNeeded)),
        Err(why) if authority != Authority::None => Err(Unauthorized::Refused(why)),
        Err(_) => match authorize(change, enrolment, Authority::Console)
        {
            Ok(()) => Err(Unauthorized::Console(refusal)),
            Err(why) => Err(Unauthorized::Refused(why)),
        },
    }
}

/// Verify `file` against the variable's `lock_root` alone, trusted for the
/// enrolment role and `CERTIFY`, with the current store's revoked key ids:
/// the key from its key file, or the one the request carries. Returns the
/// root's key id.
///
/// # Errors
/// The refusal of the verification; `None` when there is no `lock_root`,
/// no key for it, or its store does not build.
fn lock_root_verifies(
    file: &[u8],
    stores: &Stores<'_>,
    request: &TrustRequest<'_>,
    out: &mut [u8],
    expect: &Expectation<'_>,
) -> Result<KeyId, Option<Refusal>>
{
    let root = stores
        .enrolled
        .lock()
        .and_then(|lock| lock.lock_root)
        .ok_or(None)?;
    let key = enrol::find_key(stores.resolved.held(), &root)
        .or_else(|| request.keys().iter().find(|key| enrol::pin(key) == root))
        .ok_or(None)?;
    let anchor = AnchorSpec {
        key,
        usage: Usage {
            roles: RoleSet::of(&[Role::Enrolment]),
            certify: true,
        },
        local: false,
        machine_local: false,
        label: "lock_root",
    };
    let revoked = stores.current.revoked();
    let len = TrustStore::encode(
        stores.builtin.security_floor(),
        BuiltinLock::NONE,
        &[anchor],
        revoked,
        out,
    )
    .map_err(|_| None)?;
    let out: &[u8] = out;
    let store = TrustStore::parse(out.get(..len).unwrap_or_default()).map_err(|_| None)?;
    verify(file, &store, expect)
        .map(|_| enrol::pin_key_id(&root))
        .map_err(Some)
}

/// The key of the pinned root `pin` (key id `id`) that the boot may write as
/// its key file: an anchor of the enrolled store of version 1 holds it, the
/// request carries it, or an anchor the request adds holds it.
fn key_for<'a>(
    stores: &Stores<'a>,
    request: &TrustRequest<'a>,
    pin: &Pin,
    id: &KeyId,
) -> Option<&'a PublicKey>
{
    stores
        .enrolled
        .entry(id)
        .and_then(|entry| entry.key)
        .or_else(|| request.keys().iter().find(|key| enrol::pin(key) == *pin))
        .or_else(|| {
            request
                .additions()
                .find(|anchor| anchor.key_id == *id)
                .map(|anchor| anchor.key)
        })
}

/// Write the key file of each pinned root of `new`, and of its `lock_root`,
/// whose key file this boot did not resolve and whose key it holds
/// ([`key_for`]); a root whose key it does not hold stays unusable, as it was.
///
/// # Errors
/// [`Refused::KeyFile`] for the first key file not written.
fn write_key_files(
    stores: &Stores<'_>,
    new: &EnrolledStore<'_>,
    request: &TrustRequest<'_>,
    files: &mut impl EspFiles,
) -> Result<(), Refused>
{
    let roots = new.entries().map(|entry| (entry.pin, entry.key_id));
    let lock_root = new
        .lock()
        .and_then(|lock| lock.lock_root)
        .map(|pin| (pin, enrol::pin_key_id(&pin)));
    for (pin, id) in roots.chain(lock_root)
    {
        if stores.resolved.holds(&pin)
        {
            continue;
        }
        if let Some(key) = key_for(stores, request, &pin, &id)
        {
            files
                .write(&KEYS_DIR, &key_path(&pin), key)
                .map_err(|status| Refused::KeyFile { pin, status })?;
        }
    }
    Ok(())
}

/// Write `bytes`, an enrolled store, as the variable, once the firmware's
/// `QueryVariableInfo`, where it answers, reports room for it.
///
/// # Errors
/// [`Refused::TooLarge`] past the largest variable; [`Refused::Write`] for a
/// write the firmware refused.
fn write_store(vars: &mut impl VariableServices, bytes: &[u8]) -> Result<(), Refused>
{
    let info = vars.query(STORE_ATTRIBUTES).ok();
    // The variable the firmware stores is its name and its data.
    let needed = bytes
        .len()
        .saturating_add(core::mem::size_of_val(&STORE_VARIABLE));
    if let Some(info) = info
        && u64::try_from(needed).is_ok_and(|needed| needed > info.max_variable)
    {
        return Err(Refused::TooLarge {
            needed,
            max_variable: info.max_variable,
        });
    }
    vars.set(
        &STORE_VARIABLE,
        &SERAPH_VENDOR_GUID,
        STORE_ATTRIBUTES,
        bytes,
    )
    .map_err(|status| Refused::Write { status, info })
}

/// What [`migrate_store`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Migration
{
    /// The store is written at version 2.
    Migrated,
    /// The key file of the root of this pin could not be written.
    KeyFile
    {
        pin: Pin, status: EfiStatus
    },
    /// The machine's floor does not stand raised to the trust store's.
    Floor,
    /// The store of version 2 could not be built.
    Build(EncodeError),
    /// The variable was not written.
    Write(EfiStatus),
}

/// Migrate `enrolled`, a store of version 1, to version 2 once the kernel
/// and every bundle entry have verified: write each anchor's key file
/// through `files`, then raise the machine's floor through `floor`, then write
/// the store of version 2, built in `out` with its lock zero but `machine_id`,
/// through `vars`. A failure at any step writes nothing after it, and the
/// store stays at version 1, which the next boot migrates again. Logs the
/// outcome.
pub fn migrate_store(
    enrolled: &EnrolledStore<'_>,
    machine_id: MachineId,
    out: &mut [u8],
    vars: &mut impl VariableServices,
    files: &mut impl EspFiles,
    floor: &mut Floor,
) -> Migration
{
    let migration = migrate_quietly(enrolled, machine_id, out, vars, files, floor);
    match &migration
    {
        Migration::Migrated => bprintln!(
            "[--------] boot: enrolled trust store: migrated to version 2, {} key files written, \
             machine_id {}",
            enrolled.len(),
            MachineIdHex(&machine_id)
        ),
        Migration::KeyFile { pin, status } => bprintln!(
            "[--------] boot: WARNING: enrolled trust store not migrated: the key file \
             \\EFI\\seraph\\keys\\{} was not written (status={status:#018x}); it stays at version 1",
            PinHex(pin)
        ),
        Migration::Floor => bprintln!(
            "[--------] boot: WARNING: enrolled trust store not migrated: the security floor was \
             not raised; it stays at version 1"
        ),
        Migration::Build(err) => bprintln!(
            "[--------] boot: WARNING: enrolled trust store not migrated: version 2 was not \
             built ({err:?}); it stays at version 1"
        ),
        Migration::Write(status) => bprintln!(
            "[--------] boot: WARNING: enrolled trust store not migrated: the firmware refused \
             the write (status={status:#018x}); it stays at version 1"
        ),
    }
    migration
}

/// [`migrate_store`] without its log line.
fn migrate_quietly(
    enrolled: &EnrolledStore<'_>,
    machine_id: MachineId,
    out: &mut [u8],
    vars: &mut impl VariableServices,
    files: &mut impl EspFiles,
    floor: &mut Floor,
) -> Migration
{
    for entry in enrolled.entries()
    {
        if let Some(key) = entry.key
            && let Err(status) = files.write(&KEYS_DIR, &key_path(&entry.pin), key)
        {
            return Migration::KeyFile {
                pin: entry.pin,
                status,
            };
        }
    }
    if !floor.ensure(vars)
    {
        return Migration::Floor;
    }
    let len = match migrate(enrolled, machine_id, out)
    {
        Ok(len) => len,
        Err(err) => return Migration::Build(err),
    };
    let out: &[u8] = out;
    match vars.set(
        &STORE_VARIABLE,
        &SERAPH_VENDOR_GUID,
        STORE_ATTRIBUTES,
        out.get(..len).unwrap_or_default(),
    )
    {
        Ok(()) => Migration::Migrated,
        Err(status) => Migration::Write(status),
    }
}

/// Show a request no signature authorizes at the console: why, each anchor
/// it adds with its roles and flags, each key id it revokes, the lock it
/// sets, and what a confirmation does.
fn show(request: &TrustRequest<'_>, change: &Applied, refusal: Option<Refusal>)
{
    match refusal
    {
        None =>
        {
            bprintln!("[--------] boot: trust request: \\EFI\\seraph\\trust-request is unsigned");
        }
        Some(refusal) => bprintln!(
            "[--------] boot: trust request: \\EFI\\seraph\\trust-request is not signed for \
             enrolment by a key the trust store accepts ({refusal:?})"
        ),
    }
    for anchor in request.additions()
    {
        let certify = if anchor.usage.certify
        {
            " and certify"
        }
        else
        {
            ""
        };
        let flags = match (anchor.local, anchor.machine_local)
        {
            (true, _) => ", LOCAL (locally generated)",
            (false, true) => ", MACHINE_LOCAL (the machine's local root)",
            (false, false) => "",
        };
        bprintln!(
            "[--------] boot: trust request: add root \"{}\" key id {}, roles {:#x}{certify}{flags}",
            LabelText(anchor.label),
            KeyIdHex(&anchor.key_id),
            anchor.usage.roles.bits()
        );
    }
    for id in request.revocations()
    {
        bprintln!(
            "[--------] boot: trust request: revoke key id {}",
            KeyIdHex(id)
        );
    }
    if let Some(lock) = request.lock()
        && change.lock.tightened
    {
        bprintln!(
            "[--------] boot: trust request: set the lock: secure_boot_required {}, enrolment {}, \
             debug_knobs_refused {}",
            u8::from(lock.level.secure_boot_required),
            enrolment_name(lock.level.enrolment),
            u8::from(lock.level.debug_knobs_refused)
        );
    }
    bprintln!(
        "[--------] boot: trust request: confirming it trusts each added root, for the roles \
         shown, on every later boot, refuses every object signed under a revoked key id from \
         then on, and holds every later boot to the lock shown"
    );
}

/// Ask the console for the confirmation.
///
/// # Errors
/// The [`Refused`] of an answer other than the confirmation, of no answer in
/// time, or of a console that cannot be read.
fn confirm(console: &mut impl ConsoleInput) -> Result<(), Refused>
{
    let mut answer = [0u8; 8];
    let prompt = "[--------] boot: trust request: type yes and Enter within 60 seconds to apply \
                  it; anything else, or no answer, refuses it";
    match console.read_line(prompt, &mut answer, CONFIRM_SECONDS)
    {
        LineRead::Line { len } if answer.get(..len) == Some(CONFIRMATION) => Ok(()),
        LineRead::Line { .. } => Err(Refused::NotConfirmed),
        LineRead::Timeout => Err(Refused::Timeout),
        LineRead::Unavailable(status) => Err(Refused::NoConsole(status)),
    }
}

#[cfg(test)]
mod tests
{
    use std::collections::BTreeMap;

    use objsig::cert::{self, CertificateBody, Version};
    use objsig::composite::{self, SEED_LEN};
    use objsig::enrol::{
        MACHINE_ID_LEN, MAX_STORE_LEN, PinnedSpec, Refusal as AuthRefusal, VERSION_1, pin,
        pin_key_id,
    };
    use objsig::{
        AnchorSpec, Attributes, BuiltinLock, Enrolment, KeyId, PublicKey, RecordSpec, Refusal,
        Role, RoleSet, TrustStore, Usage, encode_trailer, key_id, trailer_len,
    };

    use super::{
        Authorized, CONFIRM_SECONDS, ConsoleInput, Enrolled, EnrolledStore, HeldKey, KEY_FILE_LEN,
        KEYS_DIR, LineRead, Lock, MAX_ANCHORS, MAX_KEYS, MachineId, Malformed, Migration, Outcome,
        Pin, REQUEST_NAME, Refused, STORE_ATTRIBUTES, STORE_VARIABLE, Scratch, Stores,
        TrustRequest, VERSION, VariableInfo, VariableRead, VariableServices, decide, decode,
        key_path, lock_root_capacity, merge_current, merged_capacity, migrate_store, read_enrolled,
        resolve_keys, settle_lock,
    };
    use super::{EspFiles, FileRead, Firmware};
    use crate::error::{BootError, ObjectName};
    use crate::rollback::{FLOOR_ATTRIBUTES, FLOOR_VARIABLE, Floor, Plan};
    use crate::secure_boot::{Malformed as StateMalformed, Off, State};
    use crate::signing::ARCH;
    use crate::signing::testing::{ROOT_SEED, STRANGER_SEED, signed, store_of};
    use crate::uefi::{EFI_UNSUPPORTED, EfiGuid, EfiStatus, SERAPH_VENDOR_GUID};

    /// `EFI_WRITE_PROTECTED`, a store that refuses the write.
    const WRITE_PROTECTED: EfiStatus = 0x8000_0000_0000_0008;

    /// The machine id a test boot draws.
    const MACHINE: MachineId = [0x5a; MACHINE_ID_LEN];

    /// The lock that requires Secure Boot and sets nothing else.
    const REQUIRED: BuiltinLock = BuiltinLock {
        secure_boot_required: true,
        enrolment: Enrolment::Console,
        debug_knobs_refused: false,
    };

    /// Whether a name is one of the two variables the mock holds.
    fn known(name: &[u16]) -> bool
    {
        name == STORE_VARIABLE.as_slice() || name == FLOOR_VARIABLE.as_slice()
    }

    /// The names `list` holds, as the mocks log them.
    fn names(list: &[&[u16]]) -> Vec<Vec<u16>>
    {
        list.iter().map(|name| name.to_vec()).collect()
    }

    /// A variable store in memory, holding the enrolled store and the floor.
    #[derive(Default)]
    struct Vars
    {
        /// Each variable's attributes and bytes, by name.
        variables: BTreeMap<Vec<u16>, (u32, Vec<u8>)>,
        /// The status every read fails with, when set.
        read_fails: Option<EfiStatus>,
        /// The status the writes of a variable are refused with, by name.
        refuses: BTreeMap<Vec<u16>, EfiStatus>,
        /// What `QueryVariableInfo` reports; unsupported when unset.
        info: Option<VariableInfo>,
        /// The names of the writes asked of the store, in order, refused
        /// ones included.
        writes: Vec<Vec<u16>>,
    }

    impl Vars
    {
        /// A store whose enrolled store variable holds `bytes`.
        fn holding(bytes: Vec<u8>) -> Self
        {
            let mut vars = Self::default();
            vars.variables
                .insert(STORE_VARIABLE.to_vec(), (STORE_ATTRIBUTES, bytes));
            vars
        }

        /// This store, refusing the writes of the variable `name` with
        /// `status`.
        fn refusing(mut self, name: &[u16], status: EfiStatus) -> Self
        {
            self.refuses.insert(name.to_vec(), status);
            self
        }

        /// The enrolled store variable's attributes and bytes, when it exists.
        fn store(&self) -> Option<(u32, Vec<u8>)>
        {
            self.variables.get(STORE_VARIABLE.as_slice()).cloned()
        }

        /// The floor variable's attributes and bytes, when it exists.
        fn floor(&self) -> Option<(u32, Vec<u8>)>
        {
            self.variables.get(FLOOR_VARIABLE.as_slice()).cloned()
        }
    }

    impl VariableServices for Vars
    {
        fn get(&mut self, name: &[u16], vendor: &EfiGuid, buffer: &mut [u8]) -> VariableRead
        {
            assert!(known(name) && core::ptr::eq(vendor, &raw const SERAPH_VENDOR_GUID));
            if let Some(status) = self.read_fails
            {
                return VariableRead::Failed(status);
            }
            match self.variables.get(name)
            {
                None => VariableRead::NotFound,
                Some((_, data)) if data.len() > buffer.len() =>
                {
                    VariableRead::TooLarge { len: data.len() }
                }
                Some((attributes, data)) =>
                {
                    buffer[..data.len()].copy_from_slice(data);
                    VariableRead::Found {
                        len: data.len(),
                        attributes: *attributes,
                    }
                }
            }
        }

        fn set(
            &mut self,
            name: &[u16],
            vendor: &EfiGuid,
            attributes: u32,
            data: &[u8],
        ) -> Result<(), EfiStatus>
        {
            assert!(known(name) && core::ptr::eq(vendor, &raw const SERAPH_VENDOR_GUID));
            self.writes.push(name.to_vec());
            if let Some(status) = self.refuses.get(name)
            {
                return Err(*status);
            }
            self.variables
                .insert(name.to_vec(), (attributes, data.to_vec()));
            Ok(())
        }

        fn query(&mut self, attributes: u32) -> Result<VariableInfo, EfiStatus>
        {
            assert_eq!(attributes, STORE_ATTRIBUTES);
            self.info.ok_or(EFI_UNSUPPORTED)
        }
    }

    /// The ESP's files in memory.
    #[derive(Default)]
    struct Files
    {
        /// Each file's bytes, by path (NUL-terminated UTF-16).
        contents: BTreeMap<Vec<u16>, Vec<u8>>,
        /// The status every write is refused with, when set.
        refuses: Option<EfiStatus>,
        /// The status the writes of one path are refused with, by path.
        refuses_path: BTreeMap<Vec<u16>, EfiStatus>,
        /// The paths of the writes asked of the ESP, in order, refused ones
        /// included.
        writes: Vec<Vec<u16>>,
    }

    impl Files
    {
        /// These files, and the key file of the pin `pin` holding `bytes`.
        fn with_key_file(mut self, pin: &Pin, bytes: &[u8]) -> Self
        {
            self.contents.insert(key_path(pin).to_vec(), bytes.to_vec());
            self
        }

        /// These files, and the right key file of `seed`'s root.
        fn with_key_of(self, seed: &[u8; SEED_LEN]) -> Self
        {
            self.with_key_file(&pin_of(seed), &key_of(seed))
        }
    }

    impl EspFiles for Files
    {
        fn read(&mut self, path: &[u16], buffer: &mut [u8]) -> FileRead
        {
            match self.contents.get(path)
            {
                None => FileRead::Missing,
                Some(data) if data.len() != buffer.len() =>
                {
                    FileRead::Length(u64::try_from(data.len()).unwrap())
                }
                Some(data) =>
                {
                    buffer.copy_from_slice(data);
                    FileRead::Read
                }
            }
        }

        fn write(&mut self, dir: &[u16], path: &[u16], data: &[u8]) -> Result<(), EfiStatus>
        {
            assert_eq!(dir, KEYS_DIR.as_slice());
            self.writes.push(path.to_vec());
            if let Some(status) = self.refuses_path.get(path).copied().or(self.refuses)
            {
                return Err(status);
            }
            self.contents.insert(path.to_vec(), data.to_vec());
            Ok(())
        }
    }

    /// The console's one answer.
    #[derive(Clone, Copy)]
    enum Answer
    {
        /// This text, then Enter.
        Typed(&'static str),
        /// No answer in time.
        Timeout,
        /// No console.
        Unavailable,
    }

    /// A console that gives one answer, and counts the questions.
    struct Console
    {
        answer: Answer,
        asked: usize,
    }

    impl Console
    {
        fn answering(answer: Answer) -> Self
        {
            Self { answer, asked: 0 }
        }
    }

    impl ConsoleInput for Console
    {
        fn read_line(&mut self, prompt: &str, buffer: &mut [u8], seconds: u64) -> LineRead
        {
            self.asked += 1;
            assert!(prompt.contains("type yes and Enter within 60 seconds"));
            assert_eq!(seconds, CONFIRM_SECONDS);
            match self.answer
            {
                Answer::Typed(text) =>
                {
                    for (out, byte) in buffer.iter_mut().zip(text.bytes())
                    {
                        *out = byte;
                    }
                    LineRead::Line { len: text.len() }
                }
                Answer::Timeout => LineRead::Timeout,
                Answer::Unavailable => LineRead::Unavailable(EFI_UNSUPPORTED),
            }
        }
    }

    /// The seeds of keys the tests enrol.
    const SEEDS: [[u8; SEED_LEN]; 4] = [[1; SEED_LEN], [2; SEED_LEN], [3; SEED_LEN], [4; SEED_LEN]];

    /// The seed of the root a lock names as its `lock_root`.
    const LOCK_ROOT_SEED: [u8; SEED_LEN] = [5; SEED_LEN];

    /// Seeds of as many roots as an enrolled store of version 2 holds.
    fn full_seeds() -> Vec<[u8; SEED_LEN]>
    {
        let seeds: Vec<_> = (20u8..36).map(|byte| [byte; SEED_LEN]).collect();
        assert_eq!(seeds.len(), MAX_ANCHORS);
        seeds
    }

    fn key_of(seed: &[u8; SEED_LEN]) -> PublicKey
    {
        composite::public_key(seed)
    }

    fn pin_of(seed: &[u8; SEED_LEN]) -> Pin
    {
        pin(&key_of(seed))
    }

    fn id_of(seed: &[u8; SEED_LEN]) -> KeyId
    {
        key_id(&key_of(seed))
    }

    /// The usage of the roots the tests enrol.
    fn usage() -> Usage
    {
        Usage {
            roles: RoleSet::of(&[Role::Kernel, Role::Init, Role::BootModule]),
            certify: true,
        }
    }

    fn spec<'k>(key: &'k PublicKey, label: &'k str) -> AnchorSpec<'k>
    {
        AnchorSpec {
            key,
            usage: usage(),
            local: false,
            machine_local: false,
            label,
        }
    }

    /// A request body of version 2 adding the keys of `add`, revoking
    /// `revoked`, asking for `lock` and carrying the keys of `carry`.
    fn request_with(
        lock: Option<&Lock>,
        add: &[[u8; SEED_LEN]],
        revoked: &[KeyId],
        carry: &[[u8; SEED_LEN]],
    ) -> Vec<u8>
    {
        let added: Vec<PublicKey> = add.iter().map(composite::public_key).collect();
        let mut specs: Vec<AnchorSpec<'_>> =
            added.iter().map(|key| spec(key, "enrolled")).collect();
        specs.sort_by_key(|anchor| key_id(anchor.key));
        let carried: Vec<PublicKey> = carry.iter().map(composite::public_key).collect();
        let mut keys: Vec<&PublicKey> = carried.iter().collect();
        keys.sort_by_key(|key| key_id(key));
        let mut revoked = revoked.to_vec();
        revoked.sort_unstable();
        let len = TrustRequest::encoded_len(specs.len(), revoked.len(), keys.len()).unwrap();
        let mut out = vec![0u8; len];
        TrustRequest::encode(lock, &specs, &revoked, &keys, &mut out).unwrap();
        out
    }

    /// A request body adding the keys of `seeds` and revoking `revoked`.
    fn request(seeds: &[[u8; SEED_LEN]], revoked: &[KeyId]) -> Vec<u8>
    {
        request_with(None, seeds, revoked, &[])
    }

    /// An enrolled store of version 1 of the keys of `seeds` and `revoked`.
    fn enrolled_of(seeds: &[[u8; SEED_LEN]], revoked: &[KeyId]) -> Vec<u8>
    {
        let keys: Vec<PublicKey> = seeds.iter().map(composite::public_key).collect();
        let mut specs: Vec<AnchorSpec<'_>> = keys.iter().map(|key| spec(key, "enrolled")).collect();
        specs.sort_by_key(|anchor| key_id(anchor.key));
        let mut revoked = revoked.to_vec();
        revoked.sort_unstable();
        let len = EnrolledStore::encoded_len(VERSION_1, specs.len(), revoked.len()).unwrap();
        let mut out = vec![0u8; len];
        EnrolledStore::encode_v1(&specs, &revoked, &mut out).unwrap();
        out
    }

    /// The pinned root of `seed`, of the usage `usage`.
    fn pinned(seed: &[u8; SEED_LEN], usage: Usage) -> PinnedSpec<'static>
    {
        PinnedSpec {
            pin: pin_of(seed),
            usage,
            local: false,
            machine_local: false,
            label: "enrolled",
        }
    }

    /// An enrolled store of version 2 of `lock`, `pinned` and `revoked`.
    fn v2_store(lock: &Lock, mut pinned: Vec<PinnedSpec<'_>>, revoked: &[KeyId]) -> Vec<u8>
    {
        pinned.sort_by_key(|root| pin_key_id(&root.pin));
        let mut revoked = revoked.to_vec();
        revoked.sort_unstable();
        let len = EnrolledStore::encoded_len(VERSION, pinned.len(), revoked.len()).unwrap();
        let mut out = vec![0u8; len];
        EnrolledStore::encode(lock, &pinned, &revoked, &mut out).unwrap();
        out
    }

    /// The lock of a store with no setting, naming the test machine.
    fn lock_of_machine() -> Lock
    {
        Lock {
            machine_id: MACHINE,
            ..Lock::NONE
        }
    }

    /// An enrolled store of version 2 pinning the keys of `seeds`, with no
    /// lock setting.
    fn v2_of(seeds: &[[u8; SEED_LEN]], revoked: &[KeyId]) -> Vec<u8>
    {
        let roots = seeds.iter().map(|seed| pinned(seed, usage())).collect();
        v2_store(&lock_of_machine(), roots, revoked)
    }

    /// A built-in store of the root of [`ROOT_SEED`] under `lock`.
    fn builtin_with(lock: BuiltinLock) -> Vec<u8>
    {
        let key = key_of(&ROOT_SEED);
        let root = AnchorSpec {
            key: &key,
            usage: Usage {
                roles: RoleSet::ALL,
                certify: false,
            },
            local: true,
            machine_local: false,
            label: "test root",
        };
        let mut out = vec![0u8; TrustStore::encoded_len(1, 0).unwrap()];
        TrustStore::encode(1, lock, &[root], &[], &mut out).unwrap();
        out
    }

    /// `body` signed in `roles` under `name` by the key of `signer`, which
    /// the key of `root` certifies: how a root that may certify signs.
    fn signed_under(
        root: &[u8; SEED_LEN],
        signer: &[u8; SEED_LEN],
        body: &[u8],
        roles: &[Role],
        name: &[u8],
    ) -> Vec<u8>
    {
        let signer_key = key_of(signer);
        let certificate = CertificateBody {
            version: Version::V2,
            subject_key: &signer_key,
            issuer_key_id: id_of(root),
            serial: 1,
            usage: Usage {
                roles: RoleSet::of(roles),
                certify: false,
            },
            min_security_version: 0,
            max_security_version: 9,
            prefix: b"",
        };
        let mut to_sign = vec![0u8; cert::MAX_LEN];
        let len = certificate.encode_signed(&mut to_sign).unwrap();
        let issued = Box::new(composite::sign(root, &to_sign[..len]).unwrap());
        let mut certificates = vec![0u8; cert::MAX_LEN];
        let len = certificate.encode(&issued, &mut certificates).unwrap();
        certificates.truncate(len);
        let attrs = Attributes {
            body_len: u64::try_from(body.len()).unwrap(),
            security_version: 1,
            roles: RoleSet::of(roles),
            arch: ARCH,
            body_hash: crypto::sha512(body),
            name,
        };
        let mut message = vec![0u8; attrs.encoded_len().unwrap()];
        attrs.encode(&mut message).unwrap();
        let signature = Box::new(composite::sign(signer, &message).unwrap());
        let record = RecordSpec {
            signer_key_id: id_of(signer),
            attrs,
            certificates: &certificates,
            signature: &signature,
        };
        let mut trailer = vec![0u8; trailer_len(&[record]).unwrap()];
        encode_trailer(body, &[record], &mut trailer).unwrap();
        [body, trailer.as_slice()].concat()
    }

    /// What one decision did: the outcome, the new effective store when it
    /// was applied, and the questions asked.
    struct Run
    {
        outcome: Outcome,
        effective: Option<Vec<u8>>,
        asked: usize,
    }

    /// What a boot brings to a decision beside the stores and the firmware.
    #[derive(Clone, Copy)]
    struct Setup
    {
        /// The `machine_id` this boot's entropy gave, when it drew one.
        machine_id: Option<MachineId>,
        /// What the machine's floor stands at.
        plan: Plan,
    }

    /// A boot that drew no entropy and whose floor stands raised.
    const BARE: Setup = Setup {
        machine_id: None,
        plan: Plan::Keep,
    };

    /// Decide `file` on a machine whose built-in store trusts the root and
    /// whose enrolled store is `enrolled`, under `setup`, with the key files
    /// `files` holds, the commit rule giving `commit`.
    fn decide_with(
        setup: Setup,
        file: &[u8],
        enrolled: &[u8],
        vars: &mut Vars,
        files: &mut Files,
        answer: Answer,
        commit: impl FnOnce(&TrustStore<'_>) -> Result<(), BootError>,
    ) -> Run
    {
        let builtin_bytes = store_of(&ROOT_SEED);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let enrolled = EnrolledStore::parse(enrolled).unwrap();
        let mut keys = vec![0u8; MAX_KEYS * KEY_FILE_LEN];
        let resolved = resolve_keys(&enrolled, files, &mut keys);
        let lock = Lock::effective(builtin.lock(), enrolled.lock().as_ref());
        let mut current_buf = vec![0u8; merged_capacity(&builtin)];
        let (current, _) =
            merge_current(&builtin, &enrolled, lock, resolved.held(), &mut current_buf).unwrap();
        let mut new_buf = vec![0u8; MAX_STORE_LEN];
        let mut effective_buf = vec![0u8; merged_capacity(&builtin)];
        let mut lock_root_buf = vec![0u8; lock_root_capacity(&builtin)];
        let mut console = Console::answering(answer);
        let mut floor = Floor::new(setup.plan);
        let outcome = decide(
            file,
            &Stores {
                builtin,
                enrolled,
                current,
                resolved: &resolved,
                machine_id: setup.machine_id,
            },
            Scratch {
                enrolled: &mut new_buf,
                effective: &mut effective_buf,
                lock_root: &mut lock_root_buf,
            },
            Firmware {
                vars,
                console: &mut console,
                files,
                floor: &mut floor,
            },
            commit,
        );
        let effective = match outcome
        {
            Outcome::Applied { len, .. } => Some(effective_buf[..len].to_vec()),
            Outcome::Unchanged | Outcome::Refused(_) => None,
        };
        Run {
            outcome,
            effective,
            asked: console.asked,
        }
    }

    /// [`decide_with`] on a boot that drew no entropy and with no key file.
    fn decide_on(
        file: &[u8],
        enrolled: &[u8],
        vars: &mut Vars,
        answer: Answer,
        commit: impl FnOnce(&TrustStore<'_>) -> Result<(), BootError>,
    ) -> Run
    {
        let mut files = Files::default();
        decide_with(BARE, file, enrolled, vars, &mut files, answer, commit)
    }

    fn refuses_the_kernel(_: &TrustStore<'_>) -> Result<(), BootError>
    {
        Err(BootError::SignatureRefused {
            object: ObjectName::new(b"kernel"),
            refusal: Refusal::Untrusted,
        })
    }

    fn empty() -> Vec<u8>
    {
        enrolled_of(&[], &[])
    }

    // Defect caught: a variable read as an enrolled store that the bootloader
    // never wrote (other attributes, longer than any store, bytes that do not
    // parse), or a missing or unreadable one read as malformed, which would
    // halt a machine that never enrolled anything.
    #[test]
    fn every_read_of_the_variable_is_classified()
    {
        let good = enrolled_of(&[SEEDS[0]], &[]);
        assert_eq!(
            decode(VariableRead::NotFound, &[]),
            Ok(Enrolled::Store(EnrolledStore::EMPTY))
        );
        assert_eq!(
            decode(VariableRead::Failed(EFI_UNSUPPORTED), &[]),
            Ok(Enrolled::Unavailable(EFI_UNSUPPORTED))
        );
        assert_eq!(
            decode(VariableRead::TooLarge { len: 9000 }, &[]),
            Err(Malformed::Length(9000))
        );
        assert_eq!(
            decode(
                VariableRead::Found {
                    len: good.len(),
                    attributes: STORE_ATTRIBUTES | 0x4
                },
                &good
            ),
            Err(Malformed::Attributes(STORE_ATTRIBUTES | 0x4))
        );
        assert!(matches!(
            decode(
                VariableRead::Found {
                    len: 4,
                    attributes: STORE_ATTRIBUTES
                },
                &good
            ),
            Err(Malformed::Format(_))
        ));
        assert_eq!(
            decode(
                VariableRead::Found {
                    len: good.len(),
                    attributes: STORE_ATTRIBUTES
                },
                &good
            ),
            Ok(Enrolled::Store(EnrolledStore::parse(&good).unwrap()))
        );
    }

    // Defect caught: the store read from another variable or GUID, or a
    // malformed one let through, so the boot drops the revocations it holds.
    #[test]
    fn read_enrolled_reads_the_variable_and_refuses_a_malformed_one()
    {
        let good = enrolled_of(&[SEEDS[0]], &[id_of(&SEEDS[1])]);
        let mut buffer = vec![0u8; MAX_STORE_LEN];
        let mut vars = Vars::holding(good.clone());
        let read = read_enrolled(&mut vars, &mut buffer).unwrap();
        assert_eq!(read.store(), EnrolledStore::parse(&good).unwrap());
        let mut bad = Vars::holding(b"SRPHENRL junk".to_vec());
        assert!(matches!(
            read_enrolled(&mut bad, &mut buffer),
            Err(BootError::EnrolledMalformed(Malformed::Format(_)))
        ));
        let mut failed = Vars {
            read_fails: Some(EFI_UNSUPPORTED),
            ..Vars::default()
        };
        let read = read_enrolled(&mut failed, &mut buffer).unwrap();
        assert_eq!(read, Enrolled::Unavailable(EFI_UNSUPPORTED));
        assert_eq!(read.store(), EnrolledStore::EMPTY);
    }

    // Defect caught: a workspace too short for the built-in store merged with
    // a full enrolled store, so a machine at the bound cannot boot.
    #[test]
    fn the_merged_capacity_holds_a_full_enrolled_store()
    {
        let builtin_bytes = store_of(&ROOT_SEED);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let revoked: Vec<KeyId> = (0..super::MAX_REVOKED)
            .map(|i| {
                let mut id = [0u8; objsig::KEY_ID_LEN];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                id
            })
            .collect();
        let seeds = full_seeds();
        let full = v2_of(&seeds, &revoked);
        assert!(full.len() <= MAX_STORE_LEN);
        let full = EnrolledStore::parse(&full).unwrap();
        let keys: Vec<PublicKey> = seeds.iter().map(composite::public_key).collect();
        let held: Vec<HeldKey<'_>> = keys.iter().map(HeldKey::new).collect();
        let capacity = merged_capacity(&builtin);
        let mut out = vec![0u8; capacity];
        let (merged, bytes) =
            merge_current(&builtin, &full, BuiltinLock::NONE, &held, &mut out).unwrap();
        assert_eq!(bytes.len(), capacity);
        assert_eq!(merged.anchors().count(), 1 + super::MAX_ANCHORS);
        assert_eq!(merged.revoked().len(), super::MAX_REVOKED);
    }

    // Defect caught: an unsigned request applied with no one at the console
    // asked, or applied on an answer other than yes, on a timeout, or with
    // no console.
    #[test]
    fn an_unsigned_request_is_applied_only_on_yes()
    {
        let file = request(&[SEEDS[0]], &[]);
        for (answer, refused) in [
            (Answer::Typed("no"), "NotConfirmed"),
            (Answer::Typed("yes please"), "NotConfirmed"),
            (Answer::Typed("YES"), "NotConfirmed"),
            (Answer::Typed(""), "NotConfirmed"),
            (Answer::Timeout, "Timeout"),
            (Answer::Unavailable, "NoConsole"),
        ]
        {
            let mut vars = Vars::default();
            let run = decide_on(&file, &empty(), &mut vars, answer, |_| Ok(()));
            assert!(
                matches!(&run.outcome, Outcome::Refused(why) if format!("{why:?}").starts_with(refused)),
                "{:?}",
                run.outcome
            );
            assert_eq!(run.asked, 1);
            assert_eq!(vars.writes, names(&[]));
        }
        let mut vars = Vars::default();
        let run = decide_on(&file, &empty(), &mut vars, Answer::Typed("yes"), |_| Ok(()));
        assert!(matches!(
            run.outcome,
            Outcome::Applied {
                by: Authorized::Confirmed,
                ..
            }
        ));
        let (attributes, written) = vars.store().unwrap();
        assert_eq!(attributes, STORE_ATTRIBUTES);
        let written = EnrolledStore::parse(&written).unwrap();
        assert!(written.entry(&id_of(&SEEDS[0])).is_some());
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        assert!(effective.anchor(&id_of(&SEEDS[0])).is_some());
        assert!(effective.anchor(&id_of(&ROOT_SEED)).is_some());
    }

    // Defect caught: a request signed for enrolment by a trusted root still
    // asking the console, or one signed in another role, or by a key the
    // store does not trust, or under another name, applied without asking.
    #[test]
    fn a_request_signed_for_enrolment_is_applied_without_asking()
    {
        let body = request(&[SEEDS[0]], &[]);
        let file = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::default();
        let run = decide_on(&file, &empty(), &mut vars, Answer::Unavailable, |_| Ok(()));
        assert!(
            matches!(run.outcome, Outcome::Applied { by: Authorized::Signed(id), .. } if id == id_of(&ROOT_SEED)),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        assert_eq!(vars.writes, names(&[&STORE_VARIABLE]));

        for file in [
            signed(&ROOT_SEED, &body, &[Role::BootModule], REQUEST_NAME),
            signed(&STRANGER_SEED, &body, &[Role::Enrolment], REQUEST_NAME),
            signed(&ROOT_SEED, &body, &[Role::Enrolment], b"kernel"),
        ]
        {
            let mut vars = Vars::default();
            let run = decide_on(&file, &empty(), &mut vars, Answer::Timeout, |_| Ok(()));
            assert!(
                matches!(run.outcome, Outcome::Refused(Refused::Timeout)),
                "{:?}",
                run.outcome
            );
            assert_eq!(run.asked, 1);
            assert_eq!(vars.writes, names(&[]));
        }
    }

    // Defect caught: a replayed request prompting or writing on every boot,
    // or one past the bound written in part.
    #[test]
    fn a_replay_is_skipped_and_a_request_past_the_bound_is_refused_whole()
    {
        let enrolled = enrolled_of(&[SEEDS[0]], &[]);
        let mut vars = Vars::default();
        let run = decide_on(
            &request(&[SEEDS[0]], &[]),
            &enrolled,
            &mut vars,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Unchanged),
            "{:?}",
            run.outcome
        );
        assert_eq!((run.asked, vars.writes.len()), (0, 0));

        let mut vars = Vars::default();
        let run = decide_on(
            &request(&SEEDS, &[]),
            &empty(),
            &mut vars,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(
                run.outcome,
                Outcome::Refused(Refused::Bound {
                    anchors: 4,
                    revoked: 0,
                    version: VERSION_1
                })
            ),
            "{:?}",
            run.outcome
        );
        assert_eq!((run.asked, vars.writes.len()), (0, 0));
        let Outcome::Refused(why) = run.outcome
        else
        {
            unreachable!()
        };
        let line = format!("{why}");
        assert!(
            line.contains("3 anchors") && line.contains("120 revoked"),
            "{line}"
        );
    }

    // Defect caught: a request applied although the kernel or a bundle entry
    // does not verify under the store it gives, which bricks the next boot,
    // or the console asked before that is known.
    #[test]
    fn a_request_the_boot_set_does_not_verify_under_is_refused_before_asking()
    {
        let mut vars = Vars::default();
        let run = decide_on(
            &request(&[], &[id_of(&ROOT_SEED)]),
            &empty(),
            &mut vars,
            Answer::Typed("yes"),
            refuses_the_kernel,
        );
        assert!(
            matches!(run.outcome, Outcome::Refused(Refused::Commit(_))),
            "{:?}",
            run.outcome
        );
        assert_eq!((run.asked, vars.writes.len()), (0, 0));
    }

    // Defect caught: a request reported as applied although the firmware
    // refused the write, or one larger than the firmware's largest variable
    // sent to it anyway; or the refusal's line without the figures.
    #[test]
    fn a_write_the_firmware_refuses_or_cannot_hold_is_refused()
    {
        let file = request(&[SEEDS[0]], &[]);
        let info = VariableInfo {
            max_storage: 65536,
            remaining: 100,
            max_variable: 8132,
        };
        let mut vars = Vars {
            info: Some(info),
            ..Vars::default()
        }
        .refusing(&STORE_VARIABLE, WRITE_PROTECTED);
        let run = decide_on(&file, &empty(), &mut vars, Answer::Typed("yes"), |_| Ok(()));
        let Outcome::Refused(why) = run.outcome
        else
        {
            panic!("{:?}", run.outcome)
        };
        assert!(matches!(
            why,
            Refused::Write {
                status: WRITE_PROTECTED,
                info: Some(_)
            }
        ));
        let line = format!("{why}");
        assert!(
            line.contains("100 of 65536 bytes free") && line.contains("8132"),
            "{line}"
        );
        assert!(vars.store().is_none());

        let mut vars = Vars {
            info: Some(VariableInfo {
                max_variable: 64,
                ..info
            }),
            ..Vars::default()
        };
        let run = decide_on(&file, &empty(), &mut vars, Answer::Typed("yes"), |_| Ok(()));
        assert!(
            matches!(
                run.outcome,
                Outcome::Refused(Refused::TooLarge {
                    max_variable: 64,
                    ..
                })
            ),
            "{:?}",
            run.outcome
        );
        assert_eq!(vars.writes, names(&[]));
    }

    // Defect caught: a revocation that leaves the revoked enrolled anchor
    // trusted, or forgets the id so a replay enrols it again.
    #[test]
    fn a_revoked_enrolled_anchor_leaves_and_stays_revoked()
    {
        let enrolled = enrolled_of(&[SEEDS[0], SEEDS[1]], &[]);
        let gone = id_of(&SEEDS[0]);
        let mut vars = Vars::default();
        let run = decide_on(
            &request(&[], &[gone]),
            &enrolled,
            &mut vars,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { .. }),
            "{:?}",
            run.outcome
        );
        let (_, written) = vars.store().unwrap();
        let written = EnrolledStore::parse(&written).unwrap();
        assert!(written.entry(&gone).is_none() && written.is_revoked(&gone));
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        assert!(effective.anchor(&gone).is_none() && effective.is_revoked(&gone));
        assert!(effective.anchor(&id_of(&SEEDS[1])).is_some());

        let now = enrolled_of(&[SEEDS[1]], &[gone]);
        let mut vars = Vars::default();
        let run = decide_on(
            &request(&[SEEDS[0]], &[]),
            &now,
            &mut vars,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Unchanged),
            "{:?}",
            run.outcome
        );
    }

    // Defect caught: a malformed request or trailer applied or prompted for.
    #[test]
    fn a_malformed_request_is_refused_without_asking()
    {
        let mut vars = Vars::default();
        let run = decide_on(
            b"not a request",
            &empty(),
            &mut vars,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Refused(Refused::Request(_))),
            "{:?}",
            run.outcome
        );
        let mut file = signed(
            &ROOT_SEED,
            &request(&[SEEDS[0]], &[]),
            &[Role::Enrolment],
            REQUEST_NAME,
        );
        let len = file.len();
        // The footer's version, before its magic.
        file[len - 10] ^= 0xff;
        let run = decide_on(&file, &empty(), &mut vars, Answer::Typed("yes"), |_| Ok(()));
        assert!(
            matches!(
                run.outcome,
                Outcome::Refused(Refused::Trailer(objsig::ParseError::Version))
            ),
            "{:?}",
            run.outcome
        );
        assert_eq!(vars.writes, names(&[]));
    }

    // Defect caught: a key file the ESP refuses to take ignored, so a store
    // that pins a root whose key file was never written reaches the variable,
    // or a variable written before the key files are.
    #[test]
    fn a_key_file_the_esp_refuses_refuses_the_request_and_writes_no_variable()
    {
        let version_2 = v2_of(&[SEEDS[0]], &[]);
        let version_1 = enrolled_of(&[SEEDS[0]], &[]);
        let draws = Setup {
            machine_id: Some(MACHINE),
            plan: Plan::Raise { to: 1 },
        };
        for (store, setup) in [(version_2, BARE), (version_1, draws)]
        {
            let mut vars = Vars::default();
            let mut files = Files::default().with_key_of(&SEEDS[0]);
            files.refuses = Some(WRITE_PROTECTED);
            let run = decide_with(
                setup,
                &request(&[SEEDS[1]], &[]),
                &store,
                &mut vars,
                &mut files,
                Answer::Typed("yes"),
                |_| Ok(()),
            );
            let Outcome::Refused(Refused::KeyFile { pin, status }) = run.outcome
            else
            {
                panic!("{:?}", run.outcome)
            };
            assert_eq!(status, WRITE_PROTECTED);
            assert_eq!(
                vars.writes,
                names(&[]),
                "the floor and the store stay unwritten"
            );
            assert_eq!(files.writes, [key_path(&pin).to_vec()]);
        }
    }

    // Defect caught: a store first written at version 2 whose key files, floor
    // and variable are written in another order, or whose variable is written
    // when the floor is not raised.
    #[test]
    fn a_request_over_version_one_writes_the_key_files_then_the_floor_then_the_store()
    {
        let version_1 = enrolled_of(&[SEEDS[0]], &[]);
        let file = request(&[SEEDS[1]], &[]);
        let setup = Setup {
            machine_id: Some(MACHINE),
            plan: Plan::Raise { to: 1 },
        };
        let mut vars = Vars::holding(version_1.clone());
        let mut files = Files::default();
        let run = decide_with(
            setup,
            &file,
            &version_1,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(
                run.outcome,
                Outcome::Applied {
                    by: Authorized::Confirmed,
                    ..
                }
            ),
            "{:?}",
            run.outcome
        );
        let mut written = files.writes.clone();
        written.sort();
        let mut expected: Vec<Vec<u16>> = [SEEDS[0], SEEDS[1]]
            .iter()
            .map(|seed| key_path(&pin_of(seed)).to_vec())
            .collect();
        expected.sort();
        assert_eq!(written, expected);
        for seed in &SEEDS[..2]
        {
            let path = key_path(&pin_of(seed));
            assert_eq!(
                files.contents.get(path.as_slice()),
                Some(&key_of(seed).to_vec())
            );
        }
        // Nothing is written to a variable before the key files: a refused
        // key file leaves both variables unwritten (the test above).
        assert_eq!(vars.writes, names(&[&FLOOR_VARIABLE, &STORE_VARIABLE]));
        assert_eq!(
            vars.floor(),
            Some((FLOOR_ATTRIBUTES, 1u32.to_le_bytes().to_vec()))
        );
        let (attributes, bytes) = vars.store().unwrap();
        assert_eq!(attributes, STORE_ATTRIBUTES);
        let store = EnrolledStore::parse(&bytes).unwrap();
        assert_eq!(store.version(), VERSION);
        assert_eq!(store.len(), 2);
        assert_eq!(store.lock().unwrap().machine_id, MACHINE);

        // A floor that stands raised is not written again.
        let mut vars = Vars::holding(version_1.clone());
        let mut files = Files::default();
        let keep = Setup {
            plan: Plan::Keep,
            ..setup
        };
        let run = decide_with(
            keep,
            &file,
            &version_1,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(matches!(run.outcome, Outcome::Applied { .. }));
        assert_eq!(vars.writes, names(&[&STORE_VARIABLE]));

        // A floor the firmware refuses stops the request before the store.
        let mut vars = Vars::holding(version_1.clone()).refusing(&FLOOR_VARIABLE, WRITE_PROTECTED);
        let mut files = Files::default();
        let run = decide_with(
            setup,
            &file,
            &version_1,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Refused(Refused::Floor)),
            "{:?}",
            run.outcome
        );
        assert_eq!(files.writes.len(), 2, "the key files come first");
        assert_eq!(vars.writes, names(&[&FLOOR_VARIABLE]));
        assert_eq!(vars.store(), Some((STORE_ATTRIBUTES, version_1)));
    }

    // Defect caught: a migration that writes the store variable before the
    // key files or the floor are, that goes on past a refused write, or that
    // leaves the store at version 1 after reporting it migrated.
    #[test]
    fn migrating_writes_the_key_files_then_the_floor_then_the_store_and_stops_at_a_refusal()
    {
        let version_1 = enrolled_of(&[SEEDS[0], SEEDS[1]], &[id_of(&SEEDS[2])]);
        let enrolled = EnrolledStore::parse(&version_1).unwrap();
        let pins: Vec<Pin> = enrolled.entries().map(|entry| entry.pin).collect();
        let migrate = |vars: &mut Vars, files: &mut Files| {
            let mut out = vec![0u8; MAX_STORE_LEN];
            let mut floor = Floor::new(Plan::Raise { to: 1 });
            migrate_store(&enrolled, MACHINE, &mut out, vars, files, &mut floor)
        };

        let mut vars = Vars::holding(version_1.clone());
        let mut files = Files::default();
        assert_eq!(migrate(&mut vars, &mut files), Migration::Migrated);
        let paths: Vec<Vec<u16>> = pins.iter().map(|pin| key_path(pin).to_vec()).collect();
        assert_eq!(files.writes, paths);
        for entry in enrolled.entries()
        {
            let file = files.contents.get(key_path(&entry.pin).as_slice());
            assert_eq!(file, entry.key.map(|key| Vec::from(*key)).as_ref());
        }
        assert_eq!(vars.writes, names(&[&FLOOR_VARIABLE, &STORE_VARIABLE]));
        assert_eq!(
            vars.floor(),
            Some((FLOOR_ATTRIBUTES, 1u32.to_le_bytes().to_vec()))
        );
        let (attributes, bytes) = vars.store().unwrap();
        assert_eq!(attributes, STORE_ATTRIBUTES);
        let migrated = EnrolledStore::parse(&bytes).unwrap();
        assert_eq!(migrated.version(), VERSION);
        assert_eq!(migrated.lock(), Some(lock_of_machine()));
        let migrated_pins: Vec<Pin> = migrated.entries().map(|entry| entry.pin).collect();
        assert_eq!(migrated_pins, pins);
        assert_eq!(migrated.revoked(), enrolled.revoked());

        // A key file refused: no variable is written.
        let mut vars = Vars::holding(version_1.clone());
        let mut files = Files::default();
        files
            .refuses_path
            .insert(key_path(&pins[1]).to_vec(), WRITE_PROTECTED);
        assert_eq!(
            migrate(&mut vars, &mut files),
            Migration::KeyFile {
                pin: pins[1],
                status: WRITE_PROTECTED
            }
        );
        assert_eq!(vars.writes, names(&[]));

        // The floor refused: the store variable is untouched.
        let mut vars = Vars::holding(version_1.clone()).refusing(&FLOOR_VARIABLE, WRITE_PROTECTED);
        let mut files = Files::default();
        assert_eq!(migrate(&mut vars, &mut files), Migration::Floor);
        assert_eq!(vars.writes, names(&[&FLOOR_VARIABLE]));
        assert_eq!(vars.store(), Some((STORE_ATTRIBUTES, version_1.clone())));

        // The store refused: it stays at version 1.
        let mut vars = Vars::holding(version_1.clone()).refusing(&STORE_VARIABLE, WRITE_PROTECTED);
        let mut files = Files::default();
        assert_eq!(
            migrate(&mut vars, &mut files),
            Migration::Write(WRITE_PROTECTED)
        );
        assert_eq!(vars.writes, names(&[&FLOOR_VARIABLE, &STORE_VARIABLE]));
        assert_eq!(vars.store(), Some((STORE_ATTRIBUTES, version_1)));
    }

    // Defect caught: a root kept as held although its key file is missing,
    // of the wrong length or another root's, which puts a key into the
    // effective store that its pin does not pin.
    #[test]
    fn a_root_is_held_only_when_its_key_file_is_right()
    {
        let store = v2_of(&SEEDS, &[]);
        let enrolled = EnrolledStore::parse(&store).unwrap();
        let mut files = Files::default().with_key_of(&SEEDS[0]);
        // SEEDS[1] has no key file; SEEDS[2]'s is too short; SEEDS[3]'s holds
        // the key of SEEDS[0].
        files.contents.insert(
            key_path(&pin_of(&SEEDS[2])).to_vec(),
            key_of(&SEEDS[2])[..100].to_vec(),
        );
        files.contents.insert(
            key_path(&pin_of(&SEEDS[3])).to_vec(),
            key_of(&SEEDS[0]).to_vec(),
        );
        let mut buffer = vec![0u8; MAX_KEYS * KEY_FILE_LEN];
        let resolved = resolve_keys(&enrolled, &mut files, &mut buffer);
        assert!(resolved.holds(&pin_of(&SEEDS[0])));
        for seed in &SEEDS[1..]
        {
            assert!(!resolved.holds(&pin_of(seed)));
        }
        assert_eq!(resolved.pins(), [pin_of(&SEEDS[0])]);
        assert_eq!(resolved.held().len(), 1);
        assert_eq!(*resolved.held()[0].key, key_of(&SEEDS[0]));

        let builtin_bytes = store_of(&ROOT_SEED);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let mut out = vec![0u8; merged_capacity(&builtin)];
        let (merged, _) = merge_current(
            &builtin,
            &enrolled,
            BuiltinLock::NONE,
            resolved.held(),
            &mut out,
        )
        .unwrap();
        assert!(merged.anchor(&id_of(&SEEDS[0])).is_some());
        assert!(merged.anchor(&id_of(&ROOT_SEED)).is_some());
        for seed in &SEEDS[1..]
        {
            assert!(merged.anchor(&id_of(seed)).is_none());
        }
    }

    // Defect caught: a key file restored only together with a store write
    // or a confirmation, so a pinned root whose key file was deleted stays
    // unusable, or a restore that asks the console or writes the variable.
    #[test]
    fn a_request_that_only_restores_a_key_file_needs_nothing_and_writes_no_variable()
    {
        let store = v2_of(&[SEEDS[0]], &[]);
        let file = request_with(None, &[], &[], &[SEEDS[0]]);
        let mut vars = Vars::holding(store.clone());
        let mut files = Files::default();
        let run = decide_with(
            BARE,
            &file,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |_| Ok(()),
        );
        assert!(
            matches!(
                run.outcome,
                Outcome::Applied {
                    by: Authorized::NotNeeded,
                    change: objsig::enrol::Applied { restored: 1, .. },
                    ..
                }
            ),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        assert_eq!(vars.writes, names(&[]));
        assert_eq!(files.writes, [key_path(&pin_of(&SEEDS[0])).to_vec()]);
        let path = key_path(&pin_of(&SEEDS[0]));
        assert_eq!(
            files.contents.get(path.as_slice()),
            Some(&key_of(&SEEDS[0]).to_vec())
        );
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        assert!(effective.anchor(&id_of(&SEEDS[0])).is_some());
        assert!(effective.anchor(&id_of(&ROOT_SEED)).is_some());
    }

    // Defect caught: a pinned root whose key file is gone that cannot be
    // revoked, since revoking needs its key, which would leave it pinned and
    // restorable by anyone who holds the key.
    #[test]
    fn a_pinned_root_without_its_key_file_can_be_revoked()
    {
        let store = v2_of(&[SEEDS[0], SEEDS[1]], &[]);
        let gone = id_of(&SEEDS[0]);
        let body = request(&[], &[gone]);
        let file = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::holding(store.clone());
        let mut files = Files::default().with_key_of(&SEEDS[1]);
        let run = decide_with(
            BARE,
            &file,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { by: Authorized::Signed(id), .. } if id == id_of(&ROOT_SEED)),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        let (_, written) = vars.store().unwrap();
        let written = EnrolledStore::parse(&written).unwrap();
        assert!(written.is_revoked(&gone));
        assert!(written.entry(&gone).is_none());
        assert!(written.entry(&id_of(&SEEDS[1])).is_some());
        assert_eq!(vars.writes, names(&[&STORE_VARIABLE]));
        assert_eq!(files.writes, names(&[]));
    }

    // Defect caught: a root a request adds onto a store of version 2 missing
    // from the effective store, since the store pins it and only the boot's
    // resolved keys and the request's carried keys were held: the commit rule
    // and the boot would judge without the root just enrolled.
    #[test]
    fn a_root_added_onto_version_two_is_in_the_effective_store()
    {
        let store = v2_of(&[SEEDS[0]], &[]);
        let body = request(&[SEEDS[1]], &[]);
        let file = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::holding(store.clone());
        let mut files = Files::default().with_key_of(&SEEDS[0]);
        let mut committed = false;
        let run = decide_with(
            BARE,
            &file,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |effective| {
                committed = effective.anchor(&id_of(&SEEDS[1])).is_some();
                Ok(())
            },
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { .. }),
            "{:?}",
            run.outcome
        );
        assert!(committed, "the commit rule saw the added root");
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        for seed in [&SEEDS[0], &SEEDS[1], &ROOT_SEED]
        {
            assert!(effective.anchor(&id_of(seed)).is_some());
        }
        assert_eq!(
            files.contents.get(key_path(&pin_of(&SEEDS[1])).as_slice()),
            Some(&key_of(&SEEDS[1]).to_vec())
        );
    }

    /// An enrolled store of version 2 that requires Secure Boot and names the
    /// root of [`LOCK_ROOT_SEED`] as its `lock_root`, which it pins.
    fn locked() -> (Lock, Vec<u8>)
    {
        let lock = Lock {
            level: REQUIRED,
            lock_root: Some(pin_of(&LOCK_ROOT_SEED)),
            machine_id: MACHINE,
            generation: 0,
        };
        let root = PinnedSpec {
            label: "lock root",
            ..pinned(
                &LOCK_ROOT_SEED,
                Usage {
                    roles: RoleSet::of(&[Role::Enrolment]),
                    certify: true,
                },
            )
        };
        (lock, v2_store(&lock, vec![root], &[]))
    }

    // Defect caught: a loosening of the lock authorized by a signature of an
    // enrolment root, which only the `lock_root`'s may authorize (the rule of
    // `objsig::enrol::authorize`: a loosening needs `Authority::LockRoot`),
    // or one signed by `lock_root` refused.
    #[test]
    fn a_loosening_needs_a_signature_under_lock_root()
    {
        let (lock, store) = locked();
        let loosened = Lock {
            level: BuiltinLock::NONE,
            ..lock
        };
        let body = request_with(Some(&loosened), &[], &[], &[]);

        let by_root = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::holding(store.clone());
        let mut files = Files::default().with_key_of(&LOCK_ROOT_SEED);
        let run = decide_with(
            BARE,
            &by_root,
            &store,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(
                run.outcome,
                Outcome::Refused(Refused::Unauthorized(AuthRefusal::LockRoot))
            ),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0, "the console never authorizes a loosening");
        assert_eq!(vars.writes, names(&[]));
        assert_eq!(files.writes, names(&[]));

        let by_lock_root = signed_under(
            &LOCK_ROOT_SEED,
            &SEEDS[2],
            &body,
            &[Role::Enrolment],
            REQUEST_NAME,
        );
        let id = pin_key_id(&pin_of(&LOCK_ROOT_SEED));
        let run = decide_with(
            BARE,
            &by_lock_root,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { by: Authorized::LockRoot(by), .. } if by == id),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        let (_, written) = vars.store().unwrap();
        let written = EnrolledStore::parse(&written).unwrap();
        assert_eq!(
            written.lock(),
            Some(Lock {
                generation: 1,
                ..loosened
            })
        );
    }

    // Defect caught: a tightening of the lock held to the lock_root's
    // signature, which `objsig::enrol::authorize` leaves to any signature in
    // the enrolment role, so a machine could only be locked down by the key
    // that also unlocks it.
    #[test]
    fn a_tightening_needs_only_an_enrolment_signature()
    {
        let store = v2_of(&[], &[]);
        let tightened = Lock {
            level: REQUIRED,
            ..Lock::NONE
        };
        let body = request_with(Some(&tightened), &[], &[], &[]);
        let file = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::holding(store.clone());
        let run = decide_on(&file, &store, &mut vars, Answer::Unavailable, |_| Ok(()));
        assert!(
            matches!(run.outcome, Outcome::Applied { by: Authorized::Signed(id), .. } if id == id_of(&ROOT_SEED)),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        let (_, written) = vars.store().unwrap();
        let written = EnrolledStore::parse(&written).unwrap();
        assert_eq!(
            written.lock(),
            Some(Lock {
                level: REQUIRED,
                ..lock_of_machine()
            })
        );
    }

    // Defect caught: a lock that requires Secure Boot not refusing a boot
    // whose state is not on (whichever store sets it), or refusing one with
    // no lock.
    #[test]
    fn a_lock_that_requires_secure_boot_refuses_every_state_but_on()
    {
        let states = [
            State::On,
            State::Off(Off::NotImplemented),
            State::Off(Off::SetupMode),
            State::Off(Off::NotEnforced),
            State::Unknown(StateMalformed::Absent),
        ];
        let required = builtin_with(REQUIRED);
        let open = builtin_with(BuiltinLock::NONE);
        let variable = v2_store(
            &Lock {
                level: REQUIRED,
                ..lock_of_machine()
            },
            Vec::new(),
            &[],
        );
        let none = v2_of(&[], &[]);
        let cases = [
            (&required, EnrolledStore::EMPTY, REQUIRED),
            (&open, EnrolledStore::parse(&variable).unwrap(), REQUIRED),
            (&required, EnrolledStore::parse(&none).unwrap(), REQUIRED),
            (
                &open,
                EnrolledStore::parse(&none).unwrap(),
                BuiltinLock::NONE,
            ),
            (&open, EnrolledStore::EMPTY, BuiltinLock::NONE),
        ];
        for (builtin, enrolled, lock) in cases
        {
            let builtin = TrustStore::parse(builtin).unwrap();
            for state in states
            {
                let settled = settle_lock(&builtin, &enrolled, state);
                if lock.secure_boot_required && state != State::On
                {
                    assert!(
                        matches!(settled, Err(BootError::SecureBootRequired)),
                        "{state:?}: {settled:?}"
                    );
                }
                else
                {
                    assert!(
                        matches!(settled, Ok(settled) if settled == lock),
                        "{state:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_longest_request_read_is_the_longest_signed_request_of_version_two()
    {
        // Defect caught: a read bound under the longest well-formed request,
        // which refuses unread a request the bounds admit, or one past it
        // that the docs/limits.md row no longer states.
        assert_eq!(super::REQUEST_MAX_LEN, 190_172);
    }

    /// An enrolled store of version 2 that requires Secure Boot, pins the
    /// root of `SEEDS[0]`, and names the root of [`LOCK_ROOT_SEED`], which it
    /// does not pin, as its `lock_root`.
    fn locked_unpinned() -> (Lock, Vec<u8>)
    {
        let lock = Lock {
            level: REQUIRED,
            lock_root: Some(pin_of(&LOCK_ROOT_SEED)),
            machine_id: MACHINE,
            generation: 0,
        };
        (lock, v2_store(&lock, vec![pinned(&SEEDS[0], usage())], &[]))
    }

    // Defect caught: the key file of a `lock_root` that no pinned root is
    // never read, so every loosening has to carry its key, and the request
    // that set it, still staged, is taken on every boot for one that restores
    // a key file, which the boot then writes again.
    #[test]
    fn the_key_file_of_a_lock_root_that_is_not_pinned_is_read()
    {
        let (lock, store) = locked_unpinned();
        let enrolled = EnrolledStore::parse(&store).unwrap();
        let mut files = Files::default()
            .with_key_of(&SEEDS[0])
            .with_key_of(&LOCK_ROOT_SEED);
        let mut buffer = vec![0u8; MAX_KEYS * KEY_FILE_LEN];
        let resolved = resolve_keys(&enrolled, &mut files, &mut buffer);
        assert!(resolved.holds(&pin_of(&SEEDS[0])));
        assert!(resolved.holds(&pin_of(&LOCK_ROOT_SEED)));
        assert_eq!(resolved.held().len(), 2);

        // The request that set the lock, carrying lock_root's key, is a
        // replay once its key file is on the ESP.
        let staged = request_with(Some(&lock), &[], &[], &[LOCK_ROOT_SEED]);
        let mut vars = Vars::holding(store.clone());
        let run = decide_with(
            BARE,
            &staged,
            &store,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Unchanged),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.asked, 0);
        assert_eq!(vars.writes, names(&[]));
        assert_eq!(files.writes, names(&[]));

        // A loosening signed under lock_root verifies against the key from
        // its key file, carrying none.
        let loosened = Lock {
            level: BuiltinLock::NONE,
            ..lock
        };
        let body = request_with(Some(&loosened), &[], &[], &[]);
        let file = signed_under(
            &LOCK_ROOT_SEED,
            &SEEDS[2],
            &body,
            &[Role::Enrolment],
            REQUEST_NAME,
        );
        let id = pin_key_id(&pin_of(&LOCK_ROOT_SEED));
        let run = decide_with(
            BARE,
            &file,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { by: Authorized::LockRoot(by), .. } if by == id),
            "{:?}",
            run.outcome
        );
        assert_eq!(vars.writes, names(&[&STORE_VARIABLE]));
        assert_eq!(files.writes, names(&[]));
    }

    // Defect caught: the keys of the roots a request adds cut off at a fixed
    // count, so a request of version 1, which has no bound, listing more
    // anchors than that (those the store has revoked change nothing) is
    // applied, but the boot and the commit rule judge without the root it
    // enrols; or a root of a store of version 1 that a request migrates
    // missing from the effective store, its key held only by the old store.
    #[test]
    fn every_root_the_new_store_pins_is_in_the_effective_store()
    {
        let mut seeds: Vec<[u8; SEED_LEN]> = (40u8..96).map(|byte| [byte; SEED_LEN]).collect();
        seeds.sort_by_key(id_of);
        let added = seeds.pop().unwrap();
        assert!(seeds.len() > 2 * MAX_ANCHORS + MAX_KEYS);
        let no_ops: Vec<KeyId> = seeds.iter().map(id_of).collect();
        let store = v2_store(
            &lock_of_machine(),
            vec![pinned(&SEEDS[0], usage())],
            &no_ops,
        );
        let keys: Vec<PublicKey> = seeds
            .iter()
            .chain([&added])
            .map(composite::public_key)
            .collect();
        let specs: Vec<AnchorSpec<'_>> = keys.iter().map(|key| spec(key, "enrolled")).collect();
        let mut body = vec![0u8; MAX_STORE_LEN * 32];
        let len = TrustRequest::encode_v1(&specs, &[], &mut body).unwrap();
        body.truncate(len);
        let file = signed(&ROOT_SEED, &body, &[Role::Enrolment], REQUEST_NAME);
        let mut vars = Vars::holding(store.clone());
        let mut files = Files::default().with_key_of(&SEEDS[0]);
        let mut committed = false;
        let run = decide_with(
            BARE,
            &file,
            &store,
            &mut vars,
            &mut files,
            Answer::Unavailable,
            |effective| {
                committed = effective.anchor(&id_of(&added)).is_some();
                Ok(())
            },
        );
        assert!(
            matches!(
                run.outcome,
                Outcome::Applied {
                    change: objsig::enrol::Applied { added: 1, .. },
                    ..
                }
            ),
            "{:?}",
            run.outcome
        );
        assert!(committed, "the commit rule saw the added root");
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        for seed in [&SEEDS[0], &added, &ROOT_SEED]
        {
            assert!(effective.anchor(&id_of(seed)).is_some());
        }

        // A request onto a store of version 1 that migrates it keeps the
        // store's root in the effective store.
        let version_1 = enrolled_of(&[SEEDS[0]], &[]);
        let file = request(&[SEEDS[1]], &[]);
        let setup = Setup {
            machine_id: Some(MACHINE),
            plan: Plan::Keep,
        };
        let mut vars = Vars::holding(version_1.clone());
        let mut files = Files::default();
        let run = decide_with(
            setup,
            &file,
            &version_1,
            &mut vars,
            &mut files,
            Answer::Typed("yes"),
            |_| Ok(()),
        );
        assert!(
            matches!(run.outcome, Outcome::Applied { .. }),
            "{:?}",
            run.outcome
        );
        let effective = run.effective.unwrap();
        let effective = TrustStore::parse(&effective).unwrap();
        for seed in [&SEEDS[0], &SEEDS[1], &ROOT_SEED]
        {
            assert!(effective.anchor(&id_of(seed)).is_some());
        }
    }
}
