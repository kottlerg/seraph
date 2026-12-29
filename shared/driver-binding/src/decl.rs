// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/driver-binding/src/decl.rs

//! The driver declaration: its source form ([`Declaration`]), which a driver
//! writes and [`encode`] turns into note bytes at compile time, and its
//! decoded form ([`DriverDecl`]), which devmgr reads ([`decode`]).
//!
//! # Wire format
//!
//! The note descriptor is at most [`MAX_DESC_BYTES`] bytes: a header of the
//! format version ([`DECL_VERSION`], `u16` little-endian) and a reserved
//! `u16` that is zero, then fields, each a kind byte, a length byte, and that
//! many payload bytes, filling the descriptor exactly. Multi-byte integers
//! are little-endian.
//!
//! | Kind | Field | Payload |
//! |---|---|---|
//! | `0x01` | Name | 1 to [`MAX_NAME_BYTES`] key bytes |
//! | `0x02` | Class | 1 to [`MAX_CLASS_BYTES`] class-name bytes |
//! | `0x10` | Match: PCI vendor and device | vendor `u16`, device `u16` |
//! | `0x11` | Match: PCI class under a mask | class code (3 bytes: programming interface, subclass, base class), mask (3 bytes, same order) |
//! | `0x12` | Match: ACPI `_HID` | 1 to [`MAX_ACPI_ID_BYTES`] key bytes |
//! | `0x13` | Match: ACPI `_CID` | 1 to [`MAX_ACPI_ID_BYTES`] key bytes |
//! | `0x14` | Match: SPCR interface type | one byte |
//! | `0x15` | Match: platform key | 1 to [`MAX_PLATFORM_KEY_BYTES`] key bytes |
//! | `0x16` | Match: IOMMU family key | 1 to [`MAX_IOMMU_FAMILY_BYTES`] key bytes |
//! | `0x17` | Match: `boot-framebuffer` | none |
//! | `0x20` | Instance limit | `u16`, at least 1 |
//! | `0x21` | Interrupt need | need (1 optional, 2 required), message-signaled vectors (0 to [`MAX_MSI_VECTORS`]) |
//! | `0x22` | DMA | none |
//! | `0x23` | Physical access | none |
//! | `0x24` | Withdrawal reset | 1 `VirtIO` status of a device type with device-specific configuration, 2 PCI Express Function Level Reset, 3 `VirtIO` status of a device type with none |
//! | `0x25` | Priority tier | 0 auxiliary, 1 boot |
//! | `0x26` | DMA address width | one byte, [`MIN_DMA_WIDTH_BITS`] to [`MAX_DMA_WIDTH_BITS`]; only beside DMA |
//! | `0x27` | Kept through a system sleep | none; only beside a class of [`KEPT_CLASSES`] |
//!
//! Name is required, and at least one and at most [`MAX_MATCHES`] match
//! fields; every other field appears at most once, and an absent one takes
//! its default (no class, no instance limit, no interrupt, no DMA, no DMA
//! address width of the device's own, no physical access, no reset, the
//! auxiliary tier, not kept). Key bytes are printable
//! ASCII without a space; a class name is lowercase ASCII letters, digits,
//! `-`, and `_`. A descriptor that breaks any of this is rejected whole
//! ([`DeclError`]).

/// The declaration format this crate encodes and decodes.
pub const DECL_VERSION: u16 = 1;
/// Largest descriptor a declaration may encode to.
pub const MAX_DESC_BYTES: usize = 512;
/// Largest driver name, in bytes.
pub const MAX_NAME_BYTES: usize = 32;
/// Largest device class name, in bytes.
pub const MAX_CLASS_BYTES: usize = 32;
/// Most match entries one declaration carries.
pub const MAX_MATCHES: usize = 16;
/// Largest ACPI `_HID` or `_CID` key, in bytes.
pub const MAX_ACPI_ID_BYTES: usize = 16;
/// Largest platform key, in bytes.
pub const MAX_PLATFORM_KEY_BYTES: usize = 32;
/// Largest IOMMU family key, in bytes.
pub const MAX_IOMMU_FAMILY_BYTES: usize = 8;
/// Most message-signaled vectors a declaration requests.
pub const MAX_MSI_VECTORS: u8 = 64;
/// Narrowest DMA address width a declaration states: below it a device
/// cannot address one page.
pub const MIN_DMA_WIDTH_BITS: u8 = 12;
/// Widest DMA address width a declaration states.
pub const MAX_DMA_WIDTH_BITS: u8 = 64;
/// The device classes a kept driver may serve ([`Declaration::kept`]): the
/// drivers whose state no restart brings back while their devices are off
/// (docs/power-management.md § Devices).
pub const KEPT_CLASSES: [&str; 3] = ["block", "hwrng", "rtc"];

/// Bytes of the descriptor header: version and reserved word.
const HEADER_BYTES: usize = 4;

/// Field kinds.
mod kind
{
    pub const NAME: u8 = 0x01;
    pub const CLASS: u8 = 0x02;
    pub const PCI_ID: u8 = 0x10;
    pub const PCI_CLASS: u8 = 0x11;
    pub const ACPI_HID: u8 = 0x12;
    pub const ACPI_CID: u8 = 0x13;
    pub const SPCR: u8 = 0x14;
    pub const PLATFORM: u8 = 0x15;
    pub const IOMMU_FAMILY: u8 = 0x16;
    pub const BOOT_FRAMEBUFFER: u8 = 0x17;
    pub const INSTANCE_LIMIT: u8 = 0x20;
    pub const INTERRUPT: u8 = 0x21;
    pub const DMA: u8 = 0x22;
    pub const PHYS_ACCESS: u8 = 0x23;
    pub const RESET: u8 = 0x24;
    pub const TIER: u8 = 0x25;
    pub const DMA_WIDTH: u8 = 0x26;
    pub const KEPT: u8 = 0x27;
}

// ── Bounded text ────────────────────────────────────────────────────────────

/// A name or key of 1 to `N` bytes that passed its field's character rule.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Text<const N: usize>
{
    bytes: [u8; N],
    len: u8,
}

impl<const N: usize> Text<N>
{
    /// `bytes` as a key: 1 to `N` printable ASCII bytes without a space.
    #[must_use]
    pub fn key(bytes: &[u8]) -> Option<Self>
    {
        valid_key(bytes, N).then(|| Self::copy(bytes))
    }

    /// `bytes` as a class name: 1 to `N` lowercase ASCII letters, digits,
    /// `-`, and `_`.
    #[must_use]
    pub fn class(bytes: &[u8]) -> Option<Self>
    {
        valid_class(bytes, N).then(|| Self::copy(bytes))
    }

    /// `text` as a key, for a constant: a text that breaks the key rule
    /// fails the build.
    ///
    /// # Panics
    /// When `text` is not 1 to `N` printable ASCII bytes without a space; in
    /// a `const`, a compile error.
    #[must_use]
    pub const fn literal_key(text: &str) -> Self
    {
        assert!(valid_key(text.as_bytes(), N), "not a valid key");
        Self::copy_const(text.as_bytes())
    }

    /// `text` as a class name, for a constant: a name that breaks the class
    /// rule fails the build.
    ///
    /// # Panics
    /// When `text` is not 1 to `N` lowercase ASCII letters, digits, `-`, and
    /// `_`; in a `const`, a compile error.
    #[must_use]
    pub const fn literal_class(text: &str) -> Self
    {
        assert!(valid_class(text.as_bytes(), N), "not a valid class name");
        Self::copy_const(text.as_bytes())
    }

    /// [`Self::copy`] in a constant.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a checked text holds at most N bytes, and every N this crate uses fits a u8"
    )]
    const fn copy_const(bytes: &[u8]) -> Self
    {
        let mut out = [0u8; N];
        let mut src = bytes;
        let mut dst: &mut [u8] = &mut out;
        while let ([b, src_rest @ ..], [d, dst_rest @ ..]) = (src, dst)
        {
            *d = *b;
            src = src_rest;
            dst = dst_rest;
        }
        Self {
            bytes: out,
            len: bytes.len() as u8,
        }
    }

    /// Copy `bytes`, already checked to hold 1 to `N` bytes.
    fn copy(bytes: &[u8]) -> Self
    {
        let mut out = [0u8; N];
        if let Some(dst) = out.get_mut(..bytes.len())
        {
            dst.copy_from_slice(bytes);
        }
        Self {
            bytes: out,
            // A checked text holds at most `N` bytes, and every `N` this
            // crate uses fits a `u8`.
            len: u8::try_from(bytes.len()).unwrap_or(0),
        }
    }

    /// The text's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        &self.bytes[..usize::from(self.len)]
    }

    /// The text as a string; every byte the character rules admit is ASCII.
    #[must_use]
    pub fn as_str(&self) -> &str
    {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Debug for Text<N>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.write_str(self.as_str())
    }
}

/// A driver's name, as its log lines carry it.
pub type DriverName = Text<MAX_NAME_BYTES>;
/// A device class name (docs/driver-binding.md § Device Classes).
pub type ClassName = Text<MAX_CLASS_BYTES>;
/// An ACPI `_HID` or `_CID`.
pub type AcpiId = Text<MAX_ACPI_ID_BYTES>;
/// A platform description key.
pub type PlatformKey = Text<MAX_PLATFORM_KEY_BYTES>;
/// An IOMMU family key (`dmar`, `rimt`).
pub type IommuFamily = Text<MAX_IOMMU_FAMILY_BYTES>;

/// Whether `bytes` is a key of at most `max` bytes: 1 or more printable
/// ASCII bytes without a space.
const fn valid_key(bytes: &[u8], max: usize) -> bool
{
    if bytes.is_empty() || bytes.len() > max
    {
        return false;
    }
    let mut rest = bytes;
    while let [b, tail @ ..] = rest
    {
        if *b < 0x21 || *b > 0x7E
        {
            return false;
        }
        rest = tail;
    }
    true
}

/// Whether `bytes` is a class name of at most `max` bytes: 1 or more
/// lowercase ASCII letters, digits, `-`, and `_`.
const fn valid_class(bytes: &[u8], max: usize) -> bool
{
    if bytes.is_empty() || bytes.len() > max
    {
        return false;
    }
    let mut rest = bytes;
    while let [b, tail @ ..] = rest
    {
        let b = *b;
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return false;
        }
        rest = tail;
    }
    true
}

/// Whether `class` is one of [`KEPT_CLASSES`].
const fn is_kept_class(class: &[u8]) -> bool
{
    let mut names: &[&str] = &KEPT_CLASSES;
    while let [name, rest @ ..] = names
    {
        if same_bytes(name.as_bytes(), class)
        {
            return true;
        }
        names = rest;
    }
    false
}

/// Whether `a` and `b` are the same bytes, for a constant.
const fn same_bytes(a: &[u8], b: &[u8]) -> bool
{
    let (mut a, mut b) = (a, b);
    while let ([x, a_rest @ ..], [y, b_rest @ ..]) = (a, b)
    {
        if *x != *y
        {
            return false;
        }
        a = a_rest;
        b = b_rest;
    }
    a.is_empty() && b.is_empty()
}

// ── Field values ────────────────────────────────────────────────────────────

/// Whether the driver needs an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptNeed
{
    /// The driver takes no interrupt.
    None,
    /// The driver uses an interrupt when the device has one and polls
    /// otherwise.
    Optional,
    /// The driver cannot run without an interrupt; a device devmgr can give
    /// none is not bound to it.
    Required,
}

/// A declaration's interrupt need and, for a message-signaled capable
/// driver, the vectors it requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupt
{
    pub need: InterruptNeed,
    /// Message-signaled vectors requested, 0 to [`MAX_MSI_VECTORS`]; 0 for a
    /// driver that takes the wired line only. Always 0 with
    /// [`InterruptNeed::None`].
    pub msi_vectors: u8,
}

impl Interrupt
{
    /// No interrupt.
    pub const NONE: Self = Self {
        need: InterruptNeed::None,
        msi_vectors: 0,
    };
    /// An optional wired interrupt.
    pub const OPTIONAL: Self = Self {
        need: InterruptNeed::Optional,
        msi_vectors: 0,
    };
    /// A required wired interrupt.
    pub const REQUIRED: Self = Self {
        need: InterruptNeed::Required,
        msi_vectors: 0,
    };
}

/// Whether a `VirtIO` device type has a device-specific configuration
/// region (`VirtIO` 1.2 § 4.1.4.6), and so whether its driver's register
/// layout includes one (`virtio_core::VirtioPciStartupInfo::register_layout`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioDeviceConfig
{
    /// The device type has device-specific configuration, which its driver
    /// reads (block, console, input): a device that presents no usable
    /// region of it has no register layout.
    Required,
    /// The device type has none (the entropy device, `VirtIO` 1.2 § 5.4.4):
    /// the layout neither requires the region nor reaches for it, and one
    /// the device presents anyway is ignored.
    Absent,
}

/// How devmgr stops the device when it withdraws the driver, beside the
/// interrupt disable every PCI function gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reset
{
    /// No reset.
    None,
    /// The `VirtIO` `device_status` reset (`VirtIO` 1.2 § 4.1.4.3.2), of a
    /// driver of the `VirtIO` register layout: devmgr gives such a driver
    /// the layout, with the device-specific configuration region its device
    /// type has or without it.
    VirtioStatus
    {
        device_config: VirtioDeviceConfig
    },
    /// A PCI Express Function Level Reset.
    PcieFlr,
}

impl Reset
{
    /// The device-configuration requirement of a driver that declares the
    /// `VirtIO` status reset, the one declaration devmgr gives the `VirtIO`
    /// register layout; `None` for any other reset.
    #[must_use]
    pub const fn virtio_device_config(self) -> Option<VirtioDeviceConfig>
    {
        match self
        {
            Self::VirtioStatus { device_config } => Some(device_config),
            Self::None | Self::PcieFlr => None,
        }
    }
}

/// The priority tier the driver is created at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier
{
    /// `sched_policy::AUX_DRIVER_PRIORITY`.
    Auxiliary,
    /// `sched_policy::BOOT_DRIVER_PRIORITY`; accepted only from a boot-bundle
    /// declaration (docs/driver-binding.md § Declaration Bounds).
    Boot,
}

// ── Source form ─────────────────────────────────────────────────────────────

/// One match entry as a driver writes it.
#[derive(Clone, Copy, Debug)]
pub enum Match<'a>
{
    /// An exact PCI vendor and device ID.
    PciId
    {
        vendor: u16, device: u16
    },
    /// A PCI class code (base class `<< 16 |` subclass `<< 8 |` programming
    /// interface) compared under `mask` (the same layout; set bits are
    /// compared).
    PciClass
    {
        code: u32, mask: u32
    },
    /// An ACPI `_HID`.
    AcpiHid(&'a str),
    /// An ACPI `_CID`.
    AcpiCid(&'a str),
    /// An SPCR interface type.
    Spcr(u8),
    /// A platform description key.
    Platform(&'a str),
    /// An IOMMU family key.
    IommuFamily(&'a str),
    /// The firmware-initialised framebuffer.
    BootFramebuffer,
}

/// A driver's declaration as the driver writes it, for
/// [`driver_declaration!`](crate::driver_declaration).
#[derive(Clone, Copy, Debug)]
pub struct Declaration<'a>
{
    /// The driver's name in log lines.
    pub name: &'a str,
    /// The device class the driver serves; `None` for a driver devmgr
    /// alone calls (the IOMMU driver).
    pub class: Option<&'a str>,
    /// One to [`MAX_MATCHES`] keys of the devices the driver serves.
    pub matches: &'a [Match<'a>],
    /// The most devices of its match the driver serves at once; `None` for
    /// every one.
    pub instance_limit: Option<u16>,
    pub interrupt: Interrupt,
    /// Whether the device performs DMA.
    pub dma: bool,
    /// The address bits the device's DMA reaches, [`MIN_DMA_WIDTH_BITS`] to
    /// [`MAX_DMA_WIDTH_BITS`], for a device that cannot address all its
    /// IOMMU unit translates; `None` for no limit of its own. Only with
    /// [`dma`](Self::dma).
    pub dma_width: Option<u8>,
    /// Whether the driver programs hardware with physical addresses.
    pub phys_access: bool,
    pub reset: Reset,
    pub tier: Tier,
    /// Whether the driver runs on through a system sleep, in which devmgr has
    /// it suspend and resume its device over a control endpoint
    /// (`ipc::driver_power_labels`); devmgr withdraws any other driver and
    /// starts it again after the wake. Only for a class of [`KEPT_CLASSES`].
    pub kept: bool,
}

// ── Decoded form ────────────────────────────────────────────────────────────

/// One decoded match entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchKey
{
    PciId
    {
        vendor: u16,
        device: u16,
    },
    PciClass
    {
        code: u32,
        mask: u32,
    },
    AcpiHid(AcpiId),
    AcpiCid(AcpiId),
    Spcr(u8),
    Platform(PlatformKey),
    IommuFamily(IommuFamily),
    BootFramebuffer,
}

/// A decoded declaration, every field within its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverDecl
{
    pub name: DriverName,
    pub class: Option<ClassName>,
    pub(crate) matches: [MatchKey; MAX_MATCHES],
    pub(crate) match_count: usize,
    pub instance_limit: Option<u16>,
    pub interrupt: Interrupt,
    pub dma: bool,
    /// The address bits the device's DMA reaches; `None` for no limit of
    /// its own. `Some` only with [`dma`](Self::dma).
    pub dma_width: Option<u8>,
    pub phys_access: bool,
    pub reset: Reset,
    pub tier: Tier,
    /// Whether the driver runs on through a system sleep. `true` only for a
    /// class of [`KEPT_CLASSES`].
    pub kept: bool,
}

impl DriverDecl
{
    /// The declaration's match entries, one or more.
    #[must_use]
    pub fn matches(&self) -> &[MatchKey]
    {
        // `match_count` is 0 in `Builder::new` and grows only in
        // `Builder::field`, which stops at `MAX_MATCHES`.
        self.matches.get(..self.match_count).unwrap_or(&[])
    }
}

/// Why a descriptor was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclError
{
    /// Longer than [`MAX_DESC_BYTES`].
    TooLarge,
    /// Shorter than its header, or its reserved word is not zero.
    BadHeader,
    /// A format version other than [`DECL_VERSION`].
    UnknownVersion(u16),
    /// A field runs past the descriptor's end.
    Truncated,
    /// A field of a kind this format does not define.
    UnknownKind(u8),
    /// A second field of a kind that appears at most once.
    Duplicate(u8),
    /// A field whose payload has the wrong length, a value outside its range,
    /// or text that breaks its character rule.
    BadField(u8),
    /// More than [`MAX_MATCHES`] match fields.
    TooManyMatches,
    /// No name field.
    NoName,
    /// No match field.
    NoMatch,
}

/// Decode a note descriptor, rejecting it whole on any breach of the format
/// (the module documentation).
///
/// # Errors
/// [`DeclError`] naming the first breach found.
pub fn decode(desc: &[u8]) -> Result<DriverDecl, DeclError>
{
    let mut rest = fields(desc)?;
    let mut builder = Builder::new();
    while let Some((kind, payload, after)) = next_field(rest)?
    {
        builder.field(kind, payload)?;
        rest = after;
    }
    builder.finish()
}

/// The fields of descriptor `desc`: the bytes after its header, once its
/// length and its header are checked.
///
/// # Errors
/// `TooLarge`, `BadHeader` or `UnknownVersion`, in that order.
pub(crate) fn fields(desc: &[u8]) -> Result<&[u8], DeclError>
{
    if desc.len() > MAX_DESC_BYTES
    {
        return Err(DeclError::TooLarge);
    }
    let Some((&[v0, v1, r0, r1], rest)) = desc.split_first_chunk::<HEADER_BYTES>()
    else
    {
        return Err(DeclError::BadHeader);
    };
    if [r0, r1] != [0, 0]
    {
        return Err(DeclError::BadHeader);
    }
    let version = u16::from_le_bytes([v0, v1]);
    if version != DECL_VERSION
    {
        return Err(DeclError::UnknownVersion(version));
    }
    Ok(rest)
}

/// A field as cut from the fields of a descriptor: its kind, its payload,
/// and the bytes after it.
pub(crate) type Field<'a> = (u8, &'a [u8], &'a [u8]);

/// The field at the start of `rest`: its kind, its payload, and the bytes
/// after it; `None` when `rest` is empty.
///
/// # Errors
/// `Truncated` when the field runs past the end of `rest`.
pub(crate) fn next_field(rest: &[u8]) -> Result<Option<Field<'_>>, DeclError>
{
    let Some((&kind, after_kind)) = rest.split_first()
    else
    {
        return Ok(None);
    };
    let Some((&len, after_len)) = after_kind.split_first()
    else
    {
        return Err(DeclError::Truncated);
    };
    let Some((payload, after)) = after_len.split_at_checked(usize::from(len))
    else
    {
        return Err(DeclError::Truncated);
    };
    Ok(Some((kind, payload, after)))
}

/// A declaration being decoded: which singleton fields were seen, and the
/// values so far.
#[cfg_attr(any(test, kani, fuzzing), derive(Clone, Debug, PartialEq, Eq))]
pub(crate) struct Builder
{
    pub(crate) decl: DriverDecl,
    pub(crate) name_seen: bool,
    /// One bit per singleton field kind seen, indexed by [`singleton_bit`].
    pub(crate) seen: u32,
}

impl Builder
{
    pub(crate) fn new() -> Self
    {
        Self {
            decl: DriverDecl {
                name: DriverName {
                    bytes: [0; MAX_NAME_BYTES],
                    len: 0,
                },
                class: None,
                matches: [MatchKey::BootFramebuffer; MAX_MATCHES],
                match_count: 0,
                instance_limit: None,
                interrupt: Interrupt::NONE,
                dma: false,
                dma_width: None,
                phys_access: false,
                reset: Reset::None,
                tier: Tier::Auxiliary,
                kept: false,
            },
            name_seen: false,
            seen: 0,
        }
    }

    /// Absorb one field.
    pub(crate) fn field(&mut self, kind: u8, payload: &[u8]) -> Result<(), DeclError>
    {
        let bad = DeclError::BadField(kind);
        if let Some(key) = match_key(kind, payload)?
        {
            let slot = self
                .decl
                .matches
                .get_mut(self.decl.match_count)
                .ok_or(DeclError::TooManyMatches)?;
            *slot = key;
            // The slot exists, so the count is below `MAX_MATCHES` and cannot
            // saturate.
            self.decl.match_count = self.decl.match_count.saturating_add(1);
            return Ok(());
        }
        let bit = singleton_bit(kind).ok_or(DeclError::UnknownKind(kind))?;
        if self.seen & bit != 0
        {
            return Err(DeclError::Duplicate(kind));
        }
        self.seen |= bit;
        let d = &mut self.decl;
        match (kind, payload)
        {
            (kind::NAME, _) =>
            {
                d.name = DriverName::key(payload).ok_or(bad)?;
                self.name_seen = true;
            }
            (kind::CLASS, _) => d.class = Some(ClassName::class(payload).ok_or(bad)?),
            (kind::INSTANCE_LIMIT, &[lo, hi]) =>
            {
                let limit = u16::from_le_bytes([lo, hi]);
                if limit == 0
                {
                    return Err(bad);
                }
                d.instance_limit = Some(limit);
            }
            (kind::INTERRUPT, &[need, msi_vectors]) =>
            {
                let need = match need
                {
                    1 => InterruptNeed::Optional,
                    2 => InterruptNeed::Required,
                    _ => return Err(bad),
                };
                if msi_vectors > MAX_MSI_VECTORS
                {
                    return Err(bad);
                }
                d.interrupt = Interrupt { need, msi_vectors };
            }
            (kind::DMA, []) => d.dma = true,
            (kind::DMA_WIDTH, &[bits])
                if (MIN_DMA_WIDTH_BITS..=MAX_DMA_WIDTH_BITS).contains(&bits) =>
            {
                d.dma_width = Some(bits);
            }
            (kind::PHYS_ACCESS, []) => d.phys_access = true,
            (kind::RESET, &[1]) =>
            {
                d.reset = Reset::VirtioStatus {
                    device_config: VirtioDeviceConfig::Required,
                };
            }
            (kind::RESET, &[2]) => d.reset = Reset::PcieFlr,
            (kind::RESET, &[3]) =>
            {
                d.reset = Reset::VirtioStatus {
                    device_config: VirtioDeviceConfig::Absent,
                };
            }
            (kind::TIER, &[0]) => d.tier = Tier::Auxiliary,
            (kind::TIER, &[1]) => d.tier = Tier::Boot,
            (kind::KEPT, []) => d.kept = true,
            _ => return Err(bad),
        }
        Ok(())
    }

    /// The declaration decoded, once every field is absorbed.
    pub(crate) fn finish(self) -> Result<DriverDecl, DeclError>
    {
        if !self.name_seen
        {
            return Err(DeclError::NoName);
        }
        if self.decl.match_count == 0
        {
            return Err(DeclError::NoMatch);
        }
        if self.decl.dma_width.is_some() && !self.decl.dma
        {
            return Err(DeclError::BadField(kind::DMA_WIDTH));
        }
        if self.decl.kept
            && !self
                .decl
                .class
                .is_some_and(|class| is_kept_class(class.as_bytes()))
        {
            return Err(DeclError::BadField(kind::KEPT));
        }
        Ok(self.decl)
    }
}

/// The bit of singleton field `kind` in [`Builder::seen`]; `None` for a kind
/// that is not a singleton field.
pub(crate) fn singleton_bit(kind: u8) -> Option<u32>
{
    let index = match kind
    {
        kind::NAME => 0,
        kind::CLASS => 1,
        kind::INSTANCE_LIMIT => 2,
        kind::INTERRUPT => 3,
        kind::DMA => 4,
        kind::PHYS_ACCESS => 5,
        kind::RESET => 6,
        kind::TIER => 7,
        kind::DMA_WIDTH => 8,
        kind::KEPT => 9,
        _ => return None,
    };
    Some(1 << index)
}

/// Decode a match field: `Ok(None)` for a kind that is not a match kind.
fn match_key(kind: u8, payload: &[u8]) -> Result<Option<MatchKey>, DeclError>
{
    let bad = DeclError::BadField(kind);
    let key = match (kind, payload)
    {
        (kind::PCI_ID, &[v0, v1, d0, d1]) => MatchKey::PciId {
            vendor: u16::from_le_bytes([v0, v1]),
            device: u16::from_le_bytes([d0, d1]),
        },
        (kind::PCI_CLASS, &[c0, c1, c2, m0, m1, m2]) => MatchKey::PciClass {
            code: u32::from_le_bytes([c0, c1, c2, 0]),
            mask: u32::from_le_bytes([m0, m1, m2, 0]),
        },
        (kind::ACPI_HID, _) => MatchKey::AcpiHid(AcpiId::key(payload).ok_or(bad)?),
        (kind::ACPI_CID, _) => MatchKey::AcpiCid(AcpiId::key(payload).ok_or(bad)?),
        (kind::SPCR, &[interface]) => MatchKey::Spcr(interface),
        (kind::PLATFORM, _) => MatchKey::Platform(PlatformKey::key(payload).ok_or(bad)?),
        (kind::IOMMU_FAMILY, _) => MatchKey::IommuFamily(IommuFamily::key(payload).ok_or(bad)?),
        (kind::BOOT_FRAMEBUFFER, []) => MatchKey::BootFramebuffer,
        (kind::PCI_ID | kind::PCI_CLASS | kind::SPCR | kind::BOOT_FRAMEBUFFER, _) =>
        {
            return Err(bad);
        }
        _ => return Ok(None),
    };
    Ok(Some(key))
}

// ── Encoder ─────────────────────────────────────────────────────────────────

/// A declaration's encoded descriptor: [`MAX_DESC_BYTES`] of room, of which
/// the first [`len`](Self::len) bytes are the descriptor.
#[derive(Clone, Copy)]
pub struct EncodedDesc
{
    bytes: [u8; MAX_DESC_BYTES],
    len: usize,
}

impl EncodedDesc
{
    /// The descriptor's length, the note's `descsz`.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether the descriptor is empty; never, as it holds at least its
    /// header.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// The descriptor's length rounded up to the note's 4-byte alignment.
    #[must_use]
    pub const fn padded_len(&self) -> usize
    {
        // `len` is at most `MAX_DESC_BYTES`, so the sum cannot saturate.
        self.len.saturating_add(3) & !3
    }

    /// Byte `i` of the descriptor, 0 past its end.
    #[must_use]
    pub const fn byte(&self, i: usize) -> u8
    {
        match self.bytes.split_at_checked(i)
        {
            Some((_, [b, ..])) if i < self.len => *b,
            _ => 0,
        }
    }

    /// The descriptor.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        // `len` is 0 at construction and grows only in `Writer::byte`, which
        // stops at `MAX_DESC_BYTES`.
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// Encode `decl` into its note descriptor. A `const fn`, so the
/// [`driver_declaration!`](crate::driver_declaration) macro encodes at
/// compile time, and a declaration that breaks a bound fails the build.
///
/// # Panics
/// When `decl` breaks a bound of the format (the module documentation): an
/// invalid name, class, or key, no or too many match entries, an instance
/// limit of 0, a vector count past [`MAX_MSI_VECTORS`] or with no interrupt
/// need, a DMA address width outside its bound or without DMA, a kept driver
/// of no class of [`KEPT_CLASSES`], or more than [`MAX_DESC_BYTES`] encoded. In a `const` context the
/// panic is a compile error.
#[must_use]
pub const fn encode(decl: &Declaration<'_>) -> EncodedDesc
{
    let mut w = Writer {
        out: EncodedDesc {
            bytes: [0; MAX_DESC_BYTES],
            len: 0,
        },
    };
    let version = DECL_VERSION.to_le_bytes();
    w.byte(version[0]);
    w.byte(version[1]);
    w.byte(0);
    w.byte(0);

    let name = decl.name.as_bytes();
    assert!(
        valid_key(name, MAX_NAME_BYTES),
        "driver declaration: invalid name"
    );
    w.field(kind::NAME, name);
    if let Some(class) = decl.class
    {
        let class = class.as_bytes();
        assert!(
            valid_class(class, MAX_CLASS_BYTES),
            "driver declaration: invalid class name"
        );
        w.field(kind::CLASS, class);
    }
    assert!(
        !decl.matches.is_empty() && decl.matches.len() <= MAX_MATCHES,
        "driver declaration: 1 to MAX_MATCHES match entries"
    );
    let mut remaining = decl.matches;
    while let [entry, rest @ ..] = remaining
    {
        w.match_entry(entry);
        remaining = rest;
    }
    if let Some(limit) = decl.instance_limit
    {
        assert!(limit != 0, "driver declaration: an instance limit of 0");
        let b = limit.to_le_bytes();
        w.field(kind::INSTANCE_LIMIT, &b);
    }
    let need = match decl.interrupt.need
    {
        InterruptNeed::None => 0,
        InterruptNeed::Optional => 1,
        InterruptNeed::Required => 2,
    };
    assert!(
        decl.interrupt.msi_vectors <= MAX_MSI_VECTORS
            && (need != 0 || decl.interrupt.msi_vectors == 0),
        "driver declaration: vectors past MAX_MSI_VECTORS or without an interrupt need"
    );
    if need != 0
    {
        w.field(kind::INTERRUPT, &[need, decl.interrupt.msi_vectors]);
    }
    if decl.dma
    {
        w.field(kind::DMA, &[]);
    }
    if let Some(bits) = decl.dma_width
    {
        assert!(
            decl.dma && bits >= MIN_DMA_WIDTH_BITS && bits <= MAX_DMA_WIDTH_BITS,
            "driver declaration: a DMA address width outside its bound or without DMA"
        );
        w.field(kind::DMA_WIDTH, &[bits]);
    }
    if decl.phys_access
    {
        w.field(kind::PHYS_ACCESS, &[]);
    }
    match decl.reset
    {
        Reset::None =>
        {}
        Reset::VirtioStatus {
            device_config: VirtioDeviceConfig::Required,
        } => w.field(kind::RESET, &[1]),
        Reset::PcieFlr => w.field(kind::RESET, &[2]),
        Reset::VirtioStatus {
            device_config: VirtioDeviceConfig::Absent,
        } => w.field(kind::RESET, &[3]),
    }
    if let Tier::Boot = decl.tier
    {
        w.field(kind::TIER, &[1]);
    }
    if decl.kept
    {
        assert!(
            matches!(decl.class, Some(class) if is_kept_class(class.as_bytes())),
            "driver declaration: kept, of no class of KEPT_CLASSES"
        );
        w.field(kind::KEPT, &[]);
    }
    w.out
}

/// The const encoder's output cursor.
struct Writer
{
    out: EncodedDesc,
}

impl Writer
{
    const fn byte(&mut self, b: u8)
    {
        assert!(
            self.out.len < MAX_DESC_BYTES,
            "driver declaration: encodes to more than MAX_DESC_BYTES"
        );
        if let Some((_, [slot, ..])) = self.out.bytes.split_at_mut_checked(self.out.len)
        {
            *slot = b;
        }
        // The assert above keeps `len` below `MAX_DESC_BYTES`, so it cannot
        // saturate.
        self.out.len = self.out.len.saturating_add(1);
    }

    /// One field: kind, length, payload. Every payload the encoder writes is
    /// at most [`MAX_PLATFORM_KEY_BYTES`] long, so its length fits the byte.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length is checked to fit a byte first"
    )]
    const fn field(&mut self, kind: u8, payload: &[u8])
    {
        assert!(
            payload.len() <= u8::MAX as usize,
            "driver declaration: field too long"
        );
        self.byte(kind);
        self.byte(payload.len() as u8);
        let mut rest = payload;
        while let [b, tail @ ..] = rest
        {
            self.byte(*b);
            rest = tail;
        }
    }

    /// A key field, its text checked against the key rule.
    const fn key(&mut self, kind: u8, key: &str, max: usize)
    {
        assert!(
            valid_key(key.as_bytes(), max),
            "driver declaration: invalid match key"
        );
        self.field(kind, key.as_bytes());
    }

    const fn match_entry(&mut self, entry: &Match<'_>)
    {
        match *entry
        {
            Match::PciId { vendor, device } =>
            {
                let v = vendor.to_le_bytes();
                let d = device.to_le_bytes();
                self.field(kind::PCI_ID, &[v[0], v[1], d[0], d[1]]);
            }
            Match::PciClass { code, mask } =>
            {
                assert!(
                    code >> 24 == 0 && mask >> 24 == 0,
                    "driver declaration: a PCI class code or mask past 24 bits"
                );
                let c = code.to_le_bytes();
                let m = mask.to_le_bytes();
                self.field(kind::PCI_CLASS, &[c[0], c[1], c[2], m[0], m[1], m[2]]);
            }
            Match::AcpiHid(id) => self.key(kind::ACPI_HID, id, MAX_ACPI_ID_BYTES),
            Match::AcpiCid(id) => self.key(kind::ACPI_CID, id, MAX_ACPI_ID_BYTES),
            Match::Spcr(interface) => self.field(kind::SPCR, &[interface]),
            Match::Platform(key) => self.key(kind::PLATFORM, key, MAX_PLATFORM_KEY_BYTES),
            Match::IommuFamily(key) => self.key(kind::IOMMU_FAMILY, key, MAX_IOMMU_FAMILY_BYTES),
            Match::BootFramebuffer => self.field(kind::BOOT_FRAMEBUFFER, &[]),
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const FULL: Declaration<'static> = Declaration {
        name: "virtio-blk",
        class: Some("block"),
        matches: &[
            Match::PciId {
                vendor: 0x1AF4,
                device: 0x1042,
            },
            Match::PciClass {
                code: 0x01_80_00,
                mask: 0xFF_FF_00,
            },
            Match::AcpiHid("PNP0501"),
            Match::AcpiCid("PNP0500"),
            Match::Spcr(0x12),
            Match::Platform("qemu-virt-rtc"),
            Match::IommuFamily("dmar"),
            Match::BootFramebuffer,
        ],
        instance_limit: Some(3),
        interrupt: Interrupt {
            need: InterruptNeed::Required,
            msi_vectors: 4,
        },
        dma: true,
        dma_width: Some(28),
        phys_access: true,
        reset: Reset::PcieFlr,
        tier: Tier::Boot,
        kept: true,
    };

    const MINIMAL: Declaration<'static> = Declaration {
        name: "m",
        class: None,
        matches: &[Match::BootFramebuffer],
        instance_limit: None,
        interrupt: Interrupt::NONE,
        dma: false,
        dma_width: None,
        phys_access: false,
        reset: Reset::None,
        tier: Tier::Auxiliary,
        kept: false,
    };

    /// The descriptor `FULL` encodes to, built in a `const` as the macro
    /// builds it.
    const FULL_DESC: EncodedDesc = encode(&FULL);

    fn header() -> Vec<u8>
    {
        let mut d = DECL_VERSION.to_le_bytes().to_vec();
        d.extend([0, 0]);
        d
    }

    fn with_fields(fields: &[(u8, &[u8])]) -> Vec<u8>
    {
        let mut d = header();
        for &(kind, payload) in fields
        {
            d.push(kind);
            d.push(u8::try_from(payload.len()).unwrap_or(u8::MAX));
            d.extend_from_slice(payload);
        }
        d
    }

    fn named(fields: &[(u8, &[u8])]) -> Vec<u8>
    {
        let mut all = vec![(kind::NAME, &b"drv"[..]), (kind::BOOT_FRAMEBUFFER, &[][..])];
        all.extend_from_slice(fields);
        with_fields(&all)
    }

    #[test]
    fn every_field_round_trips()
    {
        let d = decode(FULL_DESC.as_bytes()).expect("FULL decodes");
        assert_eq!(d.name.as_str(), "virtio-blk");
        assert_eq!(
            d.class.map(|c| c.as_bytes().to_vec()),
            Some(b"block".to_vec())
        );
        let keys: Vec<MatchKey> = d.matches().to_vec();
        assert_eq!(keys.len(), FULL.matches.len());
        assert_eq!(
            keys[0],
            MatchKey::PciId {
                vendor: 0x1AF4,
                device: 0x1042
            }
        );
        assert_eq!(
            keys[1],
            MatchKey::PciClass {
                code: 0x01_80_00,
                mask: 0xFF_FF_00
            }
        );
        assert!(matches!(keys[2], MatchKey::AcpiHid(id) if id.as_str() == "PNP0501"));
        assert!(matches!(keys[3], MatchKey::AcpiCid(id) if id.as_str() == "PNP0500"));
        assert_eq!(keys[4], MatchKey::Spcr(0x12));
        assert!(matches!(keys[5], MatchKey::Platform(k) if k.as_str() == "qemu-virt-rtc"));
        assert!(matches!(keys[6], MatchKey::IommuFamily(k) if k.as_str() == "dmar"));
        assert_eq!(keys[7], MatchKey::BootFramebuffer);
        assert_eq!(d.instance_limit, Some(3));
        assert_eq!(
            d.interrupt,
            Interrupt {
                need: InterruptNeed::Required,
                msi_vectors: 4
            }
        );
        assert!(d.dma && d.phys_access);
        assert_eq!(d.dma_width, Some(28));
        assert_eq!(d.reset, Reset::PcieFlr);
        assert_eq!(d.tier, Tier::Boot);
        assert!(d.kept);
    }

    #[test]
    fn absent_fields_take_their_defaults()
    {
        let d = decode(encode(&MINIMAL).as_bytes()).expect("MINIMAL decodes");
        assert_eq!(d.name.as_str(), "m");
        assert_eq!(d.class, None);
        assert_eq!(d.matches(), &[MatchKey::BootFramebuffer]);
        assert_eq!(d.instance_limit, None);
        assert_eq!(d.interrupt, Interrupt::NONE);
        assert!(!d.dma && !d.phys_access);
        assert_eq!(d.dma_width, None);
        assert_eq!(d.reset, Reset::None);
        assert_eq!(d.tier, Tier::Auxiliary);
        assert!(!d.kept);
    }

    #[test]
    fn the_encoding_is_the_documented_wire_format()
    {
        let d = encode(&MINIMAL);
        assert_eq!(
            d.as_bytes(),
            &[1, 0, 0, 0, kind::NAME, 1, b'm', kind::BOOT_FRAMEBUFFER, 0][..]
        );
        assert_eq!(d.padded_len(), 12);
        assert_eq!(d.byte(8), 0);
        assert_eq!(d.byte(100), 0);
    }

    #[test]
    fn a_malformed_header_is_rejected()
    {
        assert_eq!(decode(&[1, 0]), Err(DeclError::BadHeader));
        assert_eq!(decode(&[1, 0, 1, 0]), Err(DeclError::BadHeader));
        assert_eq!(decode(&[2, 0, 0, 0]), Err(DeclError::UnknownVersion(2)));
    }

    #[test]
    fn an_oversized_descriptor_is_rejected()
    {
        let mut d = named(&[]);
        d.resize(MAX_DESC_BYTES + 1, 0);
        assert_eq!(decode(&d), Err(DeclError::TooLarge));
    }

    #[test]
    fn a_field_running_past_the_end_or_trailing_bytes_are_rejected()
    {
        let mut d = named(&[]);
        d.extend([kind::DMA]);
        assert_eq!(decode(&d), Err(DeclError::Truncated));
        let mut d = named(&[]);
        d.extend([kind::CLASS, 5, b'a']);
        assert_eq!(decode(&d), Err(DeclError::Truncated));
    }

    #[test]
    fn an_unknown_kind_is_rejected()
    {
        assert_eq!(
            decode(&named(&[(0x7F, &[])])),
            Err(DeclError::UnknownKind(0x7F))
        );
    }

    #[test]
    fn a_repeated_singleton_is_rejected()
    {
        assert_eq!(
            decode(&named(&[(kind::DMA, &[]), (kind::DMA, &[])])),
            Err(DeclError::Duplicate(kind::DMA))
        );
        assert_eq!(
            decode(&named(&[(kind::NAME, b"again")])),
            Err(DeclError::Duplicate(kind::NAME))
        );
    }

    #[test]
    fn a_field_out_of_its_bound_is_rejected()
    {
        let long = [b'a'; MAX_NAME_BYTES + 1];
        let cases: &[(u8, &[u8])] = &[
            (kind::CLASS, &long),
            (kind::CLASS, b"Block"),
            (kind::CLASS, b""),
            (kind::INSTANCE_LIMIT, &[0, 0]),
            (kind::INSTANCE_LIMIT, &[1]),
            (kind::INTERRUPT, &[0, 0]),
            (kind::INTERRUPT, &[3, 0]),
            (kind::INTERRUPT, &[1, MAX_MSI_VECTORS + 1]),
            (kind::DMA, &[1]),
            (kind::PHYS_ACCESS, &[0]),
            (kind::RESET, &[0]),
            (kind::RESET, &[4]),
            (kind::RESET, &[1, 0]),
            (kind::TIER, &[2]),
            (kind::DMA_WIDTH, &[]),
            (kind::DMA_WIDTH, &[0]),
            (kind::DMA_WIDTH, &[MIN_DMA_WIDTH_BITS - 1]),
            (kind::DMA_WIDTH, &[MAX_DMA_WIDTH_BITS + 1]),
            (kind::DMA_WIDTH, &[32, 0]),
            (kind::KEPT, &[1]),
            (kind::PCI_ID, &[1, 2, 3]),
            (kind::PCI_CLASS, &[1, 2, 3, 4, 5]),
            (kind::ACPI_HID, b"PNP 0501"),
            (kind::ACPI_CID, &[b'A'; MAX_ACPI_ID_BYTES + 1]),
            (kind::SPCR, &[]),
            (kind::PLATFORM, &[0x80]),
            (kind::IOMMU_FAMILY, b"too-long-family"),
            (kind::BOOT_FRAMEBUFFER, &[0]),
        ];
        for &(kind, payload) in cases
        {
            assert_eq!(
                decode(&named(&[(kind, payload)])),
                Err(DeclError::BadField(kind)),
                "kind {kind:#x} payload {payload:?}"
            );
        }
        assert_eq!(
            decode(&with_fields(&[(kind::NAME, &long), (kind::SPCR, &[1])])),
            Err(DeclError::BadField(kind::NAME))
        );
    }

    #[test]
    fn a_dma_address_width_is_bounded_and_needs_dma()
    {
        for bits in [MIN_DMA_WIDTH_BITS, 28, MAX_DMA_WIDTH_BITS]
        {
            let d = decode(&named(&[(kind::DMA, &[]), (kind::DMA_WIDTH, &[bits])]))
                .expect("a width within its bound decodes");
            assert_eq!(d.dma_width, Some(bits));
        }
        assert_eq!(
            decode(&named(&[(kind::DMA_WIDTH, &[32])])),
            Err(DeclError::BadField(kind::DMA_WIDTH))
        );
        assert_eq!(
            decode(&named(&[
                (kind::DMA, &[]),
                (kind::DMA_WIDTH, &[32]),
                (kind::DMA_WIDTH, &[32])
            ])),
            Err(DeclError::Duplicate(kind::DMA_WIDTH))
        );
    }

    // Defect caught: a driver kept through a sleep, which devmgr then waits for,
    // from a class the sleep has no use for.
    #[test]
    fn only_a_kept_class_is_kept()
    {
        for class in KEPT_CLASSES
        {
            let d = decode(&named(&[
                (kind::CLASS, class.as_bytes()),
                (kind::KEPT, &[]),
            ]))
            .expect("a kept class decodes");
            assert!(d.kept);
            // A declaration written before the field was.
            let d = decode(&named(&[(kind::CLASS, class.as_bytes())])).expect("decodes");
            assert!(!d.kept);
        }
        for fields in [
            &[(kind::KEPT, &[][..])][..],
            &[(kind::KEPT, &[]), (kind::CLASS, b"input")],
            &[(kind::KEPT, &[]), (kind::CLASS, b"blocks")],
            &[(kind::KEPT, &[]), (kind::CLASS, b"bloc")],
        ]
        {
            assert_eq!(
                decode(&named(fields)),
                Err(DeclError::BadField(kind::KEPT)),
                "{fields:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "kept")]
    fn the_encoder_refuses_a_kept_driver_of_another_class()
    {
        let _ = encode(&Declaration {
            class: Some("input"),
            kept: true,
            ..MINIMAL
        });
    }

    #[test]
    fn each_withdrawal_reset_round_trips_and_keeps_its_wire_value()
    {
        let cases = [
            (Reset::None, None),
            (
                Reset::VirtioStatus {
                    device_config: VirtioDeviceConfig::Required,
                },
                Some(1),
            ),
            (Reset::PcieFlr, Some(2)),
            (
                Reset::VirtioStatus {
                    device_config: VirtioDeviceConfig::Absent,
                },
                Some(3),
            ),
        ];
        for (reset, wire) in cases
        {
            let desc = encode(&Declaration { reset, ..MINIMAL });
            assert_eq!(decode(desc.as_bytes()).map(|d| d.reset), Ok(reset));
            // The field is the last one MINIMAL encodes, so it ends the
            // descriptor; with no reset there is none.
            let bytes = desc.as_bytes();
            match wire
            {
                Some(value) => assert_eq!(&bytes[bytes.len() - 3..], &[kind::RESET, 1, value]),
                None => assert!(!bytes.contains(&kind::RESET)),
            }
        }
        assert_eq!(
            Reset::VirtioStatus {
                device_config: VirtioDeviceConfig::Absent
            }
            .virtio_device_config(),
            Some(VirtioDeviceConfig::Absent)
        );
        assert_eq!(Reset::PcieFlr.virtio_device_config(), None);
        assert_eq!(Reset::None.virtio_device_config(), None);
    }

    #[test]
    #[should_panic(expected = "DMA address width")]
    fn the_encoder_refuses_a_dma_width_without_dma()
    {
        let _ = encode(&Declaration {
            dma_width: Some(32),
            ..MINIMAL
        });
    }

    #[test]
    #[should_panic(expected = "DMA address width")]
    fn the_encoder_refuses_a_dma_width_past_its_bound()
    {
        let _ = encode(&Declaration {
            dma: true,
            dma_width: Some(MIN_DMA_WIDTH_BITS - 1),
            ..MINIMAL
        });
    }

    #[test]
    fn match_entries_are_bounded()
    {
        let entry = (kind::SPCR, &[1u8][..]);
        let mut fields = vec![(kind::NAME, &b"drv"[..])];
        fields.extend(core::iter::repeat_n(entry, MAX_MATCHES));
        decode(&with_fields(&fields)).unwrap();
        fields.push(entry);
        assert_eq!(
            decode(&with_fields(&fields)),
            Err(DeclError::TooManyMatches)
        );
    }

    #[test]
    fn a_declaration_needs_a_name_and_a_match()
    {
        assert_eq!(
            decode(&with_fields(&[(kind::SPCR, &[1])])),
            Err(DeclError::NoName)
        );
        assert_eq!(
            decode(&with_fields(&[(kind::NAME, b"drv")])),
            Err(DeclError::NoMatch)
        );
    }

    #[test]
    #[should_panic(expected = "invalid class name")]
    fn the_encoder_refuses_an_invalid_class()
    {
        let _ = encode(&Declaration {
            class: Some("Block"),
            ..MINIMAL
        });
    }

    #[test]
    #[should_panic(expected = "match entries")]
    fn the_encoder_refuses_a_declaration_without_a_match()
    {
        let _ = encode(&Declaration {
            matches: &[],
            ..MINIMAL
        });
    }

    #[test]
    #[should_panic(expected = "MAX_DESC_BYTES")]
    fn the_encoder_refuses_a_descriptor_past_its_bound()
    {
        let key = Match::Platform("platform-key-of-thirty-two-bytes");
        let _ = encode(&Declaration {
            matches: &[key; MAX_MATCHES],
            ..MINIMAL
        });
    }

    #[test]
    #[should_panic(expected = "without an interrupt need")]
    fn the_encoder_refuses_vectors_without_a_need()
    {
        let _ = encode(&Declaration {
            interrupt: Interrupt {
                need: InterruptNeed::None,
                msi_vectors: 1,
            },
            ..MINIMAL
        });
    }

    #[test]
    fn a_literal_text_equals_the_checked_one()
    {
        const BLOCK: ClassName = ClassName::literal_class("block");
        const NAME: DriverName = DriverName::literal_key("virtio-blk");
        assert_eq!(BLOCK, ClassName::class(b"block").unwrap());
        assert_eq!(NAME.as_str(), "virtio-blk");
    }

    #[test]
    #[should_panic(expected = "not a valid class name")]
    fn a_literal_class_breaking_the_rule_is_refused()
    {
        let _ = ClassName::literal_class("Block");
    }
}

/// Bounded proofs of the declaration decoder (docs/testing.md § Bounded
/// verification, Parser proofs), each on every input up to the bounds its
/// comment states.
///
/// How they compose into the property's check of [`decode`]
/// (`property::decl_holds`). The walk of the fields is a loop whose step is
/// [`next_field`] then [`Builder::field`], its state the rest of the
/// descriptor and the builder, and it is proven by induction: the header
/// proof shows that the walk starts on the bytes after the header, from the
/// new builder; the cut proof runs the step's cut on any rest, so the rest it
/// hands the next step is the bytes after the field, wherever the field
/// ends; the field proof runs the step's absorb on any builder its
/// invariant admits and any field; and the finish proof judges any builder
/// the walk ends on. What lies outside the proofs is the loop that drives the
/// steps, and the round trip of a declaration through [`encode`]; the fuzz
/// target `driver-binding`, the replay of the checked-in inputs and the unit
/// tests check them.
#[cfg(kani)]
mod proofs
{
    use super::{Builder, ClassName, MAX_DESC_BYTES, MAX_MATCHES};
    use crate::property;

    /// A builder of any state its invariant admits: any set of the fields
    /// that appear at most once seen, the name among them exactly when it
    /// was seen, up to [`MAX_MATCHES`] match keys, and any instance limit,
    /// DMA, DMA address width, physical access and kept flag. A step writes one match
    /// slot or one field and carries the rest, so the values of the others
    /// stand for any.
    fn any_builder() -> Builder
    {
        let mut builder = Builder::new();
        builder.seen = kani::any::<u32>() & 0x3ff;
        builder.name_seen = builder.seen & 1 != 0;
        let count: usize = kani::any();
        kani::assume(count <= MAX_MATCHES);
        builder.decl.match_count = count;
        builder.decl.instance_limit = kani::any();
        builder.decl.dma = kani::any();
        builder.decl.dma_width = kani::any();
        builder.decl.phys_access = kani::any();
        builder.decl.kept = kani::any();
        builder
    }

    /// Every descriptor of at most 513 bytes holds the header's contract:
    /// 513 bytes reach the refusal of one past [`MAX_DESC_BYTES`], and every
    /// shorter length each refusal of the header and its acceptance. No
    /// loop: the header is read at fixed offsets.
    #[kani::proof]
    fn every_header_reads_as_its_fields()
    {
        let bytes: [u8; MAX_DESC_BYTES + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::fields_holds(&bytes[..len]);
    }

    /// Every rest of at most 258 bytes holds the cut's contract: 258 bytes
    /// hold a kind, a length and a payload of the longest length (255) and
    /// one byte after it, so a field of every length, one past the end and
    /// none are reached. No loop: the field is cut by length.
    #[kani::proof]
    fn every_rest_cuts_into_its_first_field()
    {
        let bytes: [u8; 258] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::next_field_holds(&bytes[..len]);
    }

    /// Every field of any kind and a payload of at most 33 bytes, absorbed
    /// into any builder, holds the step's contract: 33 bytes are one past
    /// the longest text a field holds (a platform key or a name, 32), and
    /// every other payload's form is at most 6 bytes, so each refusal and
    /// each value of every kind are reached. The loops are the text rules'
    /// and the compare of a text, each at most 33 steps.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_field_is_absorbed_into_any_builder()
    {
        let mut builder = any_builder();
        let payload: [u8; 33] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        let _ = property::field_holds(&mut builder, kani::any(), &payload[..len]);
    }

    /// Every builder the walk can end on holds the finish's contract, its class
    /// none, each kept one, or one that is not kept. The loops walk the kept
    /// classes, compare a class with one of them, and compare the finished
    /// declaration with the builder's: its match slots, 16, and each of its
    /// texts by its whole buffer, 32 bytes, the most steps of any.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_builder_finishes_as_its_state_says()
    {
        const CLASSES: [Option<ClassName>; 5] = [
            None,
            Some(ClassName::literal_class("block")),
            Some(ClassName::literal_class("hwrng")),
            Some(ClassName::literal_class("rtc")),
            Some(ClassName::literal_class("input")),
        ];
        let mut builder = any_builder();
        builder.name_seen = kani::any();
        let class: usize = kani::any();
        kani::assume(class < CLASSES.len());
        builder.decl.class = CLASSES[class];
        let _ = property::finish_holds(builder);
    }

    /// The kinds of the fields that appear at most once have a bit each.
    #[kani::proof]
    #[kani::unwind(257)]
    fn every_field_that_appears_once_has_a_bit_of_its_own()
    {
        property::singleton_bits_hold();
    }
}
