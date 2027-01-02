// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_location.rs

//! The place of a disk among those one block driver serves ([`SubLocation`]),
//! on the wire (`blk_labels::BLK_GET_DISK`) and in text
//! (`shared/blk-server/README.md` § Label 13: `BLK_GET_DISK`).

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

/// Data words a sub-location takes on the wire: its kind, and two fields.
pub const SUB_LOCATION_WORDS: usize = 3;

/// The length of the longest sub-location's text, a USB one of
/// [`MAX_USB_PORTS`] ports.
pub const SUB_LOCATION_TEXT_MAX: usize = 30;

/// The ports of the longest path from a root hub to a USB device: the root
/// hub's port and one of each of the five hubs `USB` 3.2 § 10.1 lets a path hold.
pub const MAX_USB_PORTS: usize = 6;

/// The largest AHCI port number (AHCI 1.3.1 § 3.1.1: at most 32 ports).
const MAX_AHCI_PORT: u8 = 31;

/// The largest logical unit number the flat and peripheral forms carry, 14 bits
/// (SAM-5 § 4.7.7.3).
const MAX_SCSI_LUN: u16 = 0x3FFF;

/// The largest logical unit number of a USB mass-storage device, 4 bits of its
/// command block wrapper.
const MAX_USB_LUN: u8 = 15;

/// The namespace ID that names every namespace, which no disk carries.
const NVME_BROADCAST: u32 = u32::MAX;

/// The ports from a root hub to a USB device, 1 to [`MAX_USB_PORTS`] of them,
/// each from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbPath
{
    /// The ports in order; 0 from the path's end on.
    ports: [u8; MAX_USB_PORTS],
}

impl UsbPath
{
    /// The path through `ports`; `None` for none, too many, or one numbered 0.
    #[must_use]
    pub fn new(ports: &[u8]) -> Option<Self>
    {
        if ports.is_empty() || ports.contains(&0)
        {
            return None;
        }
        let mut path = [0; MAX_USB_PORTS];
        path.get_mut(..ports.len())?.copy_from_slice(ports);
        Some(Self { ports: path })
    }

    /// The ports in order.
    pub fn ports(&self) -> impl Iterator<Item = u8>
    {
        self.ports.into_iter().take_while(|&port| port != 0)
    }
}

/// Which of the disks one block driver serves a disk is, in the terms of its
/// controller. Two are the same disk's only when they are equal whole, their kinds
/// included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubLocation
{
    /// An `NVMe` namespace, by its ID: neither 0 nor the broadcast value.
    /// `ns:<ID>`.
    Namespace(u32),
    /// A logical unit of a SCSI target. `scsi:<target>:<LUN>`.
    Scsi
    {
        /// The target.
        target: u8,
        /// The logical unit, at most 16383.
        lun: u16,
    },
    /// The disk on an AHCI port, at most 31. `ahci:<port>`.
    Ahci(u8),
    /// A logical unit of a USB device. `usb:<port>.<port>...:<LUN>`.
    Usb
    {
        /// The ports from the root hub to the device.
        path: UsbPath,
        /// The logical unit, at most 15.
        lun: u8,
    },
}

// The first data word: what the other two hold.
const KIND_NONE: u64 = 0;
const KIND_NAMESPACE: u64 = 1;
const KIND_SCSI: u64 = 2;
const KIND_AHCI: u64 = 3;
const KIND_USB: u64 = 4;

impl SubLocation
{
    /// This sub-location when each of its fields is in its range, which those of
    /// every one a driver names and a line writes are.
    #[must_use]
    pub fn checked(self) -> Option<Self>
    {
        let stands = match self
        {
            Self::Namespace(id) => id != 0 && id != NVME_BROADCAST,
            Self::Scsi { lun, .. } => lun <= MAX_SCSI_LUN,
            Self::Ahci(port) => port <= MAX_AHCI_PORT,
            Self::Usb { lun, .. } => lun <= MAX_USB_LUN,
        };
        stands.then_some(self)
    }

    /// The data words of `at`; `None`, the place of a disk whose driver serves
    /// it alone, is all zero.
    #[must_use]
    pub fn to_words(at: Option<Self>) -> [u64; SUB_LOCATION_WORDS]
    {
        match at
        {
            None => [KIND_NONE, 0, 0],
            Some(Self::Namespace(id)) => [KIND_NAMESPACE, u64::from(id), 0],
            Some(Self::Scsi { target, lun }) => [KIND_SCSI, u64::from(target), u64::from(lun)],
            Some(Self::Ahci(port)) => [KIND_AHCI, u64::from(port), 0],
            Some(Self::Usb { path, lun }) =>
            {
                let mut bytes = [0; 8];
                for (byte, port) in bytes.iter_mut().zip(path.ports)
                {
                    *byte = port;
                }
                [KIND_USB, u64::from_le_bytes(bytes), u64::from(lun)]
            }
        }
    }

    /// The sub-location `words` carry, `Some(None)` the one of a disk whose
    /// driver serves it alone. `None` for words no sub-location encodes: an
    /// unknown kind, a field out of its range, or a bit set that no field holds.
    #[must_use]
    pub fn from_words(words: [u64; SUB_LOCATION_WORDS]) -> Option<Option<Self>>
    {
        let [kind, first, second] = words;
        let at = match kind
        {
            KIND_NONE => return (first == 0 && second == 0).then_some(None),
            KIND_NAMESPACE => Self::Namespace(u32::try_from(first).ok()?),
            KIND_SCSI => Self::Scsi {
                target: u8::try_from(first).ok()?,
                lun: u16::try_from(second).ok()?,
            },
            KIND_AHCI => Self::Ahci(u8::try_from(first).ok()?),
            KIND_USB =>
            {
                let bytes = first.to_le_bytes();
                let end = bytes.iter().position(|&port| port == 0)?;
                if bytes.iter().skip(end).any(|&port| port != 0)
                {
                    return None;
                }
                Self::Usb {
                    path: UsbPath::new(bytes.get(..end)?)?,
                    lun: u8::try_from(second).ok()?,
                }
            }
            _ => return None,
        };
        if matches!(at, Self::Namespace(_) | Self::Ahci(_)) && second != 0
        {
            return None;
        }
        at.checked().map(Some)
    }

    /// The sub-location `text` writes, its numbers in decimal with no leading
    /// zero, so each has one text.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self>
    {
        let at = if let Some(id) = text.strip_prefix(b"ns:")
        {
            Self::Namespace(decimal(id)?)
        }
        else if let Some(unit) = text.strip_prefix(b"scsi:")
        {
            let (target, lun) = split_once(unit, b':')?;
            Self::Scsi {
                target: u8::try_from(decimal(target)?).ok()?,
                lun: u16::try_from(decimal(lun)?).ok()?,
            }
        }
        else if let Some(port) = text.strip_prefix(b"ahci:")
        {
            Self::Ahci(u8::try_from(decimal(port)?).ok()?)
        }
        else
        {
            let (path, lun) = split_once(text.strip_prefix(b"usb:")?, b':')?;
            let mut ports = [0u8; MAX_USB_PORTS];
            let mut count = 0usize;
            for port in path.split(|&byte| byte == b'.')
            {
                *ports.get_mut(count)? = u8::try_from(decimal(port)?).ok()?;
                count = count.saturating_add(1);
            }
            Self::Usb {
                path: UsbPath::new(ports.get(..count)?)?,
                lun: u8::try_from(decimal(lun)?).ok()?,
            }
        };
        at.checked()
    }

    /// The sub-location's text, which [`SubLocation::parse`] reads back, and its
    /// length.
    #[must_use]
    pub fn text(self) -> ([u8; SUB_LOCATION_TEXT_MAX], usize)
    {
        let mut text = Text {
            bytes: [0; SUB_LOCATION_TEXT_MAX],
            len: 0,
        };
        match self
        {
            Self::Namespace(id) =>
            {
                text.push(b"ns:");
                text.number(id);
            }
            Self::Scsi { target, lun } =>
            {
                text.push(b"scsi:");
                text.number(u32::from(target));
                text.push(b":");
                text.number(u32::from(lun));
            }
            Self::Ahci(port) =>
            {
                text.push(b"ahci:");
                text.number(u32::from(port));
            }
            Self::Usb { path, lun } =>
            {
                text.push(b"usb:");
                let mut joint: &[u8] = b"";
                for port in path.ports()
                {
                    text.push(joint);
                    text.number(u32::from(port));
                    joint = b".";
                }
                text.push(b":");
                text.number(u32::from(lun));
            }
        }
        (text.bytes, text.len)
    }
}

impl core::fmt::Display for SubLocation
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        let (text, len) = self.text();
        // Every byte `text` writes is ASCII.
        f.write_str(core::str::from_utf8(text.get(..len).unwrap_or_default()).unwrap_or_default())
    }
}

/// A text being written, whose buffer holds the longest sub-location.
struct Text
{
    bytes: [u8; SUB_LOCATION_TEXT_MAX],
    len: usize,
}

impl Text
{
    fn push(&mut self, bytes: &[u8])
    {
        let end = self.len.saturating_add(bytes.len());
        if let Some(place) = self.bytes.get_mut(self.len..end)
        {
            place.copy_from_slice(bytes);
            self.len = end;
        }
    }

    /// Push `value` in decimal.
    fn number(&mut self, value: u32)
    {
        // A `u32` has at most 10 digits.
        let mut digits = [b'0'; 10];
        let mut rest = value;
        let mut first = digits.len();
        for (at, digit) in digits.iter_mut().enumerate().rev()
        {
            if let Ok(low) = u8::try_from(rest % 10)
            {
                *digit = b'0'.saturating_add(low);
            }
            rest /= 10;
            first = at;
            if rest == 0
            {
                break;
            }
        }
        self.push(digits.get(first..).unwrap_or_default());
    }
}

/// `text` before and after the first `joint` in it.
fn split_once(text: &[u8], joint: u8) -> Option<(&[u8], &[u8])>
{
    let at = text.iter().position(|&byte| byte == joint)?;
    Some((text.get(..at)?, text.get(at.saturating_add(1)..)?))
}

/// The number `text` writes in decimal digits, with no leading zero.
fn decimal(text: &[u8]) -> Option<u32>
{
    if text.is_empty() || (text.len() > 1 && text.first() == Some(&b'0'))
    {
        return None;
    }
    let mut value = 0u32;
    for &digit in text
    {
        if !digit.is_ascii_digit()
        {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(digit.checked_sub(b'0')?))?;
    }
    Some(value)
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a sub-location's words and text (`crate::property`).

    use super::SUB_LOCATION_WORDS;
    use crate::property;

    /// Every three words are judged, and read to the one sub-location whose words
    /// they are. The longest loop compares the 24 bytes of the three words.
    #[kani::proof]
    #[kani::unwind(25)]
    fn every_sub_location_word_is_read_exactly()
    {
        let words: [u64; SUB_LOCATION_WORDS] = kani::any();
        property::blk::sub_location_words_hold(words);
    }

    /// Every text of up to 8 bytes, which holds each kind's shortest (`scsi:0:0`
    /// is the longest of them), is judged, and gives a sub-location in its ranges
    /// or none. That the text is then the one the sub-location writes is the fuzz
    /// target's to check, since the proof of it passes the memory a proof is given.
    /// The longest loop walks the text.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_sub_location_text_gives_one_in_its_ranges()
    {
        let text: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= text.len());
        property::blk::sub_location_text_holds(&text[..len]);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn usb(ports: &[u8], lun: u8) -> SubLocation
    {
        SubLocation::Usb {
            path: UsbPath::new(ports).unwrap(),
            lun,
        }
    }

    // Defect caught: a driver and its reader disagreeing on a field's word, so a
    // disk is held under another's place; or a text that two places share.
    #[test]
    fn each_kind_reads_back_from_its_words_and_its_text()
    {
        for (at, words, text) in [
            (SubLocation::Namespace(1), [1, 1, 0], "ns:1"),
            (
                SubLocation::Scsi {
                    target: 3,
                    lun: 16383,
                },
                [2, 3, 16383],
                "scsi:3:16383",
            ),
            (SubLocation::Ahci(31), [3, 31, 0], "ahci:31"),
            (usb(&[1, 4, 2], 0), [4, 0x02_0401, 0], "usb:1.4.2:0"),
            (
                usb(&[255; MAX_USB_PORTS], 15),
                [4, 0xFFFF_FFFF_FFFF, 15],
                "usb:255.255.255.255.255.255:15",
            ),
        ]
        {
            assert_eq!(SubLocation::to_words(Some(at)), words);
            assert_eq!(SubLocation::from_words(words), Some(Some(at)));
            let (written, len) = at.text();
            assert_eq!(&written[..len], text.as_bytes());
            assert_eq!(SubLocation::parse(text.as_bytes()), Some(at));
        }
        assert_eq!(SubLocation::to_words(None), [0; 3]);
        assert_eq!(SubLocation::from_words([0; 3]), Some(None));
    }

    // Defect caught: a field out of its range, or a bit no field holds, taken as
    // some disk's place.
    #[test]
    fn words_no_sub_location_encodes_are_refused()
    {
        for words in [
            [0, 1, 0],
            [5, 0, 0],
            [1, 0, 0],
            [1, u64::from(u32::MAX), 0],
            [1, 1 << 32, 0],
            [1, 1, 1],
            [2, 256, 0],
            [2, 0, 16384],
            [3, 32, 0],
            [3, 0, 1],
            [4, 0, 0],
            [4, 0x01_0001, 0],
            [4, 1 << 48, 0],
            [4, 0x01_0101_0101_0101, 0],
            [4, 1, 16],
        ]
        {
            assert_eq!(SubLocation::from_words(words), None, "{words:x?}");
        }
    }

    // Defect caught: two texts for one place, so a statement names a disk twice
    // under two spellings.
    #[test]
    fn a_text_out_of_its_form_is_refused()
    {
        for text in [
            "",
            "ns:",
            "ns:0",
            "ns:01",
            "ns:4294967295",
            "ns:4294967296",
            "ns:+1",
            "NS:1",
            "1",
            "scsi:1",
            "scsi:256:0",
            "scsi:0:16384",
            "scsi:0:0:0",
            "ahci:32",
            "ahci:1:0",
            "usb:1",
            "usb::0",
            "usb:0:0",
            "usb:1..2:0",
            "usb:1.2.3.4.5.6.7:0",
            "usb:1:16",
            "usb:1:",
            "ns:1 ",
        ]
        {
            assert_eq!(SubLocation::parse(text.as_bytes()), None, "{text}");
        }
    }
}
