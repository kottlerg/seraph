// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/worker_request.rs

//! The requests devmgr answers on the thread that receives them, decoded
//! from an admitted request's data words (`ipc::devmgr_labels` and
//! `ipc::devmgr_dma_labels` state each request's layout): the instance a class
//! request names, the table of a `QUERY_ACPI_TABLE`, the fixed register block
//! of a `QUERY_ACPI_RESOURCES`, and the words of a `DMA_MAP` and a
//! `DMA_UNMAP`. The requests its control thread runs are decoded by
//! [`crate::acpid_request`].
//!
//! Each decode is over the words alone, so a request that carries other than
//! its layout's words is refused, and no word reads as 0 for being absent.
//! Whether the sender may ask is judged by the request gate
//! (`ipc::devmgr_labels::REGISTRY_TABLE`, `ipc::devmgr_dma_labels::TABLE`), and
//! whether what a word names exists by the state the handler looks it up in.

use ipc::devmgr_labels as labels;

use crate::dma::{MapError, check_access};
use firmware_tables::fadt::FadtBlock;

/// The table a `QUERY_ACPI_TABLE` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableQuery
{
    /// The table at this physical address.
    At(u64),
    /// The DSDT the FADT points to, which the XSDT does not list.
    Dsdt,
    /// The table at `index` among those the XSDT lists with `signature`.
    Listed
    {
        signature: [u8; 4], index: usize
    },
}

/// The table the words of a `QUERY_ACPI_TABLE` name; `None` when the
/// signature and the address are both zero, the signature has a bit above its
/// low 32, or the index is another than 0 for the DSDT or one no `usize`
/// holds. A request by signature ignores the address, and one by address the
/// index.
#[must_use]
pub fn table_query(words: &[u64]) -> Option<TableQuery>
{
    let &[signature, address, index] = words
    else
    {
        return None;
    };
    if signature == 0
    {
        return (address != 0).then_some(TableQuery::At(address));
    }
    let signature = u32::try_from(signature).ok()?.to_le_bytes();
    if signature == *b"DSDT"
    {
        return (index == 0).then_some(TableQuery::Dsdt);
    }
    Some(TableQuery::Listed {
        signature,
        index: usize::try_from(index).ok()?,
    })
}

/// The fixed register block the word of a `QUERY_ACPI_RESOURCES` names;
/// `None` for a resource the control thread answers for, which
/// [`crate::acpid_request::decode`] reads, and for a word that names none.
#[must_use]
pub fn fixed_block(words: &[u64]) -> Option<FadtBlock>
{
    let &[block] = words
    else
    {
        return None;
    };
    match block
    {
        labels::ACPI_PM1A_EVT => Some(FadtBlock::Pm1aEvt),
        labels::ACPI_PM1A_CNT => Some(FadtBlock::Pm1aCnt),
        labels::ACPI_GPE0 => Some(FadtBlock::Gpe0),
        labels::ACPI_SMI_CMD => Some(FadtBlock::SmiCmd),
        _ => None,
    }
}

/// The instance ordinal the word of a `QUERY_DEVICE`, a `DECLINE_RESTART` or
/// a `QUERY_DEVICE_LOCATION` selects; `None` for one no `usize` holds, which
/// no instance has.
#[must_use]
pub fn instance_ordinal(words: &[u64]) -> Option<usize>
{
    let &[ordinal] = words
    else
    {
        return None;
    };
    usize::try_from(ordinal).ok()
}

/// The access word of a `DMA_MAP`, judged against the `rights` of the Memory
/// cap the request carries.
///
/// # Errors
/// [`MapError::InvalidRequest`] for other than one word, and as
/// [`check_access`] does.
pub fn map_access(words: &[u64], rights: u64) -> Result<u64, MapError>
{
    let &[access] = words
    else
    {
        return Err(MapError::InvalidRequest);
    };
    check_access(access, rights)?;
    Ok(access)
}

/// The device address the word of a `DMA_UNMAP` names. Any value is one: an
/// address at which the device has no mapping is refused by
/// [`crate::dma::DmaTable::begin_unmap`].
#[must_use]
pub const fn unmap_address(words: &[u64]) -> Option<u64>
{
    let &[address] = words
    else
    {
        return None;
    };
    Some(address)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::property::worker::{message, worker_holds};
    use std::vec::Vec;
    use syscall_abi::{RIGHTS_MEM_MAP, RIGHTS_MEM_WRITE};

    /// `signature` as the word a `QUERY_ACPI_TABLE` carries it in.
    fn word_of(signature: [u8; 4]) -> u64
    {
        u64::from(u32::from_le_bytes(signature))
    }

    #[test]
    fn every_checked_in_worker_input_holds_the_decoders_contract()
    {
        let inputs = crate::tests::fuzz_inputs("devmgr-worker", &["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for input in &inputs
        {
            worker_holds(input);
        }
    }

    // Defect caught: seeds that no longer reach a request's acceptance, so
    // the fuzz target starts from refusals alone for it.
    #[test]
    fn the_seeds_reach_every_request()
    {
        /// What a seed reaches, and how to tell from its rights and words.
        type Kind = (&'static str, fn(u64, &[u64]) -> bool);
        let requests: Vec<(u64, Vec<u64>)> = crate::tests::fuzz_inputs("devmgr-worker", &["seeds"])
            .iter()
            .filter_map(|s| message(s))
            .collect();
        let kinds: [Kind; 11] = [
            ("a table by address", |_, w| {
                matches!(table_query(w), Some(TableQuery::At(_)))
            }),
            ("the DSDT", |_, w| table_query(w) == Some(TableQuery::Dsdt)),
            ("a listed table past the first", |_, w| {
                matches!(table_query(w), Some(TableQuery::Listed { index: 1.., .. }))
            }),
            ("PM1a_EVT_BLK", |_, w| {
                fixed_block(w) == Some(FadtBlock::Pm1aEvt)
            }),
            ("PM1a_CNT_BLK", |_, w| {
                fixed_block(w) == Some(FadtBlock::Pm1aCnt)
            }),
            ("GPE0_BLK", |_, w| fixed_block(w) == Some(FadtBlock::Gpe0)),
            ("SMI_CMD", |_, w| fixed_block(w) == Some(FadtBlock::SmiCmd)),
            ("an ordinal", |_, w| instance_ordinal(w) == Some(0)),
            ("a mapping the device reads", |r, w| {
                map_access(w, r) == Ok(1)
            }),
            ("a mapping the device writes", |r, w| {
                map_access(w, r) == Ok(2)
            }),
            ("an unmap", |_, w| unmap_address(w) == Some(0x10_0000)),
        ];
        for (what, kind) in kinds
        {
            assert!(
                requests.iter().any(|(rights, words)| kind(*rights, words)),
                "{what}"
            );
        }
    }

    #[test]
    fn a_table_is_named_by_address_or_by_signature_and_index()
    {
        let ssdt = word_of(*b"SSDT");
        let dsdt = word_of(*b"DSDT");
        assert_eq!(
            table_query(&[0, 0x7fe0_0000, 9]),
            Some(TableQuery::At(0x7fe0_0000))
        );
        assert_eq!(
            table_query(&[ssdt, 0x7fe0_0000, 2]),
            Some(TableQuery::Listed {
                signature: *b"SSDT",
                index: 2
            })
        );
        assert_eq!(table_query(&[dsdt, 0, 0]), Some(TableQuery::Dsdt));
        for refused in [[0, 0, 0], [0, 0, 1], [dsdt, 0, 1], [ssdt | (1 << 32), 0, 0]]
        {
            assert_eq!(table_query(&refused), None, "{refused:?}");
        }
    }

    // Defect caught: a block both the worker and the control thread answer
    // for, or one neither does.
    #[test]
    fn a_resource_is_answered_on_one_thread()
    {
        use crate::acpid_request::decode;
        use ipc::devmgr_labels::RegistryOp;
        for block in 0..=10
        {
            let worker = fixed_block(&[block]).is_some();
            let control = decode(RegistryOp::AcpiResources, &[block]).is_ok();
            assert_eq!(worker, (1..=4).contains(&block), "block {block}");
            assert_eq!(control, (5..=8).contains(&block), "block {block}");
        }
        let line = [labels::ACPI_EVENT_LINE, 35, labels::ACPI_EVENT_LINE_GSI];
        assert_eq!(fixed_block(&line), None);
        decode(RegistryOp::AcpiResources, &line).unwrap();
    }

    // Defect caught: a request that carries no word served as one of word 0,
    // the first instance or the mapping at address 0, or one that carries more
    // words than its layout served.
    #[test]
    fn a_request_one_word_short_or_long_is_refused()
    {
        for words in [&[][..], &[0, 0]]
        {
            assert_eq!(instance_ordinal(words), None);
            assert_eq!(unmap_address(words), None);
        }
        for words in [&[][..], &[1, 0]]
        {
            assert_eq!(fixed_block(words), None);
            assert_eq!(map_access(words, u64::MAX), Err(MapError::InvalidRequest));
        }
        for words in [&[0, 1][..], &[0, 1, 0, 0]]
        {
            assert_eq!(table_query(words), None);
        }
    }

    #[test]
    fn a_map_request_is_judged_against_its_caps_rights()
    {
        assert_eq!(map_access(&[1], RIGHTS_MEM_MAP), Ok(1));
        assert_eq!(map_access(&[3], RIGHTS_MEM_MAP | RIGHTS_MEM_WRITE), Ok(3));
        assert_eq!(
            map_access(&[3], RIGHTS_MEM_MAP),
            Err(MapError::InsufficientRights)
        );
        assert_eq!(map_access(&[4], u64::MAX), Err(MapError::InvalidRequest));
    }
}

#[cfg(kani)]
mod proofs
{
    //! Every request is proven on any words and any rights: the longest
    //! layout, a `QUERY_ACPI_TABLE`'s, has 3 words, and a request of more is
    //! refused for its count alone.

    use crate::property::worker as property;

    /// A request of any words, at most one past the longest layout, beside a
    /// cap of any rights. The loop is the comparison of a signature's 4 bytes.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_worker_request_reads_as_its_layout()
    {
        let words: [u64; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= words.len());
        property::requests_hold(kani::any(), &words[..len]);
    }
}
