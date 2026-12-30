// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/property/worker.rs

//! The checks of [`crate::worker_request`]: the requests devmgr's registry
//! workers and its DMA thread answer themselves, against the layouts
//! `ipc::devmgr_labels` and `ipc::devmgr_dma_labels` state. A request is
//! judged acceptable by a reading of its words apart from the decoder's, and
//! an accepted one must write back to the words it was read from.

extern crate alloc;

use alloc::vec::Vec;

use ipc::devmgr_labels::{self as labels, RegistryOp};
use syscall_abi::{RIGHTS_MEM_MAP, RIGHTS_MEM_WRITE};

use crate::acpid_request;
use crate::dma::MapError;
use crate::worker_request::{
    TableQuery, fixed_block, instance_ordinal, map_access, table_query, unmap_address,
};
use firmware_tables::fadt::FadtBlock;

/// The signature word that names the DSDT: `DSDT`, its first letter lowest.
const DSDT: u64 = 0x5444_5344;

/// The request `input` states: the rights of the cap it carries, its first
/// little-endian `u64`, and its data words, those that follow, at most a
/// message's. `None` for an input of fewer than 8 bytes.
pub(crate) fn message(input: &[u8]) -> Option<(u64, Vec<u64>)>
{
    let (&rights, words) = input.as_chunks().0.split_first()?;
    let words = words
        .iter()
        .take(syscall_abi::MSG_DATA_WORDS_MAX)
        .map(|&word| u64::from_le_bytes(word))
        .collect();
    Some((u64::from_le_bytes(rights), words))
}

/// Check the contract of devmgr's decoders of the requests its registry
/// workers and its DMA thread answer on the message `input` states: the
/// rights of the cap it carries, then its data words, read as each request.
///
/// # Panics
///
/// When a decoder breaks its contract on `input`: a defect of the decoder.
pub fn worker_holds(input: &[u8])
{
    if let Some((rights, words)) = message(input)
    {
        requests_hold(rights, &words);
    }
}

/// Each decoder accepts `words`, beside a cap of `rights` for a `DMA_MAP`,
/// exactly when they are its layout's, and reads each word as itself.
pub(crate) fn requests_hold(rights: u64, words: &[u64])
{
    table_holds(words);
    block_holds(words);
    map_holds(rights, words);
    let one = only(words);
    assert_eq!(
        instance_ordinal(words).map(|o| o as u64),
        one.filter(|&w| usize::try_from(w).is_ok()),
        "a class request's ordinal"
    );
    assert_eq!(unmap_address(words), one, "a DMA_UNMAP's address");
}

/// The word of a request of one word.
fn only(words: &[u64]) -> Option<u64>
{
    words.first().copied().filter(|_| words.len() == 1)
}

/// [`table_query`] accepts the words that name a table, and reads them as the
/// signature, the address and the index they hold.
fn table_holds(words: &[u64])
{
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    let named = match word(0)
    {
        0 => word(1) != 0,
        DSDT => word(2) == 0,
        signature => signature < 1 << 32 && usize::try_from(word(2)).is_ok(),
    };
    let query = table_query(words);
    assert_eq!(
        query.is_some(),
        words.len() == 3 && named,
        "a table query judged against its layout"
    );
    let read = match query
    {
        None => true,
        Some(TableQuery::At(address)) => word(0) == 0 && word(1) == address,
        Some(TableQuery::Dsdt) => word(0) == DSDT,
        Some(TableQuery::Listed { signature, index }) =>
        {
            let [a, b, c, d] = signature.map(u64::from);
            word(0) == a | (b << 8) | (c << 16) | (d << 24)
                && word(0) != DSDT
                && word(2) == index as u64
        }
    };
    assert!(read, "a table query read as other words than it carries");
}

/// [`fixed_block`] accepts exactly the resources that are fixed register
/// blocks, reads each as its own, and shares none with the control thread's
/// decoder, which accepts every other.
fn block_holds(words: &[u64])
{
    let block = fixed_block(words);
    let named = block.map(|b| match b
    {
        FadtBlock::Pm1aEvt => labels::ACPI_PM1A_EVT,
        FadtBlock::Pm1aCnt => labels::ACPI_PM1A_CNT,
        FadtBlock::Gpe0 => labels::ACPI_GPE0,
        FadtBlock::SmiCmd => labels::ACPI_SMI_CMD,
    });
    let one = only(words);
    assert_eq!(
        named,
        one.filter(|w| (1..5).contains(w)),
        "a fixed block read as another word"
    );
    let control = acpid_request::decode(RegistryOp::AcpiResources, words).is_ok();
    let line = matches!(words, &[labels::ACPI_EVENT_LINE, number, descriptor]
        if number < 1 << 32 && descriptor < 2);
    assert_eq!(
        block.is_some() ^ control,
        one.is_some_and(|w| (1..9).contains(&w)) || line,
        "a resource of both threads, or of neither"
    );
}

/// [`map_access`] accepts one word of the read and write bits, at least one
/// of them set, whose cap may be mapped, and mapped writable for a device
/// that writes.
fn map_holds(rights: u64, words: &[u64])
{
    let expected = match only(words)
    {
        Some(access @ 1..4) =>
        {
            let maps = rights & RIGHTS_MEM_MAP != 0;
            let writes = rights & RIGHTS_MEM_WRITE != 0;
            if maps && (access == 1 || writes)
            {
                Ok(access)
            }
            else
            {
                Err(MapError::InsufficientRights)
            }
        }
        _ => Err(MapError::InvalidRequest),
    };
    assert_eq!(map_access(words, rights), expected, "a DMA_MAP's access");
}
