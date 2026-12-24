// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/property/mod.rs

//! The contract of sessiond's decoders of its image inputs as one property
//! over any input, [`sessiond_config_holds`], which the fuzz target
//! `sessiond-config` (`xtask/fuzz/targets`) drives, the replay test of the
//! checked-in inputs under `fuzz/sessiond-config/` runs on every
//! `cargo xtask test`, and the `proofs` modules of this crate check on
//! every input up to their bounds (docs/testing.md § Fuzzing, § Bounded
//! verification).
//!
//! Each check states the contract of the formats document,
//! services/sessiond/docs/configuration.md, by its own reading
//! of the bytes, never through the code it checks: the value readings
//! ([`decimal_reading`] and the rest), the step of a profile's line
//! ([`profile_step_reading`]) and its end check ([`profile_finish_reading`]),
//! the entries of `endpoints` and `uses` ([`declared_reading`],
//! [`used_reading`]) and their lists, and the line of image policy
//! ([`policy_line_reading`]). The line walk is
//! `svc-grammar`'s, and the name form `objsig`'s, each proved in its own
//! crate.

use svc_grammar::{Entry, MissingEquals};

pub(crate) mod records;
pub(crate) mod spaces;
pub use records::sessiond_records_holds;

use crate::endpoints::{self, ENDPOINT_NAME_MAX, ENDPOINTS_MAX, EntryFault, USES_MAX};
use crate::grants::{self, Grants};
use crate::policy::{self, Ceiling, Conflict, Line, Policy, Seen};
use crate::profile::{
    self, Administration, EndpointRestart, Fields, Leader, OnExit, Persist, Preset, Profile,
    RESTART_LIMIT_MAX, Restart, Start, Trust,
};
use crate::value::{self, ListFault, TIME_MAX_MS};
use crate::{Error, ErrorKind, FILE_MAX};

/// The profile names an input's profile is read under: its first byte picks
/// one. The last is not of the name form.
const NAMES: [&str; 5] = ["console", "test", "base", "p", "Console"];

/// Check the decoders' contract on `input`: its first byte picks the profile
/// name ([`NAMES`]); the rest, split at its NUL bytes, is read as that
/// profile, as image policy and as that profile's image grants, as image
/// policy's grants ceiling and as a spaces file, the first, second and third
/// parts (the whole rest for a part the rest lacks); each
/// line of the rest is read by every value reader; and a profile and a policy
/// both taken are judged together.
///
/// # Panics
///
/// When a decoder breaks its contract on `input`: a defect of the decoder.
pub fn sessiond_config_holds(input: &[u8])
{
    let (selector, rest) = input.split_first().unwrap_or((&0, &[]));
    let name = NAMES
        .get(usize::from(*selector).checked_rem(NAMES.len()).unwrap_or(0))
        .copied()
        .unwrap_or("p");
    let mut parts = rest.split(|&b| b == 0);
    let profile_bytes = parts.next().unwrap_or_default();
    let policy_bytes = parts.next().unwrap_or(rest);
    let grants_bytes = parts.next().unwrap_or(rest);
    for line in rest.split(|&b| b == b'\n')
    {
        values_hold(line);
        if let Some(eq) = line.iter().position(|&b| b == b'=')
        {
            values_hold(
                line.get(eq.saturating_add(1)..)
                    .unwrap_or_default()
                    .trim_ascii(),
            );
        }
    }
    grants_holds(grants::Kind::Grants, name.as_bytes(), grants_bytes);
    grants_holds(
        grants::Kind::Ceiling,
        grants::CEILING_NAME.as_bytes(),
        grants_bytes,
    );
    spaces::spaces_holds(grants_bytes);
    let taken = profile_holds(name.as_bytes(), profile_bytes);
    let decoded = policy_holds(policy_bytes);
    if let (Some(profile), Some(policy)) = (taken, decoded)
    {
        check_profile_holds(&profile, &policy, policy_bytes);
        shutdown_grace_holds(&profile, &policy);
    }
}

/// Every value reader's check on `value`.
fn values_hold(value: &[u8])
{
    for &byte in value
    {
        hex_digit_holds(byte);
    }
    decimal_holds(value);
    size_holds(value);
    time_holds(value);
    if let Ok(text) = core::str::from_utf8(value)
    {
        tokens_holds(text);
        names_holds(text);
        pins_holds(text);
        leader_holds(text);
        rights_holds(text);
        declared_holds(text);
        used_holds(text);
        endpoints_list_holds(text, "p");
        uses_list_holds(text, "p");
        seeds_holds(text);
        trust_holds(text);
        log_scope_holds(text);
        checks_hold(text);
        right_step_holds(Some(0), text);
        endpoint_step_holds(Some("b"), 0, text, "p");
        use_step_holds(Some("b:b"), 0, text, "p");
    }
}

/// The number the decimal `number` writes with `byte` after it, by the
/// formats document's decimal form: ten times the number and the digit's
/// value, below 2^64; none when `byte` is no digit.
fn digit_reading(number: u64, byte: u8) -> Option<u64>
{
    let value = match byte
    {
        b'0'..=b'9' => u128::from(byte.abs_diff(b'0')),
        _ => return None,
    };
    // A u128 holds ten times any u64 and a digit: neither saturates.
    u64::try_from(u128::from(number).saturating_mul(10).saturating_add(value)).ok()
}

/// [`value::digit`] reads `byte` after `number` as [`digit_reading`] does.
pub(crate) fn digit_holds(number: u64, byte: u8)
{
    assert_eq!(
        value::digit(number, byte),
        digit_reading(number, byte),
        "a digit misread"
    );
}

/// The number `digits` writes, by the formats document's decimal form: one
/// or more ASCII digits, `0` alone or no leading zero, each digit read by
/// [`digit_reading`] after the number before it.
pub(crate) fn decimal_reading(digits: &[u8]) -> Option<u64>
{
    match digits
    {
        [] | [b'0', _, ..] => None,
        _ => digits
            .iter()
            .try_fold(0u64, |number, &byte| digit_reading(number, byte)),
    }
}

/// [`value::decimal`] reads `digits` as [`decimal_reading`] does, and
/// each digit after the number before it as [`digit_holds`] states, the
/// check the Kani proofs make from every number.
pub(crate) fn decimal_holds(digits: &[u8])
{
    assert_eq!(
        value::decimal(digits),
        decimal_reading(digits),
        "a decimal misread"
    );
    let mut number = 0u64;
    for &byte in digits
    {
        digit_holds(number, byte);
        match value::digit(number, byte)
        {
            Some(next) => number = next,
            None => break,
        }
    }
}

/// The bytes `count` of the unit `unit` make: `M` 2^20 bytes, `G` 2^30,
/// a count of at least 1, a product below 2^64.
fn scale_reading(count: u64, unit: u8) -> Option<u64>
{
    let shift = match unit
    {
        b'M' => 20,
        b'G' => 30,
        _ => return None,
    };
    if count == 0
    {
        return None;
    }
    u64::try_from(u128::from(count) << shift).ok()
}

/// [`value::scale`] reads `count` of `unit` as [`scale_reading`] does.
pub(crate) fn scale_holds(count: u64, unit: u8)
{
    assert_eq!(
        value::scale(count, unit),
        scale_reading(count, unit),
        "a size misscaled"
    );
}

/// The bytes the size `value` writes: a decimal then its unit's byte, read
/// by [`scale_reading`].
pub(crate) fn size_reading(value: &[u8]) -> Option<u64>
{
    let (unit, digits) = value.split_last()?;
    scale_reading(decimal_reading(digits)?, *unit)
}

/// [`value::size`] reads `value` as [`size_reading`] does, and its count
/// of its unit as [`scale_holds`] states.
pub(crate) fn size_holds(value: &[u8])
{
    assert_eq!(value::size(value), size_reading(value), "a size misread");
    if let Some((&unit, digits)) = value.split_last()
        && let Some(count) = value::decimal(digits)
    {
        scale_holds(count, unit);
    }
}

/// `count` units of `unit_ms` milliseconds each, at most [`TIME_MAX_MS`].
fn milliseconds_reading(count: u64, unit_ms: u64) -> Option<u64>
{
    // A u128 holds the product of any two u64: it never saturates.
    let ms = u128::from(count).saturating_mul(u128::from(unit_ms));
    if ms > u128::from(TIME_MAX_MS)
    {
        return None;
    }
    u64::try_from(ms).ok()
}

/// [`value::milliseconds`] reads `count` of `unit_ms` as
/// [`milliseconds_reading`] does.
pub(crate) fn milliseconds_holds(count: u64, unit_ms: u64)
{
    assert_eq!(
        value::milliseconds(count, unit_ms),
        milliseconds_reading(count, unit_ms),
        "a time misscaled"
    );
}

/// The milliseconds the time `value` writes: a decimal then `ms`, or a
/// decimal of seconds then `s`, at most [`TIME_MAX_MS`].
pub(crate) fn time_reading(value: &[u8]) -> Option<u64>
{
    match value.strip_suffix(b"ms")
    {
        Some(digits) => milliseconds_reading(decimal_reading(digits)?, 1),
        None => milliseconds_reading(decimal_reading(value.strip_suffix(b"s")?)?, 1000),
    }
}

/// [`value::time_ms`] reads `value` as [`time_reading`] does, and its count
/// of either unit as [`milliseconds_holds`] states.
pub(crate) fn time_holds(value: &[u8])
{
    assert_eq!(value::time_ms(value), time_reading(value), "a time misread");
    for (suffix, unit_ms) in [(&b"ms"[..], 1), (&b"s"[..], 1000)]
    {
        if let Some(count) = value.strip_suffix(suffix).and_then(value::decimal)
        {
            milliseconds_holds(count, unit_ms);
        }
    }
}

/// The words of `value`: its runs of bytes between spaces and tabs.
fn words(value: &str) -> impl Iterator<Item = &[u8]>
{
    value
        .as_bytes()
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|word| !word.is_empty())
}

/// [`value::tokens`] walks `value` to the words [`words`] reads, in order.
pub(crate) fn tokens_holds(value: &str)
{
    assert!(
        value::tokens(value).map(str::as_bytes).eq(words(value)),
        "a value's words misread"
    );
}

/// How the word `token` of a list reads after the word `last`: of the name
/// form, else a [`ListFault::Form`]; above `last`, else a
/// [`ListFault::Order`].
fn name_step_reading(last: Option<&[u8]>, token: &[u8]) -> Result<(), ListFault>
{
    if !objsig::app::ident::is_entry_name(token)
    {
        return Err(ListFault::Form);
    }
    match last
    {
        Some(last) if token <= last => Err(ListFault::Order),
        Some(_) | None => Ok(()),
    }
}

/// [`value::name_step`] judges `token` after `last` as
/// [`name_step_reading`] does.
pub(crate) fn name_step_holds(last: Option<&str>, token: &str)
{
    assert_eq!(
        value::name_step(last, token),
        name_step_reading(last.map(str::as_bytes), token.as_bytes()),
        "a list's word misjudged"
    );
}

/// How the list `value` reads: one or more words, each judged by
/// [`name_step_reading`] after the word before it; the first fault in word
/// order.
pub(crate) fn names_reading(value: &str) -> Result<(), ListFault>
{
    let before = core::iter::once(None).chain(words(value).map(Some));
    for (word, previous) in words(value).zip(before)
    {
        name_step_reading(previous, word)?;
    }
    if words(value).next().is_none()
    {
        return Err(ListFault::Form);
    }
    Ok(())
}

/// [`value::names`] reads `value` as [`names_reading`] does, and each word
/// after the one before it as [`name_step_holds`] states.
pub(crate) fn names_holds(value: &str)
{
    assert_eq!(value::names(value), names_reading(value), "a list misread");
    let before = core::iter::once(None).chain(value::tokens(value).map(Some));
    for (token, last) in value::tokens(value).zip(before)
    {
        name_step_holds(last, token);
        if value::name_step(last, token).is_err()
        {
            break;
        }
    }
}

/// The pin the word `token` spells, by the formats document's pin form:
/// 128 digits of `0` to `9` and `a` to `f`, each pair one byte, the high
/// digit first.
fn pin_reading(token: &[u8]) -> Option<[u8; 64]>
{
    let digit = |byte: u8| match byte
    {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    };
    if token.len() != 128
    {
        return None;
    }
    let mut pin = [0u8; 64];
    for (i, byte) in pin.iter_mut().enumerate()
    {
        let high = digit(*token.get(i.wrapping_mul(2))?)?;
        let low = digit(*token.get(i.wrapping_mul(2).wrapping_add(1))?)?;
        *byte = high.wrapping_mul(16).wrapping_add(low);
    }
    Some(pin)
}

/// [`value::pin`] reads `token` as [`pin_reading`] does.
pub(crate) fn pin_holds(token: &[u8])
{
    assert_eq!(value::pin(token), pin_reading(token), "a pin misread");
}

/// [`value::hex_digit`] reads `byte` as the pin form's digit: its value
/// for `0` to `9` and `a` to `f`, none for any other byte.
pub(crate) fn hex_digit_holds(byte: u8)
{
    let expected = b"0123456789abcdef"
        .iter()
        .position(|&digit| digit == byte)
        .and_then(|value| u8::try_from(value).ok());
    assert_eq!(value::hex_digit(byte), expected, "a hex digit misread");
}

/// How the word `token` of a list of pins reads after the word `last`: of
/// the pin form, else a [`ListFault::Form`]; above `last`, else a
/// [`ListFault::Order`].
fn pin_step_reading(last: Option<&[u8]>, token: &[u8]) -> Result<(), ListFault>
{
    if pin_reading(token).is_none()
    {
        return Err(ListFault::Form);
    }
    match last
    {
        Some(last) if token <= last => Err(ListFault::Order),
        Some(_) | None => Ok(()),
    }
}

/// [`value::pin_step`] judges `token` after `last` as
/// [`pin_step_reading`] does.
pub(crate) fn pin_step_holds(last: Option<&str>, token: &str)
{
    assert_eq!(
        value::pin_step(last, token),
        pin_step_reading(last.map(str::as_bytes), token.as_bytes()),
        "a list's pin misjudged"
    );
}

/// How the list of pins `value` reads: one or more words, each judged by
/// [`pin_step_reading`] after the word before it, the first fault in word
/// order; else the number of words.
fn pins_reading(value: &str) -> Result<usize, ListFault>
{
    let before = core::iter::once(None).chain(words(value).map(Some));
    for (word, previous) in words(value).zip(before)
    {
        pin_step_reading(previous, word)?;
    }
    match words(value).count()
    {
        0 => Err(ListFault::Form),
        count => Ok(count),
    }
}

/// [`value::pins`] reads `value` as [`pins_reading`] does, each word as
/// [`pin_holds`] states and after the one before it as [`pin_step_holds`]
/// states.
pub(crate) fn pins_holds(value: &str)
{
    assert_eq!(
        value::pins(value),
        pins_reading(value),
        "a list of pins misread"
    );
    let before = core::iter::once(None).chain(value::tokens(value).map(Some));
    for (token, last) in value::tokens(value).zip(before)
    {
        pin_holds(token.as_bytes());
        pin_step_holds(last, token);
        if value::pin_step(last, token).is_err()
        {
            break;
        }
    }
}

/// The leader four words name: exactly `app <identifier> <entry>`.
pub(crate) fn leader_of_reading(words: [Option<&str>; 4]) -> Option<Leader<'_>>
{
    let [first, second, third, fourth] = words;
    if fourth.is_some()
    {
        return None;
    }
    match (first?, second?, third)
    {
        ("app", identifier, Some(entry))
            if objsig::app::ident::is_identifier(identifier.as_bytes())
                && objsig::app::ident::is_entry_name(entry.as_bytes()) =>
        {
            Some(Leader { identifier, entry })
        }
        _ => None,
    }
}

/// [`profile::leader_of`] reads `words` as [`leader_of_reading`] does.
pub(crate) fn leader_of_holds(words: [Option<&str>; 4])
{
    assert_eq!(
        profile::leader_of(words),
        leader_of_reading(words),
        "a leader misread"
    );
}

/// The leader `value` names: its first four words read by
/// [`leader_of_reading`].
pub(crate) fn leader_reading(value: &str) -> Option<Leader<'_>>
{
    // Each word as text of `value`, by its offset: the words split at ASCII
    // bytes, so each lies on character boundaries.
    let mut start = 0usize;
    let mut all = value
        .as_bytes()
        .split(|&b| b == b' ' || b == b'\t')
        .map(|word| {
            let at = start;
            start = start.saturating_add(word.len()).saturating_add(1);
            value
                .get(at..at.saturating_add(word.len()))
                .unwrap_or_default()
        })
        .filter(|word| !word.is_empty());
    let mut next = || all.next();
    leader_of_reading([next(), next(), next(), next()])
}

/// Whether `value` is a `sets` list by the formats document: 1 to
/// `viewd_labels::SETS_MAX` words, each an absolute install path ending
/// `.set` of at most `viewd_labels::SET_PATH_MAX` bytes, no two the same.
fn sets_reading(value: &str) -> bool
{
    let each = words(value).enumerate().all(|(at, path)| {
        path.len() <= ipc::viewd_labels::SET_PATH_MAX
            && path.ends_with(b".set")
            && objsig::name_is_install_path(path)
            && !words(value).take(at).any(|earlier| earlier == path)
    });
    let count = words(value).count();
    each && (1..=ipc::viewd_labels::SETS_MAX).contains(&count)
}

/// [`profile::leader`] reads `value` as [`leader_reading`] does, and its
/// four words as [`leader_of_holds`] states.
pub(crate) fn leader_holds(value: &str)
{
    assert_eq!(
        profile::leader(value),
        leader_reading(value),
        "a leader misread"
    );
    let mut all = value::tokens(value);
    leader_of_holds([all.next(), all.next(), all.next(), all.next()]);
}

/// The rights `text` writes by the formats document's § Image profiles:
/// right numbers, each a decimal below `ipc::badge::RIGHTS_BITS` and above
/// the one before, joined by `+`; one bit per right.
fn rights_reading(text: &[u8]) -> Option<u16>
{
    let mut mask = 0u16;
    let mut least = 0u64;
    for part in text.split(|&b| b == b'+')
    {
        let right = decimal_reading(part)?;
        if right < least || right >= u64::from(ipc::badge::RIGHTS_BITS)
        {
            return None;
        }
        least = right.saturating_add(1);
        mask |= 1u16.checked_shl(u32::try_from(right).ok()?)?;
    }
    Some(mask)
}

/// The right `part` writes after the right `last` by the formats
/// document: a decimal below `ipc::badge::RIGHTS_BITS` and above `last`.
fn right_step_reading(last: Option<u32>, part: &[u8]) -> Option<u32>
{
    let right = decimal_reading(part)?;
    if right >= u64::from(ipc::badge::RIGHTS_BITS)
        || last.is_some_and(|last| right <= u64::from(last))
    {
        return None;
    }
    u32::try_from(right).ok()
}

/// [`endpoints::right_step`] reads `part` after `last` as
/// [`right_step_reading`] does.
pub(crate) fn right_step_holds(last: Option<u32>, part: &str)
{
    assert_eq!(
        endpoints::right_step(last, part),
        right_step_reading(last, part.as_bytes()),
        "a right misread"
    );
}

/// [`endpoints::rights`] reads `text` as [`rights_reading`] does.
pub(crate) fn rights_holds(text: &str)
{
    assert_eq!(
        endpoints::rights(text),
        rights_reading(text.as_bytes()),
        "rights misread"
    );
}

/// The part of `word` before its first `:`, and the part after it when
/// there is one.
fn split_colon(word: &[u8]) -> (&[u8], Option<&[u8]>)
{
    match word.iter().position(|&b| b == b':')
    {
        Some(at) => (
            word.get(..at).unwrap_or_default(),
            Some(word.get(at.saturating_add(1)..).unwrap_or_default()),
        ),
        None => (word, None),
    }
}

/// The rights part `rights` of an entry: none for no part, else its
/// reading.
fn rights_part_reading(rights: Option<&[u8]>) -> Option<u16>
{
    match rights
    {
        None => Some(0),
        Some(rights) => rights_reading(rights),
    }
}

/// An entry of `endpoints` by the formats document: a name of the name form,
/// then `:` and its rights or nothing; the name and the rights.
fn declared_reading(word: &[u8]) -> Option<(&[u8], u16)>
{
    let (endpoint, rights) = split_colon(word);
    if !objsig::app::ident::is_entry_name(endpoint)
    {
        return None;
    }
    Some((endpoint, rights_part_reading(rights)?))
}

/// [`endpoints::declared`] reads `word` as [`declared_reading`] does.
pub(crate) fn declared_holds(word: &str)
{
    assert_eq!(
        endpoints::declared(word).map(|d| (d.endpoint.as_bytes(), d.rights)),
        declared_reading(word.as_bytes()),
        "an endpoints entry misread"
    );
}

/// A `uses` entry read: its `<profile>:<endpoint>`, the profile, the
/// endpoint and the rights.
type UsedReading<'a> = (&'a [u8], &'a [u8], &'a [u8], u16);

/// An entry of `uses` by the formats document: a profile's name, `:`, an
/// endpoint's name, each of the name form, the two with their `:` at most
/// [`ENDPOINT_NAME_MAX`] bytes, then `:` and its rights or nothing; that
/// `<profile>:<endpoint>`, the profile, the endpoint and the rights.
fn used_reading(word: &[u8]) -> Option<UsedReading<'_>>
{
    let (profile, rest) = split_colon(word);
    let (endpoint, rights) = split_colon(rest?);
    let named = objsig::app::ident::is_entry_name;
    let len = profile
        .len()
        .saturating_add(1)
        .saturating_add(endpoint.len());
    if !named(profile) || !named(endpoint) || len > ENDPOINT_NAME_MAX
    {
        return None;
    }
    Some((
        word.get(..len)?,
        profile,
        endpoint,
        rights_part_reading(rights)?,
    ))
}

/// [`endpoints::used`] reads `word` as [`used_reading`] does.
pub(crate) fn used_holds(word: &str)
{
    assert_eq!(
        endpoints::used(word).map(|u| (
            u.name.as_bytes(),
            u.profile.as_bytes(),
            u.endpoint.as_bytes(),
            u.rights
        )),
        used_reading(word.as_bytes()),
        "a uses entry misread"
    );
}

/// The word `word` of the `endpoints` of the profile `profile` by the
/// formats document, after `count` entries whose last names `last`: the
/// refusal of an entry out of form or whose `<profile>:<endpoint>` passes
/// [`ENDPOINT_NAME_MAX`] bytes, of a name not above `last`, and of an entry
/// past [`ENDPOINTS_MAX`], in that order; else the endpoint it names.
fn endpoint_step_reading<'a>(
    last: Option<&[u8]>,
    count: usize,
    word: &'a [u8],
    profile: &str,
) -> Result<&'a [u8], EntryFault>
{
    let (endpoint, _) = declared_reading(word).ok_or(EntryFault::Form)?;
    if profile
        .len()
        .saturating_add(1)
        .saturating_add(endpoint.len())
        > ENDPOINT_NAME_MAX
    {
        return Err(EntryFault::Form);
    }
    if last.is_some_and(|last| endpoint <= last)
    {
        return Err(EntryFault::Order);
    }
    if count >= ENDPOINTS_MAX
    {
        return Err(EntryFault::Form);
    }
    Ok(endpoint)
}

/// [`endpoints::endpoint_step`] judges `word` as [`endpoint_step_reading`]
/// does.
pub(crate) fn endpoint_step_holds(last: Option<&str>, count: usize, word: &str, profile: &str)
{
    assert_eq!(
        endpoints::endpoint_step(last, count, word, profile).map(str::as_bytes),
        endpoint_step_reading(last.map(str::as_bytes), count, word.as_bytes(), profile),
        "an endpoints entry misjudged"
    );
}

/// The `endpoints` list `value` of the profile `profile` by the formats
/// document: each word judged by [`endpoint_step_reading`] after the ones
/// before it, the first refusal in word order; then the refusal of a list of
/// none.
fn endpoints_list_reading(value: &str, profile: &str) -> Result<(), EntryFault>
{
    let mut last: Option<&[u8]> = None;
    let mut count = 0usize;
    for word in words(value)
    {
        last = Some(endpoint_step_reading(last, count, word, profile)?);
        count = count.saturating_add(1);
    }
    if count == 0
    {
        Err(EntryFault::Form)
    }
    else
    {
        Ok(())
    }
}

/// [`endpoints::endpoints_list`] judges `value` as
/// [`endpoints_list_reading`] does.
pub(crate) fn endpoints_list_holds(value: &str, profile: &str)
{
    assert_eq!(
        endpoints::endpoints_list(value, profile),
        endpoints_list_reading(value, profile),
        "an endpoints list misjudged"
    );
}

/// The word `word` of the `uses` of the profile `profile` by the formats
/// document, after `count` entries whose last is `last`: the refusal of an
/// entry out of form, of one naming `profile`, of a `<profile>:<endpoint>`
/// not above `last`, and of an entry past [`USES_MAX`], in that order; else
/// its `<profile>:<endpoint>`.
fn use_step_reading<'a>(
    last: Option<&[u8]>,
    count: usize,
    word: &'a [u8],
    profile: &str,
) -> Result<&'a [u8], EntryFault>
{
    let (name, server, _, _) = used_reading(word).ok_or(EntryFault::Form)?;
    if server == profile.as_bytes()
    {
        return Err(EntryFault::SelfUses);
    }
    if last.is_some_and(|last| name <= last)
    {
        return Err(EntryFault::Order);
    }
    if count >= USES_MAX
    {
        return Err(EntryFault::Form);
    }
    Ok(name)
}

/// [`endpoints::use_step`] judges `word` as [`use_step_reading`] does.
pub(crate) fn use_step_holds(last: Option<&str>, count: usize, word: &str, profile: &str)
{
    assert_eq!(
        endpoints::use_step(last, count, word, profile).map(str::as_bytes),
        use_step_reading(last.map(str::as_bytes), count, word.as_bytes(), profile),
        "a uses entry misjudged"
    );
}

/// The `uses` list `value` of the profile `profile` by the formats
/// document: each word judged by [`use_step_reading`] after the ones before
/// it, the first refusal in word order; then the refusal of a list of none.
fn uses_list_reading(value: &str, profile: &str) -> Result<(), EntryFault>
{
    let mut last: Option<&[u8]> = None;
    let mut count = 0usize;
    for word in words(value)
    {
        last = Some(use_step_reading(last, count, word, profile)?);
        count = count.saturating_add(1);
    }
    if count == 0
    {
        Err(EntryFault::Form)
    }
    else
    {
        Ok(())
    }
}

/// [`endpoints::uses_list`] judges `value` as [`uses_list_reading`] does.
pub(crate) fn uses_list_holds(value: &str, profile: &str)
{
    assert_eq!(
        endpoints::uses_list(value, profile),
        uses_list_reading(value, profile),
        "a uses list misjudged"
    );
}

/// The error of a line of the key `key` refused for `fault` by the
/// formats document: a value out of form for a list of none, an entry out of
/// form or too long or past the most, the order's for an entry not above the
/// one before, and the self-use's for a profile using its own endpoint.
fn entry_fault_kind_reading(fault: EntryFault, key: &'static str) -> ErrorKind
{
    match fault
    {
        EntryFault::Form => ErrorKind::Value(key),
        EntryFault::Order => ErrorKind::Order,
        EntryFault::SelfUses => ErrorKind::SelfUses,
    }
}

/// [`EntryFault::kind`] gives `fault`'s error as
/// [`entry_fault_kind_reading`] does.
pub(crate) fn entry_fault_kind_holds(fault: EntryFault, key: &'static str)
{
    assert_eq!(
        fault.kind(key),
        entry_fault_kind_reading(fault, key),
        "an entry fault's error misread"
    );
}

/// [`endpoints::check_endpoints`] and [`endpoints::check_uses`] give the
/// error of their list's fault, `value` read as both lists of the profile
/// `p`.
fn checks_hold(value: &str)
{
    assert_eq!(
        endpoints::check_endpoints(value, "p"),
        endpoints_list_reading(value, "p")
            .map_err(|fault| entry_fault_kind_reading(fault, "endpoints")),
        "an endpoints list's error misread"
    );
    assert_eq!(
        endpoints::check_uses(value, "p"),
        uses_list_reading(value, "p").map_err(|fault| entry_fault_kind_reading(fault, "uses")),
        "a uses list's error misread"
    );
    for fault in [EntryFault::Form, EntryFault::Order, EntryFault::SelfUses]
    {
        entry_fault_kind_holds(fault, "endpoints");
        entry_fault_kind_holds(fault, "uses");
    }
}

/// `bytes` as text by the formats document's alphabet: at most [`FILE_MAX`] bytes,
/// each a tab, LF, CR or printable ASCII; the first other byte refused at its
/// line.
fn text_reading(bytes: &[u8]) -> Result<&str, Error>
{
    if usize::try_from(FILE_MAX).is_ok_and(|max| bytes.len() > max)
    {
        return Err(Error {
            line: 0,
            kind: ErrorKind::TooLong,
        });
    }
    let printable = |b: &u8| (b' '..=b'~').contains(b) || matches!(b, b'\t' | b'\n' | b'\r');
    if let Some(at) = bytes.iter().position(|b| !printable(b))
    {
        let before = bytes.get(..at).unwrap_or_default();
        // The pieces between line feeds: one more than the feeds before.
        let line = before.split(|&b| b == b'\n').count();
        return Err(Error {
            line,
            kind: ErrorKind::NotAscii,
        });
    }
    core::str::from_utf8(bytes).map_err(|_| Error {
        line: 0,
        kind: ErrorKind::NotAscii,
    })
}

/// The index of the `endpoints` key, which [`profile_key`] gives and
/// [`profile_finish_reading`] reads an interactive profile's refusal at;
/// named so the model's refusal line follows the key order.
const ENDPOINTS_KEY: usize = 12;

/// The index of the `seeds` key, which [`profile_key`] gives.
const SEEDS_KEY: usize = 15;

/// The `seeds` list `value` by the formats document: one or more of the
/// names of `sessiond_labels::TEST_SEEDS` other than `pwrmgr.shutdown`,
/// each after the one before it in byte order, as a mask with bit `i` for the name at index `i`; the
/// form's refusal for an empty list or another name, the order's for a name
/// not after the one before.
fn seeds_reading(value: &str) -> Result<u8, ListFault>
{
    let mut mask = 0u8;
    let mut last: &[u8] = &[];
    let mut count = 0usize;
    for word in words(value)
    {
        let mut bit = 1u8;
        let mut found = 0u8;
        for seed in ipc::sessiond_labels::TEST_SEEDS
        {
            if seed.as_bytes() == word && word != b"pwrmgr.shutdown"
            {
                found = bit;
            }
            bit = bit.wrapping_shl(1);
        }
        if found == 0
        {
            return Err(ListFault::Form);
        }
        if count > 0 && word <= last
        {
            return Err(ListFault::Order);
        }
        mask |= found;
        last = word;
        count = count.saturating_add(1);
    }
    if count == 0
    {
        return Err(ListFault::Form);
    }
    Ok(mask)
}

/// The `trust` list `value` by the formats document: scope names, each
/// later than the one before it in the order `system`, `machine`,
/// `owner`, naming `system`; the form's refusal for a word that is no
/// scope's name and the order's for a scope not later than the one before,
/// whichever comes first, then the form's for a list without `system`.
fn trust_reading(value: &str) -> Result<Trust, ListFault>
{
    let mut rank = 0u8;
    let mut system = false;
    let mut machine = false;
    let mut owner = false;
    for word in words(value)
    {
        let next = match word
        {
            b"system" => 1,
            b"machine" => 2,
            b"owner" => 3,
            _ => return Err(ListFault::Form),
        };
        if next <= rank
        {
            return Err(ListFault::Order);
        }
        rank = next;
        system |= next == 1;
        machine |= next == 2;
        owner |= next == 3;
    }
    if !system
    {
        return Err(ListFault::Form);
    }
    Ok(Trust { machine, owner })
}

/// [`profile::trust`] reads `value` as [`trust_reading`] does.
pub(crate) fn trust_holds(value: &str)
{
    assert_eq!(
        profile::trust(value),
        trust_reading(value),
        "a trust list misread"
    );
}

/// [`profile::seeds`] reads `value` as [`seeds_reading`] does.
pub(crate) fn seeds_holds(value: &str)
{
    assert_eq!(
        profile::seeds(value),
        seeds_reading(value),
        "a seeds list misread"
    );
}

/// The `log_scope` value `value` by the formats document: `own`,
/// `own+system` or `all` alone, or `sessions` and then 1 to
/// [`profile::LOG_SCOPE_PROFILES_MAX`] names, each after the one before it
/// in byte order; the form's refusal for an empty value, a first word that
/// names no scope, a word after a scope that takes none, a `sessions`
/// without a name or with too many, or a word not of the name form, the
/// order's for a name not after the one before; the first fault in word
/// order, then the count's.
fn log_scope_reading(value: &str) -> Result<(), ListFault>
{
    let mut all = words(value);
    match all.next()
    {
        Some(b"own" | b"own+system" | b"all") =>
        {
            if all.next().is_some()
            {
                return Err(ListFault::Form);
            }
            Ok(())
        }
        Some(b"sessions") =>
        {
            let mut last = None;
            let mut count = 0usize;
            for name in all
            {
                name_step_reading(last, name)?;
                last = Some(name);
                count = count.saturating_add(1);
            }
            if count == 0 || count > profile::LOG_SCOPE_PROFILES_MAX
            {
                return Err(ListFault::Form);
            }
            Ok(())
        }
        _ => Err(ListFault::Form),
    }
}

/// [`profile::log_scope`] reads `value` as [`log_scope_reading`] does.
pub(crate) fn log_scope_holds(value: &str)
{
    assert_eq!(
        profile::log_scope(value).map(|_| ()),
        log_scope_reading(value),
        "a log_scope value misread"
    );
}

/// The index in [`Fields::lines`] of the profile key `key`, in the order of
/// [`profile::KEYS`].
fn profile_key(key: &str) -> Option<usize>
{
    Some(match key
    {
        "leader" => 0,
        "preset" => 1,
        "start" => 2,
        "requires" => 3,
        "memory_max" => 4,
        "services_share" => 5,
        "restart_limit" => 6,
        "restart_backoff" => 7,
        "hangup_grace" => 8,
        "private_image" => 9,
        "debug_opt_out" => 10,
        "sets" => 11,
        "endpoints" => ENDPOINTS_KEY,
        "uses" => 13,
        "persist" => 14,
        "seeds" => SEEDS_KEY,
        "on_exit" => 16,
        "trust" => 17,
        "unsealed" => 18,
        "endpoint_restart" => 19,
        "clients" => 20,
        "log_scope" => 21,
        "administration" => 22,
        _ => return None,
    })
}

/// What the profile line `entry` does to `fields` by the formats document's § Image
/// profiles, the profile being `name`: the refusal of `owner`, of a key
/// the format lacks, of a key `fields` holds a line for, of a value that is
/// not one line of text (each byte a tab or printable ASCII), and of a value
/// its key does not take, in that order, at the line; or the field the value
/// sets.
pub(crate) fn profile_step_reading<'a>(
    fields: &mut Fields<'a>,
    name: &str,
    entry: Entry<'a>,
) -> Result<(), Error>
{
    let fail = |kind| {
        Err(Error {
            line: entry.line,
            kind,
        })
    };
    if entry.key == "owner"
    {
        return fail(ErrorKind::OwnerField);
    }
    let Some(index) = profile_key(entry.key)
    else
    {
        return fail(ErrorKind::UnknownKey);
    };
    if fields.lines.get(index).is_none_or(|&line| line != 0)
    {
        return fail(ErrorKind::Repeated);
    }
    let one_line = entry
        .value
        .bytes()
        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b));
    if !one_line
    {
        return fail(ErrorKind::Value(
            profile::KEYS.get(index).copied().unwrap_or_default(),
        ));
    }
    profile_value_reading(fields, name, entry.key, entry.value).map_err(|kind| Error {
        line: entry.line,
        kind,
    })?;
    if let Some(line) = fields.lines.get_mut(index)
    {
        *line = entry.line;
    }
    Ok(())
}

/// The field the value `value` of `preset`, `start`, `persist`, `seeds` or
/// `on_exit` sets in `fields`, or the refusal of a value outside the key's
/// form.
fn profile_session_value_reading(
    fields: &mut Fields<'_>,
    key: &str,
    value: &str,
) -> Result<(), ErrorKind>
{
    match (key, value)
    {
        ("persist", "owner") => fields.persist = Persist::Owner,
        ("persist", "none") => fields.persist = Persist::None,
        ("seeds", _) => match seeds_reading(value)
        {
            Ok(mask) => fields.seeds = mask,
            Err(ListFault::Form) => return Err(ErrorKind::Value("seeds")),
            Err(ListFault::Order) => return Err(ErrorKind::Order),
        },
        ("preset", "interactive") => fields.preset = Preset::Interactive,
        ("preset", "server") => fields.preset = Preset::Server,
        ("preset", _) => return Err(ErrorKind::Value("preset")),
        ("start", "open") => fields.start = Start::Open,
        ("start", "boot") => fields.start = Start::Boot,
        ("start", _) => return Err(ErrorKind::Value("start")),
        ("on_exit", "end") => fields.on_exit = OnExit::End,
        ("on_exit", "shutdown") => fields.on_exit = OnExit::Shutdown,
        ("on_exit", _) => return Err(ErrorKind::Value("on_exit")),
        _ => return Err(ErrorKind::Value("persist")),
    }
    Ok(())
}

/// The field the value `value` of the scope key `key` (`log_scope` or
/// `trust`) sets in `fields`, or the refusal of a value outside the key's
/// form, as [`profile_value_reading`] reads the rest.
fn profile_scope_value_reading<'a>(
    fields: &mut Fields<'a>,
    key: &str,
    value: &'a str,
) -> Result<(), ErrorKind>
{
    let (read, name) = if key == "log_scope"
    {
        (
            log_scope_reading(value).map(|()| fields.log_scope = value),
            "log_scope",
        )
    }
    else
    {
        (
            trust_reading(value).map(|trust| fields.trust = Some(trust)),
            "trust",
        )
    };
    match read
    {
        Ok(()) => Ok(()),
        Err(ListFault::Form) => Err(ErrorKind::Value(name)),
        Err(ListFault::Order) => Err(ErrorKind::Order),
    }
}

/// The field the value `value` of the profile key `key` sets in
/// `fields`, the profile being `name`, or the refusal of a value outside
/// the key's form.
fn profile_value_reading<'a>(
    fields: &mut Fields<'a>,
    name: &str,
    key: &str,
    value: &'a str,
) -> Result<(), ErrorKind>
{
    let memory = |value: &[u8]| -> Option<Option<u64>> {
        if value == b"none"
        {
            Some(None)
        }
        else
        {
            size_reading(value).map(Some)
        }
    };
    let yes_no = |value: &str| match value
    {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    };
    match key
    {
        "leader" => match leader_reading(value)
        {
            Some(leader) => fields.leader = Some(leader),
            None => return Err(ErrorKind::Value("leader")),
        },
        "requires" => match names_reading(value)
        {
            Err(ListFault::Form) => return Err(ErrorKind::Value("requires")),
            Err(ListFault::Order) => return Err(ErrorKind::Order),
            Ok(()) if words(value).any(|word| word == name.as_bytes()) =>
            {
                return Err(ErrorKind::SelfRequires);
            }
            Ok(()) => fields.requires = value,
        },
        "memory_max" => match memory(value.as_bytes())
        {
            Some(max) => fields.memory_max = max,
            None => return Err(ErrorKind::Value("memory_max")),
        },
        "services_share" => match memory(value.as_bytes())
        {
            Some(share) => fields.services_share = share,
            None => return Err(ErrorKind::Value("services_share")),
        },
        "restart_limit" => match decimal_reading(value.as_bytes())
        {
            Some(limit @ 1..) if limit <= u64::from(RESTART_LIMIT_MAX) =>
            {
                fields.restart_limit = u32::try_from(limit).ok();
            }
            _ => return Err(ErrorKind::Value("restart_limit")),
        },
        "restart_backoff" => match time_reading(value.as_bytes())
        {
            Some(ms @ 1..) => fields.restart_backoff_ms = Some(ms),
            _ => return Err(ErrorKind::Value("restart_backoff")),
        },
        "hangup_grace" => match time_reading(value.as_bytes())
        {
            Some(ms) => fields.hangup_grace_ms = ms,
            None => return Err(ErrorKind::Value("hangup_grace")),
        },
        "private_image" => match yes_no(value)
        {
            Some(private) => fields.private_image = private,
            None => return Err(ErrorKind::Value("private_image")),
        },
        "sets" if sets_reading(value) => fields.sets = value,
        "sets" => return Err(ErrorKind::Value("sets")),
        "endpoints" | "uses" | "endpoint_restart" | "clients" =>
        {
            profile_endpoints_value_reading(fields, name, key, value)?;
        }
        "preset" | "start" | "persist" | "seeds" | "on_exit" =>
        {
            profile_session_value_reading(fields, key, value)?;
        }
        "unsealed" => match yes_no(value)
        {
            Some(unsealed) => fields.unsealed = Some(unsealed),
            None => return Err(ErrorKind::Value("unsealed")),
        },
        "log_scope" | "trust" => profile_scope_value_reading(fields, key, value)?,
        "administration" => match value
        {
            "none" => fields.administration = Administration::None,
            "machine" => fields.administration = Administration::Machine,
            _ => return Err(ErrorKind::Value("administration")),
        },
        _ => match yes_no(value)
        {
            Some(opt_out) => fields.debug_opt_out = Some(opt_out),
            None => return Err(ErrorKind::Value("debug_opt_out")),
        },
    }
    Ok(())
}

/// The field the value `value` of the profile key `key`, `endpoints`,
/// `uses`, `endpoint_restart` or `clients`, sets in `fields`, the profile
/// being `name`, or the refusal of a value or an entry outside the key's
/// form.
fn profile_endpoints_value_reading<'a>(
    fields: &mut Fields<'a>,
    name: &str,
    key: &str,
    value: &'a str,
) -> Result<(), ErrorKind>
{
    match key
    {
        "endpoints" =>
        {
            endpoints_list_reading(value, name)
                .map_err(|fault| entry_fault_kind_reading(fault, "endpoints"))?;
            fields.endpoints = value;
        }
        "endpoint_restart" => match value
        {
            "keep" => fields.endpoint_restart = EndpointRestart::Keep,
            "revoke" => fields.endpoint_restart = EndpointRestart::Revoke,
            _ => return Err(ErrorKind::Value("endpoint_restart")),
        },
        "clients" => match names_reading(value)
        {
            Err(ListFault::Form) => return Err(ErrorKind::Value("clients")),
            Err(ListFault::Order) => return Err(ErrorKind::Order),
            Ok(()) if words(value).any(|word| word == name.as_bytes()) =>
            {
                return Err(ErrorKind::SelfClients);
            }
            Ok(()) => fields.clients = value,
        },
        _ =>
        {
            uses_list_reading(value, name)
                .map_err(|fault| entry_fault_kind_reading(fault, "uses"))?;
            fields.uses = value;
        }
    }
    Ok(())
}

/// [`profile::step`] takes `entry` into `fields` as
/// [`profile_step_reading`] does: the same refusal, or the same fields
/// after it.
pub(crate) fn profile_step_holds<'a>(fields: &Fields<'a>, name: &str, entry: Entry<'a>)
{
    let mut got = *fields;
    let mut read = *fields;
    let taken = profile::step(&mut got, name, entry);
    assert_eq!(
        taken,
        profile_step_reading(&mut read, name, entry),
        "a profile line misread"
    );
    if taken.is_ok()
    {
        assert!(same_fields(&got, &read), "a profile line set another field");
    }
}

/// Whether `a` and `b` hold the same fields. Compared field by field, so
/// the line array is compared as a walk of its lines and not as one
/// comparison of its bytes, which a proof unwinds byte by byte; the
/// destructuring names every field, so a field added to [`Fields`] must be
/// compared here.
fn same_fields(a: &Fields<'_>, b: &Fields<'_>) -> bool
{
    let Fields {
        lines,
        leader,
        preset,
        start,
        requires,
        memory_max,
        services_share,
        restart_limit,
        restart_backoff_ms,
        hangup_grace_ms,
        private_image,
        debug_opt_out,
        unsealed,
        sets,
        endpoints,
        uses,
        endpoint_restart,
        clients,
        persist,
        seeds,
        on_exit,
        trust,
        log_scope,
        administration,
    } = *a;
    lines.iter().eq(b.lines.iter())
        && leader == b.leader
        && preset == b.preset
        && start == b.start
        && requires == b.requires
        && memory_max == b.memory_max
        && services_share == b.services_share
        && restart_limit == b.restart_limit
        && restart_backoff_ms == b.restart_backoff_ms
        && hangup_grace_ms == b.hangup_grace_ms
        && private_image == b.private_image
        && debug_opt_out == b.debug_opt_out
        && unsealed == b.unsealed
        && sets == b.sets
        && endpoints == b.endpoints
        && uses == b.uses
        && endpoint_restart == b.endpoint_restart
        && clients == b.clients
        && persist == b.persist
        && seeds == b.seeds
        && on_exit == b.on_exit
        && trust == b.trust
        && log_scope == b.log_scope
        && administration == b.administration
}

/// The profile `fields` state by the formats document's rules that span keys, in its
/// order: a leader (else line 0); a restart limit and a backoff both or
/// neither (else the line of the one set); a server started at boot (else the
/// later of the `preset` and `start` lines); a restart only on a server
/// (else the earlier restart line); `endpoints` only on a server (else the
/// later of the `preset` and `endpoints` lines); `endpoints` and
/// `endpoint_restart` only with `endpoints` (else the later of the
/// `endpoints` and `endpoint_restart` lines); `clients` only with
/// `endpoints` (else the later of the `endpoints` and `clients` lines);
/// `endpoints` and `uses` entries together within
/// [`endpoints::LEADER_GRANTS_MAX`] (else the
/// later of the `endpoints` and `uses` lines); a services share
/// below a finite max (else the later memory line).
pub(crate) fn profile_finish_reading<'a>(
    name: &'a str,
    fields: &Fields<'a>,
) -> Result<Profile<'a>, Error>
{
    let line = |index: usize| fields.lines.get(index).copied().unwrap_or(0);
    let fail = |line: usize, kind| Err(Error { line, kind });
    let Some(leader) = fields.leader
    else
    {
        return fail(0, ErrorKind::MissingLeader);
    };
    let restart = match (fields.restart_limit, fields.restart_backoff_ms)
    {
        (None, None) => None,
        (Some(limit), Some(backoff_ms)) => Some(Restart { limit, backoff_ms }),
        (Some(_), None) => return fail(line(6), ErrorKind::RestartUnbounded),
        (None, Some(_)) => return fail(line(7), ErrorKind::RestartUnbounded),
    };
    let server = matches!(fields.preset, Preset::Server);
    if server && !matches!(fields.start, Start::Boot)
    {
        return fail(line(1).max(line(2)), ErrorKind::ServerNotAtBoot);
    }
    if !server && restart.is_some()
    {
        return fail(line(6).min(line(7)), ErrorKind::RestartNotServer);
    }
    if !server && !fields.endpoints.is_empty()
    {
        return fail(
            line(1).max(line(ENDPOINTS_KEY)),
            ErrorKind::EndpointsNotServer,
        );
    }
    if fields.endpoints.is_empty() && line(19) != 0
    {
        return fail(
            line(ENDPOINTS_KEY).max(line(19)),
            ErrorKind::ShapeWithoutEndpoints,
        );
    }
    if fields.endpoints.is_empty() && !fields.clients.is_empty()
    {
        return fail(
            line(ENDPOINTS_KEY).max(line(20)),
            ErrorKind::ClientsWithoutEndpoints,
        );
    }
    if words(fields.endpoints)
        .count()
        .saturating_add(words(fields.uses).count())
        > endpoints::LEADER_GRANTS_MAX
    {
        return fail(
            line(ENDPOINTS_KEY).max(line(13)),
            ErrorKind::LeaderGrantsPastMax,
        );
    }
    if let (Some(max), Some(share)) = (fields.memory_max, fields.services_share)
        && max <= share
    {
        return fail(line(4).max(line(5)), ErrorKind::ShareNotBelowMax);
    }
    Ok(Profile {
        name,
        leader,
        preset: fields.preset,
        start: fields.start,
        requires: fields.requires,
        memory_max: fields.memory_max,
        services_share: fields.services_share,
        restart,
        hangup_grace_ms: fields.hangup_grace_ms,
        private_image: fields.private_image,
        debug_opt_out: fields.debug_opt_out.unwrap_or(true),
        unsealed: fields.unsealed.unwrap_or(false),
        sets: fields.sets,
        endpoints: fields.endpoints,
        uses: fields.uses,
        endpoint_restart: fields.endpoint_restart,
        clients: fields.clients,
        persist: fields.persist,
        seeds: fields.seeds,
        on_exit: fields.on_exit,
        log_scope: fields.log_scope,
        administration: fields.administration,
        trust: fields.trust.unwrap_or(match fields.preset
        {
            Preset::Interactive => Trust {
                machine: true,
                owner: true,
            },
            Preset::Server => Trust {
                machine: true,
                owner: false,
            },
        }),
    })
}

/// [`profile::finish`] judges `fields` as [`profile_finish_reading`]
/// does.
pub(crate) fn profile_finish_holds<'a>(name: &'a str, fields: &Fields<'a>)
{
    assert_eq!(
        profile::finish(name, fields),
        profile_finish_reading(name, fields),
        "a profile judged against its rules"
    );
}

/// The profile `name` the file `bytes` states, by the formats document: the name of
/// the name form, the text of the alphabet, each line read in order, then
/// the rules that span keys.
fn profile_reading<'a>(name: &'a [u8], bytes: &'a [u8]) -> Result<Profile<'a>, Error>
{
    let refused = Error {
        line: 0,
        kind: ErrorKind::Name,
    };
    if !objsig::app::ident::is_entry_name(name)
    {
        return Err(refused);
    }
    let name = core::str::from_utf8(name).map_err(|_| refused)?;
    let text = text_reading(bytes)?;
    let mut fields = Fields::default();
    for entry in svc_grammar::entries(text)
    {
        let entry = entry.map_err(|MissingEquals(line)| Error {
            line,
            kind: ErrorKind::NoSeparator,
        })?;
        profile_step_reading(&mut fields, name, entry)?;
    }
    profile_finish_reading(name, &fields)
}

/// [`profile::decode`] reads the profile `name` from `bytes` as
/// [`profile_reading`] does; each of its lines is taken as
/// [`profile_step_holds`] states, and its end judged as
/// [`profile_finish_holds`] states, the checks the Kani proofs make of
/// every short line and every state. A taken profile keeps every rule: no
/// line sets `owner`; its restart, on a server, has a limit and a backoff in
/// their bounds; a server starts at boot; a services share lies below a
/// finite max; its `requires` ascends and never names it; only a server
/// declares endpoints, each ascending and within the rights field; its uses
/// ascend and never name it. Returns the taken profile.
pub(crate) fn profile_holds<'a>(name: &'a [u8], bytes: &'a [u8]) -> Option<Profile<'a>>
{
    let got = profile::decode(name, bytes);
    assert_eq!(got, profile_reading(name, bytes), "a profile misread");
    let (Ok(name), Ok(text)) = (core::str::from_utf8(name), core::str::from_utf8(bytes))
    else
    {
        return got.ok();
    };
    let mut fields = Fields::default();
    for entry in svc_grammar::entries(text)
    {
        let Ok(entry) = entry
        else
        {
            break;
        };
        profile_step_holds(&fields, name, entry);
        if profile::step(&mut fields, name, entry).is_err()
        {
            break;
        }
    }
    profile_finish_holds(name, &fields);
    let profile = got.ok()?;
    assert!(
        svc_grammar::entries(text).all(|entry| entry.is_ok_and(|entry| entry.key != "owner")),
        "a profile with an owner taken"
    );
    if let Some(restart) = profile.restart
    {
        assert!(
            profile.preset == Preset::Server
                && (1..=RESTART_LIMIT_MAX).contains(&restart.limit)
                && (1..=TIME_MAX_MS).contains(&restart.backoff_ms),
            "a restart out of its bounds taken"
        );
    }
    assert!(
        profile.preset != Preset::Server || profile.start == Start::Boot,
        "a server not started at boot taken"
    );
    if let (Some(max), Some(share)) = (profile.memory_max, profile.services_share)
    {
        assert!(share < max, "a services share not below its max taken");
    }
    assert!(
        profile.hangup_grace_ms <= TIME_MAX_MS,
        "a grace past the bound taken"
    );
    let before = core::iter::once(None).chain(profile.requires().map(Some));
    for (required, previous) in profile.requires().zip(before)
    {
        assert!(
            required != profile.name && previous.is_none_or(|previous| previous < required),
            "a requires list out of its rules taken"
        );
    }
    assert!(
        profile.preset == Preset::Server || profile.endpoints().next().is_none(),
        "endpoints on an interactive profile taken"
    );
    assert!(
        profile.endpoints().next().is_some()
            || (profile.clients().next().is_none()
                && profile.endpoint_restart == EndpointRestart::Keep),
        "clients or a revoke on a profile with no endpoints taken"
    );
    let before = core::iter::once(None).chain(profile.clients().map(Some));
    for (client, previous) in profile.clients().zip(before)
    {
        assert!(
            client != profile.name && previous.is_none_or(|previous| previous < client),
            "a clients list out of its rules taken"
        );
    }
    let rights_field = 1u16 << ipc::badge::RIGHTS_BITS;
    let declared = || profile.endpoints().map(|declared| declared.endpoint);
    let before = core::iter::once(None).chain(declared().map(Some));
    for ((endpoint, previous), entry) in declared().zip(before).zip(profile.endpoints())
    {
        assert!(
            previous.is_none_or(|previous| previous < endpoint) && entry.rights < rights_field,
            "an endpoints list out of its rules taken"
        );
    }
    let used = || profile.uses().map(|used| used.name);
    let before = core::iter::once(None).chain(used().map(Some));
    for ((name, previous), entry) in used().zip(before).zip(profile.uses())
    {
        assert!(
            entry.profile != profile.name
                && previous.is_none_or(|previous| previous < name)
                && entry.rights < rights_field,
            "a uses list out of its rules taken"
        );
    }
    Some(profile)
}

/// The line `key = value` of image policy by the formats document's § Image policy:
/// `interface.<id>` with a list of names, `rank.<profile>` with a decimal
/// below 2^32, `clients.<profile>` with a list of names that does not name
/// `<profile>`, `recovery.<id>` with one name, `shutdown_grace_max` with a
/// time; the name after a prefix of the name form; `machine-config` with
/// the word `admit`, the word `local` or not, then up to 4 pins in a list,
/// at least one without `local`, `machine-config.trust` and
/// `owner-trust.trust` each with a decimal of at most 16;
/// `machine-config.sections` with a list of names of `grants`, `profiles`
/// and `spaces`, and `machine-config.profile-fields` with a list of names of
/// the image profile's keys but `seeds`.
pub(crate) fn policy_line_reading<'a>(key: &'a str, value: &'a str) -> Result<Line<'a>, ErrorKind>
{
    let named = |name: &str| {
        if objsig::app::ident::is_entry_name(name.as_bytes())
        {
            Ok(())
        }
        else
        {
            Err(ErrorKind::KeyName)
        }
    };
    if let Some(id) = key.strip_prefix("interface.")
    {
        named(id)?;
        return match names_reading(value)
        {
            Ok(()) => Ok(Line::Interface {
                id,
                profiles: value,
            }),
            Err(ListFault::Form) => Err(ErrorKind::Value("interface")),
            Err(ListFault::Order) => Err(ErrorKind::Order),
        };
    }
    if let Some(profile) = key.strip_prefix("rank.")
    {
        named(profile)?;
        let rank = decimal_reading(value.as_bytes()).and_then(|rank| u32::try_from(rank).ok());
        return rank
            .map(|rank| Line::Rank { profile, rank })
            .ok_or(ErrorKind::Value("rank"));
    }
    if let Some(profile) = key.strip_prefix("clients.")
    {
        named(profile)?;
        return match names_reading(value)
        {
            Ok(()) if words(value).any(|word| word == profile.as_bytes()) =>
            {
                Err(ErrorKind::SelfClient)
            }
            Ok(()) => Ok(Line::Clients {
                profile,
                clients: value,
            }),
            Err(ListFault::Form) => Err(ErrorKind::Value("clients")),
            Err(ListFault::Order) => Err(ErrorKind::Order),
        };
    }
    if let Some(id) = key.strip_prefix("recovery.")
    {
        named(id)?;
        return match names_reading(value)
        {
            Ok(()) if words(value).eq(core::iter::once(value.as_bytes())) =>
            {
                Ok(Line::Recovery { id, profile: value })
            }
            Ok(()) | Err(ListFault::Form | ListFault::Order) => Err(ErrorKind::Value("recovery")),
        };
    }
    let count = |value: &str| decimal_reading(value.as_bytes()).filter(|&count| count <= 16);
    match key
    {
        "shutdown_grace_max" => time_reading(value.as_bytes())
            .map(Line::ShutdownGraceMax)
            .ok_or(ErrorKind::Value("shutdown_grace_max")),
        "machine-config" => admit_reading(value).map(|()| Line::MachineConfig(value)),
        "machine-config.trust" => count(value)
            .map(Line::MachineTrust)
            .ok_or(ErrorKind::Value("machine-config.trust")),
        "owner-trust.trust" => count(value)
            .map(Line::OwnerTrust)
            .ok_or(ErrorKind::Value("owner-trust.trust")),
        "machine-config.sections" =>
        {
            let sections = ["grants", "profiles", "spaces"];
            ceiling_reading(value, "machine-config.sections", &sections).map(|()| Line::Ceiling {
                of: Ceiling::Sections,
                names: value,
            })
        }
        "machine-config.profile-fields" =>
        {
            let fields = &MACHINE_PROFILE_FIELDS;
            ceiling_reading(value, "machine-config.profile-fields", fields).map(|()| {
                Line::Ceiling {
                    of: Ceiling::ProfileFields,
                    names: value,
                }
            })
        }
        _ => Err(ErrorKind::UnknownKey),
    }
}

/// The image profile's keys a machine profile may set, as the formats
/// document lists them: every key but `seeds`.
const MACHINE_PROFILE_FIELDS: [&str; 22] = [
    "administration",
    "clients",
    "debug_opt_out",
    "endpoint_restart",
    "endpoints",
    "hangup_grace",
    "leader",
    "log_scope",
    "memory_max",
    "on_exit",
    "persist",
    "preset",
    "private_image",
    "requires",
    "restart_backoff",
    "restart_limit",
    "services_share",
    "sets",
    "start",
    "trust",
    "unsealed",
    "uses",
];

/// How a ceiling's list of `key` reads: a list of names
/// ([`names_reading`]), out of order refused as the order fault, any other
/// fault, or a name not of `allowed`, as the key's value.
fn ceiling_reading(value: &str, key: &'static str, allowed: &[&str]) -> Result<(), ErrorKind>
{
    match names_reading(value)
    {
        Ok(()) if words(value).all(|word| allowed.iter().any(|name| name.as_bytes() == word)) =>
        {
            Ok(())
        }
        Ok(()) | Err(ListFault::Form) => Err(ErrorKind::Value(key)),
        Err(ListFault::Order) => Err(ErrorKind::Order),
    }
}

/// How a `machine-config` value reads: its first word `admit`, then the
/// word `local` or not, the rest of the value after them a list of pins
/// ([`pins_reading`]) of at most 4, which after `local` may be no word at
/// all, a list out of order refused as the order fault, any other fault as
/// the key's value.
fn admit_reading(value: &str) -> Result<(), ErrorKind>
{
    let form = ErrorKind::Value("machine-config");
    // Each word is matched against its literal in place: matched through a
    // helper that takes the word as an argument, the policy-line proofs run
    // past their time limit.
    let start = value
        .bytes()
        .position(|b| b != b' ' && b != b'\t')
        .unwrap_or(value.len());
    let rest = value
        .get(start..)
        .and_then(|value| value.strip_prefix("admit"))
        .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        .ok_or(form)?;
    let start = rest
        .bytes()
        .position(|b| b != b' ' && b != b'\t')
        .unwrap_or(rest.len());
    match rest
        .get(start..)
        .and_then(|rest| rest.strip_prefix("local"))
        .filter(|pins| pins.is_empty() || pins.starts_with([' ', '\t']))
    {
        Some(pins) if pins.bytes().all(|b| b == b' ' || b == b'\t') => Ok(()),
        Some(pins) => pins_list_reading(pins),
        None => pins_list_reading(rest),
    }
}

/// How the pins of a `machine-config` value read: a list of pins
/// ([`pins_reading`]) of 1 to 4, a list out of order refused as the order
/// fault, any other fault as the key's value.
fn pins_list_reading(pins: &str) -> Result<(), ErrorKind>
{
    match pins_reading(pins)
    {
        Ok(1..=4) => Ok(()),
        Ok(_) | Err(ListFault::Form) => Err(ErrorKind::Value("machine-config")),
        Err(ListFault::Order) => Err(ErrorKind::Order),
    }
}

/// [`policy::line`] reads `key = value` as [`policy_line_reading`] does.
pub(crate) fn policy_line_holds(key: &str, value: &str)
{
    assert_eq!(
        policy::line(key, value),
        policy_line_reading(key, value),
        "a policy line misread"
    );
}

/// What the policy line `entry` does to `seen`: [`policy_line_reading`]'s
/// refusal; for an interface, a rank, a clients or a recovery line, the
/// refusal of a name not above the last of its prefix, else that name made
/// the last; for the clamp, `machine-config`, each count and each
/// ceiling's list, the refusal of a second, else the value kept.
pub(crate) fn policy_step_reading<'a>(seen: &mut Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let fail = |kind| Error {
        line: entry.line,
        kind,
    };
    let above = |last: Option<&str>, name: &str| last.is_none_or(|last| name > last);
    match policy_line_reading(entry.key, entry.value).map_err(fail)?
    {
        Line::Interface { id, .. } if above(seen.interface, id) => seen.interface = Some(id),
        Line::Rank { profile, .. } if above(seen.rank, profile) => seen.rank = Some(profile),
        Line::Clients { profile, .. } if above(seen.clients, profile) =>
        {
            seen.clients = Some(profile);
        }
        Line::Recovery { id, .. } if above(seen.recovery, id) => seen.recovery = Some(id),
        Line::Interface { .. }
        | Line::Rank { .. }
        | Line::Clients { .. }
        | Line::Recovery { .. } =>
        {
            return Err(fail(ErrorKind::Order));
        }
        Line::ShutdownGraceMax(_) if seen.shutdown_grace_max_ms.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::ShutdownGraceMax(ms) => seen.shutdown_grace_max_ms = Some(ms),
        Line::MachineConfig(_) if seen.machine_config.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::MachineConfig(admit) => seen.machine_config = Some(admit),
        Line::MachineTrust(_) if seen.machine_trust.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::MachineTrust(count) => seen.machine_trust = Some(count),
        Line::OwnerTrust(_) if seen.owner_trust.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::OwnerTrust(count) => seen.owner_trust = Some(count),
        Line::Ceiling {
            of: Ceiling::Sections,
            ..
        } if seen.machine_sections.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::Ceiling {
            of: Ceiling::Sections,
            names,
        } => seen.machine_sections = Some(names),
        Line::Ceiling {
            of: Ceiling::ProfileFields,
            ..
        } if seen.machine_profile_fields.is_some() =>
        {
            return Err(fail(ErrorKind::Repeated));
        }
        Line::Ceiling {
            of: Ceiling::ProfileFields,
            names,
        } => seen.machine_profile_fields = Some(names),
    }
    Ok(())
}

/// [`policy::step`] takes `entry` into `seen` as
/// [`policy_step_reading`] does: the same refusal, or the same state after
/// it.
pub(crate) fn policy_step_holds<'a>(seen: &Seen<'a>, entry: Entry<'a>)
{
    let mut got = *seen;
    let mut read = *seen;
    let taken = policy::step(&mut got, entry);
    assert_eq!(
        taken,
        policy_step_reading(&mut read, entry),
        "a policy line misread"
    );
    if taken.is_ok()
    {
        assert_eq!(got, read, "a policy line kept another state");
    }
}

/// The lines of image policy `text` states, each read by
/// [`policy_line_reading`], the text taken.
fn policy_lines(text: &str) -> impl Iterator<Item = Line<'_>>
{
    svc_grammar::entries(text)
        .filter_map(Result::ok)
        .filter_map(|entry| policy_line_reading(entry.key, entry.value).ok())
}

/// An admission of provisioning statements as the formats document states it:
/// the `machine-config` value, the `machine-config.trust` and
/// `owner-trust.trust` counts, and the `machine-config.sections` and
/// `machine-config.profile-fields` lists.
type Admission<'a> = (&'a str, u64, u64, &'a str, &'a str);

/// The clamp and the admission image policy `bytes` states, by the formats
/// document: the text of the alphabet, then each line read in order; the
/// ceiling when no line sets the clamp; with a `machine-config` line its
/// value, the two counts, 0 where no line sets one, and the two ceiling
/// lists, empty where no line sets one; a count or a list with no
/// `machine-config` line refused at line 0.
fn policy_reading(bytes: &[u8]) -> Result<(u64, Option<Admission<'_>>), Error>
{
    let text = text_reading(bytes)?;
    let mut seen = Seen::default();
    for entry in svc_grammar::entries(text)
    {
        let entry = entry.map_err(|MissingEquals(line)| Error {
            line,
            kind: ErrorKind::NoSeparator,
        })?;
        policy_step_reading(&mut seen, entry)?;
    }
    let bounds = (
        seen.machine_trust,
        seen.owner_trust,
        seen.machine_sections,
        seen.machine_profile_fields,
    );
    let machine = match (seen.machine_config, bounds)
    {
        (Some(admit), (trust, owner, sections, fields)) => Some((
            admit,
            trust.unwrap_or(0),
            owner.unwrap_or(0),
            sections.unwrap_or(""),
            fields.unwrap_or(""),
        )),
        (None, (None, None, None, None)) => None,
        (None, _) =>
        {
            return Err(Error {
                line: 0,
                kind: ErrorKind::WithoutAdmit,
            });
        }
    };
    Ok((
        seen.shutdown_grace_max_ms
            .unwrap_or(ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS),
        machine,
    ))
}

/// `got`, [`policy::decode`] of image policy `bytes`, takes the policy
/// as [`policy_reading`] reads it, and a taken admission's pins are those
/// its `machine-config` line lists, in order, and it admits the local root
/// exactly when the line's second word is `local`.
fn decoded_holds(bytes: &[u8], got: Result<Policy<'_>, Error>)
{
    assert_eq!(
        got.map(|policy| (
            policy.shutdown_grace_max_ms,
            policy.machine.map(|machine| (
                machine.admit,
                machine.trust,
                machine.owner_trust,
                machine.sections,
                machine.profile_fields
            ))
        )),
        policy_reading(bytes),
        "a policy misread"
    );
    if let Ok(Some(machine)) = got.map(|policy| policy.machine)
    {
        let (pins, count) = machine.pins();
        let listed = words(machine.admit).skip(1).filter_map(pin_reading);
        assert!(
            pins.get(..count)
                .is_some_and(|pins| pins.iter().copied().eq(listed)),
            "the admitted pins misread"
        );
        assert_eq!(
            machine.local(),
            words(machine.admit).nth(1) == Some(b"local".as_slice()),
            "the local root's admission misread"
        );
        let listed = |list: &str, name: &str| words(list).any(|word| word == name.as_bytes());
        for section in ["grants", "profiles", "spaces", "trust"]
        {
            assert_eq!(
                machine.admits_section(section),
                listed(machine.sections, section),
                "a section's admission misread"
            );
        }
        for field in MACHINE_PROFILE_FIELDS.iter().chain(&["seeds", "owner"])
        {
            assert_eq!(
                machine.admits_profile_field(field),
                listed(machine.profile_fields, field),
                "a profile field's admission misread"
            );
        }
    }
}

/// The interfaces and ranks a policy's answers are checked over: the first
/// of each, so a check grows with the input, not with its square.
const ANSWERS_CHECKED: usize = 16;

/// Each line of image policy `text`, up to the first that does not read
/// or is refused, read as [`policy_line_holds`] and [`policy_step_holds`]
/// state.
fn policy_steps_hold(text: &str)
{
    let mut seen = Seen::default();
    for entry in svc_grammar::entries(text)
    {
        let Ok(entry) = entry
        else
        {
            break;
        };
        policy_line_holds(entry.key, entry.value);
        policy_step_holds(&seen, entry);
        if policy::step(&mut seen, entry).is_err()
        {
            break;
        }
    }
}

/// [`policy::decode`] takes image policy `bytes` as [`policy_reading`]
/// does, each of its lines as [`policy_line_holds`] and
/// [`policy_step_holds`] state; and a taken policy answers as its lines
/// state: its interfaces, in order, with their lists; an interface opens a
/// profile exactly when the interface's line lists it; a profile's rank is
/// its line's, or 0. Returns the taken policy.
pub(crate) fn policy_holds(bytes: &[u8]) -> Option<Policy<'_>>
{
    let got = policy::decode(bytes);
    decoded_holds(bytes, got);
    let text = core::str::from_utf8(bytes).ok()?;
    policy_steps_hold(text);
    let policy = got.ok()?;
    let interfaces = || {
        policy_lines(text).filter_map(|line| match line
        {
            Line::Interface { id, profiles } => Some((id, profiles)),
            Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Clients { .. }
            | Line::Recovery { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => None,
        })
    };
    let mut answered = policy.interfaces();
    for (id, profiles) in interfaces()
    {
        let next = answered.next();
        assert!(
            next.is_some_and(|(got_id, got_profiles)| got_id == id
                && got_profiles.map(str::as_bytes).eq(words(profiles))),
            "an interface answered with another list"
        );
    }
    assert!(
        answered.next().is_none(),
        "an interface no line binds answered"
    );
    let listed = || {
        interfaces()
            .flat_map(|(_, profiles)| words(profiles))
            .filter_map(|word| core::str::from_utf8(word).ok())
    };
    for (id, profiles) in interfaces().take(ANSWERS_CHECKED)
    {
        for profile in listed().take(ANSWERS_CHECKED)
        {
            assert_eq!(
                policy.binds(id, profile),
                words(profiles).any(|listed| listed == profile.as_bytes()),
                "an interface opens a profile its line does not list"
            );
        }
    }
    let ranked = |profile: &str| {
        policy_lines(text)
            .find_map(|line| match line
            {
                Line::Rank {
                    profile: ranked,
                    rank,
                } if ranked == profile => Some(rank),
                Line::Interface { .. }
                | Line::Rank { .. }
                | Line::ShutdownGraceMax(_)
                | Line::Clients { .. }
                | Line::Recovery { .. }
                | Line::MachineConfig(_)
                | Line::MachineTrust(_)
                | Line::OwnerTrust(_)
                | Line::Ceiling { .. } => None,
            })
            .unwrap_or(0)
    };
    let rank_lines = policy_lines(text).filter_map(|line| match line
    {
        Line::Rank { profile, .. } => Some(profile),
        Line::Interface { .. }
        | Line::ShutdownGraceMax(_)
        | Line::Clients { .. }
        | Line::Recovery { .. }
        | Line::MachineConfig(_)
        | Line::MachineTrust(_)
        | Line::OwnerTrust(_)
        | Line::Ceiling { .. } => None,
    });
    for profile in listed().chain(rank_lines).take(ANSWERS_CHECKED)
    {
        assert_eq!(policy.rank(profile), ranked(profile), "a rank misread");
    }
    admits_holds(&policy, text);
    recovery_holds(&policy, text);
    Some(policy)
}

/// A taken policy, of the text `text`, gives an interface the recovery
/// console its `recovery.<id>` line names and none without one, and names a
/// profile a recovery console exactly when such a line names it; checked over
/// the first ids and names the interface and recovery lines hold.
fn recovery_holds(policy: &Policy<'_>, text: &str)
{
    let recovery_lines = || {
        policy_lines(text).filter_map(|line| match line
        {
            Line::Recovery { id, profile } => Some((id, profile)),
            Line::Interface { .. }
            | Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Clients { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => None,
        })
    };
    let names = || {
        policy_lines(text)
            .flat_map(|line| match line
            {
                Line::Recovery { id, profile } => [Some(id), Some(profile)],
                Line::Interface { id, .. } => [Some(id), None],
                Line::Rank { .. }
                | Line::ShutdownGraceMax(_)
                | Line::Clients { .. }
                | Line::MachineConfig(_)
                | Line::MachineTrust(_)
                | Line::OwnerTrust(_)
                | Line::Ceiling { .. } => [None, None],
            })
            .flatten()
            .take(ANSWERS_CHECKED)
    };
    for name in names()
    {
        assert_eq!(
            policy.recovery(name),
            recovery_lines().find_map(|(id, profile)| (id == name).then_some(profile)),
            "an interface given another recovery console"
        );
        assert_eq!(
            policy.recovers_any(name),
            recovery_lines().any(|(_, profile)| profile == name),
            "a recovery console misread"
        );
    }
}

/// A taken policy, of the text `text`, admits a client to a server exactly
/// when the server's `clients.<profile>` line lists it; checked over the
/// first names the clients lines hold.
fn admits_holds(policy: &Policy<'_>, text: &str)
{
    let clients_lines = || {
        policy_lines(text).filter_map(|line| match line
        {
            Line::Clients { profile, clients } => Some((profile, clients)),
            Line::Interface { .. }
            | Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Recovery { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => None,
        })
    };
    let candidates = || {
        clients_lines()
            .flat_map(|(server, clients)| core::iter::once(server.as_bytes()).chain(words(clients)))
            .filter_map(|word| core::str::from_utf8(word).ok())
            .take(ANSWERS_CHECKED)
    };
    for server in candidates()
    {
        for client in candidates()
        {
            let admitted = clients_lines().any(|(profile, clients)| {
                profile == server && words(clients).any(|listed| listed == client.as_bytes())
            });
            assert_eq!(
                policy.admits(server, client),
                admitted,
                "a client admitted against its server's line"
            );
        }
    }
}

/// How the line `key = value` of a file of `kind` reads by the formats
/// document's § Image grants and § Image policy: the refusal of a key other
/// than `grant`, and in the ceiling `machine-grant`; of a value whose first
/// word is no identifier, whose second is no entry, that has no word after
/// them, or a word after them `app_manifest::ask` does not take (each a
/// value refusal of the line's key); and of asks not strictly ascending, in
/// word order. Else the identifier, the entry and the scope: the machine
/// scope for `machine-grant`, the system scope for `grant`.
fn grant_line_reading<'a>(
    kind: grants::Kind,
    key: &str,
    value: &'a str,
) -> Result<(&'a [u8], &'a [u8], grants::Scope), ErrorKind>
{
    let (scope, name) = match key
    {
        "grant" => (grants::Scope::System, "grant"),
        "machine-grant" if kind == grants::Kind::Ceiling =>
        {
            (grants::Scope::Machine, "machine-grant")
        }
        _ => return Err(ErrorKind::UnknownKey),
    };
    let bad = ErrorKind::Value(name);
    let mut all = words(value);
    let identifier = all
        .next()
        .filter(|word| objsig::app::ident::is_identifier(word))
        .ok_or(bad)?;
    let entry = all
        .next()
        .filter(|word| objsig::app::ident::is_entry_name(word))
        .ok_or(bad)?;
    let mut last: Option<&[u8]> = None;
    for word in all
    {
        if app_manifest::ask(word).is_err()
        {
            return Err(bad);
        }
        if last.is_some_and(|last| word <= last)
        {
            return Err(ErrorKind::Order);
        }
        last = Some(word);
    }
    last.map(|_| (identifier, entry, scope)).ok_or(bad)
}

/// [`grants::ask_step`] judges the ask `token` of a `grant` line after
/// `last` as [`grant_line_reading`] judges a word after the one before it.
pub(crate) fn ask_step_holds(last: Option<&str>, token: &str)
{
    let read = if app_manifest::ask(token.as_bytes()).is_err()
    {
        Err(ErrorKind::Value("grant"))
    }
    else if last.is_some_and(|last| token.as_bytes() <= last.as_bytes())
    {
        Err(ErrorKind::Order)
    }
    else
    {
        Ok(())
    };
    assert_eq!(
        grants::ask_step(grants::GRANT_KEY, last, token),
        read,
        "an ask misjudged"
    );
}

/// [`grants::line`] reads `key = value` in a file of `kind` as
/// [`grant_line_reading`] does: the same refusal, or the same identifier,
/// entry and scope with the asks of the words after them, in order.
pub(crate) fn grant_line_holds(kind: grants::Kind, key: &str, value: &str)
{
    let got = grants::line(kind, key, value);
    let read = grant_line_reading(kind, key, value);
    let same = match (got, read)
    {
        (Ok(grant), Ok((identifier, entry, scope))) =>
        {
            grant.identifier.as_bytes() == identifier
                && grant.entry.as_bytes() == entry
                && grant.scope == scope
                && grant.asks().eq(words(value)
                    .skip(2)
                    .filter_map(|word| app_manifest::ask(word).ok()))
        }
        (Err(got), Err(read)) => got == read,
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
    };
    assert!(same, "a grant line misread");
    if key == grants::GRANT_KEY
    {
        let before = core::iter::once(None).chain(value::tokens(value).skip(2).map(Some));
        for (token, last) in value::tokens(value).skip(2).zip(before)
        {
            ask_step_holds(last, token);
        }
    }
}

/// What the line `entry` of a file of `kind` does to `seen`:
/// [`grant_line_reading`]'s refusal; the refusal of an identifier, entry and
/// scope not above the last line's, the identifier compared first and the
/// system scope below the machine scope; else they are made the last.
pub(crate) fn grants_step_reading<'a>(
    kind: grants::Kind,
    seen: &mut grants::Seen<'a>,
    entry: Entry<'a>,
) -> Result<(), Error>
{
    let fail = |kind| Error {
        line: entry.line,
        kind,
    };
    let (identifier, name, scope) =
        grant_line_reading(kind, entry.key, entry.value).map_err(fail)?;
    if let Some((last_identifier, last_name, last_scope)) = seen.last
    {
        let machine = |scope| scope == grants::Scope::Machine;
        let above = match identifier.cmp(last_identifier.as_bytes())
        {
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Equal => match name.cmp(last_name.as_bytes())
            {
                core::cmp::Ordering::Greater => true,
                core::cmp::Ordering::Equal => machine(scope) && !machine(last_scope),
                core::cmp::Ordering::Less => false,
            },
            core::cmp::Ordering::Less => false,
        };
        if !above
        {
            return Err(fail(ErrorKind::Order));
        }
    }
    let text = |word: &'a [u8]| core::str::from_utf8(word).unwrap_or_default();
    seen.last = Some((text(identifier), text(name), scope));
    Ok(())
}

/// [`grants::step`] takes `entry` of a file of `kind` into `seen` as
/// [`grants_step_reading`] does: the same refusal, or the same state after
/// it.
pub(crate) fn grants_step_holds<'a>(kind: grants::Kind, seen: &grants::Seen<'a>, entry: Entry<'a>)
{
    let mut got = *seen;
    let mut read = *seen;
    let taken = grants::step(kind, &mut got, entry);
    assert_eq!(
        taken,
        grants_step_reading(kind, &mut read, entry),
        "a grants line misread"
    );
    if taken.is_ok()
    {
        assert_eq!(got, read, "a grants line kept another state");
    }
}

/// How the file `bytes` of `kind` named `name` reads by the formats
/// document: the refusal of a name not of the name form at line 0, then the
/// text of the alphabet, then each line read in order.
fn grants_reading(kind: grants::Kind, name: &[u8], bytes: &[u8]) -> Result<(), Error>
{
    if !objsig::app::ident::is_entry_name(name)
    {
        return Err(Error {
            line: 0,
            kind: ErrorKind::Name,
        });
    }
    let text = text_reading(bytes)?;
    let mut seen = grants::Seen::default();
    for entry in svc_grammar::entries(text)
    {
        let entry = entry.map_err(|MissingEquals(line)| Error {
            line,
            kind: ErrorKind::NoSeparator,
        })?;
        grants_step_reading(kind, &mut seen, entry)?;
    }
    Ok(())
}

/// The decoder of `kind` takes the file `bytes` named `name` as
/// [`grants_reading`] does, each of its lines as [`grant_line_holds`] and
/// [`grants_step_holds`] state, and [`grants::decode`] or, for the ceiling
/// named [`grants::CEILING_NAME`], [`grants::decode_ceiling`] alike; and
/// what it takes answers as its lines state: every line in order, and for
/// each of the first [`ANSWERS_CHECKED`] lines' identifiers and entries and
/// each scope, the line of exactly that key that names both. Returns what it
/// took.
pub(crate) fn grants_holds<'a>(
    kind: grants::Kind,
    name: &'a [u8],
    bytes: &'a [u8],
) -> Option<Grants<'a>>
{
    let got = grants::decode_kind(kind, name, bytes);
    assert_eq!(
        got.map(|_| ()),
        grants_reading(kind, name, bytes),
        "grants misread"
    );
    match kind
    {
        grants::Kind::Grants => assert_eq!(grants::decode(name, bytes), got, "grants misread"),
        grants::Kind::Ceiling if name == grants::CEILING_NAME.as_bytes() =>
        {
            assert_eq!(grants::decode_ceiling(bytes), got, "a ceiling misread");
        }
        grants::Kind::Ceiling =>
        {}
    }
    let text = core::str::from_utf8(bytes).ok()?;
    let mut seen = grants::Seen::default();
    for entry in svc_grammar::entries(text)
    {
        let Ok(entry) = entry
        else
        {
            break;
        };
        grant_line_holds(kind, entry.key, entry.value);
        grants_step_holds(kind, &seen, entry);
        if grants::step(kind, &mut seen, entry).is_err()
        {
            break;
        }
    }
    let taken = got.ok()?;
    assert_eq!(taken.profile.as_bytes(), name, "grants of another profile");
    let stated = || svc_grammar::entries(text).filter_map(Result::ok);
    let key_of = |scope| match scope
    {
        grants::Scope::System => grants::GRANT_KEY,
        grants::Scope::Machine => grants::MACHINE_GRANT_KEY,
    };
    assert!(
        taken
            .lines()
            .map(|grant| (grant.identifier, grant.entry, key_of(grant.scope)))
            .eq(stated().filter_map(|entry| {
                let mut all = value::tokens(entry.value);
                Some((all.next()?, all.next()?, entry.key))
            })),
        "grants listed other lines"
    );
    let pairs = || {
        taken
            .lines()
            .map(|grant| (grant.identifier, grant.entry))
            .take(ANSWERS_CHECKED)
    };
    for (identifier, _) in pairs()
    {
        for (_, entry) in pairs()
        {
            for scope in [grants::Scope::System, grants::Scope::Machine]
            {
                let line = stated().find(|stated| {
                    let mut all = words(stated.value);
                    stated.key == key_of(scope)
                        && all.next() == Some(identifier.as_bytes())
                        && all.next() == Some(entry.as_bytes())
                });
                assert_eq!(
                    taken
                        .bound(scope, identifier, entry)
                        .map(|grant| grant.asks().count()),
                    line.map(|stated| words(stated.value).count().saturating_sub(2)),
                    "an entry granted another line's asks"
                );
            }
            assert_eq!(
                taken.for_entry(identifier, entry),
                taken.bound(grants::Scope::System, identifier, entry),
                "an entry's grant is not its system scope's line"
            );
        }
    }
    Some(taken)
}

/// [`policy::check_profile`] refuses `profile` as bound at boot exactly
/// when it starts at boot and a line of image policy `policy_bytes`
/// (decoded as `policy`) lets an interface open it or names it a recovery
/// console, and else as a recovery console with owner storage exactly when
/// such a line names it and it uses owner storage.
fn check_profile_holds(profile: &Profile<'_>, policy: &Policy<'_>, policy_bytes: &[u8])
{
    let Ok(text) = core::str::from_utf8(policy_bytes)
    else
    {
        return;
    };
    let bound = policy_lines(text).any(|line| match line
    {
        Line::Interface { profiles, .. } =>
        {
            words(profiles).any(|listed| listed == profile.name.as_bytes())
        }
        Line::Rank { .. }
        | Line::ShutdownGraceMax(_)
        | Line::Clients { .. }
        | Line::Recovery { .. }
        | Line::MachineConfig(_)
        | Line::MachineTrust(_)
        | Line::OwnerTrust(_)
        | Line::Ceiling { .. } => false,
    });
    let recovery = policy_lines(text).any(|line| match line
    {
        Line::Recovery {
            profile: recovery, ..
        } => recovery == profile.name,
        Line::Interface { .. }
        | Line::Rank { .. }
        | Line::ShutdownGraceMax(_)
        | Line::Clients { .. }
        | Line::MachineConfig(_)
        | Line::MachineTrust(_)
        | Line::OwnerTrust(_)
        | Line::Ceiling { .. } => false,
    });
    assert_eq!(
        policy::check_profile(profile, policy),
        if profile.start == Start::Boot && (bound || recovery)
        {
            Err(Conflict::BootProfileBound)
        }
        else if recovery && profile.persist == Persist::Owner
        {
            Err(Conflict::RecoveryUsesOwnerStorage)
        }
        else
        {
            Ok(())
        },
        "a boot profile judged against its binding"
    );
}

/// [`policy::shutdown_grace_ms`] gives the least of the profile's
/// `hangup_grace`, the policy's `shutdown_grace_max` and the ceiling less
/// the destroy margin.
fn shutdown_grace_holds(profile: &Profile<'_>, policy: &Policy<'_>)
{
    let terms = [
        profile.hangup_grace_ms,
        policy.shutdown_grace_max_ms,
        ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS - policy::SHUTDOWN_DESTROY_MARGIN_MS,
    ];
    let grace = policy::shutdown_grace_ms(profile, policy);
    assert!(
        terms.iter().all(|&term| grace <= term) && terms.contains(&grace),
        "a shutdown grace not the least of its terms"
    );
}

#[cfg(test)]
mod tests
{
    use std::path::Path;

    use super::*;
    use crate::profile::LogScope;

    /// The checked-in fuzz inputs of the kinds given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/sessiond-config");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(dir) = std::fs::read_dir(root.join(kind))
            else
            {
                continue;
            };
            for entry in dir
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    #[test]
    fn every_checked_in_fuzz_input_holds_the_decoders_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            sessiond_config_holds(bytes);
        }
    }

    /// The profile, the policy and the grants `input` holds, each when
    /// taken.
    fn taken(input: &[u8]) -> (Option<Profile<'_>>, Option<Policy<'_>>, Option<Grants<'_>>)
    {
        let (selector, rest) = input.split_first().unwrap();
        let name = NAMES[usize::from(*selector) % NAMES.len()];
        let mut parts = rest.split(|&b| b == 0);
        let profile = parts.next().unwrap();
        let policy = parts.next().unwrap_or(rest);
        let grants = parts.next().unwrap_or(rest);
        (
            profile::decode(name.as_bytes(), profile).ok(),
            policy::decode(policy).ok(),
            grants::decode(name.as_bytes(), grants).ok(),
        )
    }

    // Defect caught: seeds that no longer reach a taken profile that sets
    // `administration` to machine and the refusal of a value outside the key's
    // form, so the fuzz target never reaches the key.
    #[test]
    fn the_seeds_reach_administration()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        assert!(seeds.iter().any(|seed| {
            taken(seed)
                .0
                .is_some_and(|p| p.administration == Administration::Machine)
        }));
        assert!(seeds.iter().any(|seed| {
            let (selector, rest) = seed.split_first().unwrap();
            let name = NAMES[usize::from(*selector) % NAMES.len()];
            let text = rest.split(|&b| b == 0).next().unwrap();
            profile::decode(name.as_bytes(), text).map_err(|e| e.kind)
                == Err(ErrorKind::Value("administration"))
        }));
    }

    // Defect caught: a seed of `log_scope` or `unsealed` that lost its
    // selector byte, so its first key is misread and no taken profile sets
    // the key.
    #[test]
    fn the_seeds_reach_log_scope_and_unsealed()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let profiles = || seeds.iter().filter_map(|seed| taken(seed).0);
        assert!(profiles().any(|p| matches!(p.log_scope(), LogScope::Sessions(_))));
        assert!(profiles().any(|p| p.unsealed));
    }

    // Defect caught: seeds that no longer reach a taken profile of each
    // preset, a restarting server, a policy that binds and ranks, a boot
    // profile judged against a policy, grants of several lines and asks, a
    // server's endpoints, a client's uses, a policy that admits clients, a
    // recovery console judged with and without owner storage, a machine
    // admission bounding the sections and profile fields, or one admitting
    // the local root with pins and without, so the fuzz target starts from
    // refusals alone.
    #[test]
    fn the_seeds_reach_each_preset_a_restart_a_binding_policy_and_grants()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let all: Vec<_> = seeds.iter().map(|seed| taken(seed)).collect();
        assert!(
            all.iter()
                .any(|(_, _, grants)| grants.is_some_and(|grants| {
                    grants.lines().count() > 1
                        && grants.lines().any(|grant| grant.asks().count() > 1)
                }))
        );
        let pairs: Vec<_> = all
            .iter()
            .map(|(profile, policy, _)| (*profile, *policy))
            .collect();
        let profiles = || pairs.iter().filter_map(|(profile, _)| profile.as_ref());
        assert!(profiles().any(|p| p.preset == Preset::Interactive && p.start == Start::Open));
        assert!(profiles().any(|p| p.restart.is_some()));
        assert!(profiles().any(|p| p.requires().count() > 0 && p.memory_max.is_some()));
        assert!(
            profiles().any(|p| p.endpoints().count() > 1 && p.endpoints().any(|d| d.rights != 0))
        );
        assert!(profiles().any(|p| p.uses().count() > 1 && p.uses().any(|u| u.rights != 0)));
        assert!(pairs.iter().any(|(_, policy)| policy.is_some_and(|policy| {
            policy.admits("base", "console") && !policy.admits("console", "base")
        })));
        assert!(pairs.iter().any(|(_, policy)| policy.is_some_and(|policy| {
            policy.interfaces().count() > 1 && policy.rank("console") > 0
        })));
        assert!(pairs.iter().any(|(profile, policy)| {
            profile.is_some_and(|p| p.start == Start::Boot)
                && policy.is_some_and(|policy| policy.interfaces().count() > 0)
        }));
        let recovery = |persist| {
            pairs.iter().any(|(profile, policy)| {
                profile.is_some_and(|p| {
                    p.persist == persist
                        && policy.is_some_and(|policy| {
                            policy.recovers_any(p.name) && policy.recovery("console").is_some()
                        })
                })
            })
        };
        assert!(recovery(Persist::None));
        assert!(recovery(Persist::Owner));
        assert!(pairs.iter().any(|(_, policy)| {
            policy
                .and_then(|policy| policy.machine)
                .is_some_and(|machine| {
                    machine.admits_section("spaces") && machine.admits_profile_field("sets")
                })
        }));
        // The local root admitted beside pins, and alone.
        let local = |pins: bool| {
            pairs.iter().any(|(_, policy)| {
                policy
                    .and_then(|policy| policy.machine)
                    .is_some_and(|machine| machine.local() && (machine.pins().1 > 0) == pins)
            })
        };
        assert!(local(true) && local(false));
    }

    // Defect caught: seeds that no longer reach a grants ceiling taken with
    // a line of each scope for one entry, or a machine-grant line a grants
    // file refuses, so the search starts from no input that reads the
    // ceiling's second key.
    // Defect caught: seeds that no longer reach a spaces file taken, so the
    // fuzz target starts the spaces decoder from refusals alone.
    #[test]
    fn the_seeds_reach_a_spaces_file_taken()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        assert!(seeds.iter().any(|seed| {
            let third = seed
                .get(1..)
                .unwrap_or_default()
                .split(|&b| b == 0)
                .nth(2)
                .unwrap_or_default();
            crate::spaces::decode(third).is_ok_and(|spaces| spaces.spaces().count() > 1)
        }));
    }

    #[test]
    fn the_seeds_reach_a_ceiling_of_both_scopes()
    {
        let parts = |seed: &[u8]| -> Vec<u8> {
            let rest = seed.split_first().map_or(&[][..], |(_, rest)| rest);
            let mut parts = rest.split(|&b| b == 0);
            let _ = parts.next();
            let _ = parts.next();
            parts.next().unwrap_or(rest).to_vec()
        };
        let seeds: Vec<Vec<u8>> = fuzz_inputs(&["seeds"]).iter().map(|s| parts(s)).collect();
        assert!(seeds.iter().any(|bytes| {
            grants::decode_ceiling(bytes).is_ok_and(|ceiling| {
                ceiling.lines().any(|grant| {
                    grant.scope == grants::Scope::Machine
                        && ceiling
                            .bound(grants::Scope::System, grant.identifier, grant.entry)
                            .is_some()
                })
            }) && grants::decode(b"p", bytes).is_err()
        }));
    }
}
