// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/value.rs

//! The value forms the formats share: a name, a list of names, a decimal, a
//! size, a time, `yes` or `no`, and a list of pins. Each reader takes the value
//! `svc-grammar` trimmed and answers `None` (or a [`ListFault`]) for a
//! value outside its form; none allocates, and each reads its value once.

/// The longest time a time field takes, in milliseconds: one hour.
///
/// Every time field (`hangup_grace`, `restart_backoff`,
/// `shutdown_grace_max`) is a wait sessiond keeps for one session or one
/// profile, so a bound far above any wait a person or a shutdown would sit
/// through costs nothing and keeps each sum and product of times in a `u64`.
pub const TIME_MAX_MS: u64 = 3_600_000;

/// Bytes in a mebibyte, the unit of the size form's `M`.
const MIB: u64 = 1 << 20;

/// Bytes in a gibibyte, the unit of the size form's `G`.
const GIB: u64 = 1 << 30;

/// Whether `byte` is of the formats' alphabet: printable ASCII, a tab, CR
/// or LF.
#[must_use]
pub fn is_text_byte(byte: u8) -> bool
{
    matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

/// Whether `bytes` are one line of text, what a key's value is in a file's
/// line and in a record: printable ASCII, a tab or a space, no CR or LF.
#[must_use]
pub fn is_line(bytes: &[u8]) -> bool
{
    bytes
        .iter()
        .all(|&byte| is_text_byte(byte) && !matches!(byte, b'\n' | b'\r'))
}

/// Whether `name` is of the name form, a profile's name and an interface's
/// id: an app's entry name (`objsig::app::ident::is_entry_name`), 1 to
/// `objsig::app::ident::ENTRY_NAME_MAX` bytes of `a` to `z`, `0` to `9`,
/// `.`, `_`, `+` and `-`, the first a letter or a digit.
#[must_use]
pub fn is_name(name: &[u8]) -> bool
{
    objsig::app::ident::is_entry_name(name)
}

/// Whether `byte` separates the words of a value: a space or a tab.
#[must_use]
pub fn is_separator(byte: u8) -> bool
{
    matches!(byte, b' ' | b'\t')
}

/// The words of a value, its runs of bytes between spaces and tabs, read
/// byte by byte so the walk never decodes a character.
#[derive(Clone, Debug)]
pub struct Tokens<'a>
{
    /// The value after the last word taken.
    rest: &'a str,
}

impl<'a> Tokens<'a>
{
    /// The value after the words taken so far.
    #[must_use]
    pub fn rest(&self) -> &'a str
    {
        self.rest
    }
}

/// The words of `value` ([`Tokens`]).
#[must_use]
pub fn tokens(value: &str) -> Tokens<'_>
{
    Tokens { rest: value }
}

impl<'a> Iterator for Tokens<'a>
{
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str>
    {
        let bytes = self.rest.as_bytes();
        let Some(start) = bytes.iter().position(|&byte| !is_separator(byte))
        else
        {
            self.rest = "";
            return None;
        };
        let end = bytes
            .iter()
            .skip(start)
            .position(|&byte| is_separator(byte))
            .map_or(bytes.len(), |len| start.saturating_add(len));
        let word = self.rest.get(start..end)?;
        self.rest = self.rest.get(end..)?;
        Some(word)
    }
}

/// Why a list of names or of pins is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListFault
{
    /// The list holds no word, or a word that is not of its form.
    Form,
    /// A word is not above the one before it, byte for byte.
    Order,
}

/// Check that `value` is a list of names: one or more tokens, each of the
/// name form ([`is_name`]), strictly ascending byte for byte, so none
/// repeats; each word judged by [`name_step`].
///
/// # Errors
/// The first [`ListFault`] of the list.
pub fn names(value: &str) -> Result<(), ListFault>
{
    let mut last: Option<&str> = None;
    for token in tokens(value)
    {
        name_step(last, token)?;
        last = Some(token);
    }
    last.map(|_| ()).ok_or(ListFault::Form)
}

/// Judge the word `token` of a list after the word `last` before it, if
/// any: of the name form, and above `last` byte for byte.
///
/// # Errors
/// [`ListFault::Form`] for a word not of the name form, else
/// [`ListFault::Order`] for one not above `last`.
pub fn name_step(last: Option<&str>, token: &str) -> Result<(), ListFault>
{
    if !is_name(token.as_bytes())
    {
        return Err(ListFault::Form);
    }
    if last.is_some_and(|last| last.as_bytes() >= token.as_bytes())
    {
        return Err(ListFault::Order);
    }
    Ok(())
}

/// The number `digits` writes in decimal: one or more ASCII digits, no
/// leading zero but in `0` itself, and a value that fits a `u64`; read one
/// digit at a time by [`digit`].
#[must_use]
pub fn decimal(digits: &[u8]) -> Option<u64>
{
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0'))
    {
        return None;
    }
    digits
        .iter()
        .try_fold(0u64, |number, &byte| digit(number, byte))
}

/// The number the decimal `number` writes with the digit `byte` after it:
/// `None` when `byte` is no digit or the number leaves a `u64`.
#[must_use]
pub fn digit(number: u64, byte: u8) -> Option<u64>
{
    if !byte.is_ascii_digit()
    {
        return None;
    }
    number
        .checked_mul(10)?
        .checked_add(u64::from(byte.wrapping_sub(b'0')))
}

/// The bytes the size `value` writes: a decimal of at least 1 ([`decimal`])
/// followed by `M` (mebibytes) or `G` (gibibytes), scaled by [`scale`].
#[must_use]
pub fn size(value: &[u8]) -> Option<u64>
{
    let (&unit, digits) = value.split_last()?;
    scale(decimal(digits)?, unit)
}

/// The bytes `count` of the unit `unit` (`M` or `G`) make: `None` for
/// another unit, a count of 0, or a product that leaves a `u64`.
#[must_use]
pub fn scale(count: u64, unit: u8) -> Option<u64>
{
    let unit = match unit
    {
        b'M' => MIB,
        b'G' => GIB,
        _ => return None,
    };
    if count == 0
    {
        return None;
    }
    count.checked_mul(unit)
}

/// The milliseconds the time `value` writes: a decimal ([`decimal`])
/// followed by `ms` or `s`, in milliseconds by [`milliseconds`].
#[must_use]
pub fn time_ms(value: &[u8]) -> Option<u64>
{
    if let Some(digits) = value.strip_suffix(b"ms")
    {
        return milliseconds(decimal(digits)?, 1);
    }
    milliseconds(decimal(value.strip_suffix(b"s")?)?, 1000)
}

/// `count` units of `unit_ms` milliseconds each, in milliseconds: `None`
/// past [`TIME_MAX_MS`].
#[must_use]
pub fn milliseconds(count: u64, unit_ms: u64) -> Option<u64>
{
    count.checked_mul(unit_ms).filter(|&ms| ms <= TIME_MAX_MS)
}

/// The digits of the pin form: a root's 64-byte pin
/// (docs/signing.md § Trust Store), two lowercase hexadecimal digits per
/// byte, the first byte first, each byte's high digit first.
pub const PIN_DIGITS: usize = 128;

/// The value of the lowercase hexadecimal digit `byte`: `None` for a byte
/// that is none, an uppercase letter among them, so a pin has one spelling.
#[must_use]
pub fn hex_digit(byte: u8) -> Option<u8>
{
    match byte
    {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// The pin `token` spells: exactly [`PIN_DIGITS`] digits of
/// [`hex_digit`]; `None` for any other token.
#[must_use]
pub fn pin(token: &[u8]) -> Option<[u8; 64]>
{
    if token.len() != PIN_DIGITS
    {
        return None;
    }
    let mut pin = [0u8; 64];
    for (byte, &[high, low]) in pin.iter_mut().zip(token.as_chunks::<2>().0)
    {
        *byte = hex_digit(high)?.checked_shl(4)? | hex_digit(low)?;
    }
    Some(pin)
}

/// Check that `value` is a list of pins: one or more tokens, each of the
/// pin form ([`pin`]), strictly ascending byte for byte, so none repeats;
/// each word judged by [`pin_step`]. Returns the number of pins.
///
/// # Errors
/// The first [`ListFault`] of the list.
pub fn pins(value: &str) -> Result<usize, ListFault>
{
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for token in tokens(value)
    {
        pin_step(last, token)?;
        last = Some(token);
        count = count.saturating_add(1);
    }
    last.map(|_| count).ok_or(ListFault::Form)
}

/// Judge the word `token` of a list of pins after the word `last` before
/// it, if any: of the pin form, and above `last` byte for byte.
///
/// # Errors
/// [`ListFault::Form`] for a word not of the pin form, else
/// [`ListFault::Order`] for one not above `last`.
pub fn pin_step(last: Option<&str>, token: &str) -> Result<(), ListFault>
{
    if pin(token.as_bytes()).is_none()
    {
        return Err(ListFault::Form);
    }
    if last.is_some_and(|last| last.as_bytes() >= token.as_bytes())
    {
        return Err(ListFault::Order);
    }
    Ok(())
}

/// Whether `value` says yes (`yes`) or no (`no`); `None` for any other.
#[must_use]
pub fn yes_no(value: &[u8]) -> Option<bool>
{
    match value
    {
        b"yes" => Some(true),
        b"no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a leading zero, a sign, a space or an overflow read as a
    // number, so two spellings name one value or a wrapped one is taken.
    #[test]
    fn a_decimal_has_one_spelling_and_fits_a_u64()
    {
        assert_eq!(decimal(b"0"), Some(0));
        assert_eq!(decimal(b"4294967295"), Some(u64::from(u32::MAX)));
        assert_eq!(decimal(b"18446744073709551615"), Some(u64::MAX));
        for bad in [
            &b""[..],
            b"00",
            b"01",
            b"+1",
            b"-1",
            b"1 ",
            b"1a",
            b"18446744073709551616",
        ]
        {
            assert_eq!(decimal(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    // Defect caught: a size read in the wrong unit, a zero size taken, or one
    // whose bytes overflow wrapped.
    #[test]
    fn a_size_is_a_positive_count_of_its_unit()
    {
        assert_eq!(size(b"1M"), Some(MIB));
        assert_eq!(size(b"512M"), Some(512 * MIB));
        assert_eq!(size(b"2G"), Some(2 * GIB));
        assert_eq!(size(b"17179869183G"), Some(17_179_869_183 * GIB));
        for bad in [
            &b""[..],
            b"M",
            b"0M",
            b"1",
            b"1K",
            b"1m",
            b"1 M",
            b"17179869184G",
        ]
        {
            assert_eq!(size(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    // Defect caught: seconds read as milliseconds, or a time past the bound
    // taken, so a grace or a backoff is a thousand times off or unbounded.
    #[test]
    fn a_time_is_milliseconds_or_seconds_within_the_bound()
    {
        assert_eq!(time_ms(b"0ms"), Some(0));
        assert_eq!(time_ms(b"0s"), Some(0));
        assert_eq!(time_ms(b"250ms"), Some(250));
        assert_eq!(time_ms(b"5s"), Some(5000));
        assert_eq!(time_ms(b"3600s"), Some(TIME_MAX_MS));
        assert_eq!(time_ms(b"3600000ms"), Some(TIME_MAX_MS));
        for bad in [
            &b""[..],
            b"5",
            b"s",
            b"ms",
            b"05s",
            b"3601s",
            b"3600001ms",
            b"5 s",
            b"5m",
            b"99999999999999999999s",
        ]
        {
            assert_eq!(time_ms(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    // Defect caught: an empty list, a repeated name, or a name out of form
    // taken, so a binding or an order names nothing or one profile twice.
    #[test]
    fn a_name_list_is_one_or_more_ascending_names()
    {
        assert_eq!(names("console"), Ok(()));
        assert_eq!(names("a  b\tc.d"), Ok(()));
        assert_eq!(names(""), Err(ListFault::Form));
        assert_eq!(names("a Bad"), Err(ListFault::Form));
        assert_eq!(names("a -b"), Err(ListFault::Form));
        assert_eq!(names("b a"), Err(ListFault::Order));
        assert_eq!(names("a a"), Err(ListFault::Order));
    }
}

#[cfg(kani)]
pub(crate) mod proofs
{
    //! The value readers proved in the induction form (docs/testing.md
    //! § Bounded verification, Parser proofs): a decimal's digit step from
    //! any number, the scale of a size and the milliseconds of a time from
    //! any count, and a list's word after any word, each one step with no
    //! loop of its reader's own; and each reader on every value of up to a few
    //! bytes, which reaches its every branch apart from those steps: the empty
    //! value, a leading zero, a digit after a digit, each unit and suffix, a
    //! byte that is none, and a list of none, of a separator alone and of one
    //! word. The loop over a decimal's digits
    //! (`Iterator::try_fold`) and the walk of a value's words ([`Tokens`])
    //! are the drivers the replay test and the fuzz target check through
    //! `property::decimal_holds` and `property::tokens_holds` on every line.

    use crate::property;

    /// The first `len` bytes of a symbolic array of `N`, `len` any up to `N`.
    fn prefix<const N: usize>(bytes: &[u8; N]) -> &[u8]
    {
        let len: usize = kani::any();
        kani::assume(len <= N);
        bytes.get(..len).unwrap_or_default()
    }

    /// One digit after any number: the step of a decimal's loop.
    #[kani::proof]
    fn digit_holds_from_any_number()
    {
        property::digit_holds(kani::any(), kani::any());
    }

    /// Any count of either unit, or of another byte.
    #[kani::proof]
    fn scale_holds_on_any_count()
    {
        property::scale_holds(kani::any(), kani::any());
    }

    /// Any count of milliseconds or of seconds.
    #[kani::proof]
    fn milliseconds_holds_on_any_count()
    {
        let unit_ms = if kani::any() { 1 } else { 1000 };
        property::milliseconds_holds(kani::any(), unit_ms);
    }

    /// Every decimal of up to 3 bytes: none, one digit, a leading zero, and a
    /// digit after a digit, each byte any.
    #[kani::proof]
    #[kani::unwind(5)]
    fn decimal_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::decimal_holds(prefix(&bytes));
    }

    /// Every size of up to 3 bytes: none, a unit alone, and a digit or two
    /// before any last byte.
    #[kani::proof]
    #[kani::unwind(5)]
    fn size_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::size_holds(prefix(&bytes));
    }

    /// Every time of up to 4 bytes: each suffix alone and after a digit or
    /// two, `ms` read as `m` then `s` included.
    #[kani::proof]
    #[kani::unwind(6)]
    fn time_holds_on_every_value_of_up_to_4_bytes()
    {
        let bytes: [u8; 4] = kani::any();
        property::time_holds(prefix(&bytes));
    }

    /// A symbolic string of up to `N` bytes, each printable ASCII, a tab or
    /// a space: the formats' alphabet within a line.
    pub(crate) fn text<const N: usize>(bytes: &[u8; N]) -> &str
    {
        let value = prefix(bytes);
        kani::assume(
            value
                .iter()
                .all(|&b| b == b'\t' || (b' '..=b'~').contains(&b)),
        );
        core::str::from_utf8(value).unwrap_or_default()
    }

    /// Any byte as a pin's digit: the step of a pin's loop, whose 128 digits
    /// the policy line's harnesses read on constant pins.
    #[kani::proof]
    fn hex_digit_holds_from_any_byte()
    {
        property::hex_digit_holds(kani::any());
    }

    /// One word of a list after any word of up to 2 bytes or none: a word of
    /// up to 3 bytes, in and out of the name form, below, equal to and above
    /// the one before it, and a prefix of it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn name_step_holds_from_any_word()
    {
        let last: [u8; 2] = kani::any();
        let token: [u8; 3] = kani::any();
        let last = if kani::any() { Some(text(&last)) } else { None };
        property::name_step_holds(last, text(&token));
    }

    /// Every list of up to 1 byte: none, a separator alone, and one word of
    /// one byte; the step from one word to the next is
    /// [`name_step_holds_from_any_word`]'s.
    #[kani::proof]
    #[kani::unwind(3)]
    fn names_holds_on_every_value_of_up_to_1_byte()
    {
        let bytes: [u8; 1] = kani::any();
        property::names_holds(text(&bytes));
    }
}
