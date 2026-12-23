// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/endpoints.rs

//! The entries of a profile's `endpoints` and `uses` lists
//! (services/sessiond/docs/configuration.md § Image profiles): the endpoints
//! a server session serves, each with the rights a client's badge on it may
//! carry, and the endpoints a session is a client of, each with the rights
//! its badge carries (docs/session-supervision.md § Per-session endpoints).
//!
//! An endpoint is named `<profile>:<endpoint>` system-wide, the server's
//! profile then the endpoint's name. The server's RECV arrives in its leader's
//! granted table under `:<endpoint>`, which no profile's name begins. Under
//! `<profile>:<endpoint>` a client's leader is given its SEND when the server's
//! `endpoint_restart` is `keep`, and when it is `revoke` a resolver, a SEND on
//! sessiond's resolve endpoint on which `RESOLVE_ENDPOINT` returns that SEND
//! (`ipc::sessiond_labels`). A right is a bit of the badge's rights field
//! (`ipc::badge`), written as its number.

use crate::ErrorKind;
use crate::value::{self, tokens};

/// The most endpoints one profile declares (docs/limits.md).
pub const ENDPOINTS_MAX: usize = 8;

/// The most endpoints one profile uses (docs/limits.md).
pub const USES_MAX: usize = 8;

/// The entries of an app leader's granted table that sessiond fills unasked:
/// the services layer's two held capabilities, the resolver of the session's
/// view service, and each name of `process_abi::FLOOR_NAMES`. sessiond asserts
/// at build time that its entries fit (docs/limits.md).
pub const LEADER_GRANTS_RESERVED: usize = 4;

/// The most `endpoints` and `uses` entries one profile states together: what
/// an app leader's granted table holds past [`LEADER_GRANTS_RESERVED`].
pub const LEADER_GRANTS_MAX: usize = process_abi::GRANTED_MAX - LEADER_GRANTS_RESERVED;

const _: () = assert!(
    LEADER_GRANTS_RESERVED < process_abi::GRANTED_MAX,
    "the entries sessiond fills unasked leave an app leader's granted table no room"
);

/// The highest right number: a badge's rights field holds
/// `ipc::badge::RIGHTS_BITS` rights.
pub const RIGHT_MAX: u32 = ipc::badge::RIGHTS_BITS - 1;

/// The longest `<profile>:<endpoint>`: the name a client's SEND, or its
/// resolver, arrives under in its leader's granted table
/// (`process_abi::GRANTED_NAME_MAX`).
pub const ENDPOINT_NAME_MAX: usize = process_abi::GRANTED_NAME_MAX;

/// The byte between an entry's parts.
pub const SEPARATOR: u8 = b':';

/// The byte between the rights of an entry.
pub const RIGHTS_SEPARATOR: u8 = b'+';

/// The key whose entries [`declared`] reads.
pub const ENDPOINTS_KEY: &str = "endpoints";

/// The key whose entries [`used`] reads.
pub const USES_KEY: &str = "uses";

/// One entry of `endpoints`: `<endpoint>` or `<endpoint>:<rights>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declared<'a>
{
    /// The endpoint's name, of the name form.
    pub endpoint: &'a str,
    /// The rights a client's badge on it may carry, one bit per right; 0
    /// when the entry names none.
    pub rights: u16,
}

/// One entry of `uses`: `<profile>:<endpoint>` or
/// `<profile>:<endpoint>:<rights>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Used<'a>
{
    /// `<profile>:<endpoint>`, the name the session's SEND arrives under, or
    /// its resolver when the server's `endpoint_restart` is `revoke`.
    pub name: &'a str,
    /// The server's profile.
    pub profile: &'a str,
    /// The endpoint's name in that profile's `endpoints`.
    pub endpoint: &'a str,
    /// The rights the badge of the session's SEND carries, one bit per right; 0
    /// when the entry names none. A resolver's badge carries the entry's index
    /// instead, and its `RESOLVE_ENDPOINT` returns the SEND with these rights.
    pub rights: u16,
}

/// `text` split at its first `byte`: the part before it, and the part
/// after it when there is one. Read byte by byte, so the split never
/// searches for a character.
fn split_at_byte(text: &str, byte: u8) -> (&str, Option<&str>)
{
    match text.as_bytes().iter().position(|&b| b == byte)
    {
        Some(at) => (
            text.get(..at).unwrap_or_default(),
            text.get(at.saturating_add(1)..),
        ),
        None => (text, None),
    }
}

/// The rights `text` writes: one or more right numbers joined by `+`, each
/// judged by [`right_step`] after the one before it; one bit per right.
#[must_use]
pub fn rights(text: &str) -> Option<u16>
{
    let mut mask: u16 = 0;
    let mut last: Option<u32> = None;
    let mut rest = Some(text);
    while let Some(part) = rest
    {
        let (right, after) = split_at_byte(part, RIGHTS_SEPARATOR);
        let right = right_step(last, right)?;
        mask |= 1u16.checked_shl(right)?;
        last = Some(right);
        rest = after;
    }
    Some(mask)
}

/// The right `part` writes after the right `last` before it, if any: a
/// decimal of at most [`RIGHT_MAX`], above `last`.
#[must_use]
pub fn right_step(last: Option<u32>, part: &str) -> Option<u32>
{
    let right = value::decimal(part.as_bytes())
        .and_then(|r| u32::try_from(r).ok())
        .filter(|&r| r <= RIGHT_MAX)?;
    if last.is_some_and(|last| last >= right)
    {
        return None;
    }
    Some(right)
}

/// The rights after an entry's name, `rest` the text after its separator;
/// 0 for no rights part.
fn rights_part(rest: Option<&str>) -> Option<u16>
{
    rest.map_or(Some(0), rights)
}

/// Read `word` as an entry of `endpoints`.
#[must_use]
pub fn declared(word: &str) -> Option<Declared<'_>>
{
    let (endpoint, rest) = split_at_byte(word, SEPARATOR);
    if !value::is_name(endpoint.as_bytes())
    {
        return None;
    }
    Some(Declared {
        endpoint,
        rights: rights_part(rest)?,
    })
}

/// Read `word` as an entry of `uses`: its `<profile>:<endpoint>` at most
/// [`ENDPOINT_NAME_MAX`] bytes.
#[must_use]
pub fn used(word: &str) -> Option<Used<'_>>
{
    let (profile, rest) = split_at_byte(word, SEPARATOR);
    let (endpoint, rights) = split_at_byte(rest?, SEPARATOR);
    if !value::is_name(profile.as_bytes()) || !value::is_name(endpoint.as_bytes())
    {
        return None;
    }
    let len = profile.len().checked_add(1)?.checked_add(endpoint.len())?;
    if len > ENDPOINT_NAME_MAX
    {
        return None;
    }
    Some(Used {
        name: word.get(..len)?,
        profile,
        endpoint,
        rights: rights_part(rights)?,
    })
}

/// Why an entry of a profile's `endpoints` or `uses` is refused, read
/// by [`endpoint_step`] and [`use_step`]; [`EntryFault::kind`] is the
/// error of its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryFault
{
    /// The list holds no entry, an entry out of form or too long, or one
    /// past the most it holds.
    Form,
    /// An entry is not above the one before it, byte for byte.
    Order,
    /// A `uses` entry names the profile itself.
    SelfUses,
}

impl EntryFault
{
    /// The error of a line of the key `key` refused for this fault.
    #[must_use]
    pub fn kind(self, key: &'static str) -> ErrorKind
    {
        match self
        {
            Self::Form => ErrorKind::Value(key),
            Self::Order => ErrorKind::Order,
            Self::SelfUses => ErrorKind::SelfUses,
        }
    }
}

/// Check that `value` is the `endpoints` of the profile `profile`
/// ([`endpoints_list`]).
///
/// # Errors
/// The [`EntryFault::kind`] of the list's fault.
pub fn check_endpoints(value: &str, profile: &str) -> Result<(), ErrorKind>
{
    endpoints_list(value, profile).map_err(|fault| fault.kind(ENDPOINTS_KEY))
}

/// Judge `value` as the `endpoints` of the profile `profile`: one or more
/// entries, each judged by [`endpoint_step`] after the ones before it.
///
/// # Errors
/// [`EntryFault::Form`] for no entry, and the first fault of
/// [`endpoint_step`].
pub fn endpoints_list(value: &str, profile: &str) -> Result<(), EntryFault>
{
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for word in tokens(value)
    {
        last = Some(endpoint_step(last, count, word, profile)?);
        count = count.saturating_add(1);
    }
    last.map(|_| ()).ok_or(EntryFault::Form)
}

/// Judge the word `word` of the `endpoints` of the profile `profile`,
/// after `count` entries whose last names the endpoint `last`: an entry
/// ([`declared`]) short enough that `<profile>:<endpoint>` is at most
/// [`ENDPOINT_NAME_MAX`] bytes, its endpoint above `last`, and one of at
/// most [`ENDPOINTS_MAX`]; the endpoint it names.
///
/// # Errors
/// [`EntryFault::Form`] for an entry out of form or too long, or one too
/// many; [`EntryFault::Order`] for an entry not above the one before.
pub fn endpoint_step<'a>(
    last: Option<&str>,
    count: usize,
    word: &'a str,
    profile: &str,
) -> Result<&'a str, EntryFault>
{
    let entry = declared(word).ok_or(EntryFault::Form)?;
    let len = profile
        .len()
        .saturating_add(1)
        .saturating_add(entry.endpoint.len());
    if len > ENDPOINT_NAME_MAX
    {
        return Err(EntryFault::Form);
    }
    if last.is_some_and(|last| last.as_bytes() >= entry.endpoint.as_bytes())
    {
        return Err(EntryFault::Order);
    }
    if count >= ENDPOINTS_MAX
    {
        return Err(EntryFault::Form);
    }
    Ok(entry.endpoint)
}

/// Check that `value` is the `uses` of the profile `profile`
/// ([`uses_list`]).
///
/// # Errors
/// The [`EntryFault::kind`] of the list's fault.
pub fn check_uses(value: &str, profile: &str) -> Result<(), ErrorKind>
{
    uses_list(value, profile).map_err(|fault| fault.kind(USES_KEY))
}

/// Judge `value` as the `uses` of the profile `profile`: one or more
/// entries, each judged by [`use_step`] after the ones before it.
///
/// # Errors
/// [`EntryFault::Form`] for no entry, and the first fault of [`use_step`].
pub fn uses_list(value: &str, profile: &str) -> Result<(), EntryFault>
{
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for word in tokens(value)
    {
        last = Some(use_step(last, count, word, profile)?);
        count = count.saturating_add(1);
    }
    last.map(|_| ()).ok_or(EntryFault::Form)
}

/// Judge the word `word` of the `uses` of the profile `profile`, after
/// `count` entries whose last is `last`, its `<profile>:<endpoint>`: an
/// entry ([`used`]) naming a profile other than `profile`, above `last`,
/// and one of at most [`USES_MAX`]; its `<profile>:<endpoint>`.
///
/// # Errors
/// [`EntryFault::Form`] for an entry out of form or one too many;
/// [`EntryFault::SelfUses`] for an entry naming `profile`;
/// [`EntryFault::Order`] for an entry not above the one before.
pub fn use_step<'a>(
    last: Option<&str>,
    count: usize,
    word: &'a str,
    profile: &str,
) -> Result<&'a str, EntryFault>
{
    let entry = used(word).ok_or(EntryFault::Form)?;
    if entry.profile == profile
    {
        return Err(EntryFault::SelfUses);
    }
    if last.is_some_and(|last| last.as_bytes() >= entry.name.as_bytes())
    {
        return Err(EntryFault::Order);
    }
    if count >= USES_MAX
    {
        return Err(EntryFault::Form);
    }
    Ok(entry.name)
}

/// The entries of a validated `endpoints` list, in its order.
pub fn declared_entries(value: &str) -> impl Iterator<Item = Declared<'_>>
{
    tokens(value).filter_map(declared)
}

/// The entries of a validated `uses` list, in its order.
pub fn used_entries(value: &str) -> impl Iterator<Item = Used<'_>>
{
    tokens(value).filter_map(used)
}

#[cfg(kani)]
mod proofs
{
    //! The readers of the entries of `endpoints` and `uses` and of their
    //! lists, proved in the induction form (docs/testing.md § Bounded
    //! verification, Parser proofs): a right after any right, and an entry of
    //! a list after any entries before it, each one step with no loop of its
    //! list's own; and each reader on every value of a few bytes, which
    //! reaches its every branch apart from those steps: rights of none, one
    //! and two rights and a separator alone; an entry with and without each
    //! separator; a list of none, of a separator alone and of one entry,
    //! which for `uses`, whose shortest entry is 3 bytes, is an entry out of
    //! form, so the replay test and the fuzz target check its accept path. The
    //! loops over a rights text's rights (`rights`) and over a list's words
    //! (`check_endpoints`, `check_uses`) drive the steps; the walk of a
    //! value's words (`crate::value::Tokens`) and the decimal reader are
    //! proved in `crate::value`, and the replay test and the fuzz target
    //! check the drivers through the `property` checks on every line.

    use super::{ENDPOINT_NAME_MAX, ENDPOINTS_KEY, EntryFault, USES_KEY};
    use crate::property;
    use crate::value::proofs::text;

    /// A profile's name of [`ENDPOINT_NAME_MAX`] bytes, of which a harness
    /// takes a prefix of any length.
    const LONG: &str = "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp";

    /// One right after any right or none: a part of up to 2 bytes, none, a
    /// digit, a leading zero, and the decimals on each side of the highest
    /// right, below, equal to and above the one before it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn right_step_holds_from_any_right()
    {
        let bytes: [u8; 2] = kani::any();
        let last = if kani::any() { Some(kani::any()) } else { None };
        property::right_step_holds(last, text(&bytes));
    }

    /// Every rights text of up to 3 bytes: none, one right, two rights of a
    /// byte each, and a separator alone and at either end; the step from one
    /// right to the next is [`right_step_holds_from_any_right`]'s.
    #[kani::proof]
    #[kani::unwind(5)]
    fn rights_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::rights_holds(text(&bytes));
    }

    /// Every `endpoints` entry of up to 3 bytes: a name with and without a
    /// separator, and a right after it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn declared_holds_on_every_word_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::declared_holds(text(&bytes));
    }

    /// Every `uses` entry of up to 4 bytes: each separator, and the empty
    /// rights after the second; a right after it, which takes 5 bytes, is
    /// [`used_holds_on_an_entry_with_a_right_of_1_byte`]'s.
    #[kani::proof]
    #[kani::unwind(6)]
    fn used_holds_on_every_word_of_up_to_4_bytes()
    {
        let bytes: [u8; 4] = kani::any();
        property::used_holds(text(&bytes));
    }

    /// The `uses` entry `p:e:` with any byte of the formats' alphabet after
    /// it: a right, so that `used` passes its rights part on, and a rights
    /// part out of form; the rights themselves are
    /// [`rights_holds_on_every_value_of_up_to_3_bytes`]'s.
    #[kani::proof]
    #[kani::unwind(7)]
    fn used_holds_on_an_entry_with_a_right_of_1_byte()
    {
        let right: u8 = kani::any();
        kani::assume(right == b'\t' || (b' '..=b'~').contains(&right));
        let bytes = [b'p', b':', b'e', b':', right];
        property::used_holds(core::str::from_utf8(&bytes).unwrap_or_default());
    }

    /// One `endpoints` word of up to 3 bytes after any count of entries,
    /// the last naming any endpoint of up to 2 bytes or none, of a profile
    /// of any length up to [`ENDPOINT_NAME_MAX`]: an entry in and out of
    /// form, below, equal to and above the one before it, with its
    /// `<profile>:<endpoint>` on each side of the longest, and one past the
    /// most a profile declares.
    #[kani::proof]
    #[kani::unwind(5)]
    fn endpoint_step_holds_from_any_state()
    {
        let last: [u8; 2] = kani::any();
        let word: [u8; 3] = kani::any();
        let last = if kani::any() { Some(text(&last)) } else { None };
        let len: usize = kani::any();
        kani::assume(len <= ENDPOINT_NAME_MAX);
        let profile = LONG.get(..len).unwrap_or_default();
        property::endpoint_step_holds(last, kani::any(), text(&word), profile);
    }

    /// One `uses` word of up to 3 bytes after any count of entries, the
    /// last any `<profile>:<endpoint>` of a byte each, any prefix of one, or
    /// none, of the profile `p`: an entry in and out of form, naming `p`
    /// and another profile, below, equal to and above the one before it, and
    /// one past the most a profile uses.
    #[kani::proof]
    #[kani::unwind(5)]
    fn use_step_holds_from_any_state()
    {
        let mut last: [u8; 3] = kani::any();
        last[1] = b':';
        let word: [u8; 3] = kani::any();
        let last = if kani::any() { Some(text(&last)) } else { None };
        property::use_step_holds(last, kani::any(), text(&word), "p");
    }

    /// Every `endpoints` list of up to 1 byte of the profile `p`: none, a
    /// separator alone, and one entry; the step from one entry to the next is
    /// [`endpoint_step_holds_from_any_state`]'s.
    #[kani::proof]
    #[kani::unwind(3)]
    fn endpoints_list_holds_on_every_value_of_up_to_1_byte()
    {
        let bytes: [u8; 1] = kani::any();
        property::endpoints_list_holds(text(&bytes), "p");
    }

    /// Each fault's error, under either key: the bound covers the
    /// comparison of the key `endpoints`, 9 bytes.
    #[kani::proof]
    #[kani::unwind(10)]
    fn entry_fault_kind_holds_on_each_fault()
    {
        let fault = match kani::any::<u8>()
        {
            0 => EntryFault::Form,
            1 => EntryFault::Order,
            _ => EntryFault::SelfUses,
        };
        let key = if kani::any() { ENDPOINTS_KEY } else { USES_KEY };
        property::entry_fault_kind_holds(fault, key);
    }

    /// Every `uses` list of up to 1 byte of the profile `p`: none, a
    /// separator alone, and an entry out of form; the step from one entry to
    /// the next is [`use_step_holds_from_any_state`]'s.
    #[kani::proof]
    #[kani::unwind(3)]
    fn uses_list_holds_on_every_value_of_up_to_1_byte()
    {
        let bytes: [u8; 1] = kani::any();
        property::uses_list_holds(text(&bytes), "p");
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a right past the badge's field, a repeated or
    // unordered right, or an empty part taken, so a badge carries a right no
    // profile wrote, or two spellings name one set.
    #[test]
    fn rights_are_ascending_numbers_of_the_badge_field()
    {
        assert_eq!(rights("0"), Some(1));
        assert_eq!(rights("0+3+11"), Some(1 | 8 | 0x800));
        for bad in ["", "12", "1+1", "3+2", "+1", "1+", "01", "a", "1 +2"]
        {
            assert_eq!(rights(bad), None, "{bad:?}");
        }
    }

    // Defect caught: an endpoint entry with a name out of form or an empty
    // rights part taken.
    #[test]
    fn an_endpoint_entry_is_a_name_and_its_rights()
    {
        assert_eq!(
            declared("echo"),
            Some(Declared {
                endpoint: "echo",
                rights: 0
            })
        );
        assert_eq!(declared("echo:0+1").map(|d| d.rights), Some(3));
        for bad in ["", ":0", "Echo", "echo:", "echo:0:1", "echo:x"]
        {
            assert_eq!(declared(bad), None, "{bad:?}");
        }
    }

    // Defect caught: a use with one part, a name out of form, or a name too
    // long to arrive under in the leader's granted table.
    #[test]
    fn a_used_entry_names_a_profile_and_its_endpoint()
    {
        let entry = used("srv:echo:1").unwrap();
        assert_eq!(
            (entry.name, entry.profile, entry.endpoint, entry.rights),
            ("srv:echo", "srv", "echo", 2)
        );
        assert_eq!(used("srv:echo").map(|u| u.rights), Some(0));
        let long = format!("{}:{}", "p".repeat(32), "e".repeat(31));
        assert_eq!(used(&long).map(|u| u.name.len()), Some(ENDPOINT_NAME_MAX));
        let longer = format!("{}:{}", "p".repeat(32), "e".repeat(32));
        assert_eq!(used(&longer), None);
        for bad in [
            "srv",
            "srv:",
            ":echo",
            "srv:Echo",
            "srv:echo:",
            "srv:echo:1:2",
        ]
        {
            assert_eq!(used(bad), None, "{bad:?}");
        }
    }

    // Defect caught: an endpoint declared twice, out of order, past the
    // most a profile holds, or too long for a client to name.
    #[test]
    fn endpoints_are_few_ascending_and_nameable()
    {
        assert_eq!(check_endpoints("a b:1 c", "srv"), Ok(()));
        assert_eq!(
            check_endpoints("", "srv"),
            Err(ErrorKind::Value(ENDPOINTS_KEY))
        );
        assert_eq!(check_endpoints("b a", "srv"), Err(ErrorKind::Order));
        assert_eq!(check_endpoints("a a:1", "srv"), Err(ErrorKind::Order));
        let nine = "a b c d e f g h i";
        assert_eq!(
            check_endpoints(nine, "srv"),
            Err(ErrorKind::Value(ENDPOINTS_KEY))
        );
        assert_eq!(check_endpoints(&nine[..15], "srv"), Ok(()));
        let profile = "p".repeat(32);
        assert_eq!(check_endpoints(&"e".repeat(31), &profile), Ok(()));
        assert_eq!(
            check_endpoints(&"e".repeat(32), &profile),
            Err(ErrorKind::Value(ENDPOINTS_KEY))
        );
    }

    // Defect caught: a session using its own profile's endpoint, one use
    // named twice, or more uses than its entry holds.
    #[test]
    fn uses_are_few_ascending_and_never_the_profiles_own()
    {
        assert_eq!(check_uses("a:x b:x:0 b:y", "c"), Ok(()));
        assert_eq!(check_uses("a:x c:y", "c"), Err(ErrorKind::SelfUses));
        assert_eq!(check_uses("b:x a:x", "c"), Err(ErrorKind::Order));
        assert_eq!(check_uses("a:x a:x:1", "c"), Err(ErrorKind::Order));
        assert_eq!(check_uses("", "c"), Err(ErrorKind::Value(USES_KEY)));
        let nine = "a:a a:b a:c a:d a:e a:f a:g a:h a:i";
        assert_eq!(check_uses(nine, "c"), Err(ErrorKind::Value(USES_KEY)));
        let entries: Vec<_> = used_entries("a:x b:x:0").map(|u| u.name).collect();
        assert_eq!(entries, ["a:x", "b:x"]);
        let declared: Vec<_> = declared_entries("a b:1").map(|d| d.rights).collect();
        assert_eq!(declared, [0, 2]);
    }
}
