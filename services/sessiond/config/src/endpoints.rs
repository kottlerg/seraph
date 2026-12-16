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
//! profile then the endpoint's name; a client's SEND arrives in its leader's
//! named rounds under that name, and the server's RECV under
//! `:<endpoint>`, which no profile's name begins. A right is a bit of the
//! badge's rights field (`ipc::badge`), written as its number.

use crate::ErrorKind;
use crate::value::{self, tokens};

/// The most endpoints one profile declares (docs/limits.md).
pub const ENDPOINTS_MAX: usize = 8;

/// The most endpoints one profile uses (docs/limits.md).
pub const USES_MAX: usize = 8;

/// The highest right number: a badge's rights field holds
/// `ipc::badge::RIGHTS_BITS` rights.
pub const RIGHT_MAX: u32 = ipc::badge::RIGHTS_BITS - 1;

/// The longest `<profile>:<endpoint>`: the name a client's SEND arrives
/// under in its leader's named rounds (`ipc::bootstrap::NAME_MAX`).
pub const ENDPOINT_NAME_MAX: usize = ipc::bootstrap::NAME_MAX;

/// The byte between an entry's parts.
pub const SEPARATOR: char = ':';

/// The byte between the rights of an entry.
pub const RIGHTS_SEPARATOR: char = '+';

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
    /// `<profile>:<endpoint>`, the name the SEND arrives under.
    pub name: &'a str,
    /// The server's profile.
    pub profile: &'a str,
    /// The endpoint's name in that profile's `endpoints`.
    pub endpoint: &'a str,
    /// The rights the session's badge carries, one bit per right; 0 when
    /// the entry names none.
    pub rights: u16,
}

/// The rights `text` writes: one or more right numbers, each a decimal of
/// at most [`RIGHT_MAX`], joined by `+` and strictly ascending; one bit
/// per right.
#[must_use]
pub fn rights(text: &str) -> Option<u16>
{
    let mut mask: u16 = 0;
    let mut last: Option<u32> = None;
    for right in text.split(RIGHTS_SEPARATOR)
    {
        let right = value::decimal(right.as_bytes())
            .and_then(|r| u32::try_from(r).ok())
            .filter(|&r| r <= RIGHT_MAX)?;
        if last.is_some_and(|last| last >= right)
        {
            return None;
        }
        last = Some(right);
        mask |= 1u16.checked_shl(right)?;
    }
    Some(mask)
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
    let (endpoint, rest) = match word.split_once(SEPARATOR)
    {
        Some((endpoint, rest)) => (endpoint, Some(rest)),
        None => (word, None),
    };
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
    let (profile, rest) = word.split_once(SEPARATOR)?;
    let (endpoint, rights) = match rest.split_once(SEPARATOR)
    {
        Some((endpoint, rights)) => (endpoint, Some(rights)),
        None => (rest, None),
    };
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

/// Check that `value` is the `endpoints` of the profile `profile`: one to
/// [`ENDPOINTS_MAX`] entries ([`declared`]), strictly ascending by the
/// endpoint's name, each short enough that `<profile>:<endpoint>` is at most
/// [`ENDPOINT_NAME_MAX`] bytes.
///
/// # Errors
/// [`ErrorKind::Value`] for an entry out of form or too long, no entry, or
/// too many; [`ErrorKind::Order`] for an entry not above the one before.
pub fn check_endpoints(value: &str, profile: &str) -> Result<(), ErrorKind>
{
    let bad = ErrorKind::Value(ENDPOINTS_KEY);
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for word in tokens(value)
    {
        let entry = declared(word).ok_or(bad)?;
        let len = profile
            .len()
            .saturating_add(1)
            .saturating_add(entry.endpoint.len());
        if len > ENDPOINT_NAME_MAX
        {
            return Err(bad);
        }
        if last.is_some_and(|last| last.as_bytes() >= entry.endpoint.as_bytes())
        {
            return Err(ErrorKind::Order);
        }
        count = count.saturating_add(1);
        if count > ENDPOINTS_MAX
        {
            return Err(bad);
        }
        last = Some(entry.endpoint);
    }
    last.map(|_| ()).ok_or(bad)
}

/// Check that `value` is the `uses` of the profile `profile`: one to
/// [`USES_MAX`] entries ([`used`]), strictly ascending by their
/// `<profile>:<endpoint>`, none naming `profile` itself.
///
/// # Errors
/// [`ErrorKind::Value`] for an entry out of form, no entry, or too many;
/// [`ErrorKind::SelfUses`] for an entry naming `profile`;
/// [`ErrorKind::Order`] for an entry not above the one before.
pub fn check_uses(value: &str, profile: &str) -> Result<(), ErrorKind>
{
    let bad = ErrorKind::Value(USES_KEY);
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for word in tokens(value)
    {
        let entry = used(word).ok_or(bad)?;
        if entry.profile == profile
        {
            return Err(ErrorKind::SelfUses);
        }
        if last.is_some_and(|last| last.as_bytes() >= entry.name.as_bytes())
        {
            return Err(ErrorKind::Order);
        }
        count = count.saturating_add(1);
        if count > USES_MAX
        {
            return Err(bad);
        }
        last = Some(entry.name);
    }
    last.map(|_| ()).ok_or(bad)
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
    //! lists proved on every value of a few bytes (docs/testing.md § Bounded
    //! verification, Parser proofs): rights of none, one and two rights and
    //! a separator alone; an entry with and without each separator; a list of
    //! none, one and two entries. The walk of a value's words
    //! (`crate::value::Tokens`) and the decimal reader are proved in
    //! `crate::value`; the replay test and the fuzz target check the longer
    //! values through the `property` checks on every line.

    use crate::property;
    use crate::value::proofs::text;

    /// Every rights text of up to 3 bytes.
    #[kani::proof]
    #[kani::unwind(5)]
    fn rights_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::rights_holds(text(&bytes));
    }

    /// Every `endpoints` entry of up to 3 bytes.
    #[kani::proof]
    #[kani::unwind(5)]
    fn declared_holds_on_every_word_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::declared_holds(text(&bytes));
    }

    /// Every `uses` entry of up to 5 bytes: each separator, and the rights
    /// after the second.
    #[kani::proof]
    #[kani::unwind(7)]
    fn used_holds_on_every_word_of_up_to_5_bytes()
    {
        let bytes: [u8; 5] = kani::any();
        property::used_holds(text(&bytes));
    }

    /// Every `endpoints` list of up to 3 bytes of the profile `p`: none, one
    /// entry, and two of one byte each.
    #[kani::proof]
    #[kani::unwind(5)]
    fn endpoints_list_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
        property::endpoints_list_holds(text(&bytes), "p");
    }

    /// Every `uses` list of up to 3 bytes of the profile `p`: none and one
    /// entry, its own profile's among them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn uses_list_holds_on_every_value_of_up_to_3_bytes()
    {
        let bytes: [u8; 3] = kani::any();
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
    // long to arrive under in the named rounds taken.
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
