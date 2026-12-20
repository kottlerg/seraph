// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/origin.rs

//! A history entry's owner key: the origin class and the owner of the
//! endpoint its sender wrote on, fixed when logd retains the entry
//! (`services/logd/docs/sinks.md` § Session origin). logd's retention
//! counts the history's bytes by it, the persistent store keeps it with each
//! record, and the console format's `origin` field shows it.

use ipc::log_labels::{Class, OwnerId};

/// An entry's origin class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OriginClass
{
    /// No origin is known: a previous boot's record from a persistent-store
    /// ring of layout 1, which kept none.
    None,
    /// The system's origin: a sender on the master log endpoint, the
    /// kernel's lines, and init-logd's relayed entries.
    System,
    /// A session of the interactive class (`Class::Interactive`).
    Interactive,
    /// A session of the server class (`Class::Server`).
    Server,
}

impl OriginClass
{
    /// The class's code in a persistent-store record.
    #[must_use]
    pub const fn wire(self) -> u8
    {
        match self
        {
            Self::None => 0,
            Self::System => 1,
            Self::Interactive => 2,
            Self::Server => 3,
        }
    }

    /// The class a record's code names; `None` for a code past 3.
    #[must_use]
    pub const fn of_wire(code: u8) -> Option<Self>
    {
        match code
        {
            0 => Some(Self::None),
            1 => Some(Self::System),
            2 => Some(Self::Interactive),
            3 => Some(Self::Server),
            _ => None,
        }
    }

    /// The class of a session of `class`.
    #[must_use]
    pub const fn of_session(class: Class) -> Self
    {
        match class
        {
            Class::Interactive => Self::Interactive,
            Class::Server => Self::Server,
        }
    }

    /// The session class this class names; `None` for the system's and for
    /// no origin.
    #[must_use]
    pub const fn session(self) -> Option<Class>
    {
        match self
        {
            Self::Interactive => Some(Class::Interactive),
            Self::Server => Some(Class::Server),
            Self::None | Self::System => None,
        }
    }
}

/// An entry's owner key: its origin class and its owner's id, all zeros for
/// the system's origin and for no origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerKey
{
    /// The origin class.
    pub class: OriginClass,
    /// The owner's id (`ipc::log_labels::OwnerId`), as its bytes.
    pub owner: [u8; 16],
}

/// The system's owner key, [`OwnerKey::SYSTEM`]: the key of a slot of the
/// system's origin, which is the origin a slot has unless it is made of
/// another.
impl Default for OwnerKey
{
    fn default() -> Self
    {
        Self::SYSTEM
    }
}

impl OwnerKey
{
    /// The system's origin.
    pub const SYSTEM: Self = Self {
        class: OriginClass::System,
        owner: [0; 16],
    };

    /// No origin.
    pub const NONE: Self = Self {
        class: OriginClass::None,
        owner: [0; 16],
    };

    /// Whether the key is one an entry can have: a session's class with any
    /// owner, or the system's origin or no origin with an owner of all zeros.
    #[must_use]
    pub fn is_well_formed(&self) -> bool
    {
        self.class.session().is_some() || self.owner == [0; 16]
    }

    /// The key of a session of `class` and `owner`.
    #[must_use]
    pub const fn of_session(class: Class, owner: OwnerId) -> Self
    {
        Self {
            class: OriginClass::of_session(class),
            owner: owner.0,
        }
    }

    /// Whether the key is of a session: neither the system's nor no origin.
    #[must_use]
    pub const fn is_session(&self) -> bool
    {
        self.class.session().is_some()
    }

    /// Write the console format's `origin` field (`services/logd/docs/sinks.md`
    /// § The console format) through `put`: `sys` for the system's origin,
    /// `int:` or `srv:` and the owner's 32 hexadecimal digits for a session's,
    /// and `-` for no origin.
    pub fn write_field(&self, put: &mut impl FnMut(&[u8]))
    {
        match self.class
        {
            OriginClass::None => put(b"-"),
            OriginClass::System => put(b"sys"),
            OriginClass::Interactive | OriginClass::Server =>
            {
                put(
                    if self.class == OriginClass::Server
                    {
                        b"srv:"
                    }
                    else
                    {
                        b"int:"
                    },
                );
                put(&OwnerId(self.owner).hex());
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a class written under one code and read as another, so a
    // previous boot's entry changes owner class across the reboot.
    #[test]
    fn each_class_round_trips_through_its_code()
    {
        for class in [
            OriginClass::None,
            OriginClass::System,
            OriginClass::Interactive,
            OriginClass::Server,
        ]
        {
            assert_eq!(OriginClass::of_wire(class.wire()), Some(class));
        }
        assert_eq!(OriginClass::of_wire(4), None);
        assert_eq!(OriginClass::of_wire(u8::MAX), None);
        for class in [Class::Interactive, Class::Server]
        {
            assert_eq!(OriginClass::of_session(class).session(), Some(class));
        }
        assert_eq!(OriginClass::System.session(), None);
        assert_eq!(OriginClass::None.session(), None);
    }

    // Defect caught: the console's origin field shows a session's owner for
    // the system's lines, or no class beside an owner.
    #[test]
    fn the_origin_field_names_class_and_owner()
    {
        let field = |key: OwnerKey| {
            let mut out = Vec::new();
            key.write_field(&mut |b| out.extend_from_slice(b));
            String::from_utf8(out).unwrap()
        };
        assert_eq!(field(OwnerKey::SYSTEM), "sys");
        assert_eq!(field(OwnerKey::NONE), "-");
        let mut owner = [0u8; 16];
        owner[0] = 0xAB;
        owner[15] = 0x01;
        assert_eq!(
            field(OwnerKey::of_session(Class::Server, OwnerId(owner))),
            "srv:ab000000000000000000000000000001"
        );
        assert_eq!(
            field(OwnerKey::of_session(Class::Interactive, OwnerId(owner))),
            "int:ab000000000000000000000000000001"
        );
        assert!(OwnerKey::of_session(Class::Server, OwnerId(owner)).is_session());
        assert!(!OwnerKey::SYSTEM.is_session());
    }
}
