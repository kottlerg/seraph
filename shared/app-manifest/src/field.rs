// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/field.rs

//! The manifest's keys: the fields it may state, and the keys it never
//! carries, each refused by name with what it would have carried.

/// A field of the manifest: the key of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field
{
    /// `entry`: opens an entry, named by the value.
    Entry,
    /// `groups`: the app's groups.
    Groups,
    /// `provides-compat`: the compatibility paths the app provides.
    ProvidesCompat,
    /// `exec`: the entry's executable.
    Exec,
    /// `presents`: how the entry meets a person.
    Presents,
    /// `callers`: who may launch the entry.
    Callers,
    /// `hidden`: the entry is in no listing.
    Hidden,
    /// `interpreter`: other apps' scripts may name the entry as their
    /// interpreter.
    Interpreter,
    /// `storage`: the entry declares the app's container.
    Storage,
    /// `settings`: the entry declares the app's own settings.
    Settings,
    /// `asks`: the entries of the session namespace and the named
    /// capabilities the entry asks for.
    Asks,
    /// `views`: the other apps whose trees the entry holds.
    Views,
    /// `compat`: the compatibility names the entry expects.
    Compat,
}

impl Field
{
    /// Every field, in the order of the manifest's documentation.
    pub const ALL: [Self; 13] = [
        Self::Entry,
        Self::Groups,
        Self::ProvidesCompat,
        Self::Exec,
        Self::Presents,
        Self::Callers,
        Self::Hidden,
        Self::Interpreter,
        Self::Storage,
        Self::Settings,
        Self::Asks,
        Self::Views,
        Self::Compat,
    ];

    /// The field's key.
    #[must_use]
    pub const fn key(self) -> &'static str
    {
        match self
        {
            Self::Entry => "entry",
            Self::Groups => "groups",
            Self::ProvidesCompat => "provides-compat",
            Self::Exec => "exec",
            Self::Presents => "presents",
            Self::Callers => "callers",
            Self::Hidden => "hidden",
            Self::Interpreter => "interpreter",
            Self::Storage => "storage",
            Self::Settings => "settings",
            Self::Asks => "asks",
            Self::Views => "views",
            Self::Compat => "compat",
        }
    }

    /// The field whose key is `key`, byte for byte.
    #[must_use]
    pub fn from_key(key: &[u8]) -> Option<Self>
    {
        Self::ALL
            .iter()
            .copied()
            .find(|field| field.key().as_bytes() == key)
    }

    /// Whether the field is the app's, stated before the first entry:
    /// `groups` and `provides-compat`. Every other field but `entry` is an
    /// entry's.
    #[must_use]
    pub const fn is_app(self) -> bool
    {
        matches!(self, Self::Groups | Self::ProvidesCompat)
    }

    /// Whether the field's value is a list of tokens; every other field's
    /// value is one token.
    #[must_use]
    pub const fn is_list(self) -> bool
    {
        matches!(
            self,
            Self::Groups | Self::ProvidesCompat | Self::Asks | Self::Views | Self::Compat
        )
    }

    /// Whether the field's grammar holds a `/`: a path relative to the
    /// app's directory (`exec`) or to a compatibility root
    /// (`provides-compat`). In any other field a `/` can only begin or join
    /// a path, which no other field holds.
    #[must_use]
    pub const fn holds_slash(self) -> bool
    {
        matches!(self, Self::Exec | Self::ProvidesCompat)
    }

    /// The field's bit in a set of fields seen.
    pub(crate) const fn bit(self) -> u32
    {
        1 << (self as u32)
    }
}

/// What a manifest never carries (docs/application-model.md § The manifest):
/// each is refused at decode, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forbidden
{
    /// A path in anyone's storage: every such path is an absolute path of
    /// the session namespace, and no field holds one.
    StoragePath,
    /// A device class: devices reach a process only through devmgr's
    /// capabilities, which a manifest never asks for.
    DeviceClass,
    /// An oom rank: the order in which oomd stops a session's processes.
    OomRank,
    /// A scheduling priority.
    Priority,
    /// An account: a process runs as its session's owner, never as the app
    /// chooses.
    Account,
    /// A grant: a grant is a separate approval, never the manifest's.
    Grant,
}

/// The keys that would carry what a manifest never carries, each with what
/// it would carry: the keys svcmgr's recipes give these (`state`, `cwd`,
/// `namespace`, `priority`, `sched_max`, `oom_stop`, `stop_source`,
/// `seed`) and the plain names of the rest. Compared with ASCII letters
/// folded to lower case and `_` read as `-`.
pub const FORBIDDEN_KEYS: [(&str, Forbidden); 24] = [
    ("path", Forbidden::StoragePath),
    ("cwd", Forbidden::StoragePath),
    ("state", Forbidden::StoragePath),
    ("cache", Forbidden::StoragePath),
    ("mount", Forbidden::StoragePath),
    ("namespace", Forbidden::StoragePath),
    ("class", Forbidden::DeviceClass),
    ("device", Forbidden::DeviceClass),
    ("devices", Forbidden::DeviceClass),
    ("oom-rank", Forbidden::OomRank),
    ("oom-stop", Forbidden::OomRank),
    ("rank", Forbidden::OomRank),
    ("stop-source", Forbidden::OomRank),
    ("priority", Forbidden::Priority),
    ("sched-max", Forbidden::Priority),
    ("nice", Forbidden::Priority),
    ("account", Forbidden::Account),
    ("user", Forbidden::Account),
    ("owner", Forbidden::Account),
    ("uid", Forbidden::Account),
    ("grant", Forbidden::Grant),
    ("grants", Forbidden::Grant),
    ("ceiling", Forbidden::Grant),
    ("seed", Forbidden::Grant),
];

/// A key's byte as the forbidden keys compare it: ASCII letters folded to
/// lower case, and `_` read as `-`.
const fn folded(byte: u8) -> u8
{
    if byte == b'_'
    {
        b'-'
    }
    else
    {
        byte.to_ascii_lowercase()
    }
}

/// What `key` would carry when it is a forbidden key ([`FORBIDDEN_KEYS`]).
#[must_use]
pub fn forbidden_key(key: &[u8]) -> Option<Forbidden>
{
    FORBIDDEN_KEYS
        .iter()
        .find(|(name, _)| {
            name.len() == key.len()
                && name
                    .bytes()
                    .zip(key.iter())
                    .all(|(want, &got)| want == folded(got))
        })
        .map(|&(_, forbidden)| forbidden)
}
