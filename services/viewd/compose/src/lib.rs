// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/lib.rs

//! The view service's composition of a session's sets, as pure host-tested
//! logic (`services/viewd/docs/view.md` § Composition).
//!
//! A [`Composer`] takes the rows of the session's sets in the profile's
//! order and [`Composer::finish`] makes the [`View`]: the apps `/apps` lists
//! and the names `/commands` lists, with a [`Notice`] for each row or name
//! the composition refused, which the view service logs. The rules:
//!
//! - A row of a root the session's tree does not trust is refused before
//!   anything else is read of it ([`Notice::Untrusted`]): the view service
//!   asks procmgr once for each root ([`Roots`]), so the scopes a profile's
//!   `trust` rule excludes list no app.
//! - The first row of an identifier names the root that owns it; a row of
//!   the identifier under another root is refused ([`Notice::SecondRoot`]).
//! - A row of the owning root with another seal hash refuses the identifier
//!   ([`Notice::TwoSeals`]): it is absent from the view, and no row of
//!   another root takes its place. A row of the same root and the same hash
//!   is the same app, served from the first set's store.
//! - A command name one app exports is listed as it is; a name two or more
//!   apps export is listed only under each app's qualified name,
//!   `<identifier>:<command>` ([`Notice::SharedCommand`]).
//!
//! The paths the view service serves entries from are here too:
//! [`store_of`], [`store_dir`], and the keys of an app's own storage in the
//! owner's, [`settings_path`], [`container_path`] and [`group_path`].
//! Nothing here makes a syscall.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use objsig::app::Digest;
use objsig::app::store::directory_name;
use objsig::enrol::Pin;

/// The most apps one view lists (`docs/limits.md`): a row of a new
/// identifier past it is refused ([`Notice::AppsFull`]).
pub const APPS_MAX: usize = 256;

/// The most names `/commands` lists (`docs/limits.md`): the names past it,
/// in name order, are refused ([`Notice::CommandsFull`]).
pub const COMMANDS_MAX: usize = 1024;

/// The longest name the view lists: a namespace name's
/// (`namespace_protocol::MAX_NAME_LEN`).
pub const NAME_MAX: usize = 255;

/// The byte between an identifier and a command name in a qualified name,
/// which neither an identifier nor an entry name holds
/// (`objsig::app::ident`).
pub const QUALIFIER: u8 = b':';

/// The image set's install path (`docs/filesystem-layout.md`).
pub const IMAGE_SET: &[u8] = b"/system/config/apps.set";

/// The image store, which the image set's rows name apps of.
pub const IMAGE_STORE: &[u8] = b"/system/apps";

/// The end of every set's install path.
pub const SET_SUFFIX: &[u8] = b".set";

/// `/settings/common`'s path in the owner's storage.
pub const SETTINGS_COMMON: &[u8] = b"settings/common";

/// An app the view lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App
{
    /// The app's identifier, its name in `/apps` and `/settings`.
    pub identifier: Vec<u8>,
    /// The pin of the root its seal chains to.
    pub pin: Pin,
    /// Its seal hash, its directory's name in its store.
    pub seal_hash: Digest,
    /// The index of the first set that names it, in the profile's order:
    /// its store is that set's.
    pub set: usize,
    /// Its command names, from its row.
    pub commands: Vec<Vec<u8>>,
}

/// A name `/commands` lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command
{
    /// The name: the command's, or its qualified name.
    pub name: Vec<u8>,
    /// The index of the app that exports it in [`View::apps`].
    pub app: usize,
    /// The entry it runs: the command's name in its app.
    pub entry: Vec<u8>,
}

/// A row or a name the composition refused, for the view service's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice
{
    /// A row of set `set` names `identifier` under another root than the
    /// one that owns it.
    SecondRoot
    {
        /// The identifier.
        identifier: Vec<u8>,
        /// The set of the refused row.
        set: usize,
    },
    /// A row of set `set` names `identifier` under its owning root with
    /// another seal hash: the identifier is absent from the view.
    TwoSeals
    {
        /// The identifier.
        identifier: Vec<u8>,
        /// The set of the row that differs.
        set: usize,
    },
    /// A row of set `set` names a new identifier past [`APPS_MAX`].
    AppsFull
    {
        /// The identifier.
        identifier: Vec<u8>,
        /// The set of the refused row.
        set: usize,
    },
    /// Two or more apps export `name`: it is listed only under their
    /// qualified names.
    SharedCommand
    {
        /// The command name.
        name: Vec<u8>,
    },
    /// The qualified name of `command` of `identifier` is longer than
    /// [`NAME_MAX`]: it is absent.
    QualifiedTooLong
    {
        /// The app's identifier.
        identifier: Vec<u8>,
        /// The command name.
        command: Vec<u8>,
    },
    /// `name` is past [`COMMANDS_MAX`] in name order: it is absent.
    CommandsFull
    {
        /// The name.
        name: Vec<u8>,
    },
    /// A row of set `set` names `identifier` under a root the session's
    /// tree does not trust.
    Untrusted
    {
        /// The identifier.
        identifier: Vec<u8>,
        /// The set of the refused row.
        set: usize,
    },
}

/// The scope the session's tree gives a root (docs/signing.md § Scopes), as
/// procmgr's `QUERY_ROOT` answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootScope
{
    /// A boot-store root.
    System,
    /// A root of the machine's trust directory.
    Machine,
    /// A root the owner enrolled.
    Owner,
}

/// The roots asked about while a view is composed, each with the scope the
/// session's tree gives it, `None` for no scope, so each root is asked about
/// once. Kept for the session's life: the scope of an app's root bounds the
/// machine grants that reach it (`rules::SessionRules`).
#[derive(Clone, Debug, Default)]
pub struct Roots
{
    asked: Vec<(Pin, Option<RootScope>)>,
}

impl Roots
{
    /// No root asked about.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { asked: Vec::new() }
    }

    /// Whether the session's tree trusts the root `pin` pins, giving it a
    /// scope: the answer given before for that root, or `ask`'s, kept.
    pub fn trusts(&mut self, pin: &Pin, ask: impl FnOnce(&Pin) -> Option<RootScope>) -> bool
    {
        if let Some(&(_, scope)) = self.asked.iter().find(|(asked, _)| asked == pin)
        {
            return scope.is_some();
        }
        let scope = ask(pin);
        self.asked.push((*pin, scope));
        scope.is_some()
    }

    /// The scope the session's tree gives the root `pin` pins, as asked;
    /// `None` for a root of no scope or one not asked about.
    #[must_use]
    pub fn scope(&self, pin: &Pin) -> Option<RootScope>
    {
        self.asked
            .iter()
            .find(|(asked, _)| asked == pin)
            .and_then(|&(_, scope)| scope)
    }
}

/// An identifier's standing while the rows are read.
#[derive(Clone, Debug)]
struct Held
{
    app: App,
    /// Whether a row of the owning root named another seal hash.
    refused: bool,
}

/// The composition of a session's sets, row by row.
#[derive(Clone, Debug, Default)]
pub struct Composer
{
    /// Every identifier a row named, by identifier.
    held: Vec<Held>,
    notices: Vec<Notice>,
}

impl Composer
{
    /// An empty composition.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            held: Vec::new(),
            notices: Vec::new(),
        }
    }

    /// Take the row of set `set` that names `identifier` under the root
    /// `pin` with the seal hash `seal_hash` and exports `commands`.
    pub fn row<'c>(
        &mut self,
        set: usize,
        identifier: &[u8],
        pin: &Pin,
        seal_hash: &Digest,
        commands: impl IntoIterator<Item = &'c [u8]>,
    )
    {
        match self
            .held
            .binary_search_by(|held| held.app.identifier.as_slice().cmp(identifier))
        {
            Ok(at) =>
            {
                let Some(held) = self.held.get_mut(at)
                else
                {
                    return;
                };
                let notice = if held.app.pin != *pin
                {
                    Notice::SecondRoot {
                        identifier: identifier.to_vec(),
                        set,
                    }
                }
                else if held.app.seal_hash != *seal_hash
                {
                    held.refused = true;
                    Notice::TwoSeals {
                        identifier: identifier.to_vec(),
                        set,
                    }
                }
                else
                {
                    return;
                };
                self.notices.push(notice);
            }
            Err(_) if self.held.len() >= APPS_MAX =>
            {
                self.notices.push(Notice::AppsFull {
                    identifier: identifier.to_vec(),
                    set,
                });
            }
            Err(at) => self.held.insert(
                at,
                Held {
                    app: App {
                        identifier: identifier.to_vec(),
                        pin: *pin,
                        seal_hash: *seal_hash,
                        set,
                        commands: commands.into_iter().map(<[u8]>::to_vec).collect(),
                    },
                    refused: false,
                },
            ),
        }
    }

    /// Refuse the row of set `set` that names `identifier` under a root the
    /// session's tree does not trust ([`Notice::Untrusted`]): the row takes
    /// no part in the composition.
    pub fn untrusted(&mut self, set: usize, identifier: &[u8])
    {
        self.notices.push(Notice::Untrusted {
            identifier: identifier.to_vec(),
            set,
        });
    }

    /// The view the rows taken compose.
    #[must_use]
    pub fn finish(self) -> View
    {
        let Self { held, mut notices } = self;
        let apps: Vec<App> = held
            .into_iter()
            .filter(|held| !held.refused)
            .map(|held| held.app)
            .collect();
        let mut exported: Vec<(&[u8], usize)> = apps
            .iter()
            .enumerate()
            .flat_map(|(app, held)| held.commands.iter().map(move |name| (name.as_slice(), app)))
            .collect();
        exported.sort_unstable();
        let mut commands = Vec::new();
        for group in exported.chunk_by(|left, right| left.0 == right.0)
        {
            match group
            {
                [(name, app)] => commands.push(Command {
                    name: name.to_vec(),
                    app: *app,
                    entry: name.to_vec(),
                }),
                [(name, _), ..] =>
                {
                    notices.push(Notice::SharedCommand {
                        name: name.to_vec(),
                    });
                    for &(name, app) in group
                    {
                        let identifier = apps.get(app).map(|app| app.identifier.as_slice());
                        match identifier.and_then(|identifier| qualified(identifier, name))
                        {
                            Some(qualified) => commands.push(Command {
                                name: qualified,
                                app,
                                entry: name.to_vec(),
                            }),
                            None => notices.push(Notice::QualifiedTooLong {
                                identifier: identifier.unwrap_or_default().to_vec(),
                                command: name.to_vec(),
                            }),
                        }
                    }
                }
                [] =>
                {}
            }
        }
        commands.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        for refused in commands.drain(commands.len().min(COMMANDS_MAX)..)
        {
            notices.push(Notice::CommandsFull { name: refused.name });
        }
        View {
            apps,
            commands,
            notices,
        }
    }
}

/// A session's composed view: its apps and its command names, each in name
/// order, and what the composition refused.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View
{
    apps: Vec<App>,
    commands: Vec<Command>,
    notices: Vec<Notice>,
}

impl View
{
    /// The apps `/apps` and `/settings` list, by identifier.
    #[must_use]
    pub fn apps(&self) -> &[App]
    {
        &self.apps
    }

    /// The names `/commands` lists, by name.
    #[must_use]
    pub fn commands(&self) -> &[Command]
    {
        &self.commands
    }

    /// What the composition refused, in the order it met it.
    #[must_use]
    pub fn notices(&self) -> &[Notice]
    {
        &self.notices
    }

    /// The app of `identifier` and its index.
    #[must_use]
    pub fn app(&self, identifier: &[u8]) -> Option<(usize, &App)>
    {
        let at = self
            .apps
            .binary_search_by(|app| app.identifier.as_slice().cmp(identifier))
            .ok()?;
        Some((at, self.apps.get(at)?))
    }

    /// The command `/commands` lists as `name`.
    #[must_use]
    pub fn command(&self, name: &[u8]) -> Option<&Command>
    {
        let at = self
            .commands
            .binary_search_by(|command| command.name.as_slice().cmp(name))
            .ok()?;
        self.commands.get(at)
    }
}

/// The qualified name of `command` of the app `identifier`,
/// `<identifier>:<command>`; `None` past [`NAME_MAX`].
#[must_use]
pub fn qualified(identifier: &[u8], command: &[u8]) -> Option<Vec<u8>>
{
    let len = identifier
        .len()
        .checked_add(1)?
        .checked_add(command.len())?;
    if len > NAME_MAX
    {
        return None;
    }
    let mut name = Vec::with_capacity(len);
    name.extend_from_slice(identifier);
    name.push(QUALIFIER);
    name.extend_from_slice(command);
    Some(name)
}

/// The store of the set installed at `set_path`: [`IMAGE_STORE`] for
/// [`IMAGE_SET`], and the path without [`SET_SUFFIX`] for a test set, whose
/// store lies beside it. `None` for a path that is not absolute, does not
/// end in [`SET_SUFFIX`], or names no store.
#[must_use]
pub fn store_of(set_path: &[u8]) -> Option<&[u8]>
{
    if set_path == IMAGE_SET
    {
        return Some(IMAGE_STORE);
    }
    let store = set_path.strip_suffix(SET_SUFFIX)?;
    let name = store.rsplit(|&byte| byte == b'/').next()?;
    (store.first() == Some(&b'/') && !name.is_empty()).then_some(store)
}

/// The path of the app of seal hash `seal_hash` in the store at `store`.
#[must_use]
pub fn store_dir(store: &[u8], seal_hash: &Digest) -> Vec<u8>
{
    let name = directory_name(seal_hash);
    let mut path = Vec::with_capacity(store.len().saturating_add(1).saturating_add(name.len()));
    path.extend_from_slice(store);
    path.push(b'/');
    path.extend_from_slice(&name);
    path
}

/// The path in the owner's storage of `/settings/<identifier>` of the app
/// of `identifier` under the root `pin`: `settings/<pin>/<identifier>`, the
/// pin in lower-case hex (`docs/filesystem-layout.md` § Owners).
#[must_use]
pub fn settings_path(pin: &Pin, identifier: &[u8]) -> Vec<u8>
{
    keyed(b"settings", pin, &[identifier])
}

/// The path in the owner's storage of the container of the app of
/// `identifier` under the root `pin` for the instance `instance`, which
/// `/containers/<identifier>` names: `containers/<pin>/<identifier>/<instance>`,
/// the pin in lower-case hex (`docs/filesystem-layout.md` § Owners). Two
/// apps of one identifier under two roots, or one app under two instances,
/// have two containers.
#[must_use]
pub fn container_path(pin: &Pin, identifier: &[u8], instance: &[u8]) -> Vec<u8>
{
    keyed(b"containers", pin, &[identifier, instance])
}

/// The path in the owner's storage of the group `group` of the apps under
/// the root `pin`, which `/groups/<group>` names: `groups/<pin>/<group>`,
/// the pin in lower-case hex (`docs/filesystem-layout.md` § Owners).
#[must_use]
pub fn group_path(pin: &Pin, group: &[u8]) -> Vec<u8>
{
    keyed(b"groups", pin, &[group])
}

/// Whether `instance` is a container's instance: a profile's name, of the
/// entry-name form (`objsig::app::ident::is_entry_name`), so it is one path
/// component and never `.` or `..`.
#[must_use]
pub fn is_instance(instance: &[u8]) -> bool
{
    objsig::app::ident::is_entry_name(instance)
}

/// `<top>/<pin>/` then `names` joined by `/`, the pin in lower-case hex.
fn keyed(top: &[u8], pin: &Pin, names: &[&[u8]]) -> Vec<u8>
{
    // A pin and a digest are each 64 bytes, and a store names an app's
    // directory by the same lower-case hex.
    let pin_hex = directory_name(pin);
    let len = names.iter().fold(
        top.len().saturating_add(1).saturating_add(pin_hex.len()),
        |len, name| len.saturating_add(1).saturating_add(name.len()),
    );
    let mut path = Vec::with_capacity(len);
    path.extend_from_slice(top);
    path.push(b'/');
    path.extend_from_slice(&pin_hex);
    for name in names
    {
        path.push(b'/');
        path.extend_from_slice(name);
    }
    path
}

pub mod forwards;
pub mod jobs;
pub mod launch;
pub mod named;
pub mod referral;
pub mod resolve;
pub mod rules;
pub mod spaces;

#[cfg(test)]
mod tests;
