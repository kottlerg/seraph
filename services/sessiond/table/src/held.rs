// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/held.rs

//! The capabilities a session's entry holds on server-session endpoints
//! (services/sessiond/README.md § Server endpoints): a server session's
//! receive-only parent on each endpoint its profile declares, and a client
//! session's `SEND|GRANT` parent on each endpoint its profile uses, each in
//! its profile's order and 0 where none was made. The leader's granted table
//! holds a copy of each held one after sessiond's named entries and the
//! session's resolver, the served ones first.
//!
//! On an endpoint whose server profile revokes its originals at each restart
//! (`endpoint_restart = revoke`), the used parent is the session's resolver
//! of that endpoint instead, a SEND on sessiond's resolve endpoint, and the
//! entry holds the parent of the SENDs each `RESOLVE_ENDPOINT` hands out
//! beside it, made by the first resolve and again by the first resolve after
//! each restart (services/sessiond/README.md § Server endpoints).

/// The most endpoints one profile declares: `sessiond_config::endpoints::ENDPOINTS_MAX`.
pub const SERVED_MAX: usize = 8;

/// The most endpoints one profile uses: `sessiond_config::endpoints::USES_MAX`.
pub const USED_MAX: usize = 8;

/// Which of a session's held capabilities a named entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side
{
    /// The receive-only parent on the profile's declared endpoint of this
    /// index.
    Served(usize),
    /// The `SEND|GRANT` parent on the endpoint of the profile's `uses` entry
    /// of this index.
    Used(usize),
}

/// The capabilities one session holds on server-session endpoints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held
{
    /// The receive-only parents, by declared endpoint; 0 for none.
    pub served: [u64; SERVED_MAX],
    /// The `SEND|GRANT` parents, by `uses` entry, or the resolvers of the
    /// entries on revoke-shaped endpoints; 0 for none.
    pub used: [u64; USED_MAX],
    /// The parents of the SENDs resolved on revoke-shaped endpoints, by
    /// `uses` entry, which no granted entry copies; 0 for none.
    pub resolved: [u64; USED_MAX],
    /// The original each of `resolved` was made from. Not the entry's: the
    /// server's profile holds it, or has given it up.
    pub resolved_on: [u64; USED_MAX],
}

impl Held
{
    /// Every held capability, served then used, each with its side.
    pub fn caps(&self) -> impl Iterator<Item = (Side, u64)> + '_
    {
        let served = self
            .served
            .iter()
            .enumerate()
            .map(|(index, &cap)| (Side::Served(index), cap));
        let used = self
            .used
            .iter()
            .enumerate()
            .map(|(index, &cap)| (Side::Used(index), cap));
        served.chain(used).filter(|&(_, cap)| cap != 0)
    }

    /// The resolved parent of the `uses` entry `index` when it was made from
    /// `original`, the endpoint's original now. One made from an earlier
    /// original names an endpoint its server no longer receives on, and lives
    /// until the end of that original reaches it.
    #[must_use]
    pub fn resolved_from(&self, index: usize, original: u64) -> Option<u64>
    {
        let made_from = *self.resolved_on.get(index)?;
        let cap = *self.resolved.get(index)?;
        (cap != 0 && made_from == original).then_some(cap)
    }

    /// Keep `made`, a new resolved parent of the `uses` entry `index` and the
    /// original it was made from, in place of `dead`, the parent its maker
    /// found of no use or 0: the parent the entry holds after, and the one it
    /// does not hold, for the caller to end. Another parent kept there
    /// meanwhile stays.
    pub fn keep_resolved(&mut self, index: usize, dead: u64, made: (u64, u64)) -> (u64, u64)
    {
        let (parent, original) = made;
        match (
            self.resolved.get_mut(index),
            self.resolved_on.get_mut(index),
        )
        {
            (Some(cap), Some(on)) if *cap == dead =>
            {
                *cap = parent;
                *on = original;
                (parent, dead)
            }
            (Some(cap), _) => (*cap, parent),
            _ => (0, parent),
        }
    }

    /// Every capability the entry holds, those [`Self::caps`] lists and the
    /// resolved parents, each revoked at the session's end.
    pub fn parents(&self) -> impl Iterator<Item = u64> + '_
    {
        self.caps()
            .map(|(_, cap)| cap)
            .chain(self.resolved.iter().copied().filter(|&cap| cap != 0))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a granted entry given for a capability not made, or the
    // served and used entries in another order than the granted table holds
    // them, so a leader takes a capability under another's name.
    #[test]
    fn caps_skip_unmade_ones_served_first()
    {
        let mut held = Held::default();
        assert_eq!(held.caps().next(), None);
        held.served[1] = 11;
        held.used[0] = 20;
        held.used[3] = 23;
        let caps: Vec<_> = held.caps().collect();
        assert_eq!(
            caps,
            [
                (Side::Served(1), 11),
                (Side::Used(0), 20),
                (Side::Used(3), 23)
            ]
        );
    }

    // Defect caught: a resolved parent given a granted entry, so a leader
    // holds the parent of its own resolved SENDs, or left out of the
    // parents revoked at the session's end, so a resolved SEND outlives its
    // client session.
    #[test]
    fn resolved_parents_are_revoked_but_never_granted()
    {
        let mut held = Held::default();
        held.used[2] = 22;
        held.resolved[2] = 32;
        assert_eq!(held.caps().collect::<Vec<_>>(), [(Side::Used(2), 22)]);
        assert_eq!(held.parents().collect::<Vec<_>>(), [22, 32]);
    }

    // Defect caught: a client given a copy of a parent on the endpoint its
    // server's restart replaced, while that endpoint's end is under way, whose
    // calls then wait on an endpoint nobody receives on.
    #[test]
    fn a_resolved_parent_serves_only_the_original_it_was_made_from()
    {
        let mut held = Held::default();
        assert_eq!(held.resolved_from(2, 0), None);
        held.resolved[2] = 32;
        held.resolved_on[2] = 7;
        assert_eq!(held.resolved_from(2, 7), Some(32));
        assert_eq!(held.resolved_from(2, 8), None);
        assert_eq!(held.resolved_from(USED_MAX, 7), None);
    }

    // Defect caught: of two resolves of one entry at once, the later replacing
    // the parent the earlier handed out a copy of, or a parent neither held by
    // the entry nor given back to be ended.
    #[test]
    fn the_first_parent_kept_stays_and_the_other_is_given_back()
    {
        let mut held = Held::default();
        assert_eq!(held.keep_resolved(2, 0, (32, 7)), (32, 0));
        assert_eq!(held.keep_resolved(2, 0, (33, 7)), (32, 33));
        assert_eq!(held.resolved_from(2, 7), Some(32));
        assert_eq!(held.keep_resolved(2, 32, (34, 8)), (34, 32));
        assert_eq!(held.resolved_from(2, 8), Some(34));
        assert_eq!(held.keep_resolved(USED_MAX, 0, (35, 8)), (0, 35));
    }
}
