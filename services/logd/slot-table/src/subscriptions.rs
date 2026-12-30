// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/slot-table/src/subscriptions.rs

//! logd's subscriptions, as pure host-tested logic: the index of every
//! subscription across its pools, each index's token and generation, which
//! subscription holds it, and the quota of a session's readers
//! (`services/logd/docs/sinks.md` § Subscriptions). Nothing here makes a
//! syscall or an object: logd makes each chunk's token Notifications and its
//! event queue, and its owner thread alone drives the table, with no lock.
//!
//! The `logd.query` and `logd.follow` pools are made at start, in chunk 0:
//! every holder of either name carries the same badge, so the badge is their
//! holder and its pool their quota. The session readers' pool starts empty and
//! grows on demand by chunks [`1`, `READER_CHUNKS`], each doubling its
//! capacity, up to every session's quota ([`READER_SUBSCRIBERS_MAX`]); a chunk
//! stays for logd's life. A session's readers hold at most
//! [`SESSION_SUBSCRIBERS_QUOTA`] subscriptions at once, so no session takes
//! another's share, and the pool's bound holds every session's quota.

use ipc::log_labels::LOG_SESSIONS_MAX;

/// Subscriptions on `logd.query` at once: the whole-history followers' pool.
pub const SUBSCRIBERS_MAX: usize = 8;
/// Subscriptions on `logd.follow` at once: the external sinks' pool, which
/// no interactive follower can fill.
pub const SINK_SUBSCRIBERS_MAX: usize = 4;
/// Subscriptions one session's readers hold at once.
pub const SESSION_SUBSCRIBERS_QUOTA: usize = 2;
/// The session readers' pool at its bound: every session's quota. A reader
/// within its session's quota finds the pool full only while the open
/// sessions' subscriptions and those of ended sessions, which keep their
/// indices until the main thread drains their posts and the revokes of their
/// tokens' copies have ended, together hold every index, however few sessions
/// are open.
pub const READER_SUBSCRIBERS_MAX: usize = SESSION_SUBSCRIBERS_QUOTA * LOG_SESSIONS_MAX;
/// The indices of the session readers' first chunk; each later chunk doubles
/// the pool.
pub const READER_CHUNK_FIRST: usize = 16;
/// The session readers' chunks at the pool's bound.
pub const READER_CHUNKS: usize = 8;
/// The indices of chunk 0: the `logd.query` pool's, then the
/// `logd.follow` pool's.
pub const FIXED: usize = SUBSCRIBERS_MAX + SINK_SUBSCRIBERS_MAX;
/// Every index at the bound.
pub const INDICES_MAX: usize = FIXED + READER_SUBSCRIBERS_MAX;

const _: () = assert!(reader_capacity(READER_CHUNKS) == READER_SUBSCRIBERS_MAX);

/// The indices the session readers' pool holds once its first `chunks`
/// chunks are made, [`READER_SUBSCRIBERS_MAX`] past the last.
#[must_use]
pub const fn reader_capacity(chunks: usize) -> usize
{
    match chunks.checked_sub(1)
    {
        None => 0,
        Some(doublings) if doublings < READER_CHUNKS => READER_CHUNK_FIRST << doublings,
        Some(_) => READER_SUBSCRIBERS_MAX,
    }
}

/// The indices of chunk `chunk`: [`FIXED`] for chunk 0, the first reader
/// chunk's for chunk 1, and the readers' capacity before it for each later
/// one, which doubles the pool.
#[must_use]
pub const fn chunk_len(chunk: usize) -> usize
{
    match chunk
    {
        0 => FIXED,
        1 => READER_CHUNK_FIRST,
        _ => reader_capacity(chunk.saturating_sub(1)),
    }
}

/// The first index of chunk `chunk`.
#[must_use]
pub const fn chunk_start(chunk: usize) -> usize
{
    if chunk == 0
    {
        0
    }
    else
    {
        FIXED.saturating_add(reader_capacity(chunk.saturating_sub(1)))
    }
}

/// The chunk that holds `index`, and the index's place in it; `None` past
/// [`INDICES_MAX`].
#[must_use]
pub fn chunk_of(index: usize) -> Option<(usize, usize)>
{
    let Some(reader) = index.checked_sub(FIXED)
    else
    {
        return Some((0, index));
    };
    if reader >= READER_SUBSCRIBERS_MAX
    {
        return None;
    }
    let chunk = match reader / READER_CHUNK_FIRST
    {
        0 => 1,
        units => units.ilog2() as usize + 2,
    };
    Some((chunk, index.checked_sub(chunk_start(chunk))?))
}

/// The correlator of subscription `index`'s binding in its `generation`.
#[must_use]
pub const fn correlator(index: usize, generation: u32) -> u64
{
    ((index as u64) << 32) | generation as u64
}

/// The pool a `LOG_SUBSCRIBE` draws from, chosen by the badge it arrives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool
{
    /// `logd.query`'s, [`SUBSCRIBERS_MAX`] indices of chunk 0.
    Query,
    /// `logd.follow`'s, [`SINK_SUBSCRIBERS_MAX`] indices of chunk 0.
    Follow,
    /// The session readers', chunks 1 on.
    Reader,
}

/// A session reader's holder: its session, by its slot and generation in
/// logd's session table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reader
{
    pub slot: u16,
    pub generation: u32,
}

/// One subscription: the subscriber's signal, in logd's capability space, and
/// for a session reader's its session, whose scope chooses the entries it is
/// signalled for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subscription
{
    pub signal: u64,
    pub reader: Option<Reader>,
    /// Whether logd handed the subscriber's copies of the token to their
    /// revoke, once its session ended ([`Subscriptions::revoke_ended`]).
    revoked: bool,
}

impl Subscription
{
    #[must_use]
    pub const fn new(signal: u64, reader: Option<Reader>) -> Self
    {
        Self {
            signal,
            reader,
            revoked: false,
        }
    }

    /// Whether the revoke of the subscriber's copies of the token was handed
    /// out ([`Subscriptions::revoke_ended`]).
    #[must_use]
    pub const fn revoked(&self) -> bool
    {
        self.revoked
    }
}

/// One index: its token, a Notification of logd's that nobody signals or
/// waits on, 0 when it could not be made; its generation, which the
/// correlator of its token's binding carries; the subscription that holds it;
/// and whether its token's copies are being revoked.
#[derive(Clone, Copy, Debug)]
struct Entry
{
    token: u64,
    generation: u32,
    held: Option<Subscription>,
    /// Whether a revoke of the token's copies is under way
    /// ([`Subscriptions::revoke_ended`]): it would take a next subscriber's
    /// copy too, so the index waits for its end ([`Subscriptions::revoke_done`]).
    revoking: bool,
}

impl Entry
{
    /// Whether a subscription can take the index.
    const fn is_free(&self) -> bool
    {
        self.held.is_none() && !self.revoking
    }
}

/// One chunk of indices: the event queue its tokens' bindings post to, and
/// its entries. Built where its objects are made, so the owner thread that
/// installs it allocates nothing.
#[derive(Debug)]
pub struct Chunk
{
    queue: u64,
    entries: Vec<Entry>,
}

impl Chunk
{
    /// The chunk of `tokens`, one per index, whose bindings post to `queue`.
    #[must_use]
    pub fn new(queue: u64, tokens: &[u64]) -> Self
    {
        Self {
            queue,
            entries: tokens
                .iter()
                .map(|&token| Entry {
                    token,
                    generation: 0,
                    held: None,
                    revoking: false,
                })
                .collect(),
        }
    }

    /// The event queue its tokens' bindings post to.
    #[must_use]
    pub const fn queue(&self) -> u64
    {
        self.queue
    }

    /// Its tokens, by index.
    pub fn tokens(&self) -> impl Iterator<Item = u64> + '_
    {
        self.entries.iter().map(|entry| entry.token)
    }
}

/// Why no index is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// The session's readers hold their quota.
    Quota,
    /// No index of the pool is free, and the pool grows no more.
    Full,
    /// No index of the session readers' pool is free: make chunk `chunk` of
    /// `len` indices, and ask again.
    Grow
    {
        chunk: usize, len: usize
    },
}

/// The subscriptions, by index, in their chunks ([`chunk_of`]).
#[derive(Debug, Default)]
pub struct Subscriptions
{
    chunks: [Option<Chunk>; READER_CHUNKS + 1],
}

impl Subscriptions
{
    /// The table with no chunk: every pool is full until chunk 0 is installed.
    #[must_use]
    pub fn new() -> Self
    {
        Self::default()
    }

    /// The chunks installed: chunk 0 and the session readers' made so far.
    fn installed(&self) -> usize
    {
        self.chunks
            .iter()
            .take_while(|chunk| chunk.is_some())
            .count()
    }

    /// Install `chunk` as chunk `number`: the next, of [`chunk_len`]
    /// indices. A session reader's chunk has its queue and every token, so
    /// each of its indices takes a subscription. Hands back a chunk it does
    /// not install, for its maker to delete.
    ///
    /// # Errors
    /// The chunk, when it is not the next, its length is not the chunk's,
    /// or a reader chunk lacks its queue or a token.
    pub fn install(&mut self, number: usize, chunk: Chunk) -> Result<(), Chunk>
    {
        let whole = number == 0 || (chunk.queue != 0 && chunk.tokens().all(|token| token != 0));
        if number != self.installed() || chunk.entries.len() != chunk_len(number) || !whole
        {
            return Err(chunk);
        }
        match self.chunks.get_mut(number)
        {
            Some(place) =>
            {
                *place = Some(chunk);
                Ok(())
            }
            None => Err(chunk),
        }
    }

    /// The event queue of chunk `number`; 0 for one not installed, or made
    /// without its queue.
    #[must_use]
    pub fn queue(&self, number: usize) -> u64
    {
        self.chunks
            .get(number)
            .and_then(Option::as_ref)
            .map_or(0, Chunk::queue)
    }

    fn entry(&self, index: usize) -> Option<&Entry>
    {
        let (chunk, at) = chunk_of(index)?;
        self.chunks.get(chunk)?.as_ref()?.entries.get(at)
    }

    fn entry_mut(&mut self, index: usize) -> Option<&mut Entry>
    {
        let (chunk, at) = chunk_of(index)?;
        self.chunks.get_mut(chunk)?.as_mut()?.entries.get_mut(at)
    }

    /// The subscriptions held, by index.
    pub fn held(&self) -> impl Iterator<Item = &Subscription>
    {
        self.chunks
            .iter()
            .flatten()
            .flat_map(|chunk| chunk.entries.iter())
            .filter_map(|entry| entry.held.as_ref())
    }

    /// The subscriptions `reader`'s session holds.
    #[must_use]
    pub fn held_by(&self, reader: Reader) -> usize
    {
        self.held().filter(|sub| sub.reader == Some(reader)).count()
    }

    /// A free index of `pool` for a subscription of `reader`, when it is a
    /// session reader's, and the index's token.
    ///
    /// # Errors
    /// [`Refused::Quota`] when `reader`'s session holds
    /// [`SESSION_SUBSCRIBERS_QUOTA`]; otherwise, when no index is free,
    /// [`Refused::Grow`] with the session readers' next chunk while one is
    /// left, and [`Refused::Full`].
    pub fn vacancy(&self, pool: Pool, reader: Option<Reader>) -> Result<(usize, u64), Refused>
    {
        if let Some(reader) = reader
            && self.held_by(reader) >= SESSION_SUBSCRIBERS_QUOTA
        {
            return Err(Refused::Quota);
        }
        let indices = match pool
        {
            Pool::Query => 0..SUBSCRIBERS_MAX,
            Pool::Follow => SUBSCRIBERS_MAX..FIXED,
            Pool::Reader =>
            {
                FIXED..FIXED.saturating_add(reader_capacity(self.installed().saturating_sub(1)))
            }
        };
        let free = indices.into_iter().find_map(|index| {
            let (chunk, _) = chunk_of(index)?;
            let entry = self.entry(index)?;
            (entry.is_free() && entry.token != 0 && self.queue(chunk) != 0)
                .then_some((index, entry.token))
        });
        if let Some(free) = free
        {
            return Ok(free);
        }
        let next = self.installed();
        if pool == Pool::Reader && (1..=READER_CHUNKS).contains(&next)
        {
            return Err(Refused::Grow {
                chunk: next,
                len: chunk_len(next),
            });
        }
        Err(Refused::Full)
    }

    /// Move `index` to its next generation, for the binding its next
    /// subscription takes, and return that binding's correlator; `None` for
    /// an index no chunk holds.
    pub fn next_generation(&mut self, index: usize) -> Option<u64>
    {
        let entry = self.entry_mut(index)?;
        entry.generation = entry.generation.wrapping_add(1);
        Some(correlator(index, entry.generation))
    }

    /// Hold `index` for `sub`; `false` for an index no chunk holds, or one
    /// that is not free.
    pub fn hold(&mut self, index: usize, sub: Subscription) -> bool
    {
        match self.entry_mut(index)
        {
            Some(entry) if entry.is_free() =>
            {
                entry.held = Some(sub);
                true
            }
            _ => false,
        }
    }

    /// Take the subscription a binding's post with correlator `posted` ends:
    /// the one at its index, when its generation is the correlator's. A post
    /// for an index since reused is dropped. The index is free then, unless a
    /// revoke of its token's copies is still under way.
    pub fn end(&mut self, posted: u64) -> Option<Subscription>
    {
        let index = usize::try_from(posted >> 32).ok()?;
        let entry = self.entry_mut(index)?;
        if correlator(index, entry.generation) != posted
        {
            return None;
        }
        entry.held.take()
    }

    /// Hand `revoke` the index and the token of each session reader's
    /// subscription whose session `open` no longer finds, once: revoking the
    /// subscriber's copies leaves the token at logd's one reference, and its
    /// binding's post ends the subscription. The index stays taken until
    /// [`Subscriptions::revoke_done`] too, however early the subscriber's own
    /// deletes bring the post. Returns how many were handed.
    pub fn revoke_ended(
        &mut self,
        open: impl Fn(Reader) -> bool,
        mut revoke: impl FnMut(usize, u64),
    ) -> usize
    {
        let mut handed: usize = 0;
        let entries = self
            .chunks
            .iter_mut()
            .enumerate()
            .flat_map(|(number, chunk)| {
                let entries = chunk.iter_mut().flat_map(|chunk| chunk.entries.iter_mut());
                (chunk_start(number)..).zip(entries)
            });
        for (index, entry) in entries
        {
            let Some(sub) = entry.held.as_mut()
            else
            {
                continue;
            };
            if let Some(reader) = sub.reader
                && !sub.revoked
                && !open(reader)
            {
                sub.revoked = true;
                entry.revoking = true;
                revoke(index, entry.token);
                handed = handed.saturating_add(1);
            }
        }
        handed
    }

    /// The revoke of the copies of `index`'s token that
    /// [`Subscriptions::revoke_ended`] handed out has ended, and none is left.
    pub fn revoke_done(&mut self, index: usize)
    {
        if let Some(entry) = self.entry_mut(index)
        {
            entry.revoking = false;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A table with chunk 0 made, its tokens 1 to 12 and its queue 100.
    fn table() -> Subscriptions
    {
        let tokens: Vec<u64> = (1..=FIXED as u64).collect();
        let mut subs = Subscriptions::new();
        subs.install(0, Chunk::new(100, &tokens)).expect("chunk 0");
        subs
    }

    /// Install the next reader chunk, its tokens numbered from `first`.
    fn grow(subs: &mut Subscriptions, chunk: usize, len: usize, first: u64)
    {
        let tokens: Vec<u64> = (first..first + len as u64).collect();
        subs.install(chunk, Chunk::new(100 + chunk as u64, &tokens))
            .expect("the next chunk");
    }

    /// Take a free index of `pool` for `reader`, as logd's owner does.
    fn take(subs: &mut Subscriptions, pool: Pool, reader: Option<Reader>)
    -> Result<usize, Refused>
    {
        let (index, _) = subs.vacancy(pool, reader)?;
        subs.next_generation(index).expect("an index of a chunk");
        assert!(subs.hold(index, Subscription::new(7, reader)));
        Ok(index)
    }

    const fn reader(slot: u16) -> Reader
    {
        Reader {
            slot,
            generation: 1,
        }
    }

    #[test]
    fn every_index_is_in_one_chunk_and_the_chunks_reach_the_bound()
    {
        assert_eq!(
            (0..=READER_CHUNKS).map(chunk_len).collect::<Vec<_>>(),
            [12, 16, 16, 32, 64, 128, 256, 512, 1024]
        );
        assert_eq!(
            (0..=READER_CHUNKS).map(chunk_len).sum::<usize>(),
            INDICES_MAX
        );
        let mut next = 0;
        for index in 0..INDICES_MAX
        {
            let (chunk, at) = chunk_of(index).expect("an index below the bound");
            assert!(
                at < chunk_len(chunk),
                "index {index}: {at} past chunk {chunk}"
            );
            assert_eq!(chunk_start(chunk) + at, index);
            if at == 0
            {
                assert_eq!(chunk, next, "index {index} opens chunk {chunk}");
                next += 1;
            }
        }
        assert_eq!(next, READER_CHUNKS + 1);
        assert_eq!(chunk_of(INDICES_MAX), None);
    }

    #[test]
    fn a_session_past_its_quota_is_refused_while_the_pool_has_room()
    {
        let mut subs = table();
        grow(&mut subs, 1, READER_CHUNK_FIRST, 1000);
        for _ in 0..SESSION_SUBSCRIBERS_QUOTA
        {
            take(&mut subs, Pool::Reader, Some(reader(3))).expect("within the quota");
        }
        assert_eq!(
            subs.vacancy(Pool::Reader, Some(reader(3))),
            Err(Refused::Quota)
        );
        // Another session, and the same slot's next session, take theirs.
        take(&mut subs, Pool::Reader, Some(reader(4))).expect("another session's index");
        let next = Reader {
            slot: 3,
            generation: 2,
        };
        take(&mut subs, Pool::Reader, Some(next)).expect("the next session's index");
    }

    #[test]
    fn the_fixed_pools_are_their_holders_quota_and_never_grow()
    {
        let mut subs = table();
        for _ in 0..SUBSCRIBERS_MAX
        {
            take(&mut subs, Pool::Query, None).expect("logd.query's pool");
        }
        assert_eq!(subs.vacancy(Pool::Query, None), Err(Refused::Full));
        for _ in 0..SINK_SUBSCRIBERS_MAX
        {
            take(&mut subs, Pool::Follow, None).expect("logd.follow's pool");
        }
        assert_eq!(subs.vacancy(Pool::Follow, None), Err(Refused::Full));
        assert_eq!(
            subs.vacancy(Pool::Reader, None),
            Err(Refused::Grow { chunk: 1, len: 16 })
        );
    }

    #[test]
    fn the_reader_pool_grows_by_doubling_to_every_sessions_quota_and_no_further()
    {
        let mut subs = table();
        let mut token = 1000;
        let mut slot = 0u16;
        for chunk in 1..=READER_CHUNKS
        {
            let len = chunk_len(chunk);
            if subs.held_by(reader(slot)) == SESSION_SUBSCRIBERS_QUOTA
            {
                slot += 1;
            }
            assert_eq!(
                subs.vacancy(Pool::Reader, Some(reader(slot))),
                Err(Refused::Grow { chunk, len })
            );
            grow(&mut subs, chunk, len, token);
            token += len as u64;
            for _ in 0..len
            {
                if subs.held_by(reader(slot)) == SESSION_SUBSCRIBERS_QUOTA
                {
                    slot += 1;
                }
                let index = take(&mut subs, Pool::Reader, Some(reader(slot))).expect("room");
                assert_eq!(chunk_of(index).map(|(c, _)| c), Some(chunk));
            }
        }
        assert_eq!(usize::from(slot) + 1, LOG_SESSIONS_MAX);
        assert_eq!(subs.held().count(), READER_SUBSCRIBERS_MAX);
        assert_eq!(
            subs.vacancy(Pool::Reader, Some(reader(slot + 1))),
            Err(Refused::Full)
        );
    }

    #[test]
    fn a_chunk_out_of_order_short_or_incomplete_is_handed_back()
    {
        let mut subs = Subscriptions::new();
        let fixed: Vec<u64> = (1..=FIXED as u64).collect();
        assert!(subs.install(1, Chunk::new(100, &[1; 16])).is_err());
        assert!(subs.install(0, Chunk::new(100, &fixed[..11])).is_err());
        // Chunk 0 may lack a token or its queue: those indices take none.
        let mut holes = fixed.clone();
        holes[0] = 0;
        subs.install(0, Chunk::new(100, &holes)).expect("chunk 0");
        assert_eq!(
            subs.vacancy(Pool::Query, None).map(|(index, _)| index),
            Ok(1)
        );
        assert!(subs.install(1, Chunk::new(0, &[1; 16])).is_err());
        let mut short = [5u64; 16];
        short[9] = 0;
        assert!(subs.install(1, Chunk::new(101, &short)).is_err());
        assert!(subs.install(2, Chunk::new(101, &[5; 16])).is_err());
        assert!(matches!(subs.install(1, Chunk::new(101, &[5; 16])), Ok(())));
        assert_eq!(subs.queue(1), 101);
        assert_eq!(subs.queue(2), 0);
    }

    #[test]
    fn an_end_of_a_reused_index_is_dropped()
    {
        let mut subs = table();
        let (index, _) = subs.vacancy(Pool::Query, None).expect("free");
        let first = subs.next_generation(index).expect("an index");
        assert!(subs.hold(index, Subscription::new(7, None)));
        assert!(
            !subs.hold(index, Subscription::new(8, None)),
            "an index held twice"
        );
        assert_eq!(subs.end(first).map(|sub| sub.signal), Some(7));
        assert_eq!(subs.end(first), None, "ended twice");
        let second = subs.next_generation(index).expect("an index");
        assert_ne!(first, second);
        assert!(subs.hold(index, Subscription::new(9, None)));
        assert_eq!(subs.end(first), None, "the earlier generation's post");
        assert_eq!(subs.end(correlator(INDICES_MAX, 1)), None);
        assert_eq!(subs.end(second).map(|sub| sub.signal), Some(9));
    }

    #[test]
    fn the_subscriptions_of_an_ended_session_are_revoked_once()
    {
        let mut subs = table();
        grow(&mut subs, 1, READER_CHUNK_FIRST, 1000);
        let ended = take(&mut subs, Pool::Reader, Some(reader(1))).expect("room");
        take(&mut subs, Pool::Reader, Some(reader(2))).expect("room");
        take(&mut subs, Pool::Query, None).expect("room");
        let open = |r: Reader| r.slot != 1;
        let mut revoked = Vec::new();
        assert_eq!(
            subs.revoke_ended(open, |i, token| revoked.push((i, token))),
            1
        );
        assert_eq!(revoked, [(ended, 1000 + (ended - FIXED) as u64)]);
        assert_eq!(
            subs.revoke_ended(open, |i, token| revoked.push((i, token))),
            0
        );
        assert_eq!(revoked.len(), 1);
    }

    // Defect caught: an index whose token's copies are still being revoked
    // given to the next subscriber, whose copy that revoke would take too; or
    // one freed by the revoke's end while its subscription's post is owed.
    #[test]
    fn an_index_is_free_once_its_post_came_and_its_revoke_ended()
    {
        for post_first in [true, false]
        {
            let mut subs = table();
            grow(&mut subs, 1, READER_CHUNK_FIRST, 1000);
            grow(&mut subs, 2, chunk_len(2), 2000);
            // An index of the second reader chunk, so its number is not its
            // place in the chunk.
            let indices: Vec<usize> = (0..reader_capacity(2))
                .map(|n| {
                    let slot = u16::try_from(n / SESSION_SUBSCRIBERS_QUOTA).unwrap();
                    take(&mut subs, Pool::Reader, Some(reader(slot))).expect("room")
                })
                .collect();
            let last = *indices.last().unwrap();
            let of_last = u16::try_from((indices.len() - 1) / SESSION_SUBSCRIBERS_QUOTA).unwrap();
            let mut handed = Vec::new();
            subs.revoke_ended(|r| r.slot != of_last, |index, _| handed.push(index));
            assert!(handed.contains(&last));
            let post = correlator(last, subs.entry(last).unwrap().generation);
            let full = Err(Refused::Grow {
                chunk: 3,
                len: chunk_len(3),
            });
            let next = Some(reader(500));
            if post_first
            {
                assert!(subs.end(post).is_some_and(|sub| sub.revoked()));
                assert_eq!(subs.vacancy(Pool::Reader, next), full);
                assert!(!subs.hold(last, Subscription::new(7, next)));
                subs.revoke_done(last);
            }
            else
            {
                subs.revoke_done(last);
                assert_eq!(subs.vacancy(Pool::Reader, next), full);
                assert!(subs.end(post).is_some());
            }
            assert_eq!(subs.vacancy(Pool::Reader, next).map(|(i, _)| i), Ok(last));
        }
    }
}
