// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/pool_model.rs

//! Model-based property of [`SessionPool`]: seeded random sequences of every
//! call a driver may make, each checked against a reference model of the
//! records the pool keeps, and the invariants of the crate README
//! (`services/fs/session/README.md` § States and invariants) checked after
//! every call:
//!
//! - no slot is handed out while a record holds it: every live record keeps
//!   the words the model gave it, and its id resolves to it alone;
//! - a slot or a page that is reused starts zeroed: the caller writes garbage
//!   over each page it takes back, and every page it never gave or took back
//!   stays as the caller left it;
//! - every page given back is one of its session's, with the words it came
//!   with, a later page while the session lives and every page at its end,
//!   and a later page goes when its last record does;
//! - a session keeps at most one page beside those of its records, given back
//!   once, when it is taken, when every kept page is freed, or at its end;
//! - the bounds: the slots a session's pages free are those its records leave
//!   (`room_for_held`), a read is told to record its page exactly when the
//!   record has room (`lend_step`), an open holds at most the limit its `hold`
//!   names, an id is never given twice nor past the counter, and the index
//!   keeps between half and twice a head per record, at least [`MIN_HEADS`],
//!   or longer chains when its source refuses a doubling.
//!
//! A page is added to a session only on [`PoolError::NeedPage`], as the
//! module docs ask, and the pages a removal frees are taken right after it.

use std::collections::{BTreeMap, BTreeSet};

use crate::paged::test_source::BoxSource;
use crate::pool::{
    Frame, HeldPage, ID_BITS, LendStep, Link, MAX_PAGES, MIN_HEADS, OPEN_STATE_WORDS, OpenFields,
    PAGE_WORDS, Page, PageStore, PoolError, SLOTS_PER_PAGE, SessionFields, SessionPool,
};

/// Pages the store maps for sessions, numbered from 0; [`TOP_PAGE`] besides.
const STORE_PAGES: u32 = 128;
/// The highest page a link numbers, mapped and given like the others.
const TOP_PAGE: u32 = MAX_PAGES - 1;
/// A mapped page past what a link numbers: a session there is refused.
const PAST_LINKS: u32 = MAX_PAGES;
/// A page the store does not map.
const UNMAPPED: u32 = 1000;
/// What the caller writes over a page before it is given and after it is
/// taken back.
const GARBAGE: u64 = 0xA5A5_5A5A_A5A5_5A5A;
/// Most live sessions, few enough that their records fill later pages.
const MAX_SESSIONS: usize = 8;
/// Distinct nodes and cookies the calls draw from, few enough to repeat.
const NODES: u64 = 8;
const COOKIES: u64 = 6;
/// Largest held-page limit a `hold` names.
const MAX_LIMIT: u64 = 6;
/// Calls per run, in phases of `PHASE_OPS`, and runs per configuration.
const OPS: usize = 3000;
const PHASE_OPS: usize = 500;
const SEEDS: u64 = 4;

/// Pages by number, each filled with [`GARBAGE`] until the pool takes it.
#[derive(Default)]
struct Store(BTreeMap<u32, Box<Page>>);

impl Store
{
    fn scribble(&mut self, no: u32)
    {
        self.0.insert(no, Box::new(Page([GARBAGE; PAGE_WORDS])));
    }

    fn is_scribbled(&self, no: u32) -> bool
    {
        self.0
            .get(&no)
            .is_some_and(|p| p.0.iter().all(|&w| w == GARBAGE))
    }
}

impl PageStore for Store
{
    fn page(&self, no: u32) -> Option<&Page>
    {
        self.0.get(&no).map(AsRef::as_ref)
    }

    fn page_mut(&mut self, no: u32) -> Option<&mut Page>
    {
        self.0.get_mut(&no).map(AsMut::as_mut)
    }
}

/// splitmix64, as the other model tests of the tree draw.
struct Rng(u64);

impl Rng
{
    fn next(&mut self) -> u64
    {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value below `n`, which is not 0.
    fn below(&mut self, n: u64) -> u64
    {
        self.next() % n
    }

    /// An index into a list of `len` items, `None` when it is empty.
    fn index(&mut self, len: usize) -> Option<usize>
    {
        let n = u64::try_from(len).unwrap();
        (n != 0).then(|| usize::try_from(self.below(n)).unwrap())
    }
}

/// A session as the model keeps it.
struct ModelSession
{
    id: u64,
    link: Link,
    charge: u64,
    liveness: u64,
    endpoint: u64,
    /// Every page the session holds, its first included.
    pages: BTreeSet<u32>,
    /// The page it keeps beside them.
    kept: Option<Frame>,
}

/// An open as the model keeps it.
struct ModelOpen
{
    id: u64,
    link: Link,
    session: u64,
    fields: OpenFields,
    /// Its held pages, the newest first.
    held: Vec<HeldPage>,
}

fn held_keys(pages: &[HeldPage]) -> Vec<(u64, Frame)>
{
    let mut keys: Vec<_> = pages.iter().map(|h| (h.cookie, h.frame)).collect();
    keys.sort_unstable();
    keys
}

fn nth<T>(items: &[T], at: usize) -> &T
{
    items.get(at).unwrap_or_else(|| panic!("no item {at}"))
}

fn nth_mut<T>(items: &mut [T], at: usize) -> &mut T
{
    items.get_mut(at).unwrap_or_else(|| panic!("no item {at}"))
}

fn place(link: Link) -> (u32, u32)
{
    (link.page(), link.slot())
}

/// How the index source answers the pool.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Index
{
    /// It gives every page asked for.
    Unlimited,
    /// It holds the first table's pages and refuses every page past them.
    Frozen,
    /// It refuses every page.
    Refused,
}

/// One seeded run: the pool, the model of it, and the caller's pages.
struct Run
{
    pool: SessionPool<Store, BoxSource>,
    rng: Rng,
    /// Live sessions, the oldest first.
    sessions: Vec<ModelSession>,
    opens: Vec<ModelOpen>,
    /// Ids of the records that ended.
    ended: Vec<u64>,
    next_id: u64,
    id_end: u64,
    /// Pages the caller holds and may give.
    free: Vec<u32>,
    /// Each page in a session, as it was given.
    frames: BTreeMap<u32, Frame>,
    /// Whether the index source is held at the first table's pages, so
    /// that every doubling is refused.
    freeze_index: bool,
    /// Whether the index source may refuse pages.
    index_limited: bool,
    /// The most live records at once.
    peak: usize,
    /// Pages added to a session, and later pages given back while their
    /// session lived.
    added: usize,
    taken_back: usize,
}

impl Run
{
    fn new(seed: u64, id_bits: u32, index: Index) -> Self
    {
        let source = if index == Index::Refused
        {
            BoxSource::with_limit(0)
        }
        else
        {
            BoxSource::new()
        };
        let mut store = Store::default();
        let mut free = Vec::new();
        for no in (0..STORE_PAGES).chain([TOP_PAGE])
        {
            store.scribble(no);
            free.push(no);
        }
        store.scribble(PAST_LINKS);
        Self {
            pool: SessionPool::with_id_bits(store, source, id_bits),
            rng: Rng(seed),
            sessions: Vec::new(),
            opens: Vec::new(),
            ended: Vec::new(),
            next_id: 1,
            id_end: 1 << id_bits,
            free,
            frames: BTreeMap::new(),
            freeze_index: index == Index::Frozen,
            index_limited: index != Index::Unlimited,
            peak: 0,
            added: 0,
            taken_back: 0,
        }
    }

    /// One random call. A run cycles through three phases of [`PHASE_OPS`]
    /// calls each: records grow, churn, then shrink, so the index doubles and
    /// halves and later pages come and go.
    fn step(&mut self, at: usize)
    {
        let draw = self.rng.below(100);
        match (at / PHASE_OPS) % 3
        {
            0 => match draw
            {
                0..=4 => self.new_session(),
                5 => self.refused(),
                6..=50 => self.new_open(),
                51..=55 => self.write_open(),
                56..=80 => self.hold(),
                81..=85 => self.unhold(),
                86..=88 => self.keep(),
                89..=91 => self.take_kept(),
                _ => self.remove_open(),
            },
            1 => match draw
            {
                0..=7 => self.new_session(),
                8 => self.refused(),
                9..=38 => self.new_open(),
                39..=43 => self.write_open(),
                44..=63 => self.hold(),
                64..=71 => self.unhold(),
                72..=75 => self.keep(),
                76..=79 => self.take_kept(),
                80..=95 => self.remove_open(),
                96 => self.remove_where(),
                _ => self.end_any_session(),
            },
            _ => match draw
            {
                0..=1 => self.new_session(),
                2 => self.refused(),
                3..=7 => self.new_open(),
                8..=10 => self.write_open(),
                11..=20 => self.hold(),
                21..=40 => self.unhold(),
                41..=43 => self.keep(),
                44..=46 => self.take_kept(),
                47..=91 => self.remove_open(),
                92..=96 => self.remove_where(),
                _ => self.end_any_session(),
            },
        }
        self.check();
    }

    /// A page the caller gives, with the words naming its frame.
    fn fresh_page(&mut self) -> Option<(u32, [u64; 2])>
    {
        let at = self.rng.index(self.free.len())?;
        let page = self.free.swap_remove(at);
        Some((page, [self.rng.next(), self.rng.next()]))
    }

    fn random_fields(&mut self) -> OpenFields
    {
        let mut state = [0; OPEN_STATE_WORDS];
        if self.rng.below(2) == 0
        {
            for w in &mut state
            {
                *w = self.rng.next();
            }
        }
        OpenFields {
            node: self.rng.below(NODES),
            state,
        }
    }

    fn session_at(&self, id: u64) -> usize
    {
        self.sessions.iter().position(|s| s.id == id).unwrap()
    }

    /// Opens and held pages of each live session, by its id.
    fn counts(&self) -> BTreeMap<u64, (usize, usize)>
    {
        let mut counts = BTreeMap::new();
        for o in &self.opens
        {
            let c = counts.entry(o.session).or_insert((0, 0));
            c.0 += 1;
            c.1 += o.held.len();
        }
        counts
    }

    /// The slots of a session's pages no record holds: each page gives one
    /// to its header, the first page one to the session record, an open
    /// takes two and a held page one.
    fn free_slots(&self, si: usize) -> usize
    {
        let s = nth(&self.sessions, si);
        let (opens, held) = self.counts().get(&s.id).copied().unwrap_or((0, 0));
        let pages = s.pages.len();
        (pages * SLOTS_PER_PAGE)
            .checked_sub(pages + 1 + 2 * opens + held)
            .unwrap()
    }

    fn add_page(&mut self, si: usize, page: u32, frame: [u64; 2])
    {
        let s = nth_mut(&mut self.sessions, si);
        assert_eq!(self.pool.add_page(s.link, page, frame), Ok(()));
        s.pages.insert(page);
        let tag = s.endpoint;
        self.frames.insert(
            page,
            Frame {
                page,
                words: frame,
                tag,
            },
        );
        self.added += 1;
    }

    /// Take back a page the caller holds again: the words it was given with,
    /// then garbage over it before it is given again.
    fn recycle(&mut self, frame: Frame)
    {
        assert_eq!(self.frames.remove(&frame.page), Some(frame));
        self.pool.store_mut().scribble(frame.page);
        self.free.push(frame.page);
    }

    /// Take back a page a live session gave up: a later page of it. Returns
    /// the session's id.
    fn take_back(&mut self, frame: Frame) -> u64
    {
        let s = self
            .sessions
            .iter_mut()
            .find(|s| s.pages.contains(&frame.page))
            .unwrap();
        assert_ne!(
            frame.page,
            s.link.page(),
            "a live session's first page given back"
        );
        s.pages.remove(&frame.page);
        let id = s.id;
        self.taken_back += 1;
        self.recycle(frame);
        id
    }

    fn new_session(&mut self)
    {
        if self.sessions.len() >= MAX_SESSIONS
        {
            return;
        }
        let Some((page, frame)) = self.fresh_page()
        else
        {
            return;
        };
        let charge = self.rng.next();
        let liveness = self.rng.next();
        let had_index = self.pool.index_heads() != 0;
        match self.pool.new_session(page, frame, charge, liveness)
        {
            Ok(link) =>
            {
                assert!(self.next_id < self.id_end, "a session past the id counter");
                assert_eq!(Some(link), Link::new(page, 1));
                assert_eq!(self.pool.id_of(link), self.next_id);
                let endpoint = !charge;
                self.pool.set_endpoint(link, endpoint);
                self.frames.insert(
                    page,
                    Frame {
                        page,
                        words: frame,
                        tag: endpoint,
                    },
                );
                self.sessions.push(ModelSession {
                    endpoint,
                    id: self.next_id,
                    link,
                    charge,
                    liveness,
                    pages: BTreeSet::from([page]),
                    kept: None,
                });
                self.next_id += 1;
                if self.freeze_index
                {
                    let held = self.pool.index_source().held();
                    self.pool.index_source_mut().limit = held;
                }
            }
            Err(PoolError::Exhausted) =>
            {
                assert!(self.next_id >= self.id_end);
                self.free.push(page);
            }
            Err(PoolError::Index) =>
            {
                assert!(!had_index && self.index_limited);
                assert_eq!(self.pool.index_heads(), 0);
                self.free.push(page);
            }
            Err(e) => panic!("a session in page {page} refused: {e:?}"),
        }
    }

    /// Calls the pool refuses: a session in a page a link cannot name or the
    /// store does not map, a page the store does not map, and each call
    /// given a link of the other kind. None of them changes anything.
    fn refused(&mut self)
    {
        let live = self.pool.live();
        for page in [PAST_LINKS, UNMAPPED]
        {
            assert_eq!(
                self.pool.new_session(page, [1, 2], 3, 4),
                Err(PoolError::Gone)
            );
        }
        let page = HeldPage {
            cookie: 1,
            frame: Frame {
                page: 2,
                words: [3, 4],
                tag: 0,
            },
        };
        if let Some(si) = self.rng.index(self.sessions.len())
        {
            let link = nth(&self.sessions, si).link;
            assert_eq!(
                self.pool.add_page(link, UNMAPPED, [1, 2]),
                Err(PoolError::Gone)
            );
            assert!(
                !self
                    .pool
                    .remove_open(link, |_, _| panic!("a page of a session"))
            );
            assert_eq!(self.pool.hold(link, page, MAX_LIMIT), Err(PoolError::Gone));
            assert_eq!(
                self.pool.lend_step(link, MAX_LIMIT, None),
                Err(PoolError::Gone)
            );
            assert_eq!(self.pool.unhold(link, |_| true), None);
        }
        if let Some(oi) = self.rng.index(self.opens.len())
        {
            let link = nth(&self.opens, oi).link;
            let fields = self.random_fields();
            assert_eq!(self.pool.new_open(link, fields), Err(PoolError::Gone));
            let ended = self
                .pool
                .end_session(link, |_, _| panic!("a page of an open's session"));
            assert_eq!(ended, None);
        }
        assert_eq!(self.pool.live(), live);
    }

    fn new_open(&mut self)
    {
        let Some(si) = self.rng.index(self.sessions.len())
        else
        {
            return;
        };
        let (sid, session) = {
            let s = nth(&self.sessions, si);
            (s.id, s.link)
        };
        let fields = self.random_fields();
        if self.next_id >= self.id_end
        {
            assert_eq!(
                self.pool.new_open(session, fields),
                Err(PoolError::Exhausted)
            );
            return;
        }
        let room = self.pool.room_for_open(session);
        let mut placed = self.pool.new_open(session, fields);
        if placed == Err(PoolError::NeedPage)
        {
            assert!(!room, "an open refused a page with room for it");
            let Some((page, frame)) = self.fresh_page()
            else
            {
                return;
            };
            self.add_page(si, page, frame);
            placed = self.pool.new_open(session, fields);
        }
        let link = placed.unwrap();
        assert_eq!(self.pool.id_of(link), self.next_id);
        self.opens.push(ModelOpen {
            id: self.next_id,
            link,
            session: sid,
            fields,
            held: Vec::new(),
        });
        self.next_id += 1;
    }

    fn write_open(&mut self)
    {
        let Some(oi) = self.rng.index(self.opens.len())
        else
        {
            return;
        };
        let fields = self.random_fields();
        let o = nth_mut(&mut self.opens, oi);
        self.pool.write_open(o.link, fields);
        o.fields = fields;
    }

    /// Lend a page as a read does: granted for it, or the one its session
    /// keeps, or one it is told to have granted.
    fn hold(&mut self)
    {
        let Some(oi) = self.rng.index(self.opens.len())
        else
        {
            return;
        };
        let cookie = self.rng.below(COOKIES);
        let no = u32::try_from(self.rng.below(u64::from(MAX_PAGES))).unwrap();
        let words = [self.rng.next(), self.rng.next()];
        let page = HeldPage {
            cookie,
            frame: Frame {
                page: no,
                words,
                tag: words[0] ^ words[1],
            },
        };
        let limit = 1 + self.rng.below(MAX_LIMIT);
        let (link, sid, count) = {
            let o = nth(&self.opens, oi);
            (o.link, o.session, o.held.len())
        };
        let granted = (self.rng.below(2) == 0).then_some(page.frame);
        let si = self.session_at(sid);
        let full = self.free_slots(si) == 0;
        let mut step = self.pool.lend_step(link, limit, granted);
        if u64::try_from(count).unwrap() >= limit
        {
            assert_eq!(step, Err(PoolError::Full));
            assert_eq!(self.pool.hold(link, page, limit), Err(PoolError::Full));
            return;
        }
        if full
        {
            assert_eq!(step, Err(PoolError::NeedPage));
            assert_eq!(self.pool.hold(link, page, limit), Err(PoolError::NeedPage));
            let Some((no, frame)) = self.fresh_page()
            else
            {
                return;
            };
            self.add_page(si, no, frame);
            step = self.pool.lend_step(link, limit, granted);
        }
        let kept = match granted
        {
            Some(_) => None,
            None => nth_mut(&mut self.sessions, si).kept.take(),
        };
        let want = granted.or(kept).map_or(LendStep::Take, LendStep::Hold);
        assert_eq!(step, Ok(want));
        if let Some(frame) = kept
        {
            let zeroed = self.pool.store().page(frame.page).unwrap();
            assert!(zeroed.0.iter().all(|&w| w == 0));
            self.recycle(frame);
        }
        assert_eq!(self.pool.hold(link, page, limit), Ok(()));
        nth_mut(&mut self.opens, oi).held.insert(0, page);
    }

    fn unhold(&mut self)
    {
        let Some(oi) = self.rng.index(self.opens.len())
        else
        {
            return;
        };
        let by_cookie = self.rng.below(4) != 0;
        let cookie = self.rng.below(COOKIES);
        let matches = move |h: &HeldPage| {
            if by_cookie
            {
                h.cookie == cookie
            }
            else
            {
                h.frame.page % 4 == 0
            }
        };
        let (link, sid, want) = {
            let o = nth(&self.opens, oi);
            (o.link, o.session, o.held.iter().position(matches))
        };
        match (want, self.pool.unhold(link, matches))
        {
            (None, None) =>
            {}
            (Some(at), Some((page, frame))) =>
            {
                assert_eq!(page, nth_mut(&mut self.opens, oi).held.remove(at));
                if let Some(frame) = frame
                {
                    assert_eq!(self.take_back(frame), sid);
                }
            }
            (want, got) => panic!("unhold: the model's {want:?}, the pool's {got:?}"),
        }
    }

    fn keep(&mut self)
    {
        let Some(si) = self.rng.index(self.sessions.len())
        else
        {
            return;
        };
        let Some((page, words)) = self.fresh_page()
        else
        {
            return;
        };
        let frame = Frame {
            page,
            words,
            tag: self.pool.endpoint_of(nth(&self.sessions, si).link),
        };
        let s = nth_mut(&mut self.sessions, si);
        let kept = self.pool.keep(s.link, frame);
        assert_eq!(kept, s.kept.is_none());
        if kept
        {
            s.kept = Some(frame);
            self.frames.insert(page, frame);
        }
        else
        {
            assert!(self.pool.store().is_scribbled(page));
            self.free.push(page);
        }
    }

    /// Take the page one session keeps, or free every session's.
    fn take_kept(&mut self)
    {
        let Some(si) = self.rng.index(self.sessions.len())
        else
        {
            return;
        };
        if self.rng.below(4) != 0
        {
            let s = nth_mut(&mut self.sessions, si);
            let kept = s.kept.take();
            assert_eq!(self.pool.take_kept(s.link), kept);
            if let Some(frame) = kept
            {
                self.recycle(frame);
            }
            return;
        }
        let mut want: Vec<Frame> = self
            .sessions
            .iter_mut()
            .filter_map(|s| s.kept.take())
            .collect();
        self.pool.free_kept();
        let mut got = Vec::new();
        while let Some(frame) = self.pool.take_freed()
        {
            got.push(frame);
            self.recycle(frame);
        }
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want);
    }

    fn remove_open(&mut self)
    {
        let Some(oi) = self.rng.index(self.opens.len())
        else
        {
            return;
        };
        let o = self.opens.swap_remove(oi);
        let mut held = Vec::new();
        assert!(self.pool.remove_open(o.link, |_, h| held.push(h)));
        assert_eq!(held_keys(&held), held_keys(&o.held));
        while let Some(frame) = self.pool.take_freed()
        {
            assert_eq!(self.take_back(frame), o.session);
        }
        self.ended.push(o.id);
    }

    fn remove_where(&mut self)
    {
        let node = self.rng.below(NODES);
        let mut held = Vec::new();
        self.pool
            .remove_opens_where(|f| f.node == node, |_, h| held.push(h));
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.opens)
            .into_iter()
            .partition(|o| o.fields.node == node);
        self.opens = kept;
        let gone_held: Vec<_> = gone.iter().flat_map(|o| o.held.iter().copied()).collect();
        assert_eq!(held_keys(&held), held_keys(&gone_held));
        while let Some(frame) = self.pool.take_freed()
        {
            self.take_back(frame);
        }
        self.ended.extend(gone.iter().map(|o| o.id));
    }

    fn end_any_session(&mut self)
    {
        if let Some(si) = self.rng.index(self.sessions.len())
        {
            self.end_session(si);
        }
    }

    fn end_session(&mut self, si: usize)
    {
        let s = self.sessions.remove(si);
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.opens)
            .into_iter()
            .partition(|o| o.session == s.id);
        self.opens = kept;
        let mut held = Vec::new();
        let fields = self.pool.end_session(s.link, |_, h| held.push(h));
        assert_eq!(
            fields,
            Some(SessionFields {
                id: s.id,
                charge_cap: s.charge,
                liveness_cap: s.liveness,
                opens: u64::try_from(gone.len()).unwrap(),
                pages: u64::try_from(s.pages.len()).unwrap(),
                endpoint: s.endpoint,
            })
        );
        let gone_held: Vec<_> = gone.iter().flat_map(|o| o.held.iter().copied()).collect();
        assert_eq!(held_keys(&held), held_keys(&gone_held));
        let mut pages = BTreeSet::new();
        while let Some(frame) = self.pool.take_freed()
        {
            assert!(
                pages.insert(frame.page),
                "page {} given back twice",
                frame.page
            );
            self.recycle(frame);
        }
        let mut all = s.pages;
        all.extend(s.kept.map(|frame| frame.page));
        assert_eq!(pages, all, "a session's end gives back every page of it");
        self.ended.push(s.id);
        self.ended.extend(gone.iter().map(|o| o.id));
    }

    fn check(&mut self)
    {
        let records = self.sessions.len() + self.opens.len();
        self.peak = self.peak.max(records);
        assert_eq!(self.pool.live(), records);
        let newest_first: Vec<Link> = self.sessions.iter().rev().map(|s| s.link).collect();
        assert_eq!(self.pool.sessions(), newest_first);
        let counts = self.counts();
        for (si, s) in self.sessions.iter().enumerate()
        {
            let (opens, held) = counts.get(&s.id).copied().unwrap_or((0, 0));
            assert_eq!(self.pool.session(s.id), Some(s.link));
            assert_eq!(self.pool.open(s.id), None);
            assert_eq!(
                self.pool.session_fields(s.link),
                SessionFields {
                    id: s.id,
                    charge_cap: s.charge,
                    liveness_cap: s.liveness,
                    opens: u64::try_from(opens).unwrap(),
                    pages: u64::try_from(s.pages.len()).unwrap(),
                    endpoint: s.endpoint,
                }
            );
            let mut want: Vec<Link> = self
                .opens
                .iter()
                .filter(|o| o.session == s.id)
                .map(|o| o.link)
                .collect();
            want.sort_unstable_by_key(|&l| place(l));
            let mut got = self.pool.opens_of(s.link);
            got.sort_unstable_by_key(|&l| place(l));
            assert_eq!(got, want);
            let free = self.free_slots(si);
            assert_eq!(self.pool.room_for_held(s.link), free > 0);
            assert!(!self.pool.room_for_open(s.link) || free >= 2);
            assert!(
                s.pages.len() - 1 <= opens + held,
                "a later page kept with no record in it"
            );
        }
        for o in &self.opens
        {
            let s = nth(&self.sessions, self.session_at(o.session));
            assert_eq!(self.pool.open(o.id), Some(o.link));
            assert_eq!(self.pool.session(o.id), None);
            assert_eq!(self.pool.id_of(o.link), o.id);
            assert_eq!(self.pool.open_fields(o.link), o.fields);
            assert_eq!(self.pool.held(o.link), o.held);
            assert_eq!(self.pool.session_of(o.link), Some(s.link));
            assert!(s.pages.contains(&o.link.page()));
            assert_eq!(o.link.slot() % 2, 0);
        }
        // An ended id resolves to nothing, nor does one never given.
        let mut dead = vec![0, self.next_id];
        for _ in 0..4
        {
            if let Some(at) = self.rng.index(self.ended.len())
            {
                dead.push(*nth(&self.ended, at));
            }
        }
        for id in dead
        {
            assert_eq!(self.pool.session(id), None);
            assert_eq!(self.pool.open(id), None);
        }
        // The pool writes no page it does not hold.
        assert!(self.pool.store().is_scribbled(PAST_LINKS));
        if let Some(at) = self.rng.index(self.free.len())
        {
            assert!(self.pool.store().is_scribbled(*nth(&self.free, at)));
        }
        let heads = self.pool.index_heads();
        if heads != 0
        {
            assert!(heads.is_power_of_two() && heads >= MIN_HEADS);
            if !self.index_limited
            {
                assert!(records <= 2 * heads, "{records} records on {heads} heads");
                assert!(heads == MIN_HEADS || 2 * records >= heads);
            }
        }
        assert_eq!(self.pool.index_source().held(), self.pool.index_pages());
    }
}

/// `OPS` random calls from `seed`, then every session ended: the pool ends
/// empty, every page back with the caller. Returns the run.
fn run(seed: u64, id_bits: u32, index: Index, ops: usize) -> Run
{
    let mut run = Run::new(seed, id_bits, index);
    for at in 0..ops
    {
        run.step(at);
    }
    while !run.sessions.is_empty()
    {
        run.end_session(0);
        run.check();
    }
    assert_eq!(run.pool.live(), 0);
    assert_eq!(run.free.len(), usize::try_from(STORE_PAGES).unwrap() + 1);
    run
}

#[test]
fn the_pool_keeps_the_model_through_random_calls()
{
    for seed in 0..SEEDS
    {
        let run = run(seed, ID_BITS, Index::Unlimited, OPS);
        assert!(
            run.added > 0 && run.taken_back > 0,
            "no later page came and went: {} added, {} taken back",
            run.added,
            run.taken_back
        );
        assert!(
            run.peak > 2 * MIN_HEADS,
            "the index never doubled: at most {} records",
            run.peak
        );
    }
}

#[test]
fn the_pool_keeps_the_model_while_the_index_cannot_grow()
{
    for seed in 0..SEEDS
    {
        let run = run(seed, ID_BITS, Index::Frozen, OPS);
        assert_eq!(run.pool.index_heads(), MIN_HEADS);
        assert!(
            run.peak > 2 * MIN_HEADS,
            "the chains never lengthened: at most {} records",
            run.peak
        );
    }
}

#[test]
fn the_pool_keeps_the_model_past_the_end_of_the_id_counter()
{
    for seed in 0..SEEDS
    {
        let run = run(seed, 8, Index::Unlimited, OPS);
        assert_eq!(run.next_id, run.id_end, "the counter was not spent");
    }
}

#[test]
fn a_refused_first_index_table_refuses_every_session_and_spends_no_id()
{
    let run = run(0, ID_BITS, Index::Refused, OPS / 10);
    assert_eq!(run.next_id, 1);
    assert_eq!(run.pool.index_heads(), 0);
}
