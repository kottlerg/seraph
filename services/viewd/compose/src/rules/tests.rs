// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/rules/tests.rs

//! The session's rules over an entry's asks: the defaults, a grant as the
//! identity's ceiling, the fold over a job's creation path, and the image
//! grants a session takes.

use app_manifest::Ask;

use super::*;
use crate::launch::{
    Access, Entry, Grants, Holdings, Launched, Launcher, ROOT_PATH, Session, ceiling, grant,
};

/// The pin of the root that verified the grants file.
const IMAGE: Pin = [7; 64];

/// Another root's pin.
const OTHER_ROOT: Pin = [9; 64];

/// The test profile's grants: one app granted `files` and `volume:media`.
const GRANTS: &[u8] = b"grant = org.example.app main files volume:media\n";

/// The SHA-512 sessiond accepted; any value, compared byte for byte.
const ACCEPTED: Digest = [3; 64];

// Defect caught: a default that hands the owner's data to an entry no rule or
// grant names, or that refers what reaches only the session's scratch.
#[test]
fn the_defaults_grant_the_sessions_own_trees_and_wait_for_consent_on_the_owners()
{
    let rules = Rules::defaults();
    for ask in [
        Ask::Designated,
        Ask::Commands,
        Ask::Temp,
        Ask::Runtime,
        Ask::Pty,
    ]
    {
        assert_eq!(rules.rule(&ask), Rule::Granted, "{ask:?}");
    }
    for ask in [
        Ask::Files,
        Ask::Home,
        Ask::Namespace,
        Ask::NamespaceRead,
        Ask::Volume(b"media"),
        Ask::Space(b"shared"),
        Ask::Capability(b"logd.query"),
    ]
    {
        assert_eq!(rules.rule(&ask), Rule::OnConsent, "{ask:?}");
    }
}

// Defect caught: a grant that leaves an ask beyond it to consent, so an
// update's excess is referred instead of withheld, or that withholds what the
// defaults grant.
#[test]
fn a_grant_is_the_identitys_ceiling()
{
    let rules = Rules::granting([Ask::Files, Ask::Volume(b"media")]);
    assert_eq!(rules.rule(&Ask::Files), Rule::Granted);
    assert_eq!(rules.rule(&Ask::Volume(b"media")), Rule::Granted);
    assert_eq!(rules.rule(&Ask::Temp), Rule::Granted);
    assert_eq!(rules.rule(&Ask::Home), Rule::Withheld);
    assert_eq!(rules.rule(&Ask::Volume(b"card")), Rule::Withheld);
    let asks = [Ask::Files, Ask::Home, Ask::Temp, Ask::Volume(b"card")];
    let withheld: Vec<_> = rules.withheld(&asks).copied().collect();
    assert_eq!(withheld, [Ask::Home, Ask::Volume(b"card")]);
}

// Defect caught: a child's grant relaxing a rule an identity on its job's
// creation path holds, so a job's own app turns a refusal into consent, or a
// consent into a grant, through a child it starts.
#[test]
fn a_launch_takes_the_stricter_of_the_child_and_its_creation_path()
{
    let child = Rules::granting([Ask::Files, Ask::Home, Ask::Volume(b"media")]);
    let ungranted = Rules::defaults();
    let parent = Rules::granting([Ask::Files]);
    let path = ungranted.stricter(&parent);
    let folded = child.stricter(&path);
    assert_eq!(folded.rule(&Ask::Files), Rule::OnConsent);
    assert_eq!(folded.rule(&Ask::Home), Rule::Withheld);
    assert_eq!(folded.rule(&Ask::Volume(b"media")), Rule::Withheld);
    assert_eq!(folded.rule(&Ask::Temp), Rule::Granted);
    let under_grant = child.stricter(&parent);
    assert_eq!(under_grant.rule(&Ask::Files), Rule::Granted);
    assert_eq!(under_grant.rule(&Ask::Home), Rule::Withheld);
    assert_eq!(under_grant, parent.stricter(&child));
    let both_granted = child.stricter(&Rules::granting([Ask::Volume(b"media")]));
    assert_eq!(both_granted.rule(&Ask::Volume(b"media")), Rule::Granted);
    assert_eq!(both_granted.rule(&Ask::Volume(b"card")), Rule::Withheld);
}

/// A services-layer profile's session: owner storage and `/system`.
const OWNED: Session = Session {
    owner: true,
    system: true,
    programs: false,
};

/// The session's one volume, `media`, at index 0.
fn placed(name: &[u8]) -> Option<usize>
{
    (name == b"media").then_some(0)
}

/// What an entry asking `asks` under `rules` is granted and referred,
/// launched by the leader with its own path asks in a job of the whole
/// namespace.
fn launched(asks: &[Ask<'_>], rules: &Rules) -> (Holdings, Holdings)
{
    let leader = Holdings::session(OWNED);
    let whole = ceiling([ROOT_PATH], &leader, &placed).unwrap();
    let launcher = Launcher {
        session: OWNED,
        holdings: &leader,
        holds_app: &|_| false,
        volume: &placed,
        ceiling: &whole,
        rules,
    };
    let entry = Launched {
        identifier: b"org.example.app",
        asks,
        declares: app_manifest::Declarations {
            storage: false,
            settings: false,
        },
        tmp: false,
    };
    let composed = grant(entry, [], Grants::NamedAndAsks, launcher).unwrap();
    (composed.grant.holdings, composed.referred)
}

// Defect caught: an ask left to consent granted within the job's ceiling, a
// granted ask referred, or a withheld ask referred instead of
// absent.
#[test]
fn within_the_ceiling_a_grant_is_held_a_consent_referred_and_a_withheld_ask_absent()
{
    let asks = [Ask::Files, Ask::Temp, Ask::Home];
    let (held, referred) = launched(&asks, &Rules::defaults());
    assert_eq!(held.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::Files), None);
    assert_eq!(referred.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(
        referred.access(Entry::SettingsCommon),
        Some(Access::ReadWrite)
    );
    let (held, referred) = launched(&asks, &Rules::granting([Ask::Files]));
    assert_eq!(held.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::SettingsCommon), None);
    assert!(referred.is_empty());
}

// Defect caught: a named path covered only by a withheld ask granted or
// referred, rather than refused as not asked.
#[test]
fn a_named_path_only_a_withheld_ask_covers_is_not_asked()
{
    let leader = Holdings::session(OWNED);
    let whole = ceiling([ROOT_PATH], &leader, &placed).unwrap();
    let rules = Rules::granting([Ask::Temp]);
    let launcher = Launcher {
        session: OWNED,
        holdings: &leader,
        holds_app: &|_| false,
        volume: &placed,
        ceiling: &whole,
        rules: &rules,
    };
    let entry = Launched {
        identifier: b"org.example.app",
        asks: &[Ask::Files],
        declares: app_manifest::Declarations {
            storage: false,
            settings: false,
        },
        tmp: false,
    };
    assert_eq!(
        grant(entry, [&b"/files"[..]], Grants::Named, launcher),
        Err(crate::launch::Refusal::NotAsked(b"/files"))
    );
}

// Defect caught: grants taken from a body other than the one sessiond
// accepted, or from one that does not decode, so the session runs on rules
// sessiond never judged instead of the defaults alone.
#[test]
fn grants_are_taken_only_from_the_accepted_body_that_decodes()
{
    let other: Digest = [4; 64];
    assert_eq!(
        SessionGrants::take(b"usertest", GRANTS, (&other, &ACCEPTED), &IMAGE),
        Err(NotTaken::Digest)
    );
    assert!(matches!(
        SessionGrants::take(
            b"usertest",
            b"grant = org.example.app\n",
            (&ACCEPTED, &ACCEPTED),
            &IMAGE
        ),
        Err(NotTaken::Decode(_))
    ));
    let taken = SessionGrants::take(b"usertest", GRANTS, (&ACCEPTED, &ACCEPTED), &IMAGE).ok();
    assert!(taken.is_some());
    let untaken = rules_of(None, &IMAGE, b"org.example.app", b"main");
    assert_eq!(untaken, Rules::defaults());
}

// Defect caught: a grant read for another root's app of the same identifier,
// or for another entry of the app, so image grants reach an app another signer
// seals.
#[test]
fn a_grant_reaches_only_its_entry_under_the_pin_that_verified_it()
{
    let taken = SessionGrants::take(b"usertest", GRANTS, (&ACCEPTED, &ACCEPTED), &IMAGE).unwrap();
    let grants = Some(&taken);
    let main = rules_of(grants, &IMAGE, b"org.example.app", b"main");
    assert_eq!(main.rule(&Ask::Files), Rule::Granted);
    assert_eq!(main.rule(&Ask::Home), Rule::Withheld);
    for (pin, identifier, entry) in [
        (&OTHER_ROOT, &b"org.example.app"[..], &b"main"[..]),
        (&IMAGE, b"org.example.app", b"other"),
        (&IMAGE, b"org.example.other", b"main"),
    ]
    {
        assert_eq!(rules_of(grants, pin, identifier, entry), Rules::defaults());
    }
}

// Defect caught: a grants path built from a profile name that leaves the
// grants directory or names another file, or an ask logged in another form
// than the manifest writes it.
#[test]
fn a_grants_path_takes_a_label_and_an_ask_reads_as_written()
{
    assert_eq!(
        grants_path(b"usertest").as_deref(),
        Some("/system/config/grants/usertest.grants")
    );
    for name in [&b""[..], b"../x", b"a/b", b"Upper", b"a\0"]
    {
        assert_eq!(grants_path(name), None);
    }
    let text = |ask| alloc::format!("{}", AskText(&ask));
    assert_eq!(text(Ask::NamespaceRead), "namespace:read");
    assert_eq!(text(Ask::Volume(b"media")), "volume:media");
    assert_eq!(text(Ask::Space(b"org.example")), "space:org.example");
    assert_eq!(text(Ask::Capability(b"netd.socket")), "netd.socket");
}
