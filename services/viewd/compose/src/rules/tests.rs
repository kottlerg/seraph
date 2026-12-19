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

/// The test profile's session: owner storage and `/system`.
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
    let untaken = session(None, None).rules(&IMAGE, b"org.example.app", b"main");
    assert_eq!(untaken, Rules::defaults());
}

/// The rules of a session of the image grants `image` and the machine grants
/// `machine`, whose tree gives [`IMAGE`] the system scope, [`MACHINE`] the
/// machine scope and [`OWNER`] the owner scope, as its composition asked.
fn session(image: Option<SessionGrants>, machine: Option<MachineGrants>) -> SessionRules
{
    let mut roots = Roots::new();
    for (pin, scope) in [
        (IMAGE, RootScope::System),
        (MACHINE, RootScope::Machine),
        (OWNER, RootScope::Owner),
    ]
    {
        assert!(roots.trusts(&pin, |_| Some(scope)));
    }
    SessionRules {
        image,
        machine,
        roots,
    }
}

// Defect caught: a grant read for another root's app of the same identifier,
// or for another entry of the app, so image grants reach an app another signer
// seals.
#[test]
fn a_grant_reaches_only_its_entry_under_the_pin_that_verified_it()
{
    let taken = SessionGrants::take(b"usertest", GRANTS, (&ACCEPTED, &ACCEPTED), &IMAGE).unwrap();
    let rules = session(Some(taken), None);
    let main = rules.rules(&IMAGE, b"org.example.app", b"main");
    assert_eq!(main.rule(&Ask::Files), Rule::Granted);
    assert_eq!(main.rule(&Ask::Home), Rule::Withheld);
    for (pin, identifier, entry) in [
        (&OTHER_ROOT, &b"org.example.app"[..], &b"main"[..]),
        (&MACHINE, b"org.example.app", b"main"),
        (&IMAGE, b"org.example.app", b"other"),
        (&IMAGE, b"org.example.other", b"main"),
    ]
    {
        assert_eq!(rules.rules(pin, identifier, entry), Rules::defaults());
    }
}

/// A grants ceiling: `org.example.app main` bounded to `files` and
/// `volume:media` in the system scope and to `pty` in the machine scope, and
/// `org.example.tool main` to `home` in the machine scope alone.
const CEILING: &[u8] = b"grant = org.example.app main files volume:media
    machine-grant = org.example.app main pty
    machine-grant = org.example.tool main home
";

/// The test profile's machine grants: `org.example.app main` asks
/// `files`, `home` and `pty`, `org.example.tool main` `home`, and
/// `org.example.free main`, which no ceiling line bounds, `files`.
const MACHINE_GRANTS: &[u8] = b"grant = org.example.app main files home pty
    grant = org.example.free main files
    grant = org.example.tool main home
";

/// A machine root's pin.
const MACHINE: Pin = [5; 64];

/// An owner root's pin.
const OWNER: Pin = [6; 64];

/// The machine grants of the test profile, taken under [`CEILING`].
fn machine_grants() -> MachineGrants
{
    MachineGrants::take(b"usertest", MACHINE_GRANTS, CEILING, (&ACCEPTED, &ACCEPTED)).unwrap()
}

// Defect caught: machine grants taken under a ceiling other than the one
// sessiond accepted, or one that does not decode, or grants that do not
// decode, or a ceiling's `machine-grant` key taken in a grants file.
#[test]
fn machine_grants_are_taken_only_under_the_accepted_ceiling()
{
    let other: Digest = [4; 64];
    let take = |body: &[u8], ceiling: &[u8], read: &Digest| {
        MachineGrants::take(b"usertest", body, ceiling, (read, &ACCEPTED))
    };
    assert_eq!(take(MACHINE_GRANTS, CEILING, &other), Err(NotTaken::Digest));
    assert!(matches!(
        take(
            MACHINE_GRANTS,
            b"grant = org.example.app
",
            &ACCEPTED
        ),
        Err(NotTaken::Ceiling(_))
    ));
    assert!(matches!(
        take(CEILING, CEILING, &ACCEPTED),
        Err(NotTaken::Decode(_))
    ));
    assert_eq!(
        take(MACHINE_GRANTS, CEILING, &ACCEPTED),
        Ok(machine_grants())
    );
}

// Defect caught: a machine grant applied beyond the ceiling's line for its
// root's scope, to an owner's root, under the other scope's line, or with no
// ceiling line at all; or an ask beyond the ceiling not reported, so a
// provisioner's app sealed under an image app's identifier on a machine root
// takes what the image designer bounded to the image's root.
#[test]
fn a_machine_grant_reaches_an_app_only_within_its_roots_scope_line()
{
    let rules = session(None, Some(machine_grants()));
    let app = |pin| rules.rules(pin, b"org.example.app", b"main");
    // The system scope's line admits files of the three asks.
    let system = app(&IMAGE);
    assert_eq!(system.rule(&Ask::Files), Rule::Granted);
    assert_eq!(system.rule(&Ask::Home), Rule::Withheld);
    assert_eq!(system.rule(&Ask::Volume(b"media")), Rule::Withheld);
    // The machine scope's line admits pty alone.
    let machine = app(&MACHINE);
    assert_eq!(machine.rule(&Ask::Files), Rule::Withheld);
    assert_eq!(machine.rule(&Ask::Home), Rule::Withheld);
    assert_eq!(machine.rule(&Ask::Pty), Rule::Granted);
    // No machine grant reaches an owner's root or a root the view did not
    // compose; one no ceiling line bounds in the root's scope applies not.
    assert_eq!(app(&OWNER), Rules::defaults());
    assert_eq!(app(&OTHER_ROOT), Rules::defaults());
    assert_eq!(
        rules.rules(&IMAGE, b"org.example.tool", b"main"),
        Rules::defaults()
    );
    assert_eq!(
        rules
            .rules(&MACHINE, b"org.example.tool", b"main")
            .rule(&Ask::Home),
        Rule::Granted
    );
    let beyond = |pin, identifier: &[u8]| -> Vec<String> {
        rules
            .beyond_ceiling(pin, identifier, b"main")
            .map(|ask| alloc::format!("{}", AskText(&ask)))
            .collect()
    };
    assert_eq!(beyond(&IMAGE, b"org.example.app"), ["home", "pty"]);
    assert_eq!(beyond(&MACHINE, b"org.example.app"), ["files", "home"]);
    assert_eq!(beyond(&IMAGE, b"org.example.tool"), ["home"]);
    assert_eq!(beyond(&MACHINE, b"org.example.tool"), [] as [String; 0]);
    assert_eq!(beyond(&OWNER, b"org.example.app"), [] as [String; 0]);
    let unbounded: Vec<_> = rules.machine.as_ref().unwrap().unbounded().collect();
    assert_eq!(unbounded, [("org.example.free", "main")]);
}

// Defect caught: an entry's image line and machine line not joined, so a
// machine grant takes away what the image grants or the image grants hide the
// machine grant's asks.
#[test]
fn an_entrys_grant_is_its_image_line_and_its_machine_line_within_the_ceiling()
{
    let image = SessionGrants::take(b"usertest", GRANTS, (&ACCEPTED, &ACCEPTED), &IMAGE).unwrap();
    let both = session(Some(image), Some(machine_grants()));
    let main = both.rules(&IMAGE, b"org.example.app", b"main");
    assert_eq!(main.rule(&Ask::Files), Rule::Granted);
    assert_eq!(main.rule(&Ask::Volume(b"media")), Rule::Granted);
    assert_eq!(main.rule(&Ask::Home), Rule::Withheld);
    // Under the machine root the image line applies not, the machine line
    // within the machine scope's line does.
    let machine = both.rules(&MACHINE, b"org.example.app", b"main");
    assert_eq!(machine.rule(&Ask::Pty), Rule::Granted);
    assert_eq!(machine.rule(&Ask::Files), Rule::Withheld);
    assert_eq!(machine.rule(&Ask::Volume(b"media")), Rule::Withheld);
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
    assert_eq!(
        machine_grants_member(b"usertest").as_deref(),
        Some("grants/usertest.grants")
    );
    for name in [&b""[..], b"../x", b"a/b", b"Upper", b"a\0"]
    {
        assert_eq!(grants_path(name), None);
        assert_eq!(machine_grants_member(name), None);
    }
    let text = |ask| alloc::format!("{}", AskText(&ask));
    assert_eq!(text(Ask::NamespaceRead), "namespace:read");
    assert_eq!(text(Ask::Volume(b"media")), "volume:media");
    assert_eq!(text(Ask::Space(b"org.example")), "space:org.example");
    assert_eq!(text(Ask::Capability(b"netd.socket")), "netd.socket");
}
