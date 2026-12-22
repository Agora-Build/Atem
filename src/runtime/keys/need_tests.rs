use super::*;
use atem_client::account_key::KeyMode;
use atem_client::encoding::Hash32;
use atem_client::membership::Head;

const KID: &str = "0123abcd";
const NEXT: &str = "89abcdef";
const MIN: u64 = 60_000;

fn status(kid: Option<&str>, need: Option<KeyNeed>) -> KeyStatus {
    KeyStatus {
        head: Head {
            seq: 4,
            hash: Hash32([4; 32]),
        },
        current_kid: kid.map(str::to_owned),
        listed: kid.map(|k| vec![k.to_owned()]).unwrap_or_default(),
        retired: Vec::new(),
        state: (need != Some(KeyNeed::State) && kid.is_some()).then_some(KeyMode::Enabling),
        locked: false,
        held: kid
            .filter(|_| need != Some(KeyNeed::Grant))
            .map(|k| vec![k.to_owned()])
            .unwrap_or_default(),
        lacking: kid
            .filter(|_| need == Some(KeyNeed::Grant))
            .map(str::to_owned),
        need,
        pending: 0,
    }
}

fn facts(status: KeyStatus) -> NeedFacts {
    NeedFacts {
        status: Some(status),
        link_up: true,
        serving: true,
    }
}

fn opened(actions: &[NeedAction]) -> Vec<(String, KeyPlain, u64)> {
    actions
        .iter()
        .filter_map(|a| match a {
            NeedAction::Open {
                need_id,
                plain,
                created_at,
            } => Some((need_id.clone(), plain.clone(), *created_at)),
            _ => None,
        })
        .collect()
}

fn closed(actions: &[NeedAction]) -> Vec<(Vec<String>, KeyReason)> {
    actions
        .iter()
        .filter_map(|a| match a {
            NeedAction::Close { need_ids, reason } => Some((need_ids.clone(), *reason)),
            _ => None,
        })
        .collect()
}

/// A need opens an episode at once; while it lasts the next episode starts
/// as the previous window ends, back to back, the ended window never
/// resolved.
#[test]
fn episodes_run_back_to_back_while_the_need_lasts() {
    let mut tracker = NeedTracker::new();
    let lacking = facts(status(Some(KID), Some(KeyNeed::Grant)));
    let first = tracker.step(&lacking, 1_000);
    let open = opened(&first);
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].1,
        KeyPlain {
            kid: KID.into(),
            need: KeyNeed::Grant
        }
    );
    assert_eq!(open[0].2, 1_000);
    // The same need within the window: nothing.
    assert!(tracker.step(&lacking, 1_000 + 14 * MIN).is_empty());
    // The window's end: the next episode, a new need_id, nothing resolved.
    let next = tracker.step(&lacking, 1_000 + 15 * MIN);
    assert!(closed(&next).is_empty(), "a window's end isn't resolved");
    let again = opened(&next);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].0, open[0].0, "a new episode");
    assert_eq!(again[0].2, 1_000 + 15 * MIN);
    assert_eq!(tracker.current().map(|c| c.0), Some(again[0].0.as_str()));
}

/// Resolved only when the need ends: `applied` when what it asked for
/// arrived (the next need for the same kid, or none), `ended` when the kid
/// changed or the host stopped serving.
#[test]
fn a_need_is_resolved_only_when_it_ends() {
    let mut tracker = NeedTracker::new();
    let grant = tracker.step(&facts(status(Some(KID), Some(KeyNeed::Grant))), 0);
    let first = opened(&grant)[0].0.clone();
    // K arrived, the state is next: applied, and the state asked for.
    let state = tracker.step(&facts(status(Some(KID), Some(KeyNeed::State))), 5);
    assert_eq!(closed(&state), [(vec![first.clone()], KeyReason::Applied)]);
    let second = opened(&state)[0].0.clone();
    // The state came: no need; applied.
    let done = tracker.step(&facts(status(Some(KID), None)), 9);
    assert_eq!(closed(&done), [(vec![second], KeyReason::Applied)]);
    assert!(opened(&done).is_empty());
    assert!(tracker.current().is_none());
    // A new kid's need, then the kid moves again: ended.
    let on_new = tracker.step(&facts(status(Some(NEXT), Some(KeyNeed::Grant))), 20);
    let third = opened(&on_new)[0].0.clone();
    let moved = tracker.step(&facts(status(Some(KID), Some(KeyNeed::Grant))), 21);
    assert_eq!(closed(&moved), [(vec![third], KeyReason::Ended)]);
    let fourth = opened(&moved)[0].0.clone();
    // The host stopped serving (frozen, held, removed): ended, no new one.
    let stopped = tracker.step(
        &NeedFacts {
            serving: false,
            ..facts(status(Some(KID), Some(KeyNeed::Grant)))
        },
        22,
    );
    assert_eq!(closed(&stopped), [(vec![fourth], KeyReason::Ended)]);
    assert!(opened(&stopped).is_empty());
}

/// No hint while the link is down (the relay would refuse a hint first
/// seen more than 120 s after its `created_at`): the episode opens when it
/// comes back. A locked agent needs nothing; an unreadable one changes
/// nothing.
#[test]
fn no_hint_while_the_link_is_down_locked_or_unknown() {
    let mut tracker = NeedTracker::new();
    let down = NeedFacts {
        link_up: false,
        ..facts(status(Some(KID), Some(KeyNeed::Grant)))
    };
    assert!(tracker.step(&down, 0).is_empty());
    let up = tracker.step(&facts(status(Some(KID), Some(KeyNeed::Grant))), 7);
    assert_eq!(opened(&up)[0].2, 7, "created when the link came back");
    // The agent couldn't be read: nothing changes.
    assert!(
        tracker
            .step(
                &NeedFacts {
                    status: None,
                    ..facts(status(Some(KID), None))
                },
                8
            )
            .is_empty()
    );
    assert!(tracker.current().is_some());
    // Locked: no need (the unlock comes first); the open episode ends.
    let mut locked = status(Some(KID), None);
    locked.locked = true;
    locked.held.clear();
    let ended = tracker.step(&facts(locked.clone()), 9);
    assert_eq!(closed(&ended)[0].1, KeyReason::Ended);
    assert!(tracker.step(&facts(locked), 10).is_empty());
    // No key yet (no k_backup): no need, no hint.
    assert!(tracker.step(&facts(status(None, None)), 11).is_empty());
}

/// An episode that couldn't be opened (push suppressed, no room) is tried
/// again after [`RETRY_MS`], not at every pass.
#[test]
fn an_episode_not_opened_is_tried_again_after_a_minute() {
    let mut tracker = NeedTracker::new();
    let lacking = facts(status(Some(KID), Some(KeyNeed::Grant)));
    let first = opened(&tracker.step(&lacking, 0))[0].0.clone();
    tracker.not_opened(&first, 0);
    assert!(tracker.current().is_none());
    assert!(tracker.step(&lacking, RETRY_MS - 1).is_empty());
    assert_eq!(opened(&tracker.step(&lacking, RETRY_MS)).len(), 1);
}
