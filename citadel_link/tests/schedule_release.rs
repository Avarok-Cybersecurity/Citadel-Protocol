//! A released P2P route (a TURN allocation given back, `LossCause::Released`): both ends move to
//! the server relay and stay there, without re-arming, until an upgrade is asked for.

mod common;

use citadel_link::schedule::{Action, Side, World};
use citadel_link::{LinkCommand, LinkEvent, LinkInput, LinkState, LossCause, RouteKind};
use common::*;

fn route(w: &World, side: Side) -> RouteKind {
    let LinkState::Up { route, .. } = w.state(side) else {
        panic!("{side:?}: {:?}", w.state(side));
    };
    route.kind
}

fn opens(w: &World, side: Side) -> usize {
    w.count(side, |c| matches!(c, LinkCommand::OpenPath { .. }))
}

#[test]
fn a_released_route_stays_on_the_relay_until_an_upgrade_is_asked_for() {
    let mut w = up(ALL);
    let opened = [opens(&w, Side::A), opens(&w, Side::B)];
    w.apply(Action::Lose(LossCause::Released));
    for side in [Side::A, Side::B] {
        assert_eq!(w.count(side, |c| *c == LinkCommand::FallBackToRelay), 1);
        assert_eq!(route(&w, side), RouteKind::ServerRelay);
        assert_eq!(
            w.party(side).core.next_wake(),
            None,
            "{side:?}: nothing timed, so no re-arm"
        );
    }
    w.run_to_quiescence(500).unwrap();
    for side in [Side::A, Side::B] {
        w.apply(Action::Tick(side));
        assert_eq!(route(&w, side), RouteKind::ServerRelay, "{side:?}");
        assert_eq!(
            opens(&w, side),
            opened[side as usize],
            "{side:?}: no path opened"
        );
        let degraded = w
            .party(side)
            .events
            .iter()
            .any(|e| matches!(e, LinkEvent::Degraded(_)));
        assert!(!degraded, "{side:?}: a release is not a degradation");
    }
    w.check().unwrap();

    w.step(Side::A, LinkInput::UpgradeRequested);
    w.step(Side::B, LinkInput::UpgradeRequested);
    w.run_to_quiescence(500).unwrap();
    for side in [Side::A, Side::B] {
        assert_eq!(route(&w, side), RouteKind::Direct, "{side:?}: back on P2P");
    }
    w.check().unwrap();
}

#[test]
fn a_release_on_the_relay_changes_nothing() {
    let mut w = up(ALL);
    w.apply(Action::Lose(LossCause::RouteLost));
    w.apply(Action::DirectDown);
    w.run_to_quiescence(500).unwrap();
    assert_eq!(route(&w, Side::A), RouteKind::ServerRelay);
    let before = w.party(Side::A).commands.len();
    let LinkState::Up { incarnation, .. } = *w.state(Side::A) else {
        panic!();
    };
    w.step(
        Side::A,
        LinkInput::LinkLost {
            incarnation,
            cause: LossCause::Released,
        },
    );
    assert_eq!(route(&w, Side::A), RouteKind::ServerRelay);
    assert!(
        !w.party(Side::A).commands[before..].contains(&LinkCommand::FallBackToRelay),
        "already on the relay"
    );
}
