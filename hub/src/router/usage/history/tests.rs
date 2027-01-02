use omp_core::usage::Pace;

use super::*;

const MINUTE: u64 = 60_000;

fn report(at: u64, used: u16, reset: Option<u64>) -> Report {
    Report { provider: "demo".into(), fetched_at: at, billing: Billing::Unknown, state: State::Available,
        limits: vec![Limit { label: "Weekly".into(), model: None, percent: Some(used), resets_at: reset,
            amount: None, billing: Billing::Unknown, state: State::Available }] }
}

fn update(history: &mut History, reports: Vec<Report>, ids: &[Option<u64>], native: bool, now: u64) -> Vec<Series> {
    let mut snapshot = Snapshot { reports, ..Snapshot::default() };
    history.update(&mut snapshot, ids, native, now);
    snapshot.history.unwrap()
}

#[test]
fn reordered_credentials_stay_separate_and_cached_timestamps_do_not_add_points() {
    let mut history = History::default();
    let reset = 90 * MINUTE;
    let a = report(MINUTE, 20, Some(reset));
    let b = report(MINUTE, 54, Some(reset));
    let first = update(&mut history, vec![a.clone(), b.clone()], &[Some(719), Some(892)], false, MINUTE);
    let cached = update(&mut history, vec![b, a], &[Some(892), Some(719)], false, 2 * MINUTE);
    assert_eq!(cached[0].id, first[1].id);
    assert_eq!(cached[1].id, first[0].id);
    assert_eq!(cached[0].report, 0);
    assert_eq!(cached[0].points.as_slice(), first[1].points.as_slice());
    let new = update(&mut history, vec![report(6 * MINUTE, 25, Some(reset)), report(6 * MINUTE, 1, Some(reset))],
        &[Some(719), Some(404)], false, 6 * MINUTE);
    assert_eq!(new[0].points.iter().map(|point| point.used).collect::<Vec<_>>(), [20, 25]);
    assert_eq!(new[1].points.iter().map(|point| point.used).collect::<Vec<_>>(), [1]);
    assert_eq!(new[0].pace(6 * MINUTE), Pace::Rising {
        points_per_hour: 60., exhaustion_at: 81 * MINUTE, reset_at: Some(reset),
    });
    let text = serde_json::to_string(&new).unwrap();
    assert!(!text.contains("719") && !text.contains("892") && !text.contains("404"));
}

#[test]
fn native_resets_refills_outages_and_home_loss_do_not_join_curves() {
    let mut history = History::default();
    let mut add = |min, used, reset: Option<u64>| update(&mut history, vec![report(min * MINUTE, used, reset.map(|m| m * MINUTE))],
        &[None], true, min * MINUTE);
    add(1, 75, Some(20u64));
    add(10, 80, Some(20));
    let reset = add(21, 4, Some(40));
    assert_eq!(reset[0].points[2].break_before, Break::Reset);
    assert_eq!(reset[0].pace(21 * MINUTE), Pace::Learning);
    let refill = add(22, 2, Some(40));
    assert_eq!(refill[0].points[3].break_before, Break::Gap);
    let mut down = report(23 * MINUTE, 0, None);
    down.state = State::Disconnected;
    let unavailable = update(&mut history, vec![down], &[None], true, 23 * MINUTE);
    assert_eq!(unavailable[0].pace(23 * MINUTE), Pace::Stale);
    let resumed = update(&mut history, vec![report(24 * MINUTE, 3, Some(40 * MINUTE))], &[None], true, 24 * MINUTE);
    assert_eq!(resumed[0].points[4].break_before, Break::Gap);
    history.forget_native();
    let new = update(&mut history, vec![report(25 * MINUTE, 12, Some(40 * MINUTE))], &[None], true, 25 * MINUTE);
    assert_ne!(new[0].id, resumed[0].id);
    assert_eq!(new[0].points.len(), 1);
}

#[test]
fn badge_counts_each_reporting_account_once_and_expires_at_the_first_reset() {
    let now = 6 * MINUTE;
    let mut a = report(now, 40, Some(40 * MINUTE));
    a.limits.push(Limit { percent: Some(10), ..a.limits[0].clone() });
    let b = report(now, 20, Some(10 * MINUTE));
    let expired = report(now, 99, Some(now));
    let mut snapshot = Snapshot { reports: vec![a, b, expired], ..Snapshot::default() };
    History::default().update(&mut snapshot, &[Some(1), Some(2), Some(3)], false, now);
    assert_eq!(snapshot.windows, [BadgeWindow { report: 0, limit: 0, remaining: 70, expires_at: Some(10 * MINUTE) }]);
}

#[test]
fn badge_and_pool_round_the_same_remaining_balance() {
    for (used, expected) in [([40, 41], 60), ([130, 99], 1), ([100, 130], 0)] {
        let mut snapshot = Snapshot { reports: used.into_iter().map(|n| report(MINUTE, n, None)).collect(),
            ..Snapshot::default() };
        History::default().update(&mut snapshot, &[None, None], false, MINUTE);
        assert_eq!(snapshot.windows[0].remaining, expected);
        assert_eq!(snapshot.history.unwrap()[0].points[0].remaining(), expected);
    }
}

#[test]
fn anonymous_pool_averages_matching_windows_without_inventing_a_shared_reset() {
    let mut history = History::default();
    let a = report(MINUTE, 70, Some(25 * MINUTE));
    let b = report(MINUTE, 10, Some(55 * MINUTE));
    let points = update(&mut history, vec![a, b], &[None, None], false, MINUTE);
    assert!(points[0].pooled);
    assert_eq!((points[0].points[0].used, points[0].points[0].reset), (40, None));
    let a = report(6 * MINUTE, 80, Some(25 * MINUTE));
    let b = report(6 * MINUTE, 20, Some(55 * MINUTE));
    let points = update(&mut history, vec![b, a.clone()], &[None, None], false, 6 * MINUTE);
    assert_eq!((points[0].points[1].used, points[0].points[1].break_before), (50, Break::Continuous));
    assert!(matches!(points[0].pace(6 * MINUTE), Pace::Rising { reset_at: None, .. }));
    let points = update(&mut history, vec![report(7 * MINUTE, 90, Some(25 * MINUTE))], &[None], false, 7 * MINUTE);
    assert_eq!(points[0].points.last().unwrap().break_before, Break::Gap);
    let stale = update(&mut history, vec![a], &[None], false, 16 * MINUTE);
    assert!(!stale[0].current);
    assert_eq!(stale[0].points.len(), 3);
}

#[test]
fn stale_samples_and_ambiguous_windows_are_not_collected_and_storage_is_bounded() {
    let mut history = History::default();
    let now = 11 * MINUTE;
    let mut dup = report(now, 60, None);
    dup.limits.push(dup.limits[0].clone());
    assert!(update(&mut history, vec![dup], &[Some(1)], false, now).is_empty());
    assert!(update(&mut history, vec![report(MINUTE, 5, None)], &[Some(2)], false, now).is_empty());
    let mut all = report(now, 5, None);
    let limit = all.limits.pop().unwrap();
    all.limits.extend((0..MAX_SERIES + 1).map(|i| Limit { label: format!("Window {i}"), ..limit.clone() }));
    let series = update(&mut history, vec![all], &[Some(3)], false, now);
    assert_eq!(series.len(), MAX_SERIES);
    let mut history = History::default();
    for i in 0..=MAX_POINTS {
        let at = now + i as u64 * MINUTE;
        let _ = update(&mut history, vec![report(at, 5, None)], &[Some(3)], false, at);
    }
    let at = now + MAX_POINTS as u64 * MINUTE;
    let bounded = update(&mut history, vec![report(at, 5, None)], &[Some(3)], false, at);
    assert_eq!(bounded[0].points.len(), MAX_POINTS);
    assert_eq!(bounded[0].points[0].at, now + MINUTE);
}
