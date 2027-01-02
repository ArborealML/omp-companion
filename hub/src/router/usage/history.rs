use std::collections::{BTreeMap, VecDeque};

use omp_core::usage::{Billing, Break, Limit, OBSERVATION_GAP_MS, Report, STALE_AFTER_MS, Sample, Series, Snapshot, State, Window as BadgeWindow};

const MAX_SERIES: usize = 64;
const MAX_POINTS: usize = 160;
const RETENTION_MS: u64 = 7 * 24 * 60 * 60_000;
const RESET_JITTER_MS: u64 = 60_000;

type Window<'a> = (&'a str, &'a str, Option<&'a str>);
type Index = (usize, usize);

#[derive(Default)]
pub(super) struct History {
    tracks: Vec<Track>,
    next_id: u64,
    poll: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Credential(u64),
    ProviderPool,
    NativePool,
}

struct Track {
    id: u64,
    source: Source,
    window: (String, String, Option<String>),
    points: VecDeque<Sample>,
    cohort: Vec<Member>,
    provider_reports: usize,
    last_valid: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Member {
    credential: Option<u64>,
    reset: Option<u64>,
    used: u16,
}

impl History {
    pub(super) fn missed(&mut self) { self.poll += 1; }

    pub(super) fn forget_native(&mut self) {
        self.tracks.retain(|track| track.source != Source::NativePool);
    }

    pub(super) fn update(&mut self, snapshot: &mut Snapshot, ids: &[Option<u64>], native: bool, now: u64) {
        self.poll += 1;
        self.tracks.retain_mut(|track| {
            while track.points.front().is_some_and(|p| now.saturating_sub(p.at) > RETENTION_MS) {
                track.points.pop_front();
            }
            !track.points.is_empty()
        });
        let reports = &snapshot.reports;
        let mut windows = BTreeMap::<Window<'_>, Vec<Index>>::new();
        let mut provider_count = BTreeMap::new();
        let mut credential_count = BTreeMap::new();
        let native_index = native.then(|| reports.len() - 1);
        for (i, report) in reports.iter().enumerate() {
            let provider = report.provider.as_str();
            *provider_count.entry(provider).or_insert(0usize) += 1;
            if let Some(id) = ids[i] { *credential_count.entry((provider, id)).or_insert(0usize) += 1; }
            if report.billing == Billing::Unlimited { continue; }
            for (j, limit) in report.limits.iter().enumerate() {
                if limit.billing != Billing::Unlimited {
                    windows.entry((provider, &limit.label, limit.model.as_deref())).or_default().push((i, j));
                }
            }
        }
        let mut output = Vec::new();
        for (window, indexes) in windows {
            if let Some(average) = badge_window(reports, &indexes, now) {
                snapshot.windows.push(average);
            }
            let mut ambiguous = false;
            let mut untracked_account = false;
            for (n, &(i, j)) in indexes.iter().enumerate() {
                if indexes.get(n + 1).is_some_and(|next| next.0 == i)
                    || n > 0 && indexes[n - 1].0 == i
                    || ids[i].is_some_and(|id| credential_count[&(window.0, id)] > 1)
                {
                    ambiguous = true;
                    continue;
                }
                let source = if native_index == Some(i) { Source::NativePool }
                    else if let Some(id) = ids[i] { Source::Credential(id) }
                    else { untracked_account = true; continue; };
                let point = sample(&reports[i], &reports[i].limits[j], now);
                if let Some(series) = self.record(window, (i, j), source, point, Vec::new(), 0, now) {
                    output.push(series);
                }
            }
            if untracked_account && !ambiguous {
                let mut cohort = Vec::with_capacity(indexes.len());
                let point = pool(reports, ids, &indexes, &mut cohort, now);
                if let Some(series) = self.record(window, indexes[0], Source::ProviderPool, point, cohort, provider_count[window.0], now) {
                    output.push(series);
                }
            }
        }
        // All existing series are returned by reference to this snapshot's
        // redacted report/window rows, not to any previous account ordering.
        output.retain(|series| self.tracks.iter().any(|track| track.id == series.id));
        snapshot.history = Some(output);
    }

    fn record(&mut self, (provider, label, model): Window<'_>, (report, limit): Index, source: Source,
        sample: Option<Sample>, cohort: Vec<Member>, provider_reports: usize, now: u64) -> Option<Series>
    {
        let poll = self.poll;
        let index = self.tracks.iter().position(|track| track.source == source && track.window.0 == provider
            && track.window.1 == label && track.window.2.as_deref() == model);
        let track = if let Some(index) = index { &mut self.tracks[index] } else {
            sample?;
            if self.tracks.len() == MAX_SERIES {
                let (oldest, _) = self.tracks.iter().enumerate()
                    .filter_map(|(i, track)| Some((i, track.points.back()?.at)))
                    .filter(|&(_, at)| now.saturating_sub(at) > OBSERVATION_GAP_MS)
                    .min_by_key(|&(_, at)| at)?;
                self.tracks.swap_remove(oldest);
            }
            self.next_id += 1;
            self.tracks.push(Track { id: self.next_id, source, window: (provider.into(), label.into(), model.map(str::to_owned)),
                points: VecDeque::new(), cohort: Vec::new(), provider_reports: 0, last_valid: 0 });
            self.tracks.last_mut().unwrap()
        };
        let current = sample.is_some_and(|mut point| {
            if let Some(last) = track.points.back() {
                if point.at < last.at { return false; }
                let same_members = track.provider_reports == provider_reports && track.cohort.len() == cohort.len()
                    && track.cohort.iter().zip(&cohort).all(|(before, after)| before.credential == after.credential);
                let uninterrupted = poll - track.last_valid <= 1 && same_members;
                if point.at == last.at {
                    if !uninterrupted || point.used != last.used || point.reset != last.reset || track.cohort != cohort { return false; }
                    track.last_valid = poll;
                    return true;
                }
                let mut boundary = transition(last.at, point.at, last.used, point.used, last.reset, point.reset);
                if same_members {
                    for (before, after) in track.cohort.iter().zip(&cohort) {
                        let member = transition(last.at, point.at, before.used, after.used, before.reset, after.reset);
                        if member == Break::Reset || boundary == Break::Continuous { boundary = member; }
                    }
                }
                point.break_before = if uninterrupted { boundary } else { Break::Gap };
            }
            if track.points.len() == MAX_POINTS { track.points.pop_front(); }
            track.points.push_back(point);
            track.cohort = cohort;
            track.provider_reports = provider_reports;
            track.last_valid = poll;
            true
        });
        let mut points: Vec<_> = track.points.iter().copied().collect();
        if let Some(first) = points.first_mut() { first.break_before = Break::Continuous; }
        let pace = Series::forecast(&points, current);
        Some(Series { id: track.id, report, limit, pooled: source == Source::ProviderPool, current, pace, points })
    }
}

// Each report contributes once to a window, even if the provider repeats a
// counter. Different model scopes and reset windows never share an average.
fn badge_window(reports: &[Report], indexes: &[Index], now: u64) -> Option<BadgeWindow> {
    let mut sum = 0u64;
    let mut count = 0u64;
    let mut expires_at = None;
    let mut representative = None;
    for account in indexes.chunk_by(|a, b| a.0 == b.0) {
        let i = account[0].0;
        let report = &reports[i];
        if report.billing != Billing::Unknown || !matches!(report.state, State::Available | State::Exhausted) {
            continue;
        }
        let expiry = (report.fetched_at != 0).then(|| report.fetched_at.saturating_add(STALE_AFTER_MS));
        if expiry.is_some_and(|at| at <= now) { continue; }
        let mut minimum = None;
        for &(_, j) in account {
            let limit = &report.limits[j];
            let Some(left) = limit.remaining() else { continue };
            if limit.resets_at.is_some_and(|at| at <= now) { continue; }
            for at in [expiry, limit.resets_at].into_iter().flatten() {
                expires_at = Some(expires_at.map_or(at, |old: u64| old.min(at)));
            }
            minimum = Some(minimum.map_or(left, |old: u16| old.min(left)));
            representative.get_or_insert((i, j));
        }
        if let Some(left) = minimum {
            sum += u64::from(left);
            count += 1;
        }
    }
    let (report, limit) = representative?;
    Some(BadgeWindow { report, limit, remaining: average_remaining(sum, count), expires_at })
}

// Round in the same direction for the badge and graph. A positive balance
// must not look exhausted, even if only one account has a point left.
fn average_remaining(sum: u64, count: u64) -> u16 {
    if sum == 0 { 0 } else { ((sum + count / 2) / count).max(1) as u16 }
}

fn sample(report: &Report, limit: &Limit, now: u64) -> Option<Sample> {
    let at = report.fetched_at;
    if at == 0 || at > now || now - at >= STALE_AFTER_MS
        || !matches!(report.state, State::Available | State::Exhausted)
        || limit.resets_at.is_some_and(|reset| reset <= now)
    {
        return None;
    }
    let used = match limit.state {
        State::Available => limit.percent?,
        State::Exhausted => 100,
        _ => return None,
    };
    Some(Sample { at, used, reset: limit.resets_at, break_before: Break::Continuous })
}

fn pool(reports: &[Report], ids: &[Option<u64>], indexes: &[Index], cohort: &mut Vec<Member>, now: u64) -> Option<Sample> {
    let mut oldest = now;
    let mut sum = 0u64;
    let mut first_reset = None;
    let mut earliest_reset = None;
    let mut latest_reset = None;
    let mut common_reset = true;
    for &(i, j) in indexes {
        let point = sample(&reports[i], &reports[i].limits[j], now)?;
        if cohort.is_empty() { first_reset = point.reset; }
        common_reset &= first_reset.is_some() == point.reset.is_some();
        if let Some(reset) = point.reset {
            earliest_reset = Some(earliest_reset.map_or(reset, |value: u64| value.min(reset)));
            latest_reset = Some(latest_reset.map_or(reset, |value: u64| value.max(reset)));
        }
        oldest = oldest.min(point.at);
        sum += u64::from(point.remaining());
        cohort.push(Member { credential: ids[i], reset: point.reset, used: point.used });
    }
    cohort.sort_unstable();
    let count = cohort.len() as u64;
    let used = 100 - average_remaining(sum, count);
    let reset = earliest_reset.filter(|_| common_reset && close_reset(earliest_reset, latest_reset));
    Some(Sample { at: oldest, used, reset, break_before: Break::Continuous })
}

fn close_reset(before: Option<u64>, after: Option<u64>) -> bool {
    match (before, after) {
        (Some(a), Some(b)) => a.abs_diff(b) <= RESET_JITTER_MS,
        (None, None) => true,
        _ => false,
    }
}

fn transition(before_at: u64, after_at: u64, before: u16, after: u16, old_reset: Option<u64>, new_reset: Option<u64>) -> Break {
    let changed_time = !close_reset(old_reset, new_reset);
    if old_reset.is_some_and(|reset| reset <= after_at)
        || after < before && changed_time && old_reset.zip(new_reset).is_some_and(|(a, b)| b > a)
    {
        Break::Reset
    } else if after_at - before_at > OBSERVATION_GAP_MS || changed_time || after < before {
        Break::Gap
    } else {
        Break::Continuous
    }
}

#[cfg(test)]
mod tests;
