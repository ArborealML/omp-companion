//! Profile-local spool. Producers atomically rename immutable records into this
//! directory, so the broker need not be running when an outcome is recorded.
use omp_core::protocol::{Alert, AlertKind, Inbox, TaskAlert};
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Utf8Bytes;
use uuid::Uuid;

use crate::router::Hub;

const OUTCOME_LIMIT: usize = 128;
const GAP_MARKER: &str = ".outcomes-expired";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delivery {
    Posted,
    Quiet,
    Dismissed,
}

#[derive(Debug, Eq, PartialEq)]
struct Record {
    alert: Alert,
    delivery: Delivery,
}

pub struct Feed {
    root: Option<PathBuf>,
    tx: watch::Sender<Utf8Bytes>,
    paired_tx: watch::Sender<Utf8Bytes>,
    published: Option<Inbox>,
}

impl Feed {
    fn new(root: Option<PathBuf>) -> Self {
        Self {
            root,
            tx: watch::channel(Utf8Bytes::default()).0,
            paired_tx: watch::channel(Utf8Bytes::default()).0,
            published: None,
        }
    }

    pub fn legacy(&self) -> bool {
        self.root.is_some()
    }

    pub fn subscribe(&self, task_alerts: bool) -> watch::Receiver<Utf8Bytes> {
        let tx = if task_alerts {
            &self.paired_tx
        } else {
            &self.tx
        };
        if tx.receiver_count() == 0 {
            // Even an immediate reconnect must wait for a fresh scan.
            tx.send_replace(Utf8Bytes::default());
        }
        tx.subscribe()
    }

    fn publish(&mut self, mut inbox: Inbox, task_alerts: Vec<TaskAlert>) {
        // The shared/legacy frame never carries task metadata.
        inbox.task_alerts.clear();
        let previous_tasks = self
            .published
            .as_mut()
            .map(|previous| std::mem::take(&mut previous.task_alerts));
        let changed = self.published.as_ref() != Some(&inbox);
        if self.tx.receiver_count() != 0 && (changed || self.tx.borrow().is_empty()) {
            self.tx
                .send_replace(serde_json::to_string(&inbox).unwrap().into());
        }
        inbox.task_alerts = task_alerts;
        if self.paired_tx.receiver_count() != 0
            && (changed
                || previous_tasks.as_ref() != Some(&inbox.task_alerts)
                || self.paired_tx.borrow().is_empty())
        {
            self.paired_tx
                .send_replace(serde_json::to_string(&inbox).unwrap().into());
        }
        self.published = Some(inbox);
    }

    pub fn dismiss(&self, id: &str) {
        if Uuid::parse_str(id).is_err() {
            return;
        }
        let Some(root) = self.root.clone() else { return };
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = dismiss(&root, &id) {
                eprintln!("Failed to dismiss notification: {error}");
            }
        });
    }

    pub fn dismiss_many(&self, alerts: &[String]) {
        let (Some(root), Some(inbox)) = (&self.root, &self.published) else {
            return;
        };
        let alerts = dismissible_alerts(inbox, alerts);
        if alerts.is_empty() {
            return;
        }
        let root = root.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = dismiss_batch(&root, alerts.iter().map(String::as_str)) {
                eprintln!("Failed to clear notifications: {error}");
            }
        });
    }

    pub fn start(hub: &Rc<RefCell<Hub>>, root: Option<PathBuf>) -> io::Result<()> {
        if let Some(root) = &root {
            fs::create_dir_all(root)?;
            #[cfg(windows)]
            omp_core::windows_host::private_directory(root)?;
        }
        hub.borrow_mut().alerts = Some(Self::new(root.clone()));
        let weak = Rc::downgrade(hub);
        tokio::task::spawn_local(async move {
            let mut cache = HashMap::new();
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                {
                    let Some(hub) = weak.upgrade() else { return };
                    let hub = hub.borrow();
                    let Some(feed) = &hub.alerts else { return };
                    if feed.tx.receiver_count() == 0 && feed.paired_tx.receiver_count() == 0 {
                        continue;
                    }
                }
                let gap = if let Some(dir) = root.clone() {
                    let Ok((items, gap)) = tokio::task::spawn_blocking(move || scan(&dir, cache)).await
                    else {
                        return;
                    };
                    cache = items;
                    gap
                } else {
                    false
                };
                let Some(hub) = weak.upgrade() else { return };
                let mut hub = hub.borrow_mut();
                let inbox = snapshot(&cache, gap, |a| hub.waiting(&a.session, &a.id));
                let task_alerts = if hub
                    .alerts
                    .as_ref()
                    .is_some_and(|feed| feed.paired_tx.receiver_count() != 0)
                {
                    hub.task_alerts()
                } else {
                    Vec::new()
                };
                let Some(feed) = &mut hub.alerts else { return };
                feed.publish(inbox, task_alerts);
            }
        });
        Ok(())
    }
}

fn dismissible_alerts(inbox: &Inbox, requested: &[String]) -> Vec<String> {
    // Limit disk work to the published inbox: 128 outcomes plus open questions.
    // A closed question or expired outcome from an earlier snapshot needs no dismissal.
    let mut posted: HashSet<_> = inbox.alerts.iter().map(|a| a.id.as_str()).collect();
    let mut alerts = Vec::new();
    for id in requested {
        if let Some(id) = posted.take(id.as_str()) {
            alerts.push(id.to_owned());
        }
        if posted.is_empty() {
            break;
        }
    }
    alerts
}

fn dismiss(root: &Path, id: &str) -> io::Result<()> {
    dismiss_batch(root, std::iter::once(id))
}

fn dismiss_batch<'a>(root: &Path, ids: impl IntoIterator<Item = &'a str>) -> io::Result<()> {
    #[cfg(unix)]
    let mut moved = false;
    let mut result = Ok(());
    for id in ids {
        // Retain the immutable event, but only .json records can generate posts.
        let from = root.join(format!("{id}.json"));
        let to = root.join(format!("{id}.dismissed"));
        #[cfg(unix)]
        let dismiss = fs::rename(from, to);
        #[cfg(windows)]
        let dismiss = omp_core::windows_host::publish_write_through(&from, &to, true);
        match dismiss {
            #[cfg(unix)]
            Ok(()) => moved = true,
            #[cfg(windows)]
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => {
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
    }
    #[cfg(windows)]
    return result;
    #[cfg(unix)]
    let sync = if moved {
        fs::File::open(root).and_then(|dir| dir.sync_all())
    } else {
        Ok(())
    };
    #[cfg(unix)]
    result.and(sync)
}

fn newest_first(a: &Alert, b: &Alert) -> Ordering {
    b.at.cmp(&a.at).then(a.id.cmp(&b.id))
}

fn snapshot(
    items: &HashMap<String, Record>,
    gap: bool,
    is_waiting: impl Fn(&Alert) -> bool,
) -> Inbox {
    let mut inbox = Inbox {
        gap,
        ..Inbox::default()
    };
    for Record { alert, delivery } in items.values() {
        if alert.kind == AlertKind::Wait {
            if !is_waiting(alert) {
                continue;
            }
            inbox.pending.push(alert.clone());
        }
        if *delivery == Delivery::Posted {
            inbox.alerts.push(alert.clone());
        }
    }
    inbox.alerts.sort_unstable_by(newest_first);
    inbox.pending.sort_unstable_by(newest_first);
    inbox
}

fn read_alert(entry: &fs::DirEntry) -> io::Result<Alert> {
    if !entry.file_type()?.is_file() || entry.metadata()?.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let data = fs::read(entry.path())?;
    Ok(serde_json::from_slice(&data)?)
}

fn scan(root: &Path, mut cached: HashMap<String, Record>) -> (HashMap<String, Record>, bool) {
    let Ok(entries) = fs::read_dir(root) else {
        return (cached, true);
    };
    let mut items: HashMap<String, Record> = HashMap::with_capacity(cached.len());
    let marker = root.join(GAP_MARKER);
    let mut gap = marker.try_exists().unwrap_or(true);
    for entry in entries {
        let Ok(entry) = entry else {
            gap = true;
            continue;
        };
        let name = entry.file_name();
        let Some((id, suffix)) = name.to_str().and_then(|name| name.rsplit_once('.')) else {
            continue;
        };
        let delivery = match suffix {
            "json" => Delivery::Posted,
            "quiet" => Delivery::Quiet,
            "dismissed" => Delivery::Dismissed,
            _ => continue,
        };
        if Uuid::parse_str(id).is_err() {
            continue;
        }
        if let Some(record) = items.get_mut(id) {
            // A concurrent rename can expose both names in a directory scan.
            if record.delivery == Delivery::Posted {
                record.delivery = delivery;
            }
            continue;
        }
        let alert = if let Some(old) = cached.remove(id) {
            old.alert
        } else {
            match read_alert(&entry) {
                Ok(alert) if alert.id == id && !alert.session.is_empty() => alert,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                _ => {
                    gap = true;
                    continue;
                }
            }
        };
        if delivery == Delivery::Quiet && alert.kind != AlertKind::Wait {
            gap = true;
            continue;
        }
        items.insert(id.to_owned(), Record { alert, delivery });
    }
    if items.len() > OUTCOME_LIMIT {
        gap |= expire(root, &marker, &mut items);
    }
    (items, gap)
}

fn expire(root: &Path, marker: &Path, items: &mut HashMap<String, Record>) -> bool {
    let mut outcomes: Vec<_> = items
        .values()
        .filter_map(|record| (record.alert.kind != AlertKind::Wait).then_some(&record.alert))
        .collect();
    if outcomes.len() <= OUTCOME_LIMIT {
        return false;
    }
    let (_, last_kept, _) =
        outcomes.select_nth_unstable_by(OUTCOME_LIMIT - 1, |a, b| newest_first(a, b));
    let (cutoff_at, cutoff_id) = (last_kept.at, last_kept.id.clone());
    // Do not delete history until the gap is durable, including across a hub restart.
    let mark_gap = || -> io::Result<()> {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(marker)?
            .sync_all()?;
        #[cfg(unix)]
        return fs::File::open(root)?.sync_all();
        #[cfg(windows)]
        omp_core::windows_host::inspect(marker, false, true).map(drop)
    };
    let marked = match mark_gap() {
        Ok(()) => true,
        Err(error) => {
            eprintln!("Failed to record a notification history gap: {error}");
            false
        }
    };
    items.retain(|id, record| {
        let alert = &record.alert;
        if alert.kind == AlertKind::Wait
            || alert.at > cutoff_at
            || alert.at == cutoff_at && id <= &cutoff_id
        {
            return true;
        }
        if marked {
            // A dismissal can move an expired outcome between the two names.
            for suffix in ["json", "dismissed"] {
                if let Err(error) = fs::remove_file(root.join(format!("{id}.{suffix}")))
                    && error.kind() != io::ErrorKind::NotFound
                {
                    eprintln!("Failed to expire notification: {error}");
                }
            }
        }
        false
    });
    true
}

#[cfg(test)]
#[path = "alerts_tests.rs"]
mod alerts_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, kind: AlertKind, at: u64, suffix: &str) -> Alert {
        let alert = Alert {
            id: Uuid::new_v4().to_string(),
            session: "alpha".into(),
            kind,
            at,
        };
        fs::write(
            dir.join(format!("{}.{suffix}", alert.id)),
            serde_json::to_vec(&alert).unwrap(),
        )
        .unwrap();
        alert
    }

    #[test]
    fn clearing_a_full_snapshot_leaves_new_alerts_and_unanswered_questions() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        for at in 0..OUTCOME_LIMIT as u64 {
            write(&dir, AlertKind::Done, at, "json");
        }
        let wait = write(&dir, AlertKind::Wait, 128, "json");
        let other_wait = write(&dir, AlertKind::Wait, 129, "json");
        let quiet = write(&dir, AlertKind::Wait, 130, "quiet");
        let dismissed = write(&dir, AlertKind::Wait, 131, "dismissed");
        let closed = write(&dir, AlertKind::Wait, 132, "json");
        let waiting = |a: &Alert| a.id != closed.id;
        let (items, gap) = scan(&dir, HashMap::new());
        let mut requested: Vec<_> = snapshot(&items, gap, waiting)
            .alerts
            .into_iter()
            .map(|alert| alert.id)
            .collect();
        requested.extend([
            wait.id.clone(),
            closed.id.clone(),
            quiet.id.clone(),
            dismissed.id.clone(),
            "not an alert ID".into(),
        ]);

        let newcomer = write(&dir, AlertKind::Wait, 133, "json");
        let (items, gap) = scan(&dir, items);
        let selected = dismissible_alerts(&snapshot(&items, gap, waiting), &requested);
        assert_eq!(selected.len(), OUTCOME_LIMIT + 2);
        dismiss_batch(&dir, selected.iter().map(String::as_str)).unwrap();

        let (items, gap) = scan(&dir, items);
        let inbox = snapshot(&items, gap, waiting);
        assert!(!inbox.gap);
        assert_eq!(inbox.alerts, [newcomer.clone()]);
        assert_eq!(
            inbox.pending,
            [newcomer.clone(), dismissed, quiet, other_wait, wait]
        );
        assert_eq!(
            snapshot(&items, gap, |a| a.id == newcomer.id).pending,
            [newcomer]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn expiry_keeps_questions_and_reports_the_gap_after_restart() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let question = write(&dir, AlertKind::Wait, 0, "json").id;
        let oldest = write(&dir, AlertKind::Error, 1, "json").id;
        for at in 2..=OUTCOME_LIMIT as u64 + 1 {
            write(&dir, AlertKind::Done, at, "json");
        }
        let (items, gap) = scan(&dir, HashMap::new());
        assert!(gap && items.contains_key(&question) && !items.contains_key(&oldest));
        assert_eq!(items.len(), OUTCOME_LIMIT + 1);
        assert!(!dir.join(format!("{oldest}.json")).exists());
        assert_eq!(scan(&dir, HashMap::new()), (items, true));
        fs::remove_dir_all(dir).unwrap();
    }
}
