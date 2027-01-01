use std::{ffi::OsString, fs, path::{Component, Path, PathBuf}};

use jiff::Timestamp;
use omp_core::usage::{AGY_CLAUDE_GPT, AGY_GEMINI};

use super::{super::{Owner, canonicalize, directory_id, owner}, *};

#[cfg(unix)]
const BINARY: &str = "agy";
#[cfg(windows)]
const BINARY: &str = "agy.exe";

#[derive(Clone, PartialEq, Eq)]
pub(in crate::lifecycle) struct NativeHost {
    home: PathBuf,
    identity: (u64, u64),
    path: OsString,
    dirs: Vec<(&'static str, OsString)>,
}

impl NativeHost {
    pub(in crate::lifecycle) fn open(_manager: &Manager, home: &Path, expected: Owner) -> Option<Self> {
        let path = env::var_os("PATH").unwrap_or_default();
        let dirs = ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
            "APPDATA", "LOCALAPPDATA"].into_iter().filter_map(|key| Some((key, env::var_os(key)?))).collect();
        Self::configure(home, expected, path, dirs)
    }

    fn configure(home: &Path, expected: Owner, path: OsString, dirs: Vec<(&'static str, OsString)>) -> Option<Self> {
        if !home.is_absolute() { return None; }
        let home = canonicalize(home).ok()?;
        let home_owner = owner(&home).ok()?;
        #[cfg(unix)]
        if home_owner != expected { return None; }
        #[cfg(windows)]
        let _ = (home_owner, expected);
        let identity = directory_id(&home).ok()?;
        Some(Self { home, identity, path, dirs })
    }

    pub(super) fn available(&self) -> bool { still_available(&self.home, self.identity) }

    async fn run(&self, manager: &Manager, available: &impl Fn() -> bool) -> Result<ProbeOutput, State> {
        let available = || available() && self.available();
        if !available() { return Err(State::Unavailable); }
        // Match the normal native installation search, but don't run a
        // command named in an extension or search an approved workspace.
        let install = self.home.join(".local").join("bin");
        let paths = std::iter::once(install).chain(env::split_paths(&self.path))
            .filter_map(|dir| trusted_path(manager, &dir));
        let path = env::join_paths(paths).map_err(|_| State::Unavailable)?;
        let binary = env::split_paths(&path).filter(|dir| dir.is_absolute()).find_map(|dir| {
            let path = canonicalize(dir.join(BINARY)).ok()?;
            if in_project(manager, &path) || path.starts_with(&manager.profile) { return None; }
            let stat = fs::metadata(&path).ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if stat.permissions().mode() & 0o111 == 0 { return None; }
            }
            stat.is_file().then_some(path)
        }).ok_or(State::NotInstalled)?;
        let mut command = Command::new(binary);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        // Native credentials live under the hub account's home and app-data,
        // not the OMP agent directory. Don't pass API keys or service tokens.
        command.args(["usage", "--json"])
            .current_dir(&manager.profile)
            .env_clear()
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("PATH", path);
        for (key, value) in &self.dirs {
            let dir = Path::new(value);
            if absolute(dir) && !in_project(manager, dir)
                && !canonicalize(dir).is_ok_and(|path| in_project(manager, &path))
            {
                command.env(key, value);
            }
        }
        probe(command, true, &available).await.ok_or(State::Unavailable)
    }

    pub(super) async fn read(&self, manager: &Manager, available: &impl Fn() -> bool) -> Report {
        match self.run(manager, available).await {
            Ok(output) => project_native(&output, Timestamp::now().as_millisecond().try_into().unwrap_or_default()),
            Err(state) => report(state, 0, Vec::new()),
        }
    }
}

fn absolute(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|part| part == Component::ParentDir)
}

fn trusted_path(manager: &Manager, dir: &Path) -> Option<PathBuf> {
    let allowed = |path: &Path| !in_project(manager, path) && !path.starts_with(&manager.profile);
    if !absolute(dir) || !allowed(dir) { return None; }
    canonicalize(dir).ok().filter(|dir| allowed(dir))
}

fn in_project(manager: &Manager, path: &Path) -> bool {
    manager.projects.keys().any(|root| path.starts_with(Path::new(root.as_ref())))
}

fn report(state: State, fetched_at: u64, limits: Vec<Limit>) -> Report {
    Report { provider: "agy".into(), fetched_at, limits, billing: Billing::Unknown, state }
}

fn diagnostic_requires_login(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    ["authentication required", "unauthenticated", "not logged in", "login required", "not signed in",
        "sign in required", "credentials missing", "credentials expired", "credentials invalid"]
        .iter().any(|phrase| text.contains(phrase))
}

fn project_native(output: &ProbeOutput, fetched_at: u64) -> Report {
    let payload = native_payload(&output.stdout);
    if !output.success || payload.as_ref().and_then(|row| row["status"].as_str()) != Some("SUCCESS") {
        let disconnected = payload.as_ref().is_some_and(|row| {
            matches!(row["status"].as_str(), Some("UNAUTHENTICATED" | "AUTH_REQUIRED" | "NOT_LOGGED_IN"))
                || row["response"].as_str().is_some_and(diagnostic_requires_login)
        }) || std::str::from_utf8(&output.stderr).is_ok_and(diagnostic_requires_login);
        return report(if disconnected { State::Disconnected } else { State::Unavailable }, 0, Vec::new());
    }
    let payload = payload.unwrap();
    let Some(groups) = payload["command"]["data"]["groups"].as_array() else {
        return report(State::Unavailable, 0, Vec::new());
    };
    let mut slots = [const { None }; 4];
    for group in groups {
        let offset = match group["name"].as_str() {
            Some(name) if name.eq_ignore_ascii_case("Gemini Models") => 0,
            Some(name) if name.eq_ignore_ascii_case("Claude and GPT models") => 2,
            _ => continue,
        };
        let Some(buckets) = group["buckets"].as_array() else { continue; };
        for bucket in buckets {
            let index = match bucket["window"].as_str() {
                Some("5h") => offset,
                Some("weekly") => offset + 1,
                _ => continue,
            };
            if slots[index].replace(bucket).is_some() {
                return report(State::Unavailable, 0, Vec::new());
            }
        }
    }
    if slots.iter().all(Option::is_none) { return report(State::Missing, fetched_at, Vec::new()); }
    let limits = slots.into_iter().enumerate().map(|(i, bucket)| native_limit(i, bucket)).collect();
    report(State::Available, fetched_at, limits)
}

fn native_payload(stdout: &[u8]) -> Option<Value> {
    // agy can prefix a spinner (sometimes with ANSI colour). The frame ends
    // after its single JSON object; terminal styling after it is harmless.
    let start = stdout.iter().position(|&b| b == b'{')?;
    let mut values = serde_json::Deserializer::from_slice(&stdout[start..]).into_iter::<Value>();
    let payload = values.next()?.ok()?;
    let mut tail = &stdout[start + values.byte_offset()..];
    loop {
        tail = tail.trim_ascii_start();
        if tail.is_empty() { return Some(payload); }
        let rest = tail.strip_prefix(b"\x1b[")?;
        let end = rest.iter().position(|b| !b.is_ascii_digit() && *b != b';')?;
        if !rest[end].is_ascii_alphabetic() { return None; }
        tail = &rest[end + 1..];
    }
}

fn native_limit(i: usize, bucket: Option<&Value>) -> Limit {
    let (label, pool) = [
        ("Gemini · 5 hours", AGY_GEMINI), ("Gemini · Weekly", AGY_GEMINI),
        ("Claude and GPT · 5 hours", AGY_CLAUDE_GPT), ("Claude and GPT · Weekly", AGY_CLAUDE_GPT),
    ][i];
    let mut limit = Limit {
        label: label.into(), model: Some(pool.into()), percent: None, resets_at: None,
        amount: None, billing: Billing::Unknown, state: State::Missing,
    };
    let Some(bucket) = bucket else { return limit; };
    if bucket["disabled"] == true {
        limit.state = State::Disabled;
        return limit;
    }
    limit.resets_at = bucket["reset_time"].as_str()
        .and_then(|text| text.parse::<Timestamp>().ok())
        .and_then(|time| u64::try_from(time.as_millisecond()).ok())
        .filter(|&ms| ms > 0);
    if let Some(left) = bucket["remaining_fraction"].as_f64().filter(|n| (0.0..=1.0).contains(n)) {
        limit.percent = Some(if left == 0.0 { 100 } else { used_percent(1.0 - left).min(99) });
        limit.state = if left == 0.0 { State::Exhausted } else { State::Available };
    }
    limit
}

#[cfg(all(test, unix))]
impl Manager {
    pub(crate) fn use_test_native_usage(&mut self, home: &Path) -> std::io::Result<()> {
        self.native_usage = Some(NativeHost::configure(home, owner(&self.profile)?, OsString::new(), Vec::new())
            .ok_or_else(|| std::io::Error::other("Invalid native quota fixture"))?);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
