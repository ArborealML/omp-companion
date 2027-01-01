use std::{
    collections::{BTreeMap, HashMap},
    env,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use jiff::Timestamp;
use omp_core::air::{
    Action, Availability, Engine, Event, Model, Profile, Queue, RailStatus, ServingHost,
    Snapshot, SwitchStatus, Ticket,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use toml_edit::Item;
use ureq::{
    Agent, Body,
    http::{HeaderValue, Response},
};
use uuid::Uuid;

mod gpu;
use gpu::GpuReview;
pub(crate) use gpu::valid_gpu_target;

const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8321";
const RESPONSE_LIMIT: u64 = 1024 * 1024;
const EVENT_LIMIT: u64 = 2 * RESPONSE_LIMIT;
const MAX_EVENTS: usize = 4096;
const MAX_ACTIVE_TICKETS: u64 = 16;
const REVISION_LIFETIME: Duration = Duration::from_secs(30);
const STOP_PATH: &str = "/admin/engine/stop";
const STOP_REVIEW_BUDGET: Duration = Duration::from_secs(2);
const STOP_CONFIRM_BUDGET: Duration = Duration::from_secs(4);
const UNREACHABLE: &str = "Could not reach the configured AIR listener.";
const INVALID_DATA: &str = "The configured AIR listener did not return supported data.";
const STALE: &str = "AIR changed since the last inspection. Refresh before making a change.";
const ACTIVE: &str = "AIR has active work or a switch in progress. Wait for it to finish.";
const UNSUPPORTED: &str = "This AIR engine cannot switch to the selected model or profile.";
const UNKNOWN_SWITCH: &str =
    "AIR did not confirm the switch. Check the host. Arbalest will not retry until AIR restarts.";
const UNKNOWN_STOP: &str = "AIR did not confirm the stop request. Check the host. Arbalest will not retry until AIR restarts.";
const PENDING_SWITCH: &str =
    "An AIR switch has not finished. Refresh before making another change.";
const PENDING_STOP: &str = "AIR has not confirmed the engine stopped. Refresh to check its state.";
const UNSUPPORTED_STOP: &str = "AIR cannot verify an active local engine to stop.";
const STOP_FAILED: &str = "AIR did not stop this engine. Refresh to check its state.";
const NOT_FOUND: &str = "AIR no longer has this request or operation.";
const EVENT_KINDS: &str = "request.enqueued,request.selected,request.streaming_first_token,request.completed,request.failed,request.cancelled";

type Result<T, E = &'static str> = std::result::Result<T, E>;

#[derive(Clone)]
pub(crate) struct Host {
    origin: String,
    label: String,
    config: Option<PathBuf>,
    auth: Option<HeaderValue>,
    stop_auth: Option<HeaderValue>,
    http: Agent,
    events: Agent,
    status_slot: Arc<Semaphore>,
}

impl Host {
    pub(crate) fn from_env() -> Result<Option<Self>> {
        let explicit = ["OMP_COMPANION_AIR_URL", "PI_AIR_BASE_URL", "AIR_ROUTER_URL"]
            .into_iter()
            .find_map(env::var_os);
        let configured_file = [
            "OMP_COMPANION_AIR_CONFIG",
            "ARBOREAL_ROUTER_CONFIG",
            "AIR_CONFIG",
        ]
        .into_iter()
        .find_map(env::var_os)
        .map(PathBuf::from);
        let default_file = env::home_dir().map(|p| p.join("arboreal/inference-router/router.toml"));
        let config = configured_file.or_else(|| default_file.filter(|path| path.is_file()));
        if explicit.is_none() && config.is_none() {
            return Ok(None);
        }
        let origin = match explicit {
            Some(raw) => origin(
                raw.to_str()
                    .ok_or("Invalid loopback AIR listener configuration.")?,
            )
            .ok_or("Configure AIR with an HTTP loopback address and an optional /v1 suffix.")?,
            None => DEFAULT_ORIGIN.to_owned(),
        };
        let auth = bearer_from_env("AIR_API_KEY")?;
        let stop_auth = bearer_from_env("ARBOREAL_ROUTER_RELOAD_TOKEN")?;
        let label = ["OMP_COMPANION_AIR_HOST", "HOSTNAME", "COMPUTERNAME"]
            .into_iter()
            .find_map(|key| env::var(key).ok().filter(|s| valid_name(s)))
            .unwrap_or_else(|| "Agent host".into());
        Ok(Some(Self::new(origin, label, config, auth, stop_auth)))
    }

    fn new(
        origin: String,
        label: String,
        config: Option<PathBuf>,
        auth: Option<HeaderValue>,
        stop_auth: Option<HeaderValue>,
    ) -> Self {
        fn agent(timeout: Duration) -> Agent {
            Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .max_response_header_size(32 * 1024)
                .timeout_global(Some(timeout))
                .http_status_as_error(false)
                .build()
                .into()
        }
        Self {
            origin,
            label,
            config,
            auth,
            stop_auth,
            http: agent(Duration::from_secs(2)),
            events: agent(Duration::from_millis(400)),
            status_slot: Arc::new(Semaphore::new(1)),
        }
    }

    pub(crate) fn reserve_status(&self) -> Option<OwnedSemaphorePermit> {
        self.status_slot.clone().try_acquire_owned().ok()
    }

    fn rail_status(&self) -> RailStatus {
        let Ok(mut response) = self.get(&self.http, "/admin/status") else {
            return RailStatus::Unavailable;
        };
        match response.status().as_u16() {
            200 => decode::<Status>(&mut response)
                .map_or(RailStatus::Unknown, |status| status.rail_status()),
            401 | 403 | 404 | 500..=599 => RailStatus::Unavailable,
            _ => RailStatus::Unknown,
        }
    }

    pub(crate) fn perform(
        &self,
        action: Action,
        inspected: Option<Guard>,
        instance: Option<&str>,
        mut pending: Option<Pending>,
        authorized: impl Fn() -> bool,
    ) -> Reply {
        let mut guard = None;
        let event = if !authorized() {
            Err("Pair this device to manage AIR.")
        } else {
            match action {
                Action::Inspect => self.inspect(&mut pending).map(|(snapshot, checked)| {
                    guard = Some(checked);
                    Event::Snapshot { snapshot }
                }),
                Action::Status => Ok(Event::Status {
                    status: self.rail_status(),
                }),
                Action::SetGpu { revision, target } => self.set_gpu(
                    inspected.filter(|guard| guard.revision == revision),
                    &target,
                    &mut pending,
                    authorized,
                ),
                Action::Switch {
                    revision,
                    engine,
                    model,
                    profile,
                } => self.switch(
                    inspected.filter(|guard| guard.revision == revision),
                    SwitchTarget {
                        engine: &engine,
                        model: &model,
                        profile: profile.as_deref(),
                    },
                    &mut pending,
                    authorized,
                ),
                Action::Stop {
                    revision,
                    engine,
                    track,
                } => self.stop(
                    inspected.filter(|guard| guard.revision == revision),
                    &engine,
                    track,
                    &mut pending,
                    authorized,
                ),
                Action::StopOperation { id, engine } => self.stop_event(&id, &engine, &mut pending),
                Action::Operation { id } => self.operation_event(&id, &mut pending),
                Action::Ticket { id } => self
                    .ticket(&id, instance)
                    .map(|ticket| Event::Ticket { ticket }),
            }
        };
        Reply {
            guard,
            pending,
            event: event.unwrap_or_else(|message| Event::Error {
                message: message.into(),
            }),
        }
    }

    fn get(&self, agent: &Agent, path: &str) -> Result<Response<Body>> {
        let mut request = agent
            .get(format!("{}{path}", self.origin))
            .header("Cache-Control", "no-cache");
        if let Some(auth) = &self.auth {
            request = request.header("Authorization", auth.clone());
        }
        request.call().map_err(|_| UNREACHABLE)
    }

    fn json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let mut response = self.get(&self.http, path)?;
        match response.status().as_u16() {
            200 => decode(&mut response),
            404 => Err(NOT_FOUND),
            401 | 403 => Err("The configured AIR listener refused access."),
            _ => Err(INVALID_DATA),
        }
    }

    fn catalog(&self) -> Result<Catalog> {
        let catalog: Catalog = self.json("/admin/catalog")?;
        if !valid_name(&catalog.instance)
            || !unique(catalog.engines.iter().map(|e| e.name.as_str()))
            || catalog.engines.iter().any(|e| {
                !unique(e.models.iter().map(|m| m.id.as_str()))
                    || e.models
                        .iter()
                        .any(|m| !unique(m.profiles.iter().map(|p| p.name.as_str())))
            })
        {
            return Err(INVALID_DATA);
        }
        Ok(catalog)
    }

    fn catalog_version(&self) -> Result<CatalogVersion> {
        self.json("/admin/catalog")
    }

    fn observation(&self, detail: bool) -> Result<Observation> {
        let catalog = self.catalog()?;
        let gpu = self.gpu_review(&catalog);
        let config = self.config.as_deref().and_then(|p| {
            read_config(
                p,
                &self.origin,
                &catalog,
                gpu.as_ref().map(GpuReview::effective),
            )
        });
        let models: Option<Models> = detail.then(|| self.json("/v1/models").ok()).flatten();
        let mut status: Status = self.json("/admin/status")?;
        status
            .engines
            .sort_unstable_by(|a, b| a.engine.cmp(&b.engine));
        for engine in &mut status.engines {
            engine.loaded_models.sort_unstable();
        }
        let checked = self.catalog_version()?;
        if catalog.version() != (checked.instance.as_str(), checked.generation)
            || status.engines.len() != catalog.engines.len()
            || !unique(status.engines.iter().map(|e| e.engine.as_str()))
            || !status.valid_hosts()
            || !catalog
                .engines
                .iter()
                .all(|e| status.engine(&e.name).is_some())
        {
            return Err(STALE);
        }
        Ok(Observation {
            catalog,
            gpu,
            config,
            models,
            status,
        })
    }

    fn inspect(&self, pending: &mut Option<Pending>) -> Result<(Snapshot, Guard)> {
        let observed = self.observation(true)?;
        self.refresh_pending(&observed.catalog.instance, pending);
        let mut engines = observed.engines();
        // Retain a completed load receipt for the initiating device even if a
        // second device inspects the host before the first one polls.
        let available = pending.as_ref().is_none_or(Pending::finished_load);
        let stops = if available && observed.status.mutation_idle() {
            self.stop_targets(&observed)
        } else {
            HashMap::new()
        };
        for engine in &mut engines {
            engine.stop_available = stops.contains_key(&engine.id);
        }
        let switch_available = available
            && engines
                .iter()
                .any(|engine| engine.models.iter().any(|model| model.switchable));
        let mut active_tickets = self.active_tickets(&observed.status);
        if (!stops.is_empty()
            || active_tickets
                .as_ref()
                .is_some_and(|tickets| !tickets.is_empty()))
            && !self.catalog_version().is_ok_and(|checked| {
                observed.catalog.version() == (checked.instance.as_str(), checked.generation)
            })
        {
            if !stops.is_empty() {
                return Err(STALE);
            }
            active_tickets = None;
        }
        let revision = Uuid::new_v4().to_string();
        let snapshot = Snapshot {
            revision: revision.clone(),
            host: self.label.clone(),
            hosts: observed.status.hosts.clone(),
            instance: observed.catalog.instance.clone(),
            default_model: observed.catalog.default_model.clone(),
            gpu: observed.gpu_snapshot(available),
            engines,
            queue: observed
                .status
                .queue_depths
                .iter()
                .map(|(model, &count)| Queue {
                    model: model.clone(),
                    count,
                })
                .collect(),
            active_tickets,
            switch_available,
            rail_status: observed.status.rail_status(),
        };
        Ok((snapshot, observed.guard(revision, stops)))
    }

    fn switch(
        &self,
        inspected: Option<Guard>,
        target: SwitchTarget<'_>,
        pending: &mut Option<Pending>,
        authorized: impl Fn() -> bool,
    ) -> Result<Event> {
        let guard = inspected
            .filter(|guard| guard.at.elapsed() <= REVISION_LIFETIME)
            .ok_or(STALE)?;
        let observed = self.observation(false)?;
        self.refresh_pending(&observed.catalog.instance, pending);
        if let Some(change) = pending
            && !change.finished_load()
        {
            return Err(change.message());
        }
        observed.check_switch(&guard, &target)?;
        if observed
            .config
            .as_ref()
            .and_then(|config| config.engines.get(target.engine))
            .is_some_and(|engine| engine.group.is_some())
        {
            return self.load_group(&guard, target, pending, authorized);
        }
        let body = serde_json::to_vec(&target).map_err(|_| UNSUPPORTED)?;
        let mut request = self
            .http
            .post(format!("{}/admin/switch", self.origin))
            .content_type("application/json");
        if let Some(auth) = &self.auth {
            request = request.header("Authorization", auth.clone());
        }
        check_submission(&guard, authorized)?;
        // A lost or unrecognized acknowledgement does not prove that AIR rejected the POST.
        let response = request.send(body).map_err(|_| UNKNOWN_SWITCH);
        *pending = Some(Pending {
            instance: observed.catalog.instance,
            kind: Change::Switch,
            operation: None,
        });
        let mut response = response?;
        match response.status().as_u16() {
            202 => {}
            400 | 401 | 403 | 404 | 409 => {
                *pending = None;
                return Err(
                    "AIR refused this model or profile switch. Refresh before trying again.",
                );
            }
            503 => {
                let refusal = decode::<ErrorBody>(&mut response).map_err(|_| UNKNOWN_SWITCH)?;
                let message = match refusal.error.code.as_str() {
                    "too_many_switch_operations" => {
                        "AIR is still processing other switches. Try again later."
                    }
                    "service_draining" | "service_stopping" => {
                        "AIR cannot switch now. Refresh before trying again."
                    }
                    _ => return Err(UNKNOWN_SWITCH),
                };
                *pending = None;
                return Err(message);
            }
            _ => return Err(UNKNOWN_SWITCH),
        }
        let ack: Ack = decode(&mut response).map_err(|_| UNKNOWN_SWITCH)?;
        if !ack.switching
            || !operation_id(&ack.operation_id)
            || ack.engine != target.engine
            || ack.model != target.model
            || target
                .profile
                .is_some_and(|profile| ack.profile.as_deref() != Some(profile))
        {
            return Err(UNKNOWN_SWITCH);
        }
        pending.as_mut().unwrap().operation = Some(ack.operation_id.clone());
        Ok(Event::Switch {
            id: ack.operation_id,
            status: SwitchStatus::Pending,
            reason: None,
        })
    }

    // Group-bound engines reject /admin/switch. Only the inference scheduler
    // can drain the previous GPU owner and start the reviewed configuration.
    fn load_group(
        &self,
        guard: &Guard,
        target: SwitchTarget<'_>,
        pending: &mut Option<Pending>,
        authorized: impl Fn() -> bool,
    ) -> Result<Event> {
        let catalog: Catalog = self.json("/admin/catalog/private")?;
        if catalog.version() != (&*guard.instance, guard.generation) {
            return Err(STALE);
        }
        // Inference selects by model, not engine. Never guess between placements.
        if !catalog.unique_target(&target) {
            return Err("AIR cannot route this model to just the selected private engine.");
        }
        let id = Uuid::new_v4().simple().to_string();
        let mut request = self
            .http
            .post(format!("{}/v1/chat/completions/private", self.origin))
            .config()
            .timeout_global(Some(Duration::from_secs(300)))
            .build()
            .content_type("application/json")
            .header("X-Inference-Thread", format!("arbalest-load-{id}"));
        if let Some(auth) = &self.auth {
            request = request.header("Authorization", auth.clone());
        }
        if let Some(profile) = target.profile {
            let header = HeaderValue::from_str(profile).map_err(|_| UNSUPPORTED)?;
            request = request.header("X-Inference-Profile", header);
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "model": target.model, "messages": [{"role": "user", "content": "OK"}],
            "max_tokens": 1, "stream": false
        }))
        .map_err(|_| UNSUPPORTED)?;
        let host = self.clone();
        let result = Arc::new(OnceLock::new());
        let worker = Arc::clone(&result);
        let engine = target.engine.to_owned();
        let model = target.model.to_owned();
        let profile = target.profile.map(str::to_owned);
        check_submission(guard, authorized)?;
        // Keep the single management slot free during a cold start. A
        // disconnect must not trigger a second request or cancel the first.
        std::thread::Builder::new()
            .spawn(move || {
                worker.get_or_init(|| {
                    const UNKNOWN: &str =
                        "AIR did not confirm the load. Refresh to check the active configuration.";
                    let mut response = request.send(body).map_err(|_| UNKNOWN)?;
                    if response.status().as_u16() != 200 {
                        return Err("AIR could not serve the test request for this configuration.");
                    }
                    let reply: serde_json::Value = decode(&mut response).map_err(|_| UNKNOWN)?;
                    if !reply["choices"]
                        .as_array()
                        .is_some_and(|choices| !choices.is_empty())
                    {
                        return Err(UNKNOWN);
                    }
                    let current = host.observation(false).map_err(|_| UNKNOWN)?;
                    let active = current.status.engine(&engine).ok_or(UNKNOWN)?;
                    if current.catalog.version() != catalog.version()
                        || !active.healthy
                        || active.switching_toward.is_some()
                        || !active
                            .loaded_models
                            .iter()
                            .any(|id| id.eq_ignore_ascii_case(&model))
                        || profile.is_some() && active.active_profile != profile
                    {
                        return Err(UNKNOWN);
                    }
                    Ok(())
                });
            })
            .map_err(|_| "Could not start the AIR test request.")?;
        *pending = Some(Pending {
            instance: guard.instance.clone(),
            kind: Change::Load(result),
            operation: Some(id.clone()),
        });
        Ok(Event::Switch {
            id,
            status: SwitchStatus::Pending,
            reason: None,
        })
    }

    fn stop_targets(&self, observed: &Observation) -> HashMap<String, HeaderValue> {
        let (Some(auth), Some(config)) = (&self.stop_auth, &observed.config) else {
            return HashMap::new();
        };
        let started = Instant::now();
        let mut stops = HashMap::new();
        for engine in &observed.catalog.engines {
            if started.elapsed() >= STOP_REVIEW_BUDGET {
                break;
            }
            if !config
                .engines
                .get(&engine.name)
                .is_some_and(|row| row.native)
            {
                continue;
            }
            let response = self
                .events
                .get(format!("{}{STOP_PATH}", self.origin))
                .query("engine", engine.name.as_str())
                .header("Authorization", auth.clone())
                .header("Cache-Control", "no-cache")
                .call();
            let Ok(mut response) = response else { continue };
            match response.status().as_u16() {
                // A missing or unauthorized route cannot verify any of the other targets.
                401 | 403 => break,
                404 if !decode::<ErrorBody>(&mut response)
                    .is_ok_and(|body| body.error.code == "not_found") =>
                {
                    break;
                }
                200 => {
                    if let Some(tag) = stop_tag(&mut response, &engine.name) {
                        stops.insert(engine.name.clone(), tag);
                    }
                }
                _ => {}
            }
        }
        stops
    }

    fn stop(
        &self,
        inspected: Option<Guard>,
        engine: &str,
        track: bool,
        pending: &mut Option<Pending>,
        authorized: impl Fn() -> bool,
    ) -> Result<Event> {
        let guard = inspected
            .filter(|guard| guard.at.elapsed() <= REVISION_LIFETIME)
            .ok_or(STALE)?;
        let auth = self.stop_auth.as_ref().ok_or(UNSUPPORTED_STOP)?;
        // Use the tag from the review, not a fresh tag. AIR rejects a different container
        // incarnation even if its engine, model, and profile names have not changed.
        let tag = guard.stops.get(engine).ok_or(UNSUPPORTED_STOP)?;
        let observed = self.observation(false)?;
        self.refresh_pending(&observed.catalog.instance, pending);
        if let Some(change) = pending
            && !change.finished_load()
        {
            return Err(change.message());
        }
        observed.check_guard(&guard)?;
        let request = self
            .http
            .post(format!("{}{STOP_PATH}", self.origin))
            .query("engine", engine)
            .header("Authorization", auth.clone())
            .header("If-Match", tag.clone());
        check_submission(&guard, authorized)?;
        let response = request.send_empty().map_err(|_| UNKNOWN_STOP);
        *pending = Some(Pending {
            instance: observed.catalog.instance,
            kind: Change::Stop(engine.to_owned()),
            operation: None,
        });
        let mut response = response?;
        match response.status().as_u16() {
            202 => {}
            412 => {
                *pending = None;
                return Err(STALE);
            }
            400 | 401 | 403 | 404 | 409 => {
                *pending = None;
                return Err("AIR refused to stop this engine. Refresh before trying again.");
            }
            503 if decode::<ErrorBody>(&mut response).is_ok_and(|body| {
                matches!(
                    body.error.code.as_str(),
                    "too_many_engine_stop_operations"
                        | "engine_stop_unavailable"
                        | "service_draining"
                        | "service_stopping"
                )
            }) =>
            {
                *pending = None;
                return Err("AIR cannot stop this engine now. Refresh before trying again.");
            }
            _ => return Err(UNKNOWN_STOP),
        }
        let ack: StopAck = decode(&mut response).map_err(|_| UNKNOWN_STOP)?;
        if !ack.stopping || !operation_id(&ack.operation_id) || ack.engine != engine {
            return Err(UNKNOWN_STOP);
        }
        pending.as_mut().unwrap().operation = Some(ack.operation_id.clone());
        // Older clients only understand a final receipt. New clients poll
        // outside the hub's management slot for the full lifetime of the stop.
        let started = Instant::now();
        loop {
            let event = self.stop_event(&ack.operation_id, engine, pending)?;
            if track || matches!(event, Event::Stopped { .. }) {
                return Ok(event);
            }
            if started.elapsed() >= STOP_CONFIRM_BUDGET {
                return Err(PENDING_STOP);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn stop_event(&self, id: &str, engine: &str, pending: &mut Option<Pending>) -> Result<Event> {
        if !operation_id(id) {
            return Err("Invalid AIR shutdown operation.");
        }
        let result = self.stop_operation(id, engine);
        if matches!(result, Ok(true) | Err(STOP_FAILED | NOT_FOUND))
            && pending.as_ref().is_some_and(|p| {
                matches!(&p.kind, Change::Stop(expected) if expected == engine)
                    && p.operation.as_deref() == Some(id)
            })
        {
            *pending = None;
        }
        match result {
            Ok(true) => Ok(Event::Stopped {
                engine: engine.into(),
            }),
            Ok(false) => Ok(Event::Stopping {
                id: id.into(),
                engine: engine.into(),
            }),
            Err(error @ (STOP_FAILED | NOT_FOUND)) => Err(error),
            Err(_) => Err(PENDING_STOP),
        }
    }

    fn stop_operation(&self, id: &str, engine: &str) -> Result<bool> {
        let auth = self.stop_auth.as_ref().ok_or(UNSUPPORTED_STOP)?;
        let mut response = self
            .events
            .get(format!("{}{STOP_PATH}/{id}", self.origin))
            .header("Authorization", auth.clone())
            .header("Cache-Control", "no-cache")
            .call()
            .map_err(|_| UNREACHABLE)?;
        match response.status().as_u16() {
            200 => {}
            404 if decode::<ErrorBody>(&mut response)
                .is_ok_and(|body| body.error.code == "not_found") =>
            {
                return Err(NOT_FOUND);
            }
            _ => return Err(INVALID_DATA),
        }
        let operation: StopOperation = decode(&mut response)?;
        if operation.operation_id != id || operation.engine != engine {
            return Err(INVALID_DATA);
        }
        match operation.status.as_str() {
            "pending" => Ok(false),
            "succeeded" => Ok(true),
            "failed" | "cancelled" => Err(STOP_FAILED),
            _ => Err(INVALID_DATA),
        }
    }

    fn operation(&self, id: &str) -> Result<(SwitchStatus, Option<String>)> {
        if !operation_id(id) {
            return Err("Invalid AIR switch operation.");
        }
        let mut response = self.get(&self.http, &format!("/admin/switch/{id}"))?;
        match response.status().as_u16() {
            200 => {}
            404 if decode::<ErrorBody>(&mut response)
                .is_ok_and(|body| body.error.code == "not_found") =>
            {
                return Err(NOT_FOUND);
            }
            _ => return Err(INVALID_DATA),
        }
        let operation: Operation = decode(&mut response)?;
        if operation.operation_id != id {
            return Err(INVALID_DATA);
        }
        let status = match operation.status.as_str() {
            "pending" => SwitchStatus::Pending,
            "succeeded" => SwitchStatus::Succeeded,
            "failed" | "cancelled" => SwitchStatus::Failed,
            _ => return Err(INVALID_DATA),
        };
        let reason = operation
            .reason
            .as_deref()
            .and_then(switch_reason)
            .or_else(|| {
                (status == SwitchStatus::Failed).then_some("AIR could not finish the switch.")
            });
        Ok((status, reason.map(str::to_owned)))
    }

    fn operation_event(&self, id: &str, pending: &mut Option<Pending>) -> Result<Event> {
        if let Some(change) = pending.as_ref()
            && change.operation.as_deref() == Some(id)
            && let Change::Load(result) = &change.kind
        {
            let (status, reason) = match result.get() {
                None => (SwitchStatus::Pending, None),
                Some(Ok(())) => (SwitchStatus::Succeeded, None),
                Some(Err(message)) => (SwitchStatus::Failed, Some((*message).to_owned())),
            };
            if status != SwitchStatus::Pending {
                *pending = None;
            }
            return Ok(Event::Switch {
                id: id.into(),
                status,
                reason,
            });
        }
        let result = self.operation(id);
        if result
            .as_ref()
            .is_ok_and(|(status, _)| *status != SwitchStatus::Pending)
            && pending.as_ref().is_some_and(|p| {
                matches!(p.kind, Change::Switch) && p.operation.as_deref() == Some(id)
            })
        {
            *pending = None;
        }
        let (status, reason) = result?;
        Ok(Event::Switch {
            id: id.to_owned(),
            status,
            reason,
        })
    }

    fn refresh_pending(&self, instance: &str, pending: &mut Option<Pending>) {
        if pending.as_ref().is_some_and(|state| {
            state.instance != instance
                || state
                    .operation
                    .as_deref()
                    .is_some_and(|id| match &state.kind {
                        Change::Load(_) => false,
                        Change::Switch => match self.operation(id) {
                            Ok((status, _)) => status != SwitchStatus::Pending,
                            // AIR expires terminal operations, not pending ones.
                            Err(NOT_FOUND) => true,
                            Err(_) => false,
                        },
                        Change::Stop(engine) => {
                            matches!(
                                self.stop_operation(id, engine),
                                Ok(true) | Err(STOP_FAILED | NOT_FOUND)
                            )
                        }
                    })
        }) {
            *pending = None;
        }
    }

    fn ticket(&self, id: &str, instance: Option<&str>) -> Result<Ticket> {
        if !ticket_id(id) {
            return Err("Invalid AIR ticket.");
        }
        let before = self.catalog_version()?;
        if instance.is_some_and(|instance| instance != before.instance) {
            return Err(STALE);
        }
        let mut timeline = Timeline::default();
        self.replay(
            &format!("/admin/tickets/{id}/events?kinds={EVENT_KINDS}"),
            |event| {
                if event.ticket_id.as_deref() == Some(id) {
                    timeline.observe(&event);
                }
            },
        );
        let row: TicketRow = self.json(&format!("/admin/tickets/{id}"))?;
        if row.id != id {
            return Err(INVALID_DATA);
        }
        if before.instance != self.catalog_version()?.instance {
            return Err("AIR restarted. Inspect the new listener before reading a ticket.");
        }
        let mut ticket = new_ticket(row.id, row.thread_id, row.model, row.state);
        ticket.engine = row.engine;
        timeline.fill(&mut ticket, row.queued_at.parse().ok());
        Ok(ticket)
    }

    fn active_tickets(&self, status: &Status) -> Option<Vec<Ticket>> {
        let count = status.ticket_count();
        if count == 0 {
            return Some(Vec::new());
        }
        if count > MAX_ACTIVE_TICKETS {
            return None;
        }
        let mut active = HashMap::<String, Timeline>::new();
        self.replay(&format!("/admin/events?kinds={EVENT_KINDS}"), |event| {
            let Some(id) = event.ticket_id.as_deref().filter(|id| ticket_id(id)) else {
                return;
            };
            match event.kind.as_str() {
                "request.completed" | "request.failed" | "request.cancelled" => {
                    active.remove(id);
                }
                "request.enqueued" => {
                    active.insert(id.to_owned(), Timeline::default());
                }
                "request.selected" | "request.streaming_first_token" => {
                    if let Some(timeline) = active.get_mut(id) {
                        timeline.observe(&event);
                    }
                }
                _ => {}
            }
        });
        if active.len() as u64 != count {
            return None;
        }
        let mut tickets = Vec::with_capacity(active.len());
        for (id, timeline) in active {
            // Replay identifies candidates. Check their live state before attaching names or times to status counts.
            let mut response = self
                .get(&self.events, &format!("/admin/tickets/{id}"))
                .ok()?;
            if response.status().as_u16() != 200 {
                return None;
            }
            let row: TicketRow = decode(&mut response).ok()?;
            if row.id != id
                || !matches!(
                    row.state.as_str(),
                    "Queued" | "WaitingForModel" | "Executing"
                )
            {
                return None;
            }
            let mut ticket = new_ticket(row.id, row.thread_id, row.model, row.state);
            ticket.engine = row.engine;
            timeline.fill(&mut ticket, row.queued_at.parse().ok());
            tickets.push(ticket);
        }
        if !status.matches_tickets(&tickets) {
            return None;
        }
        tickets.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Some(tickets)
    }

    fn replay(&self, path: &str, mut observe: impl FnMut(FeedEvent)) {
        let Ok(mut response) = self.get(&self.events, path) else {
            return;
        };
        if response.status().as_u16() != 200
            || !response
                .headers()
                .get("Content-Type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/event-stream"))
        {
            return;
        }
        // AIR keeps this stream open after replay. Retain only full, bounded frames from this read.
        let mut reader = BufReader::new(response.body_mut().as_reader().take(EVENT_LIMIT));
        let mut line = Vec::new();
        let mut data = Vec::new();
        let mut last = 0;
        for _ in 0..3 * MAX_EVENTS {
            line.clear();
            if reader
                .by_ref()
                .take(16 * 1024)
                .read_until(b'\n', &mut line)
                .is_err()
                || !line.ends_with(b"\n")
            {
                break;
            }
            let content = line
                .strip_suffix(b"\r\n")
                .unwrap_or(&line[..line.len() - 1]);
            if content.is_empty() {
                if let Ok(event) = serde_json::from_slice::<FeedEvent>(&data)
                    && event.seq > last
                {
                    last = event.seq;
                    observe(event);
                }
                data.clear();
            } else if let Some(value) = content.strip_prefix(b"data:") {
                // AIR emits one JSON object on one data line in each event frame.
                data.clear();
                data.extend_from_slice(value);
            }
        }
    }
}

pub(crate) struct Reply {
    pub(crate) event: Event,
    pub(crate) guard: Option<Guard>,
    pub(crate) pending: Option<Pending>,
}

pub(crate) struct Guard {
    pub(crate) revision: String,
    at: Instant,
    instance: String,
    generation: u64,
    config: Option<ring::digest::Digest>,
    status: Status,
    stops: HashMap<String, HeaderValue>,
    gpu: Option<GpuReview>,
}

#[derive(Clone)]
pub(crate) struct Pending {
    instance: String,
    kind: Change,
    operation: Option<String>,
}

impl Pending {
    fn finished_load(&self) -> bool {
        matches!(&self.kind, Change::Load(result) if result.get().is_some())
    }

    fn message(&self) -> &'static str {
        match (&self.kind, &self.operation) {
            (Change::Switch, None) => UNKNOWN_SWITCH,
            (Change::Switch, Some(_)) | (Change::Load(_), _) => PENDING_SWITCH,
            (Change::Stop(_), None) => UNKNOWN_STOP,
            (Change::Stop(_), Some(_)) => PENDING_STOP,
        }
    }
}

#[derive(Clone)]
enum Change {
    Switch,
    Load(Arc<OnceLock<Result<()>>>),
    Stop(String),
}

#[derive(Serialize)]
struct SwitchTarget<'a> {
    engine: &'a str,
    model: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Catalog {
    instance: String,
    generation: u64,
    default_model: String,
    engines: Vec<CatalogEngine>,
}

impl Catalog {
    fn unique_target(&self, target: &SwitchTarget<'_>) -> bool {
        let mut found = false;
        for engine in &self.engines {
            for model in &engine.models {
                if model.id.eq_ignore_ascii_case(target.model)
                    || model
                        .aliases
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(target.model))
                {
                    if found || engine.name != target.engine || model.id != target.model {
                        return false;
                    }
                    found = true;
                }
            }
        }
        found
    }

    fn version(&self) -> (&str, u64) {
        (&self.instance, self.generation)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CatalogVersion {
    instance: String,
    generation: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CatalogEngine {
    name: String,
    models: Vec<CatalogModel>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CatalogModel {
    id: String,
    available: Option<bool>,
    reason: Option<String>,
    aliases: Vec<String>,
    default_profile: Option<String>,
    profiles: Vec<Tier>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Tier {
    name: String,
    selected_variant: Option<String>,
    #[serde(default, rename = "GpuDeviceIds")]
    gpu_device_ids: Vec<String>,
    #[serde(default)]
    gpu_all: bool,
    max_context: u64,
    max_slots: u32,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Status {
    engines: Vec<EngineStatus>,
    #[serde(default)]
    hosts: Vec<ServingHost>,
    queue_depths: BTreeMap<String, u32>,
}

impl Status {
    fn rail_status(&self) -> RailStatus {
        if self.queue_depths.values().any(|&count| count > 0)
            || self.engines.iter().any(|row| row.switching_toward.is_some())
        {
            RailStatus::Waiting
        } else if self.engines.iter().any(|row| row.inflight > 0) {
            RailStatus::Serving
        } else if self
            .engines
            .iter()
            .any(|row| row.healthy && !row.loaded_models.is_empty())
        {
            RailStatus::Ready
        } else if self.engines.iter().any(|row| !row.loaded_models.is_empty()) {
            // AIR retains the loaded list when readiness proof expires.
            RailStatus::Unavailable
        } else {
            // An intentional stop clears the loaded list, even on an unhealthy engine.
            RailStatus::Idle
        }
    }

    fn valid_hosts(&self) -> bool {
        unique(self.hosts.iter().map(|host| host.id.as_str()))
            && unique(
                self.hosts
                    .iter()
                    .flat_map(|host| host.engines.iter().map(String::as_str)),
            )
            && self.hosts.iter().all(|host| {
                valid_name(&host.name)
                    && valid_name(&host.kind)
                    && host.locality.as_deref().is_none_or(valid_name)
                    && host.engines.iter().all(|id| self.engine(id).is_some())
            })
    }

    fn engine(&self, id: &str) -> Option<&EngineStatus> {
        self.engines
            .binary_search_by(|row| row.engine.as_str().cmp(id))
            .ok()
            .map(|i| &self.engines[i])
    }

    fn mutation_idle(&self) -> bool {
        self.ticket_count() == 0
            && self
                .engines
                .iter()
                .all(|row| row.switching_toward.is_none())
    }

    fn ticket_count(&self) -> u64 {
        self.engines
            .iter()
            .map(|row| u64::from(row.inflight))
            .chain(self.queue_depths.values().copied().map(u64::from))
            .sum()
    }

    fn matches_tickets(&self, tickets: &[Ticket]) -> bool {
        let mut engines = HashMap::<&str, usize>::new();
        let mut queues = HashMap::<&str, usize>::new();
        for ticket in tickets {
            if let Some(engine) = ticket.engine.as_deref() {
                *engines.entry(engine).or_default() += 1;
            } else {
                *queues.entry(&ticket.requested_model).or_default() += 1;
            }
        }
        self.engines
            .iter()
            .all(|e| engines.remove(e.engine.as_str()).unwrap_or(0) == e.inflight as usize)
            && engines.is_empty()
            && self
                .queue_depths
                .iter()
                .all(|(model, &n)| queues.remove(model.as_str()).unwrap_or(0) == n as usize)
            && queues.is_empty()
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct EngineStatus {
    engine: String,
    healthy: bool,
    loaded_models: Vec<String>,
    inflight: u32,
    switching_toward: Option<String>,
    active_profile: Option<String>,
    #[serde(default)]
    active_context_window: u64,
    #[serde(default)]
    active_slots: u32,
}

impl EngineStatus {
    fn model_state(
        &self,
        reported: bool,
        support: SwitchSupport,
    ) -> (Availability, Option<String>) {
        // AIR keeps the last reported model list when readiness proof expires.
        let (availability, readiness) = if self.switching_toward.is_some() {
            (
                Availability::Unavailable,
                Some("AIR is switching this engine."),
            )
        } else if !self.healthy {
            (
                Availability::Unavailable,
                Some(if reported {
                    "AIR last reported this model but cannot confirm it is ready."
                } else {
                    "AIR cannot confirm that this engine is ready."
                }),
            )
        } else if reported {
            (Availability::Resident, None)
        } else {
            (Availability::Cold, None)
        };
        let switching = match support {
            SwitchSupport::Configured if availability != Availability::Resident => {
                Some("You can request a switch when AIR is idle.")
            }
            SwitchSupport::Configured => None,
            SwitchSupport::Unsupported => {
                Some("No switch is configured for this model on this engine.")
            }
            SwitchSupport::Unlisted => Some(
                "This model is not in the AIR catalog. You can inspect it but cannot switch to it.",
            ),
            SwitchSupport::Unverified => {
                Some("Arbalest cannot verify switch support for this model.")
            }
        };
        let detail = match (readiness, switching) {
            (Some(readiness), Some(switching)) => Some(format!("{readiness} {switching}")),
            (readiness, switching) => readiness.or(switching).map(str::to_owned),
        };
        (availability, detail)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SwitchSupport {
    Configured,
    Unsupported,
    Unlisted,
    Unverified,
}

#[derive(Deserialize)]
struct Models {
    data: Vec<ModelRow>,
}

#[derive(Deserialize)]
struct ModelRow {
    id: String,
    owned_by: String,
    context_window: Option<u64>,
    available: Option<bool>,
    reason: Option<String>,
}

fn unavailable_reason(reason: Option<&str>) -> String {
    reason
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
        .unwrap_or("AIR cannot run this model with the current configuration.")
        .to_owned()
}

impl Models {
    // A placement can be disabled while the same ID is usable on another engine.
    fn unavailable(&self, items: &[String]) -> HashMap<String, String> {
        let mut offers = HashMap::new();
        for row in &self.data {
            let reason = (row.available == Some(false)).then_some(row.reason.as_deref());
            offers
                .entry(row.id.as_str())
                .and_modify(|r| {
                    if reason.is_none() {
                        *r = None;
                    }
                })
                .or_insert(reason);
        }
        items
            .iter()
            .filter_map(|item| {
                let id = item.strip_prefix("air/")?;
                let reason = (*offers.get(id)?)?;
                Some((item.clone(), unavailable_reason(reason)))
            })
            .collect()
    }
}

impl Host {
    pub(crate) fn unavailable_models(&self, items: &[String]) -> HashMap<String, String> {
        self.json::<Models>("/v1/models")
            .map(|models| models.unavailable(items))
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ack {
    operation_id: String,
    engine: String,
    model: String,
    profile: Option<String>,
    switching: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StopTarget {
    engine: String,
    active: bool,
    active_container_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StopAck {
    operation_id: String,
    engine: String,
    stopping: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StopOperation {
    operation_id: String,
    engine: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Operation {
    operation_id: String,
    status: String,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorCode,
}

#[derive(Deserialize)]
struct ErrorCode {
    code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TicketRow {
    id: String,
    thread_id: String,
    model: String,
    queued_at: String,
    state: String,
    engine: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct FeedEvent {
    seq: u64,
    timestamp: String,
    kind: String,
    ticket_id: Option<String>,
    value: Option<f64>,
}

#[derive(Default)]
struct Timeline {
    selected: Option<Timestamp>,
    first_output_ms: Option<u64>,
}

impl Timeline {
    fn observe(&mut self, event: &FeedEvent) {
        match event.kind.as_str() {
            "request.selected" if self.selected.is_none() => {
                self.selected = event.timestamp.parse().ok()
            }
            "request.streaming_first_token" if self.first_output_ms.is_none() => {
                // AIR's event records milliseconds to the first upstream body bytes, not token throughput.
                self.first_output_ms = event
                    .value
                    .filter(|v| (0.0..=u64::MAX as f64).contains(v) && v.fract() == 0.0)
                    .map(|v| v as u64);
            }
            _ => {}
        }
    }

    fn fill(&self, ticket: &mut Ticket, enqueued: Option<Timestamp>) {
        ticket.queue_ms = enqueued.zip(self.selected).and_then(|(start, end)| {
            u64::try_from(end.as_millisecond() - start.as_millisecond()).ok()
        });
        ticket.first_output_ms = self.first_output_ms;
    }
}

fn new_ticket(id: String, thread: String, requested_model: String, state: String) -> Ticket {
    Ticket {
        id,
        thread,
        requested_model,
        state,
        served_model: None,
        engine: None,
        queue_ms: None,
        first_output_ms: None,
        queue_position: None,
        prefill_tokens_per_second: None,
        decode_tokens_per_second: None,
    }
}

struct Observation {
    catalog: Catalog,
    gpu: Option<GpuReview>,
    status: Status,
    models: Option<Models>,
    config: Option<Topology>,
}

impl Observation {
    fn guard(self, revision: String, stops: HashMap<String, HeaderValue>) -> Guard {
        Guard {
            revision,
            at: Instant::now(),
            instance: self.catalog.instance,
            generation: self.catalog.generation,
            status: self.status,
            gpu: self.gpu,
            config: self.config.map(|config| config.digest),
            stops,
        }
    }

    fn check_guard(&self, guard: &Guard) -> Result<()> {
        if !self.status.mutation_idle() {
            return Err(ACTIVE);
        }
        if self.catalog.version() != (&*guard.instance, guard.generation)
            || self.status != guard.status
            || self.config.as_ref().map(|c| c.digest.as_ref())
                != guard.config.as_ref().map(|d| d.as_ref())
        {
            return Err(STALE);
        }
        Ok(())
    }

    fn check_switch(&self, guard: &Guard, target: &SwitchTarget<'_>) -> Result<()> {
        self.check_guard(guard)?;
        let engine = self
            .catalog
            .engines
            .iter()
            .find(|e| e.name == target.engine)
            .ok_or(UNSUPPORTED)?;
        let model = engine
            .models
            .iter()
            .find(|m| m.id == target.model)
            .ok_or(UNSUPPORTED)?;
        if model.available == Some(false)
            || !self.can_switch(&engine.name, &model.id)
            || target
                .profile
                .is_some_and(|profile| !model.profiles.iter().any(|tier| tier.name == profile))
        {
            return Err(UNSUPPORTED);
        }
        Ok(())
    }

    fn can_switch(&self, engine: &str, model: &str) -> bool {
        self.config
            .as_ref()
            .and_then(|config| config.engines.get(engine))
            .and_then(|row| row.models.get(model))
            .is_some_and(|model| model.switchable)
    }

    fn engines(&self) -> Vec<Engine> {
        self.catalog
            .engines
            .iter()
            .map(|engine| {
                let status = self
                    .status
                    .engine(&engine.name)
                    .expect("catalog and status were checked together");
                let serving = status.healthy && status.switching_toward.is_none();
                let configured = self
                    .config
                    .as_ref()
                    .and_then(|c| c.engines.get(&engine.name));
                let mut models: Vec<_> = engine
                    .models
                    .iter()
                    .map(|model| {
                        let reported = status
                            .loaded_models
                            .iter()
                            .any(|id| id.eq_ignore_ascii_case(&model.id));
                        let verified = configured.and_then(|row| row.models.get(&model.id));
                        let support = match verified {
                            Some(model) if model.switchable => SwitchSupport::Configured,
                            Some(_) => SwitchSupport::Unsupported,
                            None => SwitchSupport::Unverified,
                        };
                        let disabled = self.disabled_reason(&engine.name, model);
                        let switchable = disabled.is_none() && support == SwitchSupport::Configured;
                        let (availability, detail) = if let Some(reason) = disabled {
                            (Availability::Unavailable, Some(reason))
                        } else {
                            status.model_state(reported, support)
                        };
                        Model {
                            id: model.id.clone(),
                            aliases: model.aliases.clone(),
                            default_profile: model.default_profile.clone(),
                            profiles: model
                                .profiles
                                .iter()
                                .enumerate()
                                .map(|(i, p)| Profile {
                                    name: p.name.clone(),
                                    context_tokens: p.max_context,
                                    concurrency: p.max_slots,
                                    gpu_mask: catalog_gpu_mask(p).or_else(|| {
                                        verified.and_then(|m| m.profile_masks[i].clone())
                                    }),
                                    selected_variant: p
                                        .selected_variant
                                        .as_ref()
                                        .filter(|name| valid_name(name))
                                        .cloned(),
                                })
                                .collect(),
                            availability,
                            detail,
                            switchable,
                            context_tokens: (availability == Availability::Resident)
                                .then(|| self.model_window(&engine.name, &model.id))
                                .flatten(),
                        }
                    })
                    .collect();
                for id in &status.loaded_models {
                    if valid_name(id)
                        && !engine.models.iter().any(|m| {
                            id.eq_ignore_ascii_case(&m.id)
                                || m.aliases.iter().any(|alias| id.eq_ignore_ascii_case(alias))
                        })
                    {
                        let (availability, detail) =
                            status.model_state(true, SwitchSupport::Unlisted);
                        models.push(Model {
                            id: id.clone(),
                            aliases: Vec::new(),
                            default_profile: None,
                            profiles: Vec::new(),
                            availability,
                            detail,
                            context_tokens: (availability == Availability::Resident)
                                .then(|| self.model_window(&engine.name, id))
                                .flatten(),
                            switchable: false,
                        });
                    }
                }
                Engine {
                    id: engine.name.clone(),
                    group: configured.and_then(|e| e.group.clone()),
                    healthy: status.healthy,
                    inflight: status.inflight,
                    switching_to: status.switching_toward.clone(),
                    stop_available: false,
                    active_profile: serving.then(|| status.active_profile.clone()).flatten(),
                    context_tokens: (serving && status.active_context_window > 0)
                        .then_some(status.active_context_window),
                    concurrency: (serving && status.active_slots > 0)
                        .then_some(status.active_slots),
                    models,
                }
            })
            .collect()
    }

    fn disabled_reason(&self, engine: &str, model: &CatalogModel) -> Option<String> {
        let row = self.models.as_ref().and_then(|models| {
            models.data.iter().find(|row| {
                row.owned_by == engine && row.id == model.id && row.available == Some(false)
            })
        });
        (model.available == Some(false) || (model.available.is_none() && row.is_some()))
            .then(|| unavailable_reason(model.reason.as_deref().or_else(|| row?.reason.as_deref())))
    }

    fn model_window(&self, engine: &str, model: &str) -> Option<u64> {
        let mut windows = self
            .models
            .as_ref()?
            .data
            .iter()
            .filter(|row| row.owned_by == engine && row.id.eq_ignore_ascii_case(model));
        let window = windows.next()?.context_window.filter(|&n| n > 0)?;
        windows.next().is_none().then_some(window)
    }
}

struct Topology {
    digest: ring::digest::Digest,
    engines: HashMap<String, ConfigEngine>,
    gpu_targets: Vec<String>,
}

impl Topology {
    fn gpu_targets(&self) -> Vec<String> {
        self.gpu_targets.clone()
    }
}

struct ConfigEngine {
    group: Option<String>,
    native: bool,
    models: HashMap<String, ConfigModel>,
}

struct ConfigModel {
    switchable: bool,
    profile_masks: Vec<Option<String>>,
}

// Read only the operator's selected AIR config. Never follow its credential-file fields.
// Disk metadata supplements, but does not replace, the applied server catalog.
fn read_config(
    path: &Path,
    origin: &str,
    catalog: &Catalog,
    effective_gpu: Option<&str>,
) -> Option<Topology> {
    if !path.is_file() {
        return None;
    }
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(RESPONSE_LIMIT + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > RESPONSE_LIMIT {
        return None;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    let json;
    let toml;
    let root = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        json = serde_json::from_str::<serde_json::Value>(&text).ok()?;
        ConfigNode::Json(&json)
    } else {
        toml = text.parse::<toml_edit::DocumentMut>().ok()?;
        ConfigNode::Toml(toml.as_item())
    };
    read_topology(root, origin, catalog, effective_gpu, digest)
}

fn read_topology(
    root: ConfigNode<'_>,
    origin: &str,
    catalog: &Catalog,
    effective_gpu: Option<&str>,
    digest: ring::digest::Digest,
) -> Option<Topology> {
    let target = match effective_gpu {
        None | Some("all") => None,
        Some(index) if canonical_gpu_index(index) => Some(index),
        Some(_) => return None,
    };
    if self::origin(
        root.get("listen")
            .and_then(ConfigNode::text)
            .unwrap_or(DEFAULT_ORIGIN),
    )
    .as_deref()
        != Some(origin)
    {
        return None;
    }
    let section = root.get("engine")?;
    if section.len()? != catalog.engines.len()
        || !default_model_matches(root, section, catalog, target.is_some())
    {
        return None;
    }
    let mut engines = HashMap::new();
    let mut gpu_targets = std::collections::BTreeSet::new();
    let mut allow_mask = true;
    for published in &catalog.engines {
        let engine = section.get(&published.name)?;
        let models = engine.get("catalog");
        let owner = engine.get("lifecycle_owner").and_then(ConfigNode::text);
        let remote = engine
            .get("remote")
            .and_then(ConfigNode::boolean)
            .unwrap_or_default();
        let docker = engine.get("docker");
        let native = !remote
            && docker.and_then(ConfigNode::len).is_some_and(|n| n > 0)
            && matches!(owner, None | Some("router"));
        let delegated = !remote && !native && matches!(owner, None | Some("delegated"));
        let group = native
            .then(|| {
                engine
                    .get("lifecycle_group")
                    .and_then(ConfigNode::text)
                    .filter(|value| valid_name(value))
                    .map(str::to_owned)
            })
            .flatten();
        let inherited_gpu = native
            .then(|| docker?.get("resources")?.get("gpu"))
            .flatten();
        let mut local_gpu = false;
        let mut eligible_models = std::collections::HashSet::new();
        if native && local_docker_socket(docker?.get("socket").and_then(ConfigNode::text)) {
            local_gpu = inherited_gpu.is_some();
            if let Some(models) = models {
                models.try_for_each(|id, model| {
                    let mut rows = serving_rows(model).peekable();
                    let mut eligible = false;
                    // A model without serving tiers launches directly with the engine request.
                    if rows.peek().is_none() {
                        if let Some(index) = single_gpu(inherited_gpu) {
                            gpu_targets.insert(index);
                            eligible = target == Some(index);
                        }
                    } else {
                        for recipe in rows.flat_map(profile_recipes) {
                            let gpu = profile_gpu(recipe);
                            local_gpu |= gpu.is_some();
                            if let Some(index) = single_gpu(gpu.or(inherited_gpu)) {
                                gpu_targets.insert(index);
                                eligible |= target == Some(index);
                            }
                        }
                    }
                    (!eligible || eligible_models.insert(id.to_ascii_lowercase())).then_some(())
                })?;
            }
        }
        // AIR requires all local GPU engines to participate in lifecycle groups,
        // including engines that have no matching single-device recipe.
        allow_mask &= !local_gpu || group.is_some();
        let engine_target = target.filter(|_| local_gpu);
        let mut expected_models = if engine_target.is_some() {
            group.as_ref()?;
            eligible_models.len()
        } else {
            models.and_then(ConfigNode::len).unwrap_or_default()
        };
        let mut selectable = HashMap::new();
        for published in &published.models {
            let model = models.and_then(|models| models.get(&published.id));
            if published.available == Some(false) {
                // An explicitly unavailable row may remain in AIR's catalog without
                // a selected recipe. Do not authorize it or treat it as disk drift.
                if target.is_some()
                    && model
                        .is_some_and(|model| model_eligible(model, inherited_gpu, engine_target))
                {
                    expected_models = expected_models.checked_sub(1)?;
                }
                continue;
            }
            // AIR can add logical selectors or omit conflicting aliases. Switch requests use
            // exact model IDs, and only the selected model's profile contract must match.
            let verified = model.and_then(|model| {
                let profile_masks =
                    profiles_match(model, published, native, inherited_gpu, engine_target)?;
                Some(ConfigModel {
                    switchable: native || delegated && has_selector(model),
                    profile_masks,
                })
            });
            if let Some(model) = verified {
                selectable.insert(published.id.clone(), model);
            } else if target.is_some() {
                return None;
            }
        }
        if target.is_some() && expected_models != selectable.len() {
            return None;
        }
        engines.insert(
            published.name.clone(),
            ConfigEngine {
                group,
                native,
                models: selectable,
            },
        );
    }
    if target.is_some_and(|index| !gpu_targets.contains(index)) {
        return None;
    }
    Some(Topology {
        digest,
        engines,
        gpu_targets: if allow_mask {
            gpu_targets.into_iter().map(str::to_owned).collect()
        } else {
            Vec::new()
        },
    })
}

fn has_selector(model: ConfigNode<'_>) -> bool {
    model
        .get("select")
        .and_then(|row| row.get("exec"))
        .and_then(ConfigNode::text)
        .is_some_and(|exec| !exec.trim().is_empty())
}

fn default_model_matches(
    root: ConfigNode<'_>,
    engines: ConfigNode<'_>,
    catalog: &Catalog,
    restricted: bool,
) -> bool {
    let configured = root.get("default_model").and_then(ConfigNode::text);
    let default = configured.unwrap_or("default");
    let mut listed = false;
    let mut available = false;
    for model in catalog.engines.iter().flat_map(|engine| &engine.models) {
        if model.id.eq_ignore_ascii_case(default)
            || model
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(default))
        {
            listed = true;
            available |= model.available != Some(false);
        }
    }
    if listed && !available {
        return catalog.default_model.is_empty();
    }
    if !restricted {
        return configured.is_none_or(|model| model == catalog.default_model);
    }
    if available {
        return catalog.default_model == default;
    }

    // AIR keeps an unlisted default only when an external engine can forward it as
    // written. A disabled provider can reserve the spelling but is not a runtime.
    let mut declared = false;
    let mut aliased = false;
    let mut forwarded = false;
    let valid = engines.try_for_each(|_, engine| {
        let mut selector = false;
        let mut alias = false;
        if let Some(models) = engine.get("catalog") {
            models.try_for_each(|id, model| {
                declared |= id.eq_ignore_ascii_case(default);
                alias |= model
                    .get("aliases")
                    .into_iter()
                    .flat_map(ConfigNode::items)
                    .any(|value| {
                        value
                            .text()
                            .is_some_and(|a| a.eq_ignore_ascii_case(default))
                    });
                selector |= has_selector(model);
                Some(())
            })?;
        }
        aliased |= alias;
        let owner = engine.get("lifecycle_owner").and_then(ConfigNode::text);
        let remote = engine.get("remote").and_then(ConfigNode::boolean) == Some(true);
        forwarded |= !alias
            && (owner == Some("external")
                || owner.is_none() && (remote || engine.get("docker").is_none() && !selector));
        Some(())
    });
    if valid.is_none() {
        return false;
    }
    let logical = root
        .get("logical_model")
        .is_some_and(|models| models.contains_name(default));
    let mut reserved = false;
    if let Some(providers) = root.get("commercial_provider") {
        providers.try_for_each(|_, provider| {
            reserved |= provider
                .get("model")
                .is_some_and(|models| models.contains_name(default));
            Some(())
        });
    }
    let expected = if forwarded && !logical && !declared && (!aliased || reserved) {
        default
    } else {
        ""
    };
    catalog.default_model == expected
}

fn model_eligible(
    model: ConfigNode<'_>,
    inherited_gpu: Option<ConfigNode<'_>>,
    target: Option<&str>,
) -> bool {
    let Some(target) = target else { return true };
    let mut rows = serving_rows(model).peekable();
    if rows.peek().is_none() {
        return single_gpu(inherited_gpu) == Some(target);
    }
    rows.any(|row| profile_eligible(row, inherited_gpu, Some(target)))
}

fn profile_eligible(
    row: ConfigNode<'_>,
    inherited_gpu: Option<ConfigNode<'_>>,
    target: Option<&str>,
) -> bool {
    target.is_none_or(|index| {
        profile_recipes(row)
            .any(|recipe| single_gpu(profile_gpu(recipe).or(inherited_gpu)) == Some(index))
    })
}

fn profiles_match(
    model: ConfigNode<'_>,
    published: &CatalogModel,
    native: bool,
    inherited_gpu: Option<ConfigNode<'_>>,
    target: Option<&str>,
) -> Option<Vec<Option<String>>> {
    let tier_count = model
        .get("serving")
        .and_then(ConfigNode::count)
        .unwrap_or_default();
    if target.is_some() && tier_count == 0 && single_gpu(inherited_gpu) != target {
        return None;
    }
    let configured_default = model
        .get("default_profile")
        .and_then(ConfigNode::text)
        .or_else(|| model.get("profile").and_then(ConfigNode::text));
    let mut rows = serving_rows(model);
    let mut masks = Vec::with_capacity(published.profiles.len());
    let mut default_seen = false;
    for tier in &published.profiles {
        let row = rows.find(|&row| profile_eligible(row, inherited_gpu, target))?;
        if row.get("name").and_then(ConfigNode::text) != Some(tier.name.as_str()) {
            return None;
        }
        let recipe = match (row.get("variants"), tier.selected_variant.as_deref()) {
            (None, None) => row,
            (Some(variants), Some(name)) if valid_name(name) => {
                let mut matches = variants
                    .items()
                    .filter(|recipe| recipe.get("name").and_then(ConfigNode::text) == Some(name));
                let recipe = matches.next()?;
                if matches.next().is_some() {
                    return None;
                }
                recipe
            }
            _ => return None,
        };
        let gpu = native
            .then(|| profile_gpu(recipe).or(inherited_gpu))
            .flatten();
        if target.is_some_and(|index| single_gpu(gpu) != Some(index))
            || recipe.get("max_context").and_then(ConfigNode::integer) != Some(tier.max_context)
            || recipe
                .get("max_slots")
                .and_then(ConfigNode::integer)
                .unwrap_or(1)
                != u64::from(tier.max_slots)
            || !catalog_gpu_matches(tier, gpu)
        {
            return None;
        }
        default_seen |= configured_default == Some(tier.name.as_str());
        masks.push(if tier.gpu_all || !tier.gpu_device_ids.is_empty() {
            None
        } else {
            gpu_mask(gpu)
        });
    }
    if rows.any(|row| profile_eligible(row, inherited_gpu, target))
        || (target.is_some() && tier_count != 0 && masks.is_empty())
    {
        return None;
    }

    let first = published.profiles.first().map(|tier| tier.name.as_str());
    let expected_default = if target.is_some() && tier_count != 0 && !default_seen {
        first
    } else if native && tier_count == 1 {
        configured_default.or(first)
    } else {
        configured_default
    };
    (expected_default == published.default_profile.as_deref()).then_some(masks)
}

fn serving_rows(model: ConfigNode<'_>) -> impl Iterator<Item = ConfigNode<'_>> {
    model.get("serving").into_iter().flat_map(ConfigNode::items)
}

fn profile_gpu(row: ConfigNode<'_>) -> Option<ConfigNode<'_>> {
    row.get("docker")?.get("gpu")
}

fn profile_recipes(row: ConfigNode<'_>) -> impl Iterator<Item = ConfigNode<'_>> {
    let variants = row.get("variants");
    variants
        .into_iter()
        .flat_map(ConfigNode::items)
        .chain(variants.is_none().then_some(row))
}

fn canonical_gpu_index(index: &str) -> bool {
    !index.is_empty()
        && (index.len() == 1 || !index.starts_with('0'))
        && index.bytes().all(|byte| byte.is_ascii_digit())
}

fn single_gpu(gpu: Option<ConfigNode<'_>>) -> Option<&str> {
    let gpu = gpu?;
    let ids = gpu.get("device_ids")?;
    if gpu.get("all").is_some() || ids.count() != Some(1) {
        return None;
    }
    ids.at(0)?.text().filter(|id| canonical_gpu_index(id))
}

fn gpu_mask(gpu: Option<ConfigNode<'_>>) -> Option<String> {
    let gpu = gpu?;
    let ids = gpu.get("device_ids");
    if let Some(all) = gpu.get("all") {
        return (ids.is_none() && all.boolean() == Some(true)).then(|| "all".into());
    }
    let mut mask = String::new();
    for id in ids?.items() {
        let id = id.text().filter(|id| canonical_gpu_index(id))?;
        if !mask.is_empty() {
            mask.push(',');
        }
        mask.push_str(id);
    }
    (!mask.is_empty()).then_some(mask)
}

fn catalog_gpu_mask(tier: &Tier) -> Option<String> {
    if tier.gpu_all {
        return tier.gpu_device_ids.is_empty().then(|| "all".into());
    }
    if tier.gpu_device_ids.is_empty() {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    tier.gpu_device_ids
        .iter()
        .all(|id| canonical_gpu_index(id) && seen.insert(id))
        .then(|| tier.gpu_device_ids.join(","))
}

fn catalog_gpu_matches(tier: &Tier, gpu: Option<ConfigNode<'_>>) -> bool {
    if tier.gpu_all {
        return tier.gpu_device_ids.is_empty()
            && gpu.is_some_and(|gpu| {
                gpu.get("all").and_then(ConfigNode::boolean) == Some(true)
                    && gpu.get("device_ids").is_none()
            });
    }
    if tier.gpu_device_ids.is_empty() {
        // Legacy catalog rows omit GPU metadata. Adaptive rows identify the recipe.
        return tier.selected_variant.is_none() || gpu.is_none();
    }
    gpu.is_some_and(|gpu| {
        gpu.get("all").is_none()
            && gpu.get("device_ids").is_some_and(|ids| {
                let mut seen = std::collections::HashSet::new();
                ids.count() == Some(tier.gpu_device_ids.len())
                    && ids.items().zip(&tier.gpu_device_ids).all(|(id, reported)| {
                        canonical_gpu_index(reported)
                            && id.text() == Some(reported.as_str())
                            && seen.insert(reported)
                    })
            })
    })
}

fn local_docker_socket(socket: Option<&str>) -> bool {
    let Some(socket) = socket else { return true };
    if socket
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("unix://"))
    {
        return !socket[7..].is_empty();
    }
    !socket.is_empty()
        && !socket.starts_with("\\\\")
        && !["http://", "https://", "npipe:"].iter().any(|scheme| {
            socket
                .get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        })
}

#[derive(Clone, Copy)]
enum ConfigNode<'a> {
    Toml(&'a Item),
    TomlTable(&'a toml_edit::Table),
    TomlValue(&'a toml_edit::Value),
    Json(&'a serde_json::Value),
}

impl<'a> ConfigNode<'a> {
    fn get(self, key: &str) -> Option<Self> {
        match self {
            Self::Toml(item) => item.as_table_like()?.get(key).map(Self::Toml),
            Self::TomlTable(table) => table.get(key).map(Self::Toml),
            Self::TomlValue(value) => value.as_inline_table()?.get(key).map(Self::TomlValue),
            Self::Json(value) => value
                .get(key)
                .filter(|value| !value.is_null())
                .map(Self::Json),
        }
    }

    fn try_for_each(self, mut visit: impl FnMut(&'a str, Self) -> Option<()>) -> Option<()> {
        match self {
            Self::Toml(item) => {
                if let Some(table) = item.as_table() {
                    return Self::TomlTable(table).try_for_each(visit);
                }
                return Self::TomlValue(item.as_value()?).try_for_each(visit);
            }
            Self::TomlTable(table) => table
                .iter()
                .try_for_each(|(key, row)| visit(key, Self::Toml(row))),
            Self::TomlValue(value) => value
                .as_inline_table()?
                .iter()
                .try_for_each(|(key, row)| visit(key, Self::TomlValue(row))),
            Self::Json(value) => value
                .as_object()?
                .iter()
                .try_for_each(|(key, row)| visit(key, Self::Json(row))),
        }
    }

    fn contains_name(self, name: &str) -> bool {
        let mut found = false;
        let _ = self.try_for_each(|key, _| {
            found |= key.eq_ignore_ascii_case(name);
            (!found).then_some(())
        });
        found
    }

    fn items(self) -> impl Iterator<Item = Self> {
        (0..self.count().unwrap_or_default()).filter_map(move |index| self.at(index))
    }

    fn text(self) -> Option<&'a str> {
        match self {
            Self::Toml(item) => item.as_str(),
            Self::TomlValue(value) => value.as_str(),
            Self::Json(value) => value.as_str(),
            Self::TomlTable(_) => None,
        }
    }

    fn boolean(self) -> Option<bool> {
        match self {
            Self::Toml(item) => item.as_bool(),
            Self::TomlValue(value) => value.as_bool(),
            Self::Json(value) => value.as_bool(),
            Self::TomlTable(_) => None,
        }
    }

    fn integer(self) -> Option<u64> {
        match self {
            Self::Toml(item) => item.as_integer()?.try_into().ok(),
            Self::TomlValue(value) => value.as_integer()?.try_into().ok(),
            Self::Json(value) => value.as_u64(),
            Self::TomlTable(_) => None,
        }
    }

    fn len(self) -> Option<usize> {
        match self {
            Self::Toml(item) => Some(item.as_table_like()?.len()),
            Self::TomlTable(table) => Some(table.len()),
            Self::TomlValue(value) => Some(value.as_inline_table()?.len()),
            Self::Json(value) => Some(value.as_object()?.len()),
        }
    }

    fn count(self) -> Option<usize> {
        match self {
            Self::Toml(item) => item
                .as_array()
                .map(|rows| rows.len())
                .or_else(|| item.as_array_of_tables().map(|rows| rows.len())),
            Self::TomlValue(value) => Some(value.as_array()?.len()),
            Self::Json(value) => Some(value.as_array()?.len()),
            Self::TomlTable(_) => None,
        }
    }

    fn at(self, index: usize) -> Option<Self> {
        match self {
            Self::Toml(item) => {
                if let Some(rows) = item.as_array_of_tables() {
                    rows.get(index).map(Self::TomlTable)
                } else {
                    item.as_array()?.get(index).map(Self::TomlValue)
                }
            }
            Self::TomlValue(value) => value.as_array()?.get(index).map(Self::TomlValue),
            Self::Json(value) => value.as_array()?.get(index).map(Self::Json),
            Self::TomlTable(_) => None,
        }
    }
}

fn bearer_from_env(variable: &str) -> Result<Option<HeaderValue>> {
    const INVALID: &str = "Invalid AIR authorization configuration.";
    match env::var(variable) {
        Ok(value) if !value.is_empty() => {
            let mut header =
                HeaderValue::from_str(&format!("Bearer {value}")).map_err(|_| INVALID)?;
            header.set_sensitive(true);
            Ok(Some(header))
        }
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(INVALID),
    }
}

fn check_submission(guard: &Guard, authorized: impl Fn() -> bool) -> Result<()> {
    if guard.at.elapsed() > REVISION_LIFETIME {
        return Err(STALE);
    }
    if !authorized() {
        return Err("This device is no longer authorized to manage AIR.");
    }
    Ok(())
}

fn strong_tag(response: &Response<Body>) -> Option<HeaderValue> {
    let values = response.headers().get_all("etag");
    let mut tags = values.iter();
    let tag = tags.next()?;
    let value = tag.to_str().ok()?;
    let opaque = value.strip_prefix('"')?.strip_suffix('"')?;
    if tags.next().is_some()
        || opaque.is_empty()
        || opaque.len() > 128
        || !opaque.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x7e))
    {
        return None;
    }
    Some(tag.clone())
}

fn stop_tag(response: &mut Response<Body>, engine: &str) -> Option<HeaderValue> {
    let tag = strong_tag(response)?;
    let target: StopTarget = decode(response).ok()?;
    (target.engine == engine
        && target.active
        && !target.active_container_ids.is_empty()
        && unique(target.active_container_ids.iter().map(String::as_str)))
    .then_some(tag)
}

fn decode<T: DeserializeOwned>(response: &mut Response<Body>) -> Result<T> {
    let data = response
        .body_mut()
        .with_config()
        .limit(RESPONSE_LIMIT)
        .read_to_vec()
        .map_err(|_| INVALID_DATA)?;
    serde_json::from_slice(&data).map_err(|_| INVALID_DATA)
}

fn origin(raw: &str) -> Option<String> {
    let suffix = raw.strip_prefix("http://127.0.0.1")?;
    let suffix = suffix
        .strip_suffix("/v1")
        .or_else(|| suffix.strip_suffix('/'))
        .unwrap_or(suffix);
    if suffix.is_empty() {
        return Some("http://127.0.0.1".into());
    }
    let port = suffix.strip_prefix(':')?;
    if port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    (port != 0).then(|| format!("http://127.0.0.1:{port}"))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 1024 && !name.chars().any(char::is_control)
}

fn unique<'a>(names: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = std::collections::HashSet::new();
    names
        .into_iter()
        .all(|name| valid_name(name) && seen.insert(name))
}

fn ticket_id(id: &str) -> bool {
    let Some((seq, tail)) = id.strip_prefix('t').and_then(|rest| rest.split_once('-')) else {
        return false;
    };
    (8..=21).contains(&seq.len())
        && tail.len() == 4
        && seq.bytes().chain(tail.bytes()).all(lower_hex)
}

fn operation_id(id: &str) -> bool {
    id.len() == 32 && id != "00000000000000000000000000000000" && id.bytes().all(lower_hex)
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn switch_reason(code: &str) -> Option<&'static str> {
    match code {
        "no_lifecycle_owner" | "no_select_command" => {
            Some("AIR does not control how this model starts.")
        }
        "launch_failed" => Some("AIR could not start the model."),
        "health_timeout" | "refresh_unanswered" => Some("The engine did not become ready in time."),
        "refresh_omits" => Some("The engine did not report the selected model."),
        "window_too_small" => {
            Some("The engine reported less context than the selected profile requires.")
        }
        "cancelled" => Some("AIR cancelled the switch."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    const CATALOG: &str = r#"{
        "Instance":"router-a","Generation":2,"DefaultModel":"local",
        "Engines":[
            {"Name":"engine-a","Models":[
                {"Id":"local","Aliases":["a"],"DefaultProfile":"wide","Profiles":[
                    {"Name":"wide","MaxContext":65536,"MaxSlots":1},
                    {"Name":"parallel","MaxContext":65536,"MaxSlots":2}
                ]},
                {"Id":"alternate","Aliases":[],"DefaultProfile":"wide","Profiles":[
                    {"Name":"wide","MaxContext":65536,"MaxSlots":1}
                ]}
            ]},
            {"Name":"engine-b","Models":[
                {"Id":"external","Aliases":[],"DefaultProfile":null,"Profiles":[]}]}
        ]
    }"#;
    const STATUS: &str = r#"{
         "Hosts":[
            {"Id":"lab","Name":"Lab","Kind":"machine","Locality":"local","Engines":["engine-a"]},
            {"Id":"cloud","Name":"Cloud","Kind":"provider","Locality":null,"Engines":["engine-b"]}
         ],
        "Engines":[
            {"Engine":"engine-a","Healthy":true,"LoadedModels":["local"],"Inflight":0,
             "SwitchingToward":null,"ActiveProfile":"wide","ActiveContextWindow":32768,"ActiveSlots":1},
            {"Engine":"engine-b","Healthy":true,"LoadedModels":[],"Inflight":0,"SwitchingToward":null}
        ],
        "QueueDepths":{"local":0}
    }"#;
    const MODELS: &str = r#"{
        "data":[
            {"id":"local","owned_by":"engine-a","context_window":32768},
            {"id":"local","owned_by":"engine-b","context_window":131072}
        ]
    }"#;
    const CONFIG: &str = r#"
        default_model = "local"
        [engine.engine-a]
        lifecycle_owner = "router"
        lifecycle_group = "shared-device"
        [engine.engine-a.docker]
        image = "example"
        [engine.engine-a.catalog.local]
        aliases = ["a"]
        default_profile = "wide"
        [[engine.engine-a.catalog.local.serving]]
        name = "wide"
        max_context = 65536
        [[engine.engine-a.catalog.local.serving]]
        name = "parallel"
        max_context = 65536
        max_slots = 2
        [engine.engine-a.catalog.alternate]
        [[engine.engine-a.catalog.alternate.serving]]
        name = "wide"
        max_context = 65536
        [engine.engine-b]
        remote = true
        [engine.engine-b.catalog.external]
    "#;
    const OPERATION: &str = "0123456789abcdef0123456789abcdef";
    const TICKET_ID: &str = "t00000002-2222";
    const TICKET_ROW: &str = r#"{
        "Id":"t00000002-2222","ThreadId":"session-two","Model":"local",
        "QueuedAt":"2026-12-28T12:00:00.0040000+00:00","State":"Executing","Engine":"engine-a"
    }"#;
    const TICKET_EVENTS: &str = concat!(
        "data: {\"Seq\":21,\"Kind\":\"request.selected\",\"Timestamp\":\"2026-12-28T12:00:00.0070000+00:00\",\"TicketId\":\"t00000002-2222\"}\r\n\r\n",
        "data: {\"Seq\":22,\"Kind\":\"request.streaming_first_token\",\"Timestamp\":\"2026-12-28T12:00:00.0080000+00:00\",\"TicketId\":\"t00000001-1111\",\"Value\":23}\n\n",
        "data: {\"Seq\":24,\"Kind\":\"request.streaming_first_token\",\"Timestamp\":\"2026-12-28T12:00:00.0120000+00:00\",\"TicketId\":\"t00000002-2222\",\"Value\":0}\n\n",
    );

    fn observation() -> Observation {
        let catalog = serde_json::from_str(CATALOG).unwrap();
        let document = CONFIG.parse::<toml_edit::DocumentMut>().unwrap();
        let config = read_topology(
            ConfigNode::Toml(document.as_item()),
            DEFAULT_ORIGIN,
            &catalog,
            None,
            ring::digest::digest(&ring::digest::SHA256, CONFIG.as_bytes()),
        );
        Observation {
            catalog,
            gpu: None,
            config: Some(config.unwrap()),
            models: Some(serde_json::from_str(MODELS).unwrap()),
            status: serde_json::from_str(STATUS).unwrap(),
        }
    }

    #[test]
    fn rail_status_distinguishes_work_readiness_and_an_intentionally_stopped_engine() {
        let mut status: Status = serde_json::from_str(STATUS).unwrap();
        assert_eq!(status.rail_status(), RailStatus::Ready);
        status.engines[0].inflight = 1;
        assert_eq!(status.rail_status(), RailStatus::Serving);
        *status.queue_depths.get_mut("local").unwrap() = 1;
        assert_eq!(status.rail_status(), RailStatus::Waiting);
        *status.queue_depths.get_mut("local").unwrap() = 0;
        status.engines[0].inflight = 0;
        status.engines[0].switching_toward = Some("alternate".into());
        assert_eq!(status.rail_status(), RailStatus::Waiting);
        status.engines[0].switching_toward = None;
        status.engines[0].healthy = false;
        assert_eq!(status.rail_status(), RailStatus::Unavailable);
        status.engines[0].loaded_models.clear();
        assert_eq!(status.rail_status(), RailStatus::Idle);
        status.engines[1].healthy = false;
        assert_eq!(status.rail_status(), RailStatus::Idle);
    }

    #[tokio::test]
    async fn rail_probe_reads_only_the_status_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Host::new(
            format!("http://{}", listener.local_addr().unwrap()),
            "Fixture".into(),
            None,
            None,
            None,
        );
        let serve = async {
            for (line, body) in [
                ("200 OK", STATUS),
                ("503 Service Unavailable", ""),
                ("200 OK", "{}"),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = tokio::io::BufReader::new(socket);
                let mut header = String::new();
                socket.read_line(&mut header).await.unwrap();
                assert_eq!(header.trim_end(), "GET /admin/status HTTP/1.1");
                loop {
                    header.clear();
                    assert_ne!(socket.read_line(&mut header).await.unwrap(), 0);
                    if header == "\r\n" {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 {line}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
        };
        let probe = tokio::task::spawn_blocking(move || {
            for expected in [RailStatus::Ready, RailStatus::Unavailable, RailStatus::Unknown] {
                let reply = host.perform(Action::Status, None, None, None, || true);
                assert_eq!(reply.event, Event::Status { status: expected });
            }
        });
        let ((), result) = timeout(Duration::from_secs(3), async { tokio::join!(serve, probe) })
            .await
            .unwrap();
        result.unwrap();
    }

    #[test]
    fn air_disabled_models_override_old_residency_but_not_other_placements() {
        let mut o = observation();
        let model = &mut o.catalog.engines[0].models[0];
        model.available = Some(false);
        model.reason = Some("Requires GPUs 0 and 1.".into());
        let engines = o.engines();
        let local = &engines[0].models[0];
        assert_eq!(local.availability, Availability::Unavailable);
        assert_eq!(local.detail.as_deref(), Some("Requires GPUs 0 and 1."));
        assert!(!local.switchable);
        assert_eq!(local.context_tokens, None);
        let rows: Models = serde_json::from_str(
            r#"{"data":[
            {"id":"local","owned_by":"a","available":false,"reason":"Offline."},
            {"id":"local","owned_by":"b","available":true},
            {"id":"hidden","owned_by":"a","available":false},
            {"id":"large","owned_by":"a","available":false,"reason":"Requires two GPUs."},
            {"id":"legacy","owned_by":"a"}
        ]}"#,
        )
        .unwrap();
        assert_eq!(
            rows.unavailable(
                &["air/local", "air/large", "other/large", "air/legacy"].map(String::from)
            ),
            HashMap::from([("air/large".into(), "Requires two GPUs.".into())])
        );
    }

    #[test]
    fn air_host_inventory_must_not_assign_an_engine_twice_or_invent_one() {
        let mut status = observation().status;
        assert!(status.valid_hosts());
        status.hosts[1].engines[0] = "engine-a".into();
        assert!(!status.valid_hosts());
        status.hosts[1].engines[0] = "unknown".into();
        assert!(!status.valid_hosts());
        status.hosts.clear();
        assert!(status.valid_hosts());
    }

    #[test]
    fn air_capacity_keeps_configured_and_observed_values_separate() {
        let mut observed = observation();
        let rows = observed.engines();
        let local = &rows[0];
        assert_eq!(local.group.as_deref(), Some("shared-device"));
        assert_eq!(local.active_profile.as_deref(), Some("wide"));
        assert_eq!(local.concurrency, Some(1));
        assert_eq!(local.models[0].profiles[1].concurrency, 2);
        assert_eq!(local.models[0].context_tokens, Some(32768));
        assert_eq!(local.models[0].profiles[1].context_tokens, 65536);
        assert_eq!(local.models[0].availability, Availability::Resident);
        assert!(local.models[0].switchable);
        assert_eq!(rows[1].group, None);
        assert_eq!(rows[1].concurrency, None);
        assert_eq!(rows[1].models[0].availability, Availability::Cold);
        assert!(!rows[1].models[0].switchable);
        observed.status.engines[0].healthy = false;
        let rows = observed.engines();
        assert_eq!(rows[0].models[0].availability, Availability::Unavailable);
        assert_eq!(rows[0].models[0].context_tokens, None);
        assert_eq!(rows[0].concurrency, None);
    }

    #[test]
    fn air_unready_engine_keeps_observed_models_and_switch_support_separate() {
        let mut observed = observation();
        let rows = observed.engines();
        let [local, alternate] = rows[0].models.as_slice() else {
            panic!("expected two configured models");
        };
        assert_eq!(local.availability, Availability::Resident);
        assert_eq!(local.detail, None);
        assert_eq!(alternate.availability, Availability::Cold);
        assert_eq!(
            alternate.detail.as_deref(),
            Some("You can request a switch when AIR is idle.")
        );
        assert!(alternate.switchable);

        let status = &mut observed.status.engines[0];
        status.healthy = false;
        status.active_profile = None;
        status.active_context_window = 0;
        status.active_slots = 0;
        status.loaded_models.push("manual".into());
        let rows = observed.engines();
        let [local, alternate, manual] = rows[0].models.as_slice() else {
            panic!("expected configured and manually reported models");
        };
        assert_eq!(local.availability, Availability::Unavailable);
        assert_eq!(
            local.detail.as_deref(),
            Some(concat!(
                "AIR last reported this model but cannot confirm it is ready. ",
                "You can request a switch when AIR is idle."
            ))
        );
        assert!(local.switchable);
        assert_eq!(local.context_tokens, None);
        assert_eq!(alternate.availability, Availability::Unavailable);
        assert_eq!(
            alternate.detail.as_deref(),
            Some(concat!(
                "AIR cannot confirm that this engine is ready. ",
                "You can request a switch when AIR is idle."
            ))
        );
        assert!(alternate.switchable);
        assert_eq!(manual.availability, Availability::Unavailable);
        assert_eq!(
            manual.detail.as_deref(),
            Some(concat!(
                "AIR last reported this model but cannot confirm it is ready. ",
                "This model is not in the AIR catalog. You can inspect it but cannot switch to it."
            ))
        );
        assert!(!manual.switchable);
    }

    #[test]
    fn air_cold_models_distinguish_unsupported_from_unverified_switches() {
        let mut observed = observation();
        let rows = observed.engines();
        let external = &rows[1].models[0];
        assert_eq!(external.availability, Availability::Cold);
        assert!(!external.switchable);
        assert_eq!(
            external.detail.as_deref(),
            Some("No switch is configured for this model on this engine.")
        );

        observed.config = None;
        let rows = observed.engines();
        let external = &rows[1].models[0];
        assert_eq!(external.availability, Availability::Cold);
        assert!(!external.switchable);
        assert_eq!(
            external.detail.as_deref(),
            Some("Arbalest cannot verify switch support for this model.")
        );
    }

    #[test]
    fn air_switching_blocks_serving_and_new_switches_not_configured_support() {
        let mut observed = observation();
        let target = SwitchTarget {
            engine: "engine-a",
            model: "local",
            profile: Some("parallel"),
        };
        observed.status.engines[0].healthy = false;
        let guard = observation().guard("inspect".into(), HashMap::new());
        assert_eq!(observed.check_switch(&guard, &target), Err(STALE));

        // Matching unready observations can authorize a request to recover the engine.
        let mut unready = observation();
        unready.status.engines[0].healthy = false;
        let guard = unready.guard("inspect".into(), HashMap::new());
        assert_eq!(observed.check_switch(&guard, &target), Ok(()));

        observed.status.engines[0].switching_toward = Some("local".into());
        let rows = observed.engines();
        let local = &rows[0].models[0];
        assert_eq!(local.availability, Availability::Unavailable);
        assert_eq!(
            local.detail.as_deref(),
            Some("AIR is switching this engine. You can request a switch when AIR is idle.")
        );
        assert!(local.switchable);
        assert_eq!(observed.check_switch(&guard, &target), Err(ACTIVE));
    }

    #[test]
    fn air_model_detail_is_optional_in_older_snapshots() {
        let raw =
            r#"{"id":"local","aliases":[],"profiles":[],"availability":"cold","switchable":true}"#;
        let mut model: Model = serde_json::from_str(raw).unwrap();
        assert_eq!(model.detail, None);
        assert!(
            serde_json::to_value(&model)
                .unwrap()
                .get("detail")
                .is_none()
        );
        model.detail = Some("You can request a switch when AIR is idle.".into());
        let decoded: Model = serde_json::from_value(serde_json::to_value(&model).unwrap()).unwrap();
        assert_eq!(decoded, model);
    }

    #[test]
    fn air_switch_rechecks_generation_activity_ownership_and_exact_tier() {
        let guard = observation().guard("inspect".into(), HashMap::new());
        let mut current = observation();
        let mut target = SwitchTarget {
            engine: "engine-a",
            model: "local",
            profile: Some("parallel"),
        };
        assert_eq!(current.check_switch(&guard, &target), Ok(()));
        target.profile = Some("65536");
        assert_eq!(current.check_switch(&guard, &target), Err(UNSUPPORTED));
        target = SwitchTarget {
            engine: "engine-b",
            model: "external",
            profile: None,
        };
        assert_eq!(current.check_switch(&guard, &target), Err(UNSUPPORTED));
        current.status.engines[0].inflight = 1;
        assert_eq!(current.check_switch(&guard, &target), Err(ACTIVE));
        current.status.engines[0].inflight = 0;
        current.status.queue_depths.insert("local".into(), 1);
        assert_eq!(current.check_switch(&guard, &target), Err(ACTIVE));
        current.status.queue_depths.insert("local".into(), 0);
        current.catalog.instance = "router-b".into();
        assert_eq!(current.check_switch(&guard, &target), Err(STALE));
    }

    #[test]
    fn air_local_configuration_cannot_override_live_catalog() {
        let catalog = serde_json::from_str(CATALOG).unwrap();
        let stale = CONFIG.replace("max_slots = 2", "max_slots = 3");
        let document = stale.parse::<toml_edit::DocumentMut>().unwrap();
        let topology = read_topology(
            ConfigNode::Toml(document.as_item()),
            DEFAULT_ORIGIN,
            &catalog,
            None,
            ring::digest::digest(&ring::digest::SHA256, stale.as_bytes()),
        )
        .unwrap();
        assert!(!topology.engines["engine-a"].models.contains_key("local"));
        assert!(topology.engines["engine-a"].models["alternate"].switchable);
        for invalid in [
            "https://127.0.0.1:8321/v1",
            "http://127.0.0.1.evil/v1",
            "http://127.0.0.1:8321/v1?x=1",
            "http://127.0.0.1@other-host/v1",
        ] {
            assert!(origin(invalid).is_none());
        }
    }

    #[test]
    fn air_gpu_config_projects_legacy_recipes_and_verifies_exact_filtered_profiles() {
        let config = CONFIG
            .replace("default_model = \"local\"", "default_model = \"alternate\"")
            .replace(
                "image = \"example\"",
                "image = \"example\"\n[engine.engine-a.docker.resources]\ngpu = { device_ids = [\"0\", \"1\"] }",
            )
            .replace(
                "max_slots = 2",
                concat!(
                    "max_slots = 2\ndocker = { gpu = { device_ids = [\"1\"] } }\n",
                    "[[engine.engine-a.catalog.local.serving]]\n",
                    "name = \"small\"\nmax_context = 8192\n",
                    "docker = { gpu = { device_ids = [\"1\"] } }",
                ),
            )
            .replace(
                "[engine.engine-b]",
                "docker = { gpu = { device_ids = [\"0\"] } }\n[engine.engine-b]",
            );
        let document = config.parse::<toml_edit::DocumentMut>().unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA256, config.as_bytes());
        let lookup = |catalog: &Catalog, target| {
            read_topology(
                ConfigNode::Toml(document.as_item()),
                DEFAULT_ORIGIN,
                catalog,
                target,
                digest,
            )
        };
        let mut observed = observation();
        let add_small =
            || serde_json::from_str(r#"{"Name":"small","MaxContext":8192,"MaxSlots":1}"#).unwrap();
        observed.catalog.engines[0].models[0]
            .profiles
            .push(add_small());
        observed.catalog.default_model = "alternate".into();
        observed.config = lookup(&observed.catalog, Some("all"));
        assert_eq!(observed.config.as_ref().unwrap().gpu_targets(), ["0", "1"]);
        let engines = observed.engines();
        let profiles = &engines[0].models[0].profiles;
        assert_eq!(profiles[0].gpu_mask.as_deref(), Some("0,1"));
        assert_eq!(profiles[1].gpu_mask.as_deref(), Some("1"));
        assert_eq!(profiles[0].selected_variant, None);

        observed.catalog.default_model.clear();
        let models = &mut observed.catalog.engines[0].models;
        models.pop();
        models[0].profiles.remove(0);
        models[0].default_profile = Some("parallel".into());
        assert!(lookup(&observed.catalog, None).is_none());
        observed.config = lookup(&observed.catalog, Some("1"));
        assert_eq!(observed.config.as_ref().unwrap().gpu_targets(), ["0", "1"]);
        let engines = observed.engines();
        let model = &engines[0].models[0];
        assert!(model.switchable);
        assert_eq!(model.default_profile.as_deref(), Some("parallel"));
        assert_eq!(model.profiles[1].gpu_mask.as_deref(), Some("1"));

        observed.catalog.engines[0].models[0].profiles.swap(0, 1);
        assert!(lookup(&observed.catalog, Some("1")).is_none());
        observed.catalog.engines[0].models[0].profiles.swap(0, 1);
        observed.catalog.engines[0].models[0].default_profile = Some("small".into());
        assert!(lookup(&observed.catalog, Some("1")).is_none());
        observed.catalog.engines[0].models[0].default_profile = Some("parallel".into());
        observed.catalog.engines[0].models[0].profiles.pop();
        assert!(lookup(&observed.catalog, Some("1")).is_none());
    }

    #[test]
    fn air_gpu_config_uses_inherited_single_device_and_ignores_remote_daemon_targets() {
        let config = serde_json::json!({
            "default_model": "unlisted",
            "commercial_provider": {
                "disabled": { "enabled": false, "model": { "unlisted": {} } }
            },
            "engine": {
                "engine-a": {
                    "lifecycle_group": "shared-device",
                    "docker": { "resources": { "gpu": { "device_ids": ["1"] } } },
                    "catalog": {
                        "local": { "serving": [
                            { "name": "wide", "max_context": 65536 },
                            { "name": "parallel", "max_context": 65536, "max_slots": 2 }
                        ] },
                        "alternate": {}
                    }
                },
                "engine-b": { "remote": true, "catalog": { "external": {} } },
                "remote-daemon": {
                    "docker": {
                        "socket": "http://docker.example:2375",
                        "resources": { "gpu": { "device_ids": ["7"] } }
                    },
                    "catalog": { "remote-gpu": {} }
                }
            }
        });
        let mut catalog: Catalog = serde_json::from_str(CATALOG).unwrap();
        catalog.default_model = "unlisted".into();
        catalog.engines[0].models[1].profiles.clear();
        catalog.engines[0].models[1].default_profile = None;
        catalog.engines.push(
            serde_json::from_str(
                r#"{"Name":"remote-daemon","Models":[
                    {"Id":"remote-gpu","Aliases":[],"DefaultProfile":null,"Profiles":[]}
                ]}"#,
            )
            .unwrap(),
        );
        let digest = ring::digest::digest(&ring::digest::SHA256, b"inherited GPUs");
        let lookup = |catalog: &Catalog, target| {
            read_topology(
                ConfigNode::Json(&config),
                DEFAULT_ORIGIN,
                catalog,
                target,
                digest,
            )
        };
        let topology = lookup(&catalog, Some("1")).unwrap();
        assert_eq!(topology.gpu_targets(), ["1"]);
        assert!(topology.engines["engine-a"].models["alternate"].switchable);
        assert!(lookup(&catalog, Some("7")).is_none());
        catalog.default_model.clear();
        assert!(lookup(&catalog, Some("1")).is_none());
    }

    #[test]
    fn air_gpu_config_verifies_selected_adaptive_variant_and_keeps_unavailable_models_visible() {
        let config = serde_json::json!({
            "default_model": "local",
            "engine": {
                "engine-a": {
                    "lifecycle_group": "shared-device",
                    "docker": { "resources": { "gpu": { "device_ids": ["0", "1"] } } },
                    "catalog": {
                        "local": { "default_profile": "auto", "serving": [
                            { "name": "auto", "variants": [
                                { "name": "dual", "max_context": 262144, "max_slots": 4 },
                                { "name": "single-1", "max_context": 262144, "max_slots": 1,
                                  "docker": { "gpu": { "device_ids": ["1"] } } },
                                { "name": "single-0", "max_context": 262144, "max_slots": 2,
                                  "docker": { "gpu": { "device_ids": ["0"] } } }
                            ] }
                        ] },
                        "alternate": { "serving": [
                            { "name": "only", "max_context": 65536,
                              "docker": { "gpu": { "device_ids": ["1"] } } }
                        ] }
                    }
                },
                "engine-b": { "remote": true, "catalog": { "external": {} } }
            }
        });
        let mut observed = observation();
        observed.catalog.engines[0].models[0].default_profile = Some("auto".into());
        observed.catalog.engines[0].models[0].profiles = vec![
            serde_json::from_str(
                r#"{
                "Name":"auto","MaxContext":262144,"MaxSlots":1,"SelectedVariant":"single-1",
                "GpuDeviceIds":["1"],"GpuAll":false
            }"#,
            )
            .unwrap(),
        ];
        observed.catalog.engines[0].models[1] = serde_json::from_str(
            r#"{
            "Id":"alternate","Aliases":[],"DefaultProfile":null,"Profiles":[],
            "Available":false,"Reason":"No compatible recipe."
        }"#,
        )
        .unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA256, b"adaptive GPUs");
        let lookup = |catalog: &Catalog, target| {
            read_topology(
                ConfigNode::Json(&config),
                DEFAULT_ORIGIN,
                catalog,
                target,
                digest,
            )
        };

        observed.config = lookup(&observed.catalog, Some("1"));
        assert_eq!(observed.config.as_ref().unwrap().gpu_targets(), ["0", "1"]);
        let engines = observed.engines();
        assert!(engines[0].models[0].switchable);
        let profile = &engines[0].models[0].profiles[0];
        assert_eq!(profile.name, "auto");
        assert_eq!(profile.selected_variant.as_deref(), Some("single-1"));
        assert_eq!(profile.gpu_mask.as_deref(), Some("1"));
        assert_eq!(profile.concurrency, 1);
        assert_eq!(engines[0].models[1].id, "alternate");
        assert!(!engines[0].models[1].switchable);

        let profiles = &mut observed.catalog.engines[0].models[0].profiles;
        profiles[0].max_slots = 4;
        profiles[0].selected_variant = Some("dual".into());
        profiles[0].gpu_device_ids = vec!["0".into(), "1".into()];
        assert!(lookup(&observed.catalog, Some("1")).is_none());
        observed.config = lookup(&observed.catalog, Some("all"));
        let engines = observed.engines();
        assert!(engines[0].models[0].switchable);
        let profile = &engines[0].models[0].profiles[0];
        assert_eq!(profile.name, "auto");
        assert_eq!(profile.selected_variant.as_deref(), Some("dual"));
        assert_eq!(profile.gpu_mask.as_deref(), Some("0,1"));
        assert_eq!(profile.concurrency, 4);

        observed.catalog.engines[0].models[0].profiles[0].selected_variant = None;
        let topology = lookup(&observed.catalog, Some("all")).unwrap();
        assert!(!topology.engines["engine-a"].models.contains_key("local"));

        observed.config = None;
        let profile = &mut observed.catalog.engines[0].models[0].profiles[0];
        profile.gpu_device_ids.clear();
        profile.gpu_all = true;
        let engines = observed.engines();
        assert_eq!(
            engines[0].models[0].profiles[0].gpu_mask.as_deref(),
            Some("all")
        );
    }

    #[test]
    fn air_gpu_config_requires_an_available_placement_for_the_published_default() {
        let mut catalog: Catalog = serde_json::from_str(CATALOG).unwrap();
        catalog.engines[0].models[0].available = Some(false);
        let config = CONFIG.parse::<toml_edit::DocumentMut>().unwrap();
        let root = ConfigNode::Toml(config.as_item());
        let engines = root.get("engine").unwrap();
        assert!(!default_model_matches(root, engines, &catalog, true));
        catalog.default_model.clear();
        assert!(default_model_matches(root, engines, &catalog, true));

        catalog.engines[1].models[0].id = "local".into();
        assert!(!default_model_matches(root, engines, &catalog, true));
        catalog.default_model = "local".into();
        assert!(default_model_matches(root, engines, &catalog, true));
    }

    #[test]
    fn air_timings_preserve_reported_zero_and_unknown_values() {
        let mut timeline = Timeline::default();
        let mut ticket = new_ticket(
            "t00000001-1111".into(),
            "thread".into(),
            "model".into(),
            "Executing".into(),
        );
        for raw in [
            r#"{"Seq":12,"Kind":"request.selected","Timestamp":"2026-12-28T12:00:00.0040000+00:00"}"#,
            r#"{"Seq":15,"Kind":"request.streaming_first_token","Timestamp":"2026-12-28T12:00:00.0040000+00:00","Value":0}"#,
        ] {
            timeline.observe(&serde_json::from_str(raw).unwrap());
        }
        timeline.fill(&mut ticket, "2026-12-28T12:00:00+00:00".parse().ok());
        assert_eq!(ticket.queue_ms, Some(4));
        assert_eq!(ticket.first_output_ms, Some(0));
        assert_eq!(ticket.served_model, None);
        assert_eq!(ticket.queue_position, None);
        assert_eq!(ticket.decode_tokens_per_second, None);
    }

    #[derive(Clone, Copy)]
    enum StopScenario {
        Success,
        Failed,
        Busy,
        Expired,
        StaleTag,
        WrongAcknowledgement,
        WrongReceipt,
        Revoked,
        WeakTag,
    }

    #[tokio::test]
    async fn air_stop_only_posts_for_a_fresh_idle_review_and_requires_a_verified_receipt() {
        for scenario in [
            StopScenario::Success,
            StopScenario::Failed,
            StopScenario::Busy,
            StopScenario::Expired,
            StopScenario::StaleTag,
            StopScenario::WrongAcknowledgement,
            StopScenario::WrongReceipt,
            StopScenario::Revoked,
            StopScenario::WeakTag,
        ] {
            exercise_stop(scenario).await;
        }
    }

    async fn exercise_stop(scenario: StopScenario) {
        const REVIEW: &str =
            r#"{"Engine":"engine-a","Active":true,"ActiveContainerIds":["fixture-container"]}"#;
        const TAG: &str = "\"engine-stop-fixture\"";
        const STOP_REQUEST: &str = "POST /admin/engine/stop?engine=engine-a HTTP/1.1";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let local = tempfile::tempdir().unwrap();
        let config = local.path().join("router.toml");
        std::fs::write(&config, format!("listen = \"{origin}\"\n{CONFIG}")).unwrap();
        let host = Host::new(
            origin,
            "Agent host".into(),
            Some(config),
            Some(HeaderValue::from_static("Bearer ordinary-fixture")),
            Some(HeaderValue::from_static("Bearer admin-fixture")),
        );

        // The process can be active even if AIR has not observed a ready model.
        let unready = STATUS.replace(r#""Healthy":true"#, r#""Healthy":false"#);
        let busy = unready.replace(
            r#""QueueDepths":{"local":0}"#,
            r#""QueueDepths":{"local":1}"#,
        );
        let active_status = if matches!(scenario, StopScenario::Busy) {
            &busy
        } else {
            &unready
        };
        let etag = if matches!(scenario, StopScenario::WeakTag) {
            format!("ETag: W/{TAG}\r\n")
        } else {
            format!("ETag: {TAG}\r\n")
        };
        let no_gpu = ("GET /admin/gpu HTTP/1.1", "404 Not Found", "", "");
        let mut responses: Vec<(&str, &str, &str, &str)> = vec![
            ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
            no_gpu,
            ("GET /v1/models HTTP/1.1", "200 OK", "", MODELS),
            ("GET /admin/status HTTP/1.1", "200 OK", "", &unready),
            ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
            (
                "GET /admin/engine/stop?engine=engine-a HTTP/1.1",
                "200 OK",
                &etag,
                REVIEW,
            ),
        ];
        let weak = matches!(scenario, StopScenario::WeakTag);
        if !weak {
            responses.push(("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG));
            if !matches!(scenario, StopScenario::Expired) {
                responses.extend([
                    ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
                    no_gpu,
                    (
                        "GET /admin/status HTTP/1.1",
                        "200 OK",
                        "",
                        active_status.as_str(),
                    ),
                    ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
                ]);
            }
        }
        let ack = format!(r#"{{"OperationId":"{OPERATION}","Engine":"engine-a","Stopping":true}}"#);
        let wrong_ack = ack.replace("engine-a", "engine-b");
        let lookup = format!("GET /admin/engine/stop/{OPERATION} HTTP/1.1");
        let receipt = |status| {
            format!(r#"{{"OperationId":"{OPERATION}","Engine":"engine-a","Status":"{status}"}}"#)
        };
        let pending = receipt("pending");
        let succeeded = receipt("succeeded");
        let wrong_receipt = succeeded.replace("engine-a", "engine-b");
        let failed = receipt("failed");
        match scenario {
            StopScenario::Success | StopScenario::Failed => responses.extend([
                (STOP_REQUEST, "202 Accepted", "", ack.as_str()),
                (lookup.as_str(), "200 OK", "", pending.as_str()),
                (
                    lookup.as_str(),
                    "200 OK",
                    "",
                    if matches!(scenario, StopScenario::Failed) {
                        &failed
                    } else {
                        &succeeded
                    },
                ),
            ]),
            StopScenario::StaleTag => responses.push((
                STOP_REQUEST,
                "412 Precondition Failed",
                "",
                r#"{"error":{"code":"engine_stop_stale"}}"#,
            )),
            StopScenario::WrongAcknowledgement => responses.extend([
                (STOP_REQUEST, "202 Accepted", "", wrong_ack.as_str()),
                ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
                no_gpu,
                ("GET /v1/models HTTP/1.1", "200 OK", "", MODELS),
                ("GET /admin/status HTTP/1.1", "200 OK", "", unready.as_str()),
                ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
            ]),
            StopScenario::WrongReceipt => responses.extend([
                (STOP_REQUEST, "202 Accepted", "", ack.as_str()),
                (lookup.as_str(), "200 OK", "", wrong_receipt.as_str()),
                ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
                no_gpu,
                ("GET /v1/models HTTP/1.1", "200 OK", "", MODELS),
                ("GET /admin/status HTTP/1.1", "200 OK", "", unready.as_str()),
                ("GET /admin/catalog HTTP/1.1", "200 OK", "", CATALOG),
                (lookup.as_str(), "200 OK", "", succeeded.as_str()),
                (
                    "GET /admin/engine/stop?engine=engine-a HTTP/1.1",
                    "200 OK",
                    &etag,
                    r#"{"Engine":"engine-a","Active":false,"ActiveContainerIds":[]}"#,
                ),
            ]),
            StopScenario::Busy
            | StopScenario::Expired
            | StopScenario::Revoked
            | StopScenario::WeakTag => {}
        }
        let serve = async {
            for (expected, status, headers, body) in responses {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = tokio::io::BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), expected);
                let mut actual = HashMap::new();
                loop {
                    line.clear();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    actual.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
                let auth = if expected.contains("/admin/engine/stop") || expected == no_gpu.0 {
                    "Bearer admin-fixture"
                } else {
                    "Bearer ordinary-fixture"
                };
                assert_eq!(actual.get("authorization").map(String::as_str), Some(auth));
                if expected == STOP_REQUEST {
                    assert_eq!(actual.get("if-match").map(String::as_str), Some(TAG));
                    assert!(
                        actual
                            .get("content-length")
                            .is_none_or(|length| length == "0")
                    );
                    assert!(!actual.contains_key("transfer-encoding"));
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let result = tokio::task::spawn_blocking(move || {
            let mut inspected = host.perform(Action::Inspect, None, None, None, || true);
            let Event::Snapshot { snapshot } = inspected.event else {
                panic!("{:?}", inspected.event);
            };
            assert_eq!(snapshot.engines[0].stop_available, !weak);
            assert!(!snapshot.engines[1].stop_available);
            if matches!(scenario, StopScenario::Expired) {
                inspected.guard.as_mut().unwrap().at =
                    Instant::now() - REVISION_LIFETIME - Duration::from_secs(1);
            }
            let calls = std::cell::Cell::new(0);
            let stopped = host.perform(
                Action::Stop {
                    revision: snapshot.revision,
                    engine: "engine-a".into(),
                    track: true,
                },
                inspected.guard,
                None,
                inspected.pending,
                || {
                    !matches!(scenario, StopScenario::Revoked)
                        || calls.replace(calls.get() + 1) == 0
                },
            );
            let stopped = if matches!(scenario, StopScenario::Success | StopScenario::Failed) {
                let Event::Stopping { id, engine } = stopped.event else {
                    panic!("expected pending stop");
                };
                assert_eq!(id, OPERATION);
                assert_eq!(engine, "engine-a");
                host.perform(
                    Action::StopOperation { id, engine },
                    None,
                    None,
                    stopped.pending,
                    || true,
                )
            } else {
                stopped
            };
            if matches!(scenario, StopScenario::Success) {
                assert_eq!(
                    stopped.event,
                    Event::Stopped {
                        engine: "engine-a".into(),
                    }
                );
                assert!(stopped.pending.is_none());
                return;
            }
            let message = match scenario {
                StopScenario::Busy => ACTIVE,
                StopScenario::Failed => STOP_FAILED,
                StopScenario::StaleTag | StopScenario::Expired => STALE,
                StopScenario::WeakTag => UNSUPPORTED_STOP,
                StopScenario::Revoked => "This device is no longer authorized to manage AIR.",
                StopScenario::WrongAcknowledgement => UNKNOWN_STOP,
                StopScenario::WrongReceipt => PENDING_STOP,
                StopScenario::Success => unreachable!(),
            };
            assert_eq!(
                stopped.event,
                Event::Error {
                    message: message.into()
                }
            );
            if matches!(
                scenario,
                StopScenario::WrongAcknowledgement | StopScenario::WrongReceipt
            ) {
                let inspected = host.perform(Action::Inspect, None, None, stopped.pending, || true);
                let Event::Snapshot { snapshot } = inspected.event else {
                    panic!("{:?}", inspected.event);
                };
                assert_eq!(
                    snapshot.switch_available,
                    matches!(scenario, StopScenario::WrongReceipt)
                );
                assert!(!snapshot.engines[0].stop_available);
            } else {
                assert!(stopped.pending.is_none());
            }
        });
        timeout(Duration::from_secs(5), async {
            tokio::join!(serve, async { result.await.unwrap() });
        })
        .await
        .unwrap();
    }

    #[test]
    fn shared_gpu_load_requires_one_unambiguous_private_placement() {
        let mut catalog: Catalog = serde_json::from_str(CATALOG).unwrap();
        let target = SwitchTarget {
            engine: "engine-a",
            model: "local",
            profile: Some("wide"),
        };
        assert!(catalog.unique_target(&target));
        catalog.engines[1].models[0].aliases.push("LOCAL".into());
        assert!(!catalog.unique_target(&target));
        catalog.engines[1].models[0].aliases.clear();
        catalog.engines[1].models[0].id = "local".into();
        assert!(!catalog.unique_target(&target));
        catalog.engines.remove(0);
        assert!(!catalog.unique_target(&target));
    }

    #[tokio::test]
    async fn shared_gpu_load_uses_private_inference_and_checks_the_serving_tier() {
        for (reported, expected) in [
            ("256k", SwitchStatus::Succeeded),
            ("wide", SwitchStatus::Failed),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let local = tempfile::tempdir().unwrap();
            let config = local.path().join("router.toml");
            let names = |s: &str| {
                s.replace("engine-a", "defiant_nemochonk")
                    .replace("\"local\"", "\"nemochonk-gpu1\"")
                    .replace("catalog.local]", "catalog.nemochonk-gpu1]")
                    .replace("catalog.local.serving", "catalog.nemochonk-gpu1.serving")
                    .replace("parallel", "256k")
            };
            std::fs::write(&config, format!("listen = \"{origin}\"\n{}", names(CONFIG))).unwrap();
            let host = Host::new(origin, "Fixture".into(), Some(config), None, None);
            let catalog = names(CATALOG);
            let serving = names(STATUS).replace("\"wide\"", &format!("\"{reported}\""));
            let cold = serving
                .replace("\"Healthy\":true", "\"Healthy\":false")
                .replace("[\"nemochonk-gpu1\"]", "[]");
            let serve = async {
                for (expected, body) in [
                    ("GET /admin/catalog", &*catalog),
                    ("GET /admin/status", &*cold),
                    ("GET /admin/catalog", &*catalog),
                    ("GET /admin/catalog", &*catalog),
                    ("GET /admin/status", &*cold),
                    ("GET /admin/catalog", &*catalog),
                    ("GET /admin/catalog/private", &*catalog),
                    (
                        "POST /v1/chat/completions/private",
                        r#"{"choices":[{"message":{"content":"OK"}}]}"#,
                    ),
                    ("GET /admin/catalog", &*catalog),
                    ("GET /admin/status", &*serving),
                    ("GET /admin/catalog", &*catalog),
                ] {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut socket = tokio::io::BufReader::new(socket);
                    let mut line = String::new();
                    socket.read_line(&mut line).await.unwrap();
                    assert_eq!(line.trim_end(), format!("{expected} HTTP/1.1"));
                    let mut headers = HashMap::new();
                    loop {
                        line.clear();
                        assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap();
                        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                    }
                    if expected.starts_with("POST") {
                        assert_eq!(headers["x-inference-profile"], "256k");
                        let mut data = vec![0; headers["content-length"].parse().unwrap()];
                        socket.read_exact(&mut data).await.unwrap();
                        assert_eq!(
                            serde_json::from_slice::<serde_json::Value>(&data).unwrap(),
                            serde_json::json!({"model":"nemochonk-gpu1","stream":false,"max_tokens":1,
                                "messages":[{"role":"user","content":"OK"}]})
                        );
                    }
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
                }
            };
            let result = tokio::task::spawn_blocking(move || {
                let guard = host
                    .observation(false)
                    .unwrap()
                    .guard("review".into(), HashMap::new());
                let mut pending = None;
                let target = SwitchTarget {
                    engine: "defiant_nemochonk",
                    model: "nemochonk-gpu1",
                    profile: Some("256k"),
                };
                let event = host
                    .switch(Some(guard), target, &mut pending, || true)
                    .unwrap();
                let Event::Switch {
                    id,
                    status: SwitchStatus::Pending,
                    ..
                } = event
                else {
                    panic!("{event:?}")
                };
                let Change::Load(done) = &pending.as_ref().unwrap().kind else {
                    panic!("wrong route")
                };
                let _ = done.wait();
                assert!(matches!(host.operation_event(&id, &mut pending).unwrap(),
                    Event::Switch { status, .. } if status == expected));
                assert!(pending.is_none());
            });
            timeout(Duration::from_secs(6), async {
                tokio::join!(serve, async { result.await.unwrap() });
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn air_loopback_switch_uses_exact_named_profile_and_polls_the_receipt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let local = tempfile::tempdir().unwrap();
        let config = local.path().join("router.toml");
        // The applied catalog need not preserve a config alias that conflicts with a
        // logical selector. An exact-ID activation still works even after the engine stops.
        let config_text = CONFIG
            .replace("lifecycle_group = \"shared-device\"", "")
            .replace("aliases = [\"a\"]", "aliases = [\"shadowed\"]");
        std::fs::write(&config, format!("listen = \"{origin}\"\n{config_text}")).unwrap();
        let host = Host::new(origin, "Agent host".into(), Some(config), None, None);
        let stopped = STATUS
            .replace(
                r#""Healthy":true,"LoadedModels":["local"]"#,
                r#""Healthy":false,"LoadedModels":[]"#,
            )
            .replace(
                r#""ActiveProfile":"wide","ActiveContextWindow":32768,"ActiveSlots":1"#,
                r#""ActiveProfile":null,"ActiveContextWindow":0,"ActiveSlots":0"#,
            );
        let ack = format!(
            r#"{{"OperationId":"{OPERATION}","Engine":"engine-a","Model":"local","Profile":"parallel","Switching":true}}"#
        );
        let receipt =
            format!(r#"{{"OperationId":"{OPERATION}","Status":"succeeded","Reason":null}}"#);
        let operation_path = format!("GET /admin/switch/{OPERATION} HTTP/1.1");
        let ticket_path = format!("GET /admin/tickets/{TICKET_ID} HTTP/1.1");
        let event_path =
            format!("GET /admin/tickets/{TICKET_ID}/events?kinds={EVENT_KINDS} HTTP/1.1");
        let responses = [
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
            ("GET /v1/models HTTP/1.1", "200 OK", MODELS),
            ("GET /admin/status HTTP/1.1", "200 OK", &stopped),
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
            ("GET /admin/status HTTP/1.1", "200 OK", &stopped),
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
            ("POST /admin/switch HTTP/1.1", "202 Accepted", &ack),
            (&operation_path, "200 OK", &receipt),
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
            (&event_path, "200 OK", TICKET_EVENTS),
            (&ticket_path, "200 OK", TICKET_ROW),
            ("GET /admin/catalog HTTP/1.1", "200 OK", CATALOG),
        ];
        let serve = async {
            for (expected, status, body) in responses {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = tokio::io::BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), expected);
                let mut content_length = 0;
                loop {
                    line.clear();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse().unwrap();
                    }
                }
                if expected.starts_with("POST ") {
                    assert!((1..1024).contains(&content_length));
                    let mut json = vec![0; content_length];
                    socket.read_exact(&mut json).await.unwrap();
                    let target = serde_json::from_slice::<serde_json::Value>(&json).unwrap();
                    assert_eq!(
                        target,
                        serde_json::json!({"engine":"engine-a","model":"local","profile":"parallel"})
                    );
                }
                let content_type = if body == TICKET_EVENTS {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let result = tokio::task::spawn_blocking(move || {
            let inspected = host.perform(Action::Inspect, None, None, None, || true);
            let Event::Snapshot { snapshot } = inspected.event else {
                panic!("{:?}", inspected.event)
            };
            assert!(snapshot.switch_available);
            assert_eq!(
                snapshot.engines[0].models[0].availability,
                Availability::Unavailable
            );
            let switched = host.perform(
                Action::Switch {
                    revision: snapshot.revision,
                    engine: "engine-a".into(),
                    model: "local".into(),
                    profile: Some("parallel".into()),
                },
                inspected.guard,
                None,
                inspected.pending,
                || true,
            );
            assert!(
                matches!(&switched.event, Event::Switch { id, status: SwitchStatus::Pending, .. } if id == OPERATION)
            );
            let complete = host.perform(
                Action::Operation {
                    id: OPERATION.into(),
                },
                None,
                None,
                switched.pending,
                || true,
            );
            assert!(
                matches!(&complete.event, Event::Switch { id, status: SwitchStatus::Succeeded, .. } if id == OPERATION)
            );
            assert!(complete.pending.is_none());
            let detail = host.perform(
                Action::Ticket {
                    id: TICKET_ID.into(),
                },
                None,
                Some("router-a"),
                None,
                || true,
            );
            assert!(
                matches!(&detail.event, Event::Ticket { ticket } if ticket.thread == "session-two"
                && ticket.queue_ms == Some(3) && ticket.first_output_ms == Some(0))
            );
        });
        timeout(Duration::from_secs(5), async {
            tokio::join!(serve, async { result.await.unwrap() });
        })
        .await
        .unwrap();
    }
}
