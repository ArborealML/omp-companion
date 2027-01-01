use super::*;
use omp_core::air::Gpu;

const GPU_PATH: &str = "/admin/gpu";
const UNAVAILABLE: &str = "AIR has no matching local configuration for that GPU selection.";
const UNKNOWN: &str =
    "AIR did not confirm the GPU change. Refresh to check the active GPUs before trying again.";

pub(crate) fn valid_gpu_target(value: &str) -> bool {
    value == "all" || (value.len() <= 1024 && canonical_gpu_index(value))
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct GpuStatus {
    configured: String,
    effective: String,
    generation: u64,
}

#[derive(PartialEq, Eq)]
pub(super) struct GpuReview {
    status: GpuStatus,
    tag: HeaderValue,
}

impl GpuReview {
    pub(super) fn effective(&self) -> &str {
        &self.status.effective
    }
}

impl Observation {
    pub(super) fn gpu_snapshot(&self, available: bool) -> Option<Gpu> {
        let status = &self.gpu.as_ref()?.status;
        let mut targets = Vec::new();
        if available && let Some(config) = &self.config {
            targets = config.gpu_targets();
            targets.insert(0, "all".into());
        }
        Some(Gpu {
            configured: status.configured.clone(),
            effective: status.effective.clone(),
            targets,
        })
    }
}

impl Host {
    // Older listeners and hosts without the admin capability still support inspection.
    pub(super) fn gpu_review(&self, catalog: &Catalog) -> Option<GpuReview> {
        let auth = self.stop_auth.as_ref()?;
        let mut response = self
            .http
            .get(format!("{}{GPU_PATH}", self.origin))
            .header("Authorization", auth.clone())
            .header("Cache-Control", "no-cache")
            .call()
            .ok()?;
        if response.status().as_u16() != 200 {
            return None;
        }
        let tag = strong_tag(&response)?;
        let status: GpuStatus = decode(&mut response).ok()?;
        (status.generation == catalog.generation
            && valid_gpu_target(&status.effective)
            && valid_gpu_target(&status.configured))
        .then_some(GpuReview { status, tag })
    }

    pub(super) fn set_gpu(
        &self,
        inspected: Option<Guard>,
        target: &str,
        pending: &mut Option<Pending>,
        authorized: impl Fn() -> bool,
    ) -> Result<Event> {
        let guard = inspected
            .filter(|g| g.at.elapsed() <= REVISION_LIFETIME)
            .ok_or(STALE)?;
        let reviewed = guard.gpu.as_ref().ok_or(UNAVAILABLE)?;
        let auth = self.stop_auth.as_ref().ok_or(UNAVAILABLE)?;
        let observed = self.observation(false)?;
        self.refresh_pending(&observed.catalog.instance, pending);
        if let Some(change) = pending
            && !change.finished_load()
        {
            return Err(change.message());
        }
        observed.check_guard(&guard)?;
        if observed.gpu.as_ref() != Some(reviewed) || target == reviewed.effective() {
            return Err(STALE);
        }
        let config = observed.config.as_ref().ok_or(UNAVAILABLE)?;
        if target != "all" && !config.gpu_targets().iter().any(|id| id == target) {
            return Err(UNAVAILABLE);
        }
        let request = self
            .http
            .put(format!("{}{GPU_PATH}", self.origin))
            .config()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .query("target", target)
            .header("Authorization", auth.clone())
            .header("If-Match", reviewed.tag.clone());
        check_submission(&guard, authorized)?;
        let mut response = request.send_empty().map_err(|_| UNKNOWN)?;
        match response.status().as_u16() {
            200 => {
                let status: GpuStatus = decode(&mut response).map_err(|_| UNKNOWN)?;
                if status.effective != target
                    || status.configured != reviewed.status.configured
                    || status.generation <= guard.generation
                {
                    return Err(UNKNOWN);
                }
                Ok(Event::GpuChanged {
                    target: status.effective,
                })
            }
            412 => Err(STALE),
            400 | 401 | 403 | 404 => {
                Err("AIR refused the GPU change. Check the router's admin settings.")
            }
            409 | 503 => match decode::<ErrorBody>(&mut response)
                .ok()
                .map(|b| b.error.code)
                .as_deref()
            {
                Some("gpu_unavailable") => Err(UNAVAILABLE),
                Some("gpu_busy" | "service_draining") => Err(ACTIVE),
                Some("gpu_timeout") => {
                    Err("AIR timed out while preparing the GPU change. Refresh to check the host.")
                }
                Some("gpu_change_failed") => Err(
                    "AIR kept the previous GPU setting. Some engines may have stopped. Refresh to check the host.",
                ),
                _ => Err(UNKNOWN),
            },
            _ => Err(UNKNOWN),
        }
    }
}
