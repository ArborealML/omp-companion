use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Inspect,
    Status,
    SetGpu {
        revision: String,
        target: String,
    },
    Switch {
        revision: String,
        engine: String,
        model: String,
        profile: Option<String>,
    },
    Stop {
        revision: String,
        engine: String,
        #[serde(default)]
        track: bool,
    },
    StopOperation {
        id: String,
        engine: String,
    },
    Operation {
        id: String,
    },
    Ticket {
        id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Snapshot {
        snapshot: Snapshot,
    },
    Status {
        status: RailStatus,
    },
    Switch {
        id: String,
        status: SwitchStatus,
        reason: Option<String>,
    },
    GpuChanged {
        target: String,
    },
    Stopping {
        id: String,
        engine: String,
    },
    Stopped {
        engine: String,
    },
    Ticket {
        ticket: Ticket,
    },
    Error {
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Snapshot {
    pub revision: String,
    pub host: String,
    #[serde(default)]
    pub hosts: Vec<ServingHost>,
    pub instance: String,
    pub default_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<Gpu>,
    pub engines: Vec<Engine>,
    pub queue: Vec<Queue>,
    pub active_tickets: Option<Vec<Ticket>>,
    pub switch_available: bool,
    #[serde(default)]
    pub rail_status: RailStatus,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RailStatus {
    Ready,
    Waiting,
    Serving,
    Unavailable,
    Idle,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Gpu {
    pub configured: String,
    pub effective: String,
    /// Verified launch choices, not a list of installed devices.
    pub targets: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ServingHost {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub locality: Option<String>,
    pub engines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Engine {
    pub id: String,
    /// A configured shared lifecycle group, when it is known.
    pub group: Option<String>,
    pub healthy: bool,
    pub inflight: u32,
    pub switching_to: Option<String>,
    #[serde(default)]
    pub stop_available: bool,
    pub active_profile: Option<String>,
    pub context_tokens: Option<u64>,
    pub concurrency: Option<u32>,
    pub models: Vec<Model>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Model {
    pub id: String,
    pub aliases: Vec<String>,
    pub default_profile: Option<String>,
    pub profiles: Vec<Profile>,
    pub availability: Availability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub context_tokens: Option<u64>,
    /// Whether the checked configuration supports requesting a switch, not whether AIR is idle.
    pub switchable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Resident,
    Cold,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Profile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_mask: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_variant: Option<String>,
    pub context_tokens: u64,
    pub concurrency: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Queue {
    pub model: String,
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchStatus {
    Pending,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Ticket {
    pub id: String,
    pub thread: String,
    /// The request model accepted by AIR. AIR can resolve aliases before recording it.
    pub requested_model: String,
    pub served_model: Option<String>,
    pub engine: Option<String>,
    pub state: String,
    pub queue_ms: Option<u64>,
    /// AIR's measured time to the first upstream streaming bytes.
    pub first_output_ms: Option<u64>,
    pub queue_position: Option<u32>,
    pub prefill_tokens_per_second: Option<f64>,
    pub decode_tokens_per_second: Option<f64>,
}
