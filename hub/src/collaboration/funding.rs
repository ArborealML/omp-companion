//! Pure funding state. The host owns chat permissions, provider and workspace policy,
//! exact payload preparation, persistence, and exclusion with access changes and writes.

use std::{collections::{BTreeMap, BTreeSet, VecDeque}, ops::Bound::{Excluded, Unbounded}};

use omp_core::collaboration::funding::{
    AllowanceView, CallBudget, CallLimits, FundingAction, FundingCall, FundingCallState,
    FundingContext, FundingError as Error, FundingManagementEntry, FundingMode, FundingPrompt, FundingReply, FundingSelection,
    ModelRoute, PayerRule,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

type Result<T, E = Error> = std::result::Result<T, E>;

const MANAGEMENT_PAGE_SIZE: usize = 16;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct FundingLedger {
    workspaces: BTreeMap<String, Workspace>,
    chats: BTreeMap<String, Chat>,
    quotas: BTreeMap<String, BTreeMap<String, Quota>>,
    turns: BTreeMap<String, Turn>,
    calls: BTreeMap<String, Call>,
    revoked_devices: BTreeSet<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Workspace {
    default: PayerRule,
    overrides: BTreeMap<String, PayerRule>,
}

#[derive(Serialize, Deserialize)]
struct Chat {
    workspace_id: String,
    selection: FundingSelection,
    selection_stamp: String,
    context: FundingContext,
    context_stamp: String,
    pin: Option<String>,
    last_waker: Option<String>,
    fixed_payer: Option<String>,
    grants: BTreeMap<String, Grant>,
    queue: VecDeque<String>,
}

#[derive(Serialize, Deserialize)]
struct Quota {
    cap: u32,
    used: u32,
}

#[derive(Serialize, Deserialize)]
struct Grant {
    scope: String,
    payer_id: String,
    beneficiary_id: String,
    route: ModelRoute,
    budget: CallBudget,
    expires_at: i64,
    issuer_device_id: Option<String>,
    withdrawn: bool,
    used: u32,
    exact: Option<Exact>,
}

#[derive(Serialize, Deserialize)]
struct Exact {
    prompt: FundingPrompt,
    author_device_id: String,
    selection_stamp: String,
    prospective: bool,
}

#[derive(Serialize, Deserialize)]
struct Turn {
    author_id: String,
    author_device_id: String,
    prompt: FundingPrompt,
    scope: String,
    mode: FundingMode,
    first_limits: CallLimits,
    pending: Option<String>,
    origin: Option<String>,
    next_step: u32,
}

#[derive(Serialize, Deserialize)]
struct Call {
    operation_id: String,
    step: u32,
    payer_id: String,
    route: ModelRoute,
    limits: CallLimits,
    grant_id: String,
    selection_stamp: String,
    state: Phase,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Reserved,
    Armed,
    Started,
    Complete,
    Released,
    Spent,
}

/// A live sender owns this non-persisted ticket. Restoring the ledger cannot re-create one.
/// Give it only to the immediate transport, never to a retry or delayed sender queue.
#[must_use]
pub(super) struct ArmedCall {
    id: String,
    limits: CallLimits,
}

/// The host rechecks both enrollments and the exact route against current authority.
pub(super) struct CallAuthority<'a> {
    pub(super) chat_id: &'a str,
    pub(super) prompt: &'a FundingPrompt,
    pub(super) author_id: &'a str,
    pub(super) author_device_id: &'a str,
    pub(super) payer_id: &'a str,
    pub(super) payer_device_id: &'a str,
    pub(super) route: &'a ModelRoute,
}

/// Metadata measured from the actual prepared request and selected account; never client input.
pub(super) struct Handoff<'a> {
    pub(super) payer_id: &'a str,
    pub(super) route: &'a ModelRoute,
    pub(super) limits: CallLimits,
}

fn id() -> String {
    Uuid::new_v4().simple().to_string()
}

fn fits(actual: CallLimits, cap: CallLimits) -> bool {
    actual.input != 0 && actual.output != 0 && actual.input <= cap.input && actual.output <= cap.output
}

fn check_budget(budget: CallBudget, expires_at: i64, now: i64) -> Result<()> {
    if !fits(budget.limits, budget.limits) || budget.calls == 0 {
        return Err(Error::InvalidLimits);
    }
    if expires_at <= now {
        return Err(Error::ExpiredConsent);
    }
    Ok(())
}

impl FundingLedger {
    pub(super) fn configure_chat(
        &mut self,
        chat_id: &str,
        workspace_id: &str,
        route: ModelRoute,
        context: FundingContext,
    ) -> Result<()> {
        if let Some(chat) = self.chats.get_mut(chat_id) {
            if chat.workspace_id != workspace_id {
                return Err(Error::Conflict);
            }
            let route_changed = chat.selection.route != route;
            let context_changed = chat.context != context;
            if route_changed {
                chat.selection.route = route;
            }
            if context_changed {
                chat.context = context;
                chat.context_stamp = id();
            }
            self.refresh(chat_id, route_changed, context_changed);
        } else {
            self.workspaces.entry(workspace_id.into()).or_default();
            self.chats.insert(chat_id.into(), Chat {
                workspace_id: workspace_id.into(),
                selection: FundingSelection { route, payer_id: None },
                selection_stamp: id(),
                context,
                context_stamp: id(),
                pin: None,
                last_waker: None,
                fixed_payer: None,
                grants: BTreeMap::new(),
                queue: VecDeque::new(),
            });
            self.refresh(chat_id, false, false);
        }
        Ok(())
    }

    /// Commit the waker with the funded enqueue. If enqueue fails, roll this change
    /// back with the rest of the transaction; an unfunded draft must not set the payer.
    pub(super) fn record_wake(&mut self, chat_id: &str, person_id: &str) -> Result<()> {
        let chat = self.chats.get_mut(chat_id).ok_or(Error::Unavailable)?;
        if chat.last_waker.as_deref() == Some(person_id) {
            return Ok(());
        }
        let previous = (chat.queue.is_empty() && chat.fixed_payer.is_none()
            && chat.selection.payer_id.as_deref() != Some(person_id))
            .then(|| chat.selection_stamp.clone());
        chat.last_waker = Some(person_id.into());
        self.refresh(chat_id, false, false);
        if let Some(previous) = previous {
            let chat = self.chats.get_mut(chat_id).unwrap();
            for grant in chat.grants.values_mut() {
                if !grant.withdrawn && grant.payer_id == person_id
                    && grant.scope == chat.context_stamp && grant.route == chat.selection.route
                    && let Some(exact) = &mut grant.exact
                    && exact.prospective && exact.selection_stamp == previous
                {
                    exact.selection_stamp.clone_from(&chat.selection_stamp);
                    exact.prospective = false;
                }
            }
        }
        Ok(())
    }

    /// Set the total host-qualified call cap, not a refill of already spent calls.
    pub(super) fn set_quota(&mut self, payer_id: &str, provider: &str, cap: u32) {
        let providers = self.quotas.entry(payer_id.into()).or_default();
        if let Some(quota) = providers.get_mut(provider) {
            quota.cap = cap;
        } else {
            providers.insert(provider.into(), Quota { cap, used: 0 });
        }
    }

    /// Replace locally configured non-owner caps. Retain debits for removed entries:
    /// old reservations still need accounting, and re-adding a cap must not refill it.
    pub(super) fn configure_member_quotas(
        &mut self, owner: &str, mut configured: BTreeMap<String, BTreeMap<String, u32>>,
    ) -> bool {
        let mut changed = false;
        for (person, providers) in &mut self.quotas {
            if person == owner {
                continue;
            }
            let mut caps = configured.get_mut(person);
            for (provider, quota) in providers {
                let cap = caps.as_deref_mut().and_then(|caps| caps.remove(provider)).unwrap_or(0);
                changed |= quota.cap != cap;
                quota.cap = cap;
            }
        }
        for (person, providers) in configured {
            if person == owner {
                continue;
            }
            for (provider, cap) in providers {
                if cap != 0 {
                    self.set_quota(&person, &provider, cap);
                    changed = true;
                }
            }
        }
        changed
    }

    /// A person-wide allowance remains available to the beneficiary's other devices.
    /// An exact approval belongs to both the originating and approving enrollments.
    pub(super) fn revoke_device(&mut self, device_id: &str) {
        if self.revoked_devices.contains(device_id) {
            return;
        }
        self.revoked_devices.insert(device_id.into());
        for chat in self.chats.values_mut() {
            for grant in chat.grants.values_mut() {
                if grant.issuer_device_id.as_deref() == Some(device_id)
                    || grant.exact.as_ref().is_some_and(|exact| exact.author_device_id == device_id)
                {
                    grant.withdrawn = true;
                }
            }
        }
    }

    /// Loss of membership invalidates old grants even if the person rejoins later.
    /// Keep their selection visible; revocation must not silently choose another payer.
    pub(super) fn revoke_person(&mut self, chat_id: &str, person_id: &str) {
        if let Some(chat) = self.chats.get_mut(chat_id) {
            for grant in chat.grants.values_mut() {
                if grant.payer_id == person_id || grant.beneficiary_id == person_id {
                    grant.withdrawn = true;
                }
            }
        }
    }

    pub(super) fn head_id(&self, chat_id: &str) -> Option<&str> {
        self.chats.get(chat_id)?.queue.front().map(String::as_str)
    }

    fn fixed_payer<'a>(chat: &'a Chat, workspace: &'a Workspace) -> Option<&'a str> {
        chat.pin.as_deref().or_else(|| {
            match workspace.overrides.get(&chat.selection.route.provider).unwrap_or(&workspace.default) {
                PayerRule::LastWaker => None,
                PayerRule::Person { person_id } => Some(person_id.as_str()),
            }
        })
    }

    fn refresh(&mut self, chat_id: &str, route_changed: bool, context_changed: bool) {
        let chat = &self.chats[chat_id];
        let fixed = Self::fixed_payer(chat, &self.workspaces[&chat.workspace_id]);
        let payer = fixed.or(chat.last_waker.as_deref());
        let fixed_changed = fixed != chat.fixed_payer.as_deref();
        let payer_changed = payer != chat.selection.payer_id.as_deref();
        let selection_changed = route_changed || fixed_changed || payer_changed;
        if selection_changed {
            let fixed = fixed_changed.then(|| fixed.map(str::to_owned));
            let payer = payer_changed.then(|| payer.map(str::to_owned));
            let chat = self.chats.get_mut(chat_id).unwrap();
            if let Some(fixed) = fixed {
                chat.fixed_payer = fixed;
            }
            if let Some(payer) = payer {
                chat.selection.payer_id = payer;
            }
            chat.selection_stamp = id();
        }
        if !selection_changed && !context_changed {
            return;
        }
        // Only release calls that cannot have handed off bytes. An armed call remains
        // on hold until its original sender proves that it handed off nothing.
        for index in 0..self.chats[chat_id].queue.len() {
            let op = &self.chats[chat_id].queue[index];
            let turn = self.turns.get_mut(op).unwrap();
            if (context_changed || turn.origin.is_none())
                && turn.pending.as_ref().is_some_and(|call| self.calls[call].state == Phase::Reserved)
            {
                let released = turn.pending.take().unwrap();
                self.release(chat_id, &released);
            }
        }
    }

    fn refresh_workspace(&mut self, workspace_id: &str, provider: Option<&str>) {
        let affected: Vec<_> = self.chats.iter().filter_map(|(chat_id, chat)| {
            (chat.workspace_id == workspace_id
                && provider.is_none_or(|provider| provider == chat.selection.route.provider)
                && Self::fixed_payer(chat, &self.workspaces[workspace_id]) != chat.fixed_payer.as_deref())
                .then(|| chat_id.clone())
        }).collect();
        for chat_id in affected {
            self.refresh(&chat_id, false, false);
        }
    }

    /// The caller must authorize the action's target, payer eligibility and device ceiling.
    /// In particular, only the active owner selects a provider or pin, and workspace
    /// administration never gives an actor authority to grant someone else's funding.
    pub(super) fn action(
        &mut self,
        actor: &str,
        device: &str,
        action: FundingAction,
        now: i64,
    ) -> Result<FundingReply> {
        self.apply_action(actor, device, action, now, false)
    }

    /// Use only for an unpaused chat. An empty queue lets these reads and exact
    /// approvals anticipate who would wake it without changing the committed payer.
    pub(super) fn prospective_action(
        &mut self,
        actor: &str,
        device: &str,
        action: FundingAction,
        now: i64,
    ) -> Result<FundingReply> {
        self.apply_action(actor, device, action, now, true)
    }

    /// The host must recheck that the author still holds Prompt on this exact enrollment.
    pub(super) fn approval_author(&self, chat_id: &str, approval_id: &str) -> Result<(&str, &str)> {
        let grant = self.chats.get(chat_id).and_then(|chat| chat.grants.get(approval_id)).ok_or(Error::Unavailable)?;
        let exact = grant.exact.as_ref().ok_or(Error::Unavailable)?;
        Ok((&grant.beneficiary_id, &exact.author_device_id))
    }

    /// The host must authorize chat Read and resolve only beneficiaries with current Prompt.
    pub(super) fn list_management<'a>(
        &self, actor: &str, device: &str, chat_id: &str, after: Option<&str>, now: i64,
        prospective: bool, eligible: impl Fn(&str, Option<&str>) -> Option<&'a str>,
    ) -> Result<FundingReply> {
        if self.revoked_devices.contains(device) {
            return Err(Error::Unavailable);
        }
        let chat = self.chats.get(chat_id).ok_or(Error::Unavailable)?;
        let mut entries = Vec::new();
        let mut last: Option<&String> = None;
        let range = (after.map_or(Unbounded, Excluded), Unbounded);
        for (id, grant) in chat.grants.range::<str, _>(range) {
            if grant.payer_id != actor || grant.live(&chat.context_stamp, now).is_err() {
                continue;
            }
            let author_device = if let Some(exact) = &grant.exact {
                if self.revoked_devices.contains(&exact.author_device_id)
                    || (grant.issuer_device_id.is_none() && grant.reviewable(chat, exact, prospective, now).is_err())
                    || (self.turns.contains_key(&exact.prompt.operation_id) && !chat.queue.contains(&exact.prompt.operation_id))
                {
                    continue;
                }
                Some(exact.author_device_id.as_str())
            } else {
                None
            };
            let Some(beneficiary_name) = eligible(&grant.beneficiary_id, author_device) else { continue };
            if entries.len() == MANAGEMENT_PAGE_SIZE {
                return Ok(FundingReply::Management { entries, next: last.cloned() });
            }
            entries.push(if grant.exact.is_some() {
                FundingManagementEntry::Approval {
                    approval_id: id.clone(), approved: grant.issuer_device_id.is_some(),
                    beneficiary_name: beneficiary_name.into(), route: grant.route.clone(),
                    budget: grant.budget, expires_at: grant.expires_at,
                }
            } else {
                FundingManagementEntry::Allowance {
                    allowance: grant.allowance(id), beneficiary_name: beneficiary_name.into(),
                    can_refill: grant.issuer_device_id.as_deref() == Some(device),
                }
            });
            last = Some(id);
        }
        Ok(FundingReply::Management { entries, next: None })
    }

    fn apply_action(
        &mut self,
        actor: &str,
        device: &str,
        action: FundingAction,
        now: i64,
        prospective: bool,
    ) -> Result<FundingReply> {
        use FundingAction::*;
        if self.revoked_devices.contains(device) {
            return Err(Error::Unavailable);
        }
        match action {
            SelectProvider { chat_id, route } => {
                let chat = self.chats.get_mut(&chat_id).ok_or(Error::Unavailable)?;
                if chat.selection.route != route {
                    chat.selection.route = route;
                    self.refresh(&chat_id, true, false);
                }
            }
            PinPayer { chat_id, payer_id } => {
                let chat = self.chats.get_mut(&chat_id).ok_or(Error::Unavailable)?;
                chat.pin = payer_id;
                self.refresh(&chat_id, false, false);
            }
            WorkspaceDefault { workspace_id, rule } => {
                self.workspaces.entry(workspace_id.clone()).or_default().default = rule;
                self.refresh_workspace(&workspace_id, None);
            }
            ProviderOverride { workspace_id, provider, rule } => {
                let overrides = &mut self.workspaces.entry(workspace_id.clone()).or_default().overrides;
                if let Some(rule) = rule {
                    overrides.insert(provider.clone(), rule);
                } else {
                    overrides.remove(&provider);
                }
                self.refresh_workspace(&workspace_id, Some(&provider));
            }
            GrantAllowance { chat_id, beneficiary_id, route, budget, expires_at } => {
                check_budget(budget, expires_at, now)?;
                let chat = self.chats.get_mut(&chat_id).ok_or(Error::Unavailable)?;
                for grant in chat.grants.values_mut() {
                    if grant.exact.is_none() && !grant.withdrawn && grant.payer_id == actor
                        && grant.beneficiary_id == beneficiary_id && grant.route == route
                    {
                        grant.withdrawn = true;
                    }
                }
                let grant_id = id();
                let grant = Grant {
                    scope: chat.context_stamp.clone(),
                    payer_id: actor.into(),
                    beneficiary_id,
                    route,
                    budget,
                    expires_at,
                    issuer_device_id: Some(device.into()),
                    withdrawn: false,
                    used: 0,
                    exact: None,
                };
                let allowance = grant.allowance(&grant_id);
                chat.grants.insert(grant_id, grant);
                return Ok(FundingReply::Allowance { allowance });
            }
            RefillAllowance { chat_id, allowance_id, additional_calls } => {
                let chat = self.chats.get_mut(&chat_id).ok_or(Error::Unavailable)?;
                let grant = chat.grants.get_mut(&allowance_id).ok_or(Error::Unavailable)?;
                if grant.exact.is_some() || grant.payer_id != actor
                    || grant.issuer_device_id.as_deref() != Some(device)
                {
                    return Err(Error::Unavailable);
                }
                grant.live(&chat.context_stamp, now)?;
                if additional_calls == 0 {
                    return Err(Error::InvalidLimits);
                }
                grant.budget.calls = grant.budget.calls.checked_add(additional_calls).ok_or(Error::InvalidLimits)?;
                return Ok(FundingReply::Allowance { allowance: grant.allowance(&allowance_id) });
            }
            WithdrawAllowance { chat_id, allowance_id } => {
                let grant = self.grant_mut(&chat_id, &allowance_id)?;
                if grant.exact.is_some() || grant.payer_id != actor {
                    return Err(Error::Unavailable);
                }
                grant.withdrawn = true;
            }
            ViewAllowance { chat_id, allowance_id } => {
                let chat = self.chats.get(&chat_id).ok_or(Error::Unavailable)?;
                let grant = chat.grants.get(&allowance_id).ok_or(Error::Unavailable)?;
                if grant.exact.is_some() || (grant.payer_id != actor && grant.beneficiary_id != actor) {
                    return Err(Error::Unavailable);
                }
                return Ok(FundingReply::Allowance { allowance: grant.allowance(&allowance_id) });
            }
            RequestApproval { prompt, budget, expires_at } => {
                check_budget(budget, expires_at, now)?;
                let chat = self.chats.get_mut(&prompt.chat_id).ok_or(Error::Unavailable)?;
                check_prompt(chat, &prompt)?;
                if let Some(turn) = self.turns.get(&prompt.operation_id) {
                    if !matches!(turn.mode, FundingMode::PerPrompt { .. }) || turn.origin.is_some()
                        || !chat.queue.contains(&prompt.operation_id)
                        || turn.author_id != actor || turn.author_device_id != device
                        || !same_draft(&turn.prompt, &prompt)
                        || turn.pending.as_ref().is_some_and(|id| self.calls[id].state == Phase::Armed)
                    {
                        return Err(Error::Conflict);
                    }
                }
                let payer_id = chat.payer_for(actor, prospective).ok_or(Error::MissingPayer)?.to_owned();
                let prospective = Some(payer_id.as_str()) != chat.selection.payer_id.as_deref();
                let approval_id = id();
                chat.grants.insert(approval_id.clone(), Grant {
                    scope: chat.context_stamp.clone(),
                    payer_id,
                    beneficiary_id: actor.into(),
                    route: chat.selection.route.clone(),
                    budget,
                    expires_at,
                    issuer_device_id: None,
                    withdrawn: false,
                    used: 0,
                    exact: Some(Exact {
                        prompt,
                        author_device_id: device.into(),
                        selection_stamp: chat.selection_stamp.clone(),
                        prospective,
                    }),
                });
                return Ok(FundingReply::ApprovalRequested { approval_id });
            }
            ReviewApproval { chat_id, approval_id } => {
                let chat = self.chats.get(&chat_id).ok_or(Error::Unavailable)?;
                let grant = chat.grants.get(&approval_id).ok_or(Error::Unavailable)?;
                let exact = grant.exact.as_ref().ok_or(Error::Unavailable)?;
                if grant.payer_id != actor
                    && (grant.beneficiary_id != actor || exact.author_device_id != device)
                {
                    return Err(Error::Unavailable);
                }
                grant.reviewable(chat, exact, prospective, now)?;
                return Ok(FundingReply::ApprovalPreview {
                    approval_id,
                    approved: grant.issuer_device_id.is_some(),
                    prompt: exact.prompt.clone(),
                    beneficiary_id: grant.beneficiary_id.clone(),
                    payer_id: grant.payer_id.clone(),
                    route: grant.route.clone(),
                    budget: grant.budget,
                    expires_at: grant.expires_at,
                });
            }
            ApprovePrompt { chat_id, approval_id } => {
                let chat = self.chats.get_mut(&chat_id).ok_or(Error::Unavailable)?;
                let grant = chat.grants.get(&approval_id).ok_or(Error::Unavailable)?;
                let exact = grant.exact.as_ref().ok_or(Error::Unavailable)?;
                if grant.payer_id != actor {
                    return Err(Error::Unavailable);
                }
                grant.reviewable(chat, exact, prospective, now)?;
                if grant.issuer_device_id.is_some() {
                    return Err(Error::Conflict);
                }
                chat.grants.get_mut(&approval_id).unwrap().issuer_device_id = Some(device.into());
                return Ok(FundingReply::Approved { approval_id });
            }
            WithdrawApproval { chat_id, approval_id } => {
                let grant = self.grant_mut(&chat_id, &approval_id)?;
                let exact = grant.exact.as_ref().ok_or(Error::Unavailable)?;
                if grant.payer_id != actor && (grant.beneficiary_id != actor || exact.author_device_id != device) {
                    return Err(Error::Unavailable);
                }
                grant.withdrawn = true;
            }
            // Listings require current beneficiary authority, supplied only by the host.
            ListManagement { .. } => return Err(Error::Unavailable),
            View { chat_id } => {
                let chat = self.chats.get(&chat_id).ok_or(Error::Unavailable)?;
                let payer = chat.payer_for(actor, prospective);
                let allowance = payer.and_then(|payer| chat.allowance(payer, actor, &chat.selection.route))
                    .filter(|(_, grant)| grant.live(&chat.context_stamp, now).is_ok())
                    .map(|(grant_id, grant)| grant.allowance(grant_id));
                let selection = FundingSelection { route: chat.selection.route.clone(), payer_id: payer.map(str::to_owned) };
                return Ok(FundingReply::Selection { selection, allowance });
            }
        }
        Ok(FundingReply::Updated)
    }

    fn grant_mut(&mut self, chat_id: &str, grant_id: &str) -> Result<&mut Grant> {
        self.chats.get_mut(chat_id).and_then(|chat| chat.grants.get_mut(grant_id)).ok_or(Error::Unavailable)
    }

    pub(super) fn selection(&self, chat_id: &str) -> Result<FundingSelection> {
        Ok(self.chats.get(chat_id).ok_or(Error::Unavailable)?.selection.clone())
    }

    /// Commit together with the prompt event and its delivery record. The host deduplicates
    /// the authenticated operation before calling here. A failed reservation accepts no item.
    pub(super) fn enqueue(
        &mut self,
        author_id: &str,
        device_id: &str,
        prompt: FundingPrompt,
        mode: FundingMode,
        first: CallLimits,
        now: i64,
    ) -> Result<FundingCall> {
        if self.revoked_devices.contains(device_id) {
            return Err(Error::Unavailable);
        }
        if self.turns.contains_key(&prompt.operation_id) {
            return Err(Error::Conflict);
        }
        let chat = self.chats.get(&prompt.chat_id).ok_or(Error::Unavailable)?;
        check_prompt(chat, &prompt)?;
        // Prevent newer reservations from taking the quota needed by a queued item
        // awaiting rollover or review. Outbound work always uses the same queue head.
        if chat.queue.iter().any(|op| {
            let turn = &self.turns[op];
            turn.origin.is_none() && turn.pending.as_ref().is_none_or(|id| {
                self.revalidate(turn, &self.calls[id], now).is_err()
            })
        }) {
            return Err(Error::HeadBlocked);
        }
        let turn = Turn {
            author_id: author_id.into(),
            author_device_id: device_id.into(),
            scope: chat.context_stamp.clone(),
            prompt,
            mode,
            first_limits: first,
            pending: None,
            origin: None,
            next_step: 0,
        };
        let call = self.plan(&turn, chat, None, 0, first, now)?;
        let operation_id = turn.prompt.operation_id.clone();
        self.chats.get_mut(&turn.prompt.chat_id).unwrap().queue.push_back(operation_id.clone());
        self.turns.insert(operation_id, turn);
        Ok(self.commit_reservation(call))
    }

    /// Reprice an unsent head at its original position. An exact prompt requires a new
    /// approval after a selection change, not an automatic switch to a broad allowance.
    pub(super) fn reserve(&mut self, operation_id: &str, approval_id: Option<&str>, now: i64) -> Result<FundingCall> {
        let (turn, chat) = self.head(operation_id)?;
        if turn.origin.is_some() {
            return Err(Error::NotReady);
        }
        if let Some(existing) = self.reserved(turn, 0, turn.first_limits, approval_id, now)? {
            return Ok(existing);
        }
        let call = self.plan(turn, chat, approval_id, 0, turn.first_limits, now)?;
        Ok(self.commit_reservation(call))
    }

    /// Reconfirm a proven-unsent head for a new audience or policy. The draft is immutable.
    /// The original position is preserved; an exact prompt needs approval of the new scope.
    pub(super) fn reconfirm(
        &mut self,
        actor: &str,
        device: &str,
        prompt: FundingPrompt,
        approval_id: Option<&str>,
        now: i64,
    ) -> Result<FundingCall> {
        let (old, chat) = self.head(&prompt.operation_id)?;
        check_prompt(chat, &prompt)?;
        if old.origin.is_some() || old.pending.is_some() || old.scope == chat.context_stamp {
            return Err(Error::NotReady);
        }
        if old.author_id != actor || old.author_device_id != device || !same_draft(&old.prompt, &prompt) {
            return Err(Error::Conflict);
        }
        let turn = Turn {
            author_id: old.author_id.clone(),
            author_device_id: old.author_device_id.clone(),
            prompt,
            scope: chat.context_stamp.clone(),
            mode: old.mode.clone(),
            first_limits: old.first_limits,
            pending: None,
            origin: None,
            next_step: 0,
        };
        let call = self.plan(&turn, chat, approval_id, 0, turn.first_limits, now)?;
        *self.turns.get_mut(&call.operation_id).unwrap() = turn;
        Ok(self.commit_reservation(call))
    }

    /// Reserve before exposing a question that would require this call. Neither the
    /// answerer nor a later selected payer can fund an existing run's continuation.
    pub(super) fn reserve_continuation(
        &mut self,
        operation_id: &str,
        step: u32,
        limits: CallLimits,
        now: i64,
    ) -> Result<FundingCall> {
        let (turn, chat) = self.head(operation_id)?;
        if turn.origin.is_none() || step == 0 || step != turn.next_step {
            return Err(Error::NotReady);
        }
        if let Some(existing) = self.reserved(turn, step, limits, None, now)? {
            return Ok(existing);
        }
        let call = self.plan(turn, chat, None, step, limits, now)?;
        Ok(self.commit_reservation(call))
    }

    fn reserved(&self, turn: &Turn, step: u32, limits: CallLimits, approval_id: Option<&str>, now: i64) -> Result<Option<FundingCall>> {
        let Some(call_id) = &turn.pending else { return Ok(None) };
        let call = &self.calls[call_id];
        if call.state != Phase::Reserved {
            return Err(Error::PossiblySpent);
        }
        let grant = &self.chats[&turn.prompt.chat_id].grants[&call.grant_id];
        if call.step != step || call.limits != grant.effective_limits(limits) {
            return Err(Error::Conflict);
        }
        if approval_id.is_none_or(|id| id == call.grant_id) && self.revalidate(turn, call, now).is_ok() {
            return Ok(Some(call.view(call_id)));
        }
        Ok(None)
    }

    fn plan(&self, turn: &Turn, chat: &Chat, approval_id: Option<&str>, step: u32, limits: CallLimits, now: i64) -> Result<Call> {
        if self.revoked_devices.contains(&turn.author_device_id) {
            return Err(Error::Unavailable);
        }
        if turn.scope != chat.context_stamp {
            return Err(Error::StaleContext);
        }
        let (payer, route, selection_stamp, grant_id, grant) = if let Some(origin) = &turn.origin {
            let original = &self.calls[origin];
            let grant = &chat.grants[&original.grant_id];
            (original.payer_id.as_str(), &original.route, original.selection_stamp.as_str(), original.grant_id.as_str(), grant)
        } else {
            let payer = chat.selection.payer_id.as_deref().ok_or(Error::MissingPayer)?;
            let route = &chat.selection.route;
            let (grant_id, grant) = match &turn.mode {
                FundingMode::PerPrompt { approval_id: original } => {
                    let grant_id = approval_id.unwrap_or(original);
                    (grant_id, chat.grants.get(grant_id).ok_or(Error::MissingConsent)?)
                }
                FundingMode::Allowance => {
                    if approval_id.is_some() {
                        return Err(Error::Conflict);
                    }
                    chat.allowance(payer, &turn.author_id, route).ok_or(Error::MissingConsent)?
                }
            };
            (payer, route, chat.selection_stamp.as_str(), grant_id, grant)
        };
        // The host supplies a ceiling, not a request to spend the maximum.
        // Recompute on payer changes, before sizing the actual model request.
        let limits = grant.effective_limits(limits);
        grant.check(turn, &chat.context_stamp, payer, route, selection_stamp, limits, now)?;
        let old = turn.pending.as_ref().map(|id| &self.calls[id]);
        let grant_credit = u32::from(old.is_some_and(|old| old.grant_id == grant_id));
        if grant.used - grant_credit >= grant.budget.calls {
            return Err(Error::ConsentBudget);
        }
        let quota = self.quota(payer, &route.provider)?;
        let quota_credit = u32::from(old.is_some_and(|old| old.payer_id == payer && old.route.provider == route.provider));
        if quota.used - quota_credit >= quota.cap {
            return Err(Error::Quota);
        }
        Ok(Call {
            operation_id: turn.prompt.operation_id.clone(),
            step,
            payer_id: payer.into(),
            route: route.clone(),
            limits,
            grant_id: grant_id.into(),
            selection_stamp: selection_stamp.into(),
            state: Phase::Reserved,
        })
    }

    fn commit_reservation(&mut self, call: Call) -> FundingCall {
        let turn = self.turns.get_mut(&call.operation_id).unwrap();
        if let FundingMode::PerPrompt { approval_id } = &mut turn.mode
            && *approval_id != call.grant_id
        {
            approval_id.clone_from(&call.grant_id);
        }
        let chat_id = turn.prompt.chat_id.clone();
        if let Some(old) = turn.pending.take() {
            self.release(&chat_id, &old);
        }
        let grant = self.grant_mut(&chat_id, &call.grant_id).unwrap();
        grant.used += 1;
        self.quota_mut(&call.payer_id, &call.route.provider).used += 1;
        let call_id = id();
        let result = call.view(&call_id);
        self.turns.get_mut(&call.operation_id).unwrap().pending = Some(call_id.clone());
        self.calls.insert(call_id, call);
        result
    }

    fn quota(&self, payer_id: &str, provider: &str) -> Result<&Quota> {
        self.quotas.get(payer_id).and_then(|providers| providers.get(provider)).ok_or(Error::Quota)
    }

    fn quota_mut(&mut self, payer_id: &str, provider: &str) -> &mut Quota {
        self.quotas.get_mut(payer_id).unwrap().get_mut(provider).unwrap()
    }

    fn release(&mut self, chat_id: &str, call_id: &str) {
        let call = self.calls.get_mut(call_id).unwrap();
        call.state = Phase::Released;
        let quota = self.quotas.get_mut(&call.payer_id).unwrap().get_mut(&call.route.provider).unwrap();
        quota.used -= 1;
        self.chats.get_mut(chat_id).unwrap().grants.get_mut(&call.grant_id).unwrap().used -= 1;
    }

    fn head(&self, operation_id: &str) -> Result<(&Turn, &Chat)> {
        let turn = self.turns.get(operation_id).ok_or(Error::Unavailable)?;
        let chat = &self.chats[&turn.prompt.chat_id];
        if chat.queue.front().is_none_or(|head| head != operation_id) {
            return Err(Error::HeadBlocked);
        }
        Ok((turn, chat))
    }

    fn revalidate(&self, turn: &Turn, call: &Call, now: i64) -> Result<()> {
        if self.revoked_devices.contains(&turn.author_device_id) {
            return Err(Error::Unavailable);
        }
        let chat = &self.chats[&turn.prompt.chat_id];
        if turn.scope != chat.context_stamp {
            return Err(Error::StaleContext);
        }
        if turn.origin.is_none() && call.selection_stamp != chat.selection_stamp {
            return Err(Error::StaleSelection);
        }
        // Reservation checked the immutable prompt, grant identity and caps once.
        // Only scope, expiry, withdrawal and quota can change while writing.
        chat.grants[&call.grant_id].live(&chat.context_stamp, now)?;
        let quota = self.quota(&call.payer_id, &call.route.provider)?;
        if quota.used > quota.cap {
            return Err(Error::Quota);
        }
        Ok(())
    }

    pub(super) fn check_reserved(&self, call_id: &str, now: i64) -> Result<()> {
        let call = self.calls.get(call_id).ok_or(Error::Unavailable)?;
        let (turn, _) = self.head(&call.operation_id)?;
        if call.state != Phase::Reserved || turn.pending.as_deref() != Some(call_id) {
            return Err(Error::NotReady);
        }
        self.revalidate(turn, call, now)
    }

    /// The host additionally checks the writer's claim, current access and provider
    /// policy before publishing. A payer switch does not fence an already sent call.
    pub(super) fn check_publication(&self, call_id: &str, now: i64) -> Result<()> {
        let call = self.calls.get(call_id).ok_or(Error::Unavailable)?;
        if !matches!(call.state, Phase::Started | Phase::Complete) {
            return Err(Error::NotReady);
        }
        self.revalidate(&self.turns[&call.operation_id], call, now)
    }

    pub(super) fn authority(&self, call_id: &str) -> Result<CallAuthority<'_>> {
        let call = self.calls.get(call_id).ok_or(Error::Unavailable)?;
        let turn = &self.turns[&call.operation_id];
        let grant = &self.chats[&turn.prompt.chat_id].grants[&call.grant_id];
        Ok(CallAuthority {
            chat_id: &turn.prompt.chat_id,
            prompt: &turn.prompt,
            author_id: &turn.author_id,
            author_device_id: &turn.author_device_id,
            payer_id: &call.payer_id,
            payer_device_id: grant.issuer_device_id.as_deref().ok_or(Error::MissingConsent)?,
            route: &call.route,
        })
    }

    pub(super) fn call(&self, call_id: &str) -> Result<FundingCall> {
        Ok(self.calls.get(call_id).ok_or(Error::Unavailable)?.view(call_id))
    }

    /// Persist the armed state before attempting a write. Discard the ticket on commit
    /// failure. Only a live ticket may check writes or attest that no bytes escaped.
    pub(super) fn arm(&mut self, call_id: &str, actual: &Handoff<'_>, now: i64) -> Result<ArmedCall> {
        self.validate_handoff(call_id, actual, now, true)?;
        self.calls.get_mut(call_id).unwrap().state = Phase::Armed;
        Ok(ArmedCall { id: call_id.into(), limits: actual.limits })
    }

    /// Run immediately before EACH bounded write under the host's exclusion boundary,
    /// with current access and provider policy. Do not hold the boundary while waiting.
    pub(super) fn check_write(&self, ticket: &ArmedCall, actual: &Handoff<'_>, now: i64) -> Result<()> {
        if ticket.limits != actual.limits {
            return Err(Error::Conflict);
        }
        self.validate_handoff(&ticket.id, actual, now, false)
    }

    fn validate_handoff(&self, call_id: &str, actual: &Handoff<'_>, now: i64, arming: bool) -> Result<()> {
        let call = self.calls.get(call_id).ok_or(Error::Unavailable)?;
        let (turn, _) = self.head(&call.operation_id)?;
        if turn.pending.as_deref() != Some(call_id) {
            return Err(Error::NotReady);
        }
        match call.state {
            Phase::Reserved if arming => (),
            Phase::Armed | Phase::Started if !arming => (),
            Phase::Armed | Phase::Started => return Err(Error::PossiblySpent),
            _ => return Err(Error::NotReady),
        }
        if actual.payer_id != call.payer_id || actual.route != &call.route {
            return Err(Error::StaleSelection);
        }
        if !fits(actual.limits, call.limits) {
            return Err(Error::InvalidLimits);
        }
        self.revalidate(turn, call, now)
    }

    /// Record the first positive write before releasing the host boundary. This is an
    /// observed fact, not permission to write, and pins the run to this call's authority.
    pub(super) fn confirm_started(&mut self, ticket: &ArmedCall) -> Result<()> {
        let call = self.calls.get_mut(&ticket.id).ok_or(Error::Unavailable)?;
        if call.state != Phase::Armed {
            return Err(Error::NotReady);
        }
        let turn = self.turns.get_mut(&call.operation_id).unwrap();
        if call.step == 0 {
            turn.origin = Some(ticket.id.clone());
        }
        call.state = Phase::Started;
        Ok(())
    }

    /// The live transport must prove zero bytes, including on transport errors. An
    /// uncertain arm or partial write is not proof; dropping the ticket holds its debit.
    pub(super) fn prove_unused(&mut self, ticket: &ArmedCall) -> Result<()> {
        let call = self.calls.get(&ticket.id).ok_or(Error::Unavailable)?;
        if call.state != Phase::Armed {
            return Err(Error::PossiblySpent);
        }
        let turn = self.turns.get_mut(&call.operation_id).unwrap();
        turn.pending = None;
        let chat_id = turn.prompt.chat_id.clone();
        self.release(&chat_id, &ticket.id);
        Ok(())
    }

    /// Record an independently verified response. This is accounting, not authority
    /// to publish it. An unconfirmed or failed transmission must not use this method.
    pub(super) fn complete(&mut self, call_id: &str) -> Result<()> {
        let call = self.calls.get_mut(call_id).ok_or(Error::Unavailable)?;
        if call.state != Phase::Started {
            return Err(Error::PossiblySpent);
        }
        let turn = self.turns.get_mut(&call.operation_id).unwrap();
        // step cannot exceed the grant's u32 call cap minus the already completed steps.
        turn.next_step = call.step + 1;
        turn.pending = None;
        call.state = Phase::Complete;
        Ok(())
    }

    /// Close a reconciled or explicitly abandoned call without refunding or replaying
    /// it. The caller must fence the transport and resolve any writer conflict first.
    pub(super) fn settle_spent(&mut self, call_id: &str) -> Result<()> {
        let call = self.calls.get(call_id).ok_or(Error::Unavailable)?;
        if !matches!(call.state, Phase::Armed | Phase::Started) {
            return Err(Error::NotReady);
        }
        let (turn, _) = self.head(&call.operation_id)?;
        let chat_id = turn.prompt.chat_id.clone();
        let op = &call.operation_id;
        self.turns.get_mut(op).unwrap().pending = None;
        self.chats.get_mut(&chat_id).unwrap().queue.pop_front();
        self.calls.get_mut(call_id).unwrap().state = Phase::Spent;
        Ok(())
    }

    pub(super) fn finish(&mut self, operation_id: &str) -> Result<()> {
        let (turn, _) = self.head(operation_id)?;
        if turn.origin.is_none() {
            return Err(Error::NotReady);
        }
        self.close(operation_id)
    }

    pub(super) fn cancel(&mut self, operation_id: &str, actor: &str) -> Result<()> {
        let turn = self.turns.get(operation_id).ok_or(Error::Unavailable)?;
        if turn.author_id != actor {
            return Err(Error::Unavailable);
        }
        if turn.origin.is_some() {
            return Err(Error::NotReady);
        }
        self.close(operation_id)
    }

    fn close(&mut self, operation_id: &str) -> Result<()> {
        let turn = self.turns.get_mut(operation_id).unwrap();
        let chat = self.chats.get_mut(&turn.prompt.chat_id).unwrap();
        let position = chat.queue.iter().position(|op| op == operation_id).ok_or(Error::NotReady)?;
        if turn.pending.as_ref().is_some_and(|call| self.calls[call].state != Phase::Reserved) {
            return Err(Error::PossiblySpent);
        }
        chat.queue.remove(position);
        if let Some(call_id) = turn.pending.take() {
            let chat_id = turn.prompt.chat_id.clone();
            self.release(&chat_id, &call_id);
        }
        Ok(())
    }
}

fn check_prompt(chat: &Chat, prompt: &FundingPrompt) -> Result<()> {
    if prompt.context != chat.context {
        return Err(Error::StaleContext);
    }
    if prompt.text.is_empty() {
        return Err(Error::InvalidLimits);
    }
    Ok(())
}

fn same_draft(left: &FundingPrompt, right: &FundingPrompt) -> bool {
    left.chat_id == right.chat_id && left.operation_id == right.operation_id
        && left.draft_revision == right.draft_revision && left.text == right.text
}

impl Chat {
    fn payer_for<'a>(&'a self, author: &'a str, prospective: bool) -> Option<&'a str> {
        if prospective && self.queue.is_empty() && self.fixed_payer.is_none() {
            Some(author)
        } else {
            self.selection.payer_id.as_deref()
        }
    }

    fn allowance(&self, payer: &str, beneficiary: &str, route: &ModelRoute) -> Option<(&str, &Grant)> {
        self.grants.iter().find_map(|(id, grant)| {
            (!grant.withdrawn && grant.exact.is_none() && grant.payer_id == payer
                && grant.beneficiary_id == beneficiary && grant.route == *route)
                .then_some((id.as_str(), grant))
        })
    }
}

impl Grant {
    fn effective_limits(&self, host: CallLimits) -> CallLimits {
        CallLimits {
            input: host.input.min(self.budget.limits.input),
            output: host.output.min(self.budget.limits.output),
        }
    }

    fn live(&self, scope: &str, now: i64) -> Result<()> {
        if self.withdrawn {
            return Err(Error::WithdrawnConsent);
        }
        if self.expires_at <= now {
            return Err(Error::ExpiredConsent);
        }
        if self.scope != scope {
            return Err(Error::StaleConsent);
        }
        Ok(())
    }

    fn reviewable(&self, chat: &Chat, exact: &Exact, prospective: bool, now: i64) -> Result<()> {
        self.live(&chat.context_stamp, now)?;
        if exact.selection_stamp != chat.selection_stamp
            || chat.payer_for(&self.beneficiary_id, prospective && exact.prospective) != Some(self.payer_id.as_str())
        {
            return Err(Error::StaleConsent);
        }
        Ok(())
    }

    fn check(&self, turn: &Turn, scope: &str, payer: &str, route: &ModelRoute, selection_stamp: &str, limits: CallLimits, now: i64) -> Result<()> {
        self.live(scope, now)?;
        if self.issuer_device_id.is_none() {
            return Err(Error::MissingConsent);
        }
        if self.payer_id != payer || self.route != *route || self.beneficiary_id != turn.author_id
            || match &self.exact {
                Some(exact) => !matches!(turn.mode, FundingMode::PerPrompt { .. })
                    || exact.prospective || exact.selection_stamp != selection_stamp
                    || exact.author_device_id != turn.author_device_id || exact.prompt != turn.prompt,
                None => matches!(turn.mode, FundingMode::PerPrompt { .. }),
            }
        {
            return Err(Error::StaleConsent);
        }
        if !fits(limits, self.budget.limits) {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }

    fn allowance(&self, grant_id: &str) -> AllowanceView {
        AllowanceView {
            allowance_id: grant_id.into(),
            payer_id: self.payer_id.clone(),
            beneficiary_id: self.beneficiary_id.clone(),
            route: self.route.clone(),
            budget: self.budget,
            remaining_calls: self.budget.calls - self.used,
            expires_at: self.expires_at,
            withdrawn: self.withdrawn,
        }
    }
}

impl Call {
    fn view(&self, call_id: &str) -> FundingCall {
        FundingCall {
            call_id: call_id.into(),
            operation_id: self.operation_id.clone(),
            step: self.step,
            payer_id: self.payer_id.clone(),
            route: self.route.clone(),
            limits: self.limits,
            state: match self.state {
                Phase::Reserved => FundingCallState::Reserved,
                Phase::Armed | Phase::Started | Phase::Spent => FundingCallState::PossiblySpent,
                Phase::Complete => FundingCallState::Complete,
                Phase::Released => FundingCallState::Released,
            },
        }
    }
}

#[cfg(test)]
mod tests;
