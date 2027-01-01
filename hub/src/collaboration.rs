//! Restricted conversations have their own identity, writer, store and model boundary.
//! No personal session, bridge command or workspace path is accepted as a chat reference.
mod access;
mod activation;
mod attention;
mod broker;
pub(super) mod channel;
mod dispatch;
mod funding;
mod identity;
mod order;
mod service;
pub(super) use service::Service;
mod store;
mod writer;
#[cfg(test)]
mod tests;

use std::{cell::RefCell, collections::BTreeMap, path::PathBuf, rc::Rc};
use omp_core::collaboration::{Action, Error, Reply, access::{AccessAction, AccessResponse, ChatPermission as Permission}, attention::AttentionAction, funding::{CallLimits, FundingAction, FundingContext, ModelRoute, PayerRule}, identity::IdentityResponse};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use access::{AccessFacts, AccessState, Actor, ShareEvidence};
use attention::{AttentionFacts, AttentionState, ChatScope, PresenceState};
use funding::FundingLedger;
use identity::Identities;
use order::{Conversation, Record};
use store::Store;

const POLICY: u64 = 1;
type Result<T> = std::result::Result<T, Error>;
type Shared = Rc<RefCell<Host>>;

fn id() -> String { Uuid::new_v4().simple().to_string() }
fn now() -> i64 { jiff::Timestamp::now().as_second() }

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(default)]
    activation: Option<activation::Seal>,
    identities: Identities,
    access: AccessState,
    funding: FundingLedger,
    attention: AttentionState,
    chats: BTreeMap<String, Conversation>,
    records: BTreeMap<String, Record>,
    workspace_revision: u64,
}

struct Policy {
    routes: Vec<(ModelRoute, broker::Gateway)>,
    limits: CallLimits,
    writer: Rc<writer::Executable>,
    root: PathBuf,
}

impl Policy {
    fn gateway(&self, route: &ModelRoute) -> Result<&broker::Gateway> {
        self.routes.iter().find(|(known, _)| known == route).map(|(_, gateway)| gateway).ok_or(Error::Unavailable)
    }
}

struct Host {
    authority: Option<activation::Authority>,
    store: Store,
    state: State,
    presence: PresenceState,
    // Keep transient output out of both the journal and serialized rollback snapshots.
    partials: BTreeMap<String, omp_core::collaboration::PartialReply>,
    policy: Policy,
    closed: bool,
    epoch: u64,
}

struct Socket {
    id: String,
    token: String,
    foreground: bool,
    pages: BTreeMap<String, (omp_core::collaboration::access::AccessStamp, attention::ReadPosition)>,
}

impl Host {
    fn current(&self) -> Result<()> {
        let authorized = self.authority.as_ref().map_or(cfg!(test), activation::Authority::current);
        (!self.closed && authorized && self.store.current()).then_some(()).ok_or(Error::Unavailable)
    }

    // Mutations run synchronously on the one host executor. No future or borrowed
    // permit escapes this boundary. On refusal restore the last committed image.
    fn change<T>(&mut self, actor: &str, action: &'static str, at: i64,
        apply: impl FnOnce(&mut State, &mut PresenceState, &Policy) -> Result<T>) -> Result<T> {
        self.current()?;
        let mut presence = self.presence.clone();
        let result = apply(&mut self.state, &mut presence, &self.policy);
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                self.state = self.store.read().map_err(|_| { self.closed = true; Error::Unavailable })?;
                return Err(error);
            }
        };
        self.persist(actor, action, at, None)?;
        self.presence = presence;
        Ok(value)
    }

    fn persist(&mut self, actor: &str, action: &'static str, at: i64, entry: Option<(&str, &dispatch::Entry)>) -> Result<()> {
        let committed = match entry {
            Some((binding, row)) => self.store.commit_with_journal(&self.state, at, actor, action, binding, row),
            None => self.store.commit(&self.state, at, actor, action),
        };
        if committed.is_err() { self.closed = true; return Err(Error::Unavailable) }
        self.epoch += 1;
        Ok(())
    }

    fn request(&mut self, socket: &mut Socket, action: Action, at: i64) -> Result<Reply> {
        self.current()?;
        let identities = &self.state.identities;
        let active = identities.authenticate(&socket.token, at);
        if let Action::Identity { action } = action {
            let device = active.map(|actor| actor.device_id.to_owned());
            if device.is_none() && !socket.token.is_empty() { return Err(Error::Unavailable) }
            return self.change(device.as_deref().unwrap_or("new-device"), "identity", at, |s, presence, _| {
                let response = s.identities.apply(device.as_deref(), at, action).map_err(|_| Error::Unavailable)?;
                if let IdentityResponse::DeviceRevoked { device } = &response {
                    presence.revoke_device(&device.person_id, &device.device_id);
                    s.funding.revoke_device(&device.device_id);
                    for (id, chat) in &mut s.chats {
                        chat.invalidate_claims(&mut s.records, |record| record.device == device.device_id);
                        chat.invalidate_queue(&mut s.records, &mut s.funding, id, Some(&device.device_id), None)?;
                    }
                }
                Ok(Reply::Identity { response })
            });
        }
        let provisional = active.is_none();
        let verified = if let Some(actor) = active { actor } else {
            if !matches!(action, Action::Access { action: AccessAction::BindInvite { .. } | AccessAction::ReadInvite { .. }
                | AccessAction::ClaimInvite { .. } | AccessAction::DeclineInvite { .. } }) { return Err(Error::Unavailable) }
            identities.authenticate_join(&socket.token, at).ok_or(Error::Unavailable)?
        };
        let person = verified.person_id.to_owned();
        let device = verified.device_id.to_owned();
        let actor = Actor { person_id: &person, device_id: &device, can_manage: verified.can_manage, rights: verified.rights };
        match action {
            Action::Options {} => Ok(Reply::Options { routes: self.policy.routes.iter().map(|(r, _)| r.clone()).collect(),
                limits: self.policy.limits, revision: self.state.workspace_revision, person_id: person }),
            Action::Identity { .. } => unreachable!(),
            Action::Page { chat_id, stamp, before } => {
                let mut page = self.state.page(actor, chat_id, stamp, before, at)?;
                if before.is_none() {
                    page.partial = self.partial(&page.chat_id, at).cloned();
                }
                if let (Some(first), Some(last)) = (page.events.first(), page.events.last()) {
                    // Refreshing the newest page must not erase the evidence for
                    // an older page still on screen, or cover a gap between them.
                    let entry = socket.pages.entry(page.chat_id.clone()).or_insert_with(|| (stamp, Default::default()));
                    if entry.0 != stamp { *entry = (stamp, Default::default()); }
                    entry.1.see(omp_core::collaboration::attention::ReadRange { first: first.sequence, through: last.sequence });
                }
                Ok(Reply::Page { page })
            }
            Action::Outcome { chat_id, operation_id } => Ok(Reply::Receipt { receipt: self.state.outcome(actor, &chat_id, &operation_id)? }),
            Action::Submit { operation } => self.change(&device, "submit", at, |s, _, policy| {
                Ok(Reply::Receipt { receipt: s.submit(actor, operation, at, policy.limits)? })
            }),
            Action::Access { action } => {
                if matches!(action, AccessAction::Catalog {} | AccessAction::OpenChat { .. } | AccessAction::InspectAgent { .. }
                    | AccessAction::ReadInvite { .. } | AccessAction::ReadShareOffer { .. }) {
                    return self.state.access_action(actor, action, provisional, &mut self.presence, &self.policy, at);
                }
                self.change(&device, "access", at, |s, presence, policy| s.access_action(actor, action, provisional, presence, policy, at))
            }
            Action::Funding { action, expected_revision } => {
                if matches!(action, FundingAction::View { .. } | FundingAction::ViewAllowance { .. }
                    | FundingAction::ReviewApproval { .. } | FundingAction::ListManagement { .. }) {
                    return self.state.funding_action(actor, action, expected_revision, &self.policy, at);
                }
                self.change(&device, "funding", at, |s, _, policy| s.funding_action(actor, action, expected_revision, policy, at))
            }
            Action::Attention { action } => {
                if matches!(action, AttentionAction::Inbox {} | AttentionAction::Notifications {} | AttentionAction::ReadState { .. } | AttentionAction::Participants { .. }) {
                    return self.state.attend(actor, action, &mut self.presence, socket, at);
                }
                self.change(&device, "attention", at, |s, presence, _| s.attend(actor, action, presence, socket, at))
            }
        }
    }
}

impl State {
    fn attend(&mut self, actor: Actor<'_>, action: AttentionAction, presence: &mut PresenceState, socket: &Socket, at: i64) -> Result<Reply> {
        let validated_range = match &action {
            AttentionAction::ReadThrough { chat_id, range } => {
                let stamp = self.access.authorize(actor, chat_id, Permission::Read, None)?;
                let (issued, pages) = socket.pages.get(chat_id).ok_or(Error::Stale)?;
                if !socket.foreground || *issued != stamp || !pages.covers(*range) { return Err(Error::Stale) }
                Some(*range)
            }
            AttentionAction::MarkRead { chat_id, through } => {
                self.access.authorize(actor, chat_id, Permission::Read, None)?;
                if *through > self.chats[chat_id].tip().sequence { return Err(Error::Stale) }
                Some(omp_core::collaboration::attention::ReadRange { first: 1, through: *through })
            }
            _ => None,
        };
        let readers = self.access.readable_chats(actor).map(|id| Ok((id, self.access.readers(actor, id)?))).collect::<Result<Vec<_>>>()?;
        let scopes: Vec<_> = readers.iter().map(|(id, readers)| ChatScope { chat_id: id, readers }).collect();
        let facts = AttentionFacts { socket_id: &socket.id, foreground: socket.foreground, validated_range };
        let response = self.attention.apply(presence, actor, at, action, &scopes, facts).map_err(|_| Error::Unavailable)?;
        Ok(Reply::Attention { response })
    }

    fn access_action(&mut self, actor: Actor<'_>, action: AccessAction, provisional: bool, presence: &mut PresenceState, policy: &Policy, at: i64) -> Result<Reply> {
        use AccessAction::*;
        let creation = matches!(action, CreateRestrictedChat { .. });
        let joining = provisional && matches!(action, ClaimInvite { .. });
        let issuer_is_current = self.access.issuer_for(&action).is_some_and(|issuer| {
            self.identities.actor(issuer.device_id, at).is_some_and(|a| a.person_id == issuer.person_id && a.can_manage && a.rights.read)
        });
        let share_id = action.chat_id().map(str::to_owned);
        let selection = share_id.as_ref().and_then(|id| self.funding.selection(id).ok());
        let share = share_id.as_deref().zip(selection.as_ref()).and_then(|(id, selected)| {
            let chat = self.chats.get(id)?;
            Some(ShareEvidence { chat_id: id, history_tip: chat.tip(), idle: chat.run.is_none() && chat.queue.is_empty() && !chat.blocked,
                contributors_consented: true, provider: &selected.route.provider,
                funding: selected.payer_id.as_deref().unwrap_or("last_waker"), funding_revision: chat.funding_revision })
        });
        let facts = AccessFacts { issuer_is_current, restricted_profile_revision: Some(POLICY), share,
            challenge_id: self.identities.challenge(actor.device_id).or(Some(actor.device_id)) };
        let (mut response, changes) = self.access.apply(actor, at, action, facts)?;
        if let AccessResponse::Catalog { workspaces } = &mut response {
            for group in workspaces {
                for chat in &group.chats {
                    if let Some(activity) = self.activity(chat, actor.person_id, at) {
                        group.activity.insert(chat.chat_id.clone(), activity);
                    }
                }
            }
        }
        if joining {
            let credential = self.identities.complete_join(actor.device_id, at).map_err(|_| Error::Unavailable)?;
            return Ok(Reply::Joined { credential });
        }
        if creation {
            let AccessResponse::Chat { chat, .. } = &response else { return Err(Error::Unavailable) };
            let state = Conversation { audience: chat.audience_revision, funding_revision: 1, ..Default::default() };
            let route = policy.routes.first().ok_or(Error::Unavailable)?.0.clone();
            self.funding.configure_chat(&chat.chat_id, &chat.workspace_id, route, state.context())?;
            self.funding.record_wake(&chat.chat_id, actor.person_id)?;
            self.chats.insert(chat.chat_id.clone(), state);
        }
        for change in changes.chats {
            let id = &change.chat_id;
            self.attention.invalidate(presence, &change);
            let chat = self.chats.get_mut(id).ok_or(Error::Unavailable)?;
            if change.lost_rights.prompt || change.lost_rights.read { self.funding.revoke_person(id, &change.person_id); }
            if change.audience_changed {
                chat.audience = change.audience_revision;
                chat.funding_revision += 1;
                let binding = self.access.binding(id).ok_or(Error::Unavailable)?;
                self.funding.configure_chat(id, &binding.workspace_id, self.funding.selection(id)?.route, chat.context())?;
                chat.append(self::id(), at, actor.person_id, omp_core::collaboration::Destination::Audience, None,
                    "The readers of this chat changed.".into(), omp_core::collaboration::Disposition::Published);
                chat.invalidate_claims(&mut self.records, |_| true);
            } else if change.lost_rights.answer {
                chat.invalidate_claims(&mut self.records, |record| {
                    record.person == change.person_id && matches!(record.operation.input, omp_core::collaboration::Input::Answer { .. })
                });
            }
            chat.invalidate_queue(&mut self.records, &mut self.funding, id, None, Some(&change))?;
        }
        Ok(Reply::Access { response })
    }

    fn funding_action(&mut self, actor: Actor<'_>, action: FundingAction, expected: u64, policy: &Policy, at: i64) -> Result<Reply> {
        use FundingAction::*;
        let mutating = !matches!(action, View { .. } | ViewAllowance { .. } | ReviewApproval { .. } | ListManagement { .. });
        let chat = match &action {
            WorkspaceDefault { workspace_id, .. } | ProviderOverride { workspace_id, .. } => {
                let members = self.access.managed_workspace(actor, workspace_id)?;
                if expected != self.workspace_revision { return Err(Error::Stale) }
                let rule = match &action {
                    WorkspaceDefault { rule, .. } => Some(rule),
                    ProviderOverride { provider, rule, .. } => {
                        if !policy.routes.iter().any(|(r, _)| r.provider == *provider) { return Err(Error::Unavailable) }
                        rule.as_ref()
                    }
                    _ => unreachable!(),
                };
                if let Some(PayerRule::Person { person_id }) = rule && !members.iter().any(|m| m.person_id == *person_id) { return Err(Error::Unavailable) }
                self.workspace_revision += 1;
                for (id, chat) in &mut self.chats {
                    if self.access.chat_in_workspace(id, workspace_id) { chat.funding_revision += 1; }
                }
                None
            }
            SelectProvider { chat_id, .. } | PinPayer { chat_id, .. } => Some((chat_id, Permission::Manage)),
            RequestApproval { prompt, .. } => Some((&prompt.chat_id, Permission::Prompt)),
            GrantAllowance { chat_id, .. } | RefillAllowance { chat_id, .. } | WithdrawAllowance { chat_id, .. }
            | ViewAllowance { chat_id, .. } | ReviewApproval { chat_id, .. } | ApprovePrompt { chat_id, .. }
            | WithdrawApproval { chat_id, .. } | ListManagement { chat_id, .. } | View { chat_id } => Some((chat_id, Permission::Read)),
        };
        let revision = if let Some((id, permission)) = chat {
            self.access.authorize(actor, id, permission, None)?;
            let eligible = |person: &str, device: Option<&str>| {
                if let Some(device) = device {
                    let author = self.identities.actor(device, at)?;
                    if author.person_id != person { return None; }
                    self.access.authorize(author, id, Permission::Prompt, None).ok()?;
                } else if !self.access.readers(actor, id).ok()?.iter().any(|r| r.person_id == person && r.rights.prompt) {
                    return None;
                }
                self.identities.display_name(person)
            };
            let chat = self.chats.get_mut(id).ok_or(Error::Unavailable)?;
            if mutating { chat.check_revision(expected)?; }
            match &action {
                SelectProvider { route, .. } => { policy.gateway(route)?; }
                GrantAllowance { beneficiary_id, route, .. } => {
                    policy.gateway(route)?;
                    if !actor.rights.prompt || !self.access.readers(actor, id)?.iter().any(|r| r.person_id == *beneficiary_id && r.rights.prompt) { return Err(Error::Unavailable) }
                }
                PinPayer { payer_id: Some(payer), .. } if !self.access.readers(actor, id)?.iter().any(|r| r.person_id == *payer) => return Err(Error::Unavailable),
                ApprovePrompt { .. } | RefillAllowance { .. } if !actor.rights.prompt => return Err(Error::Unavailable),
                RequestApproval { prompt, .. } if !order::valid_text(&prompt.text) => return Err(Error::Invalid),
                ReviewApproval { approval_id, .. } | ApprovePrompt { approval_id, .. } => {
                    let (person, device) = self.funding.approval_author(id, approval_id)?;
                    eligible(person, Some(device)).ok_or(Error::Unavailable)?;
                }
                ListManagement { after, .. } => {
                    let response = self.funding.list_management(actor.person_id, actor.device_id, id, after.as_deref(), at,
                        chat.queue.is_empty() && !chat.paused, eligible)?;
                    return Ok(Reply::Funding { response, revision: chat.funding_revision });
                }
                _ => (),
            }
            if mutating && !matches!(action, RequestApproval { .. } | ApprovePrompt { .. }) { chat.funding_revision += 1; }
            chat.funding_revision
        } else { self.workspace_revision };
        let prospective = matches!(action, View { .. } | RequestApproval { .. } | ApprovePrompt { .. } | ReviewApproval { .. })
            && chat.is_some_and(|(id, _)| self.chats[id].queue.is_empty() && !self.chats[id].paused);
        let response = if prospective {
            self.funding.prospective_action(actor.person_id, actor.device_id, action, at)?
        } else {
            self.funding.action(actor.person_id, actor.device_id, action, at)?
        };
        Ok(Reply::Funding { response, revision })
    }
}
