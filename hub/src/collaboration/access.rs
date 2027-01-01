use std::collections::BTreeMap;

use omp_core::collaboration::access::{
    AccessAction, AccessError, AccessResponse, AccessStamp, AgentSummary, ChatPermission, ChatRights,
    ChatSummary, FutureAudience, HistoryTip, InvitePhase, InviteView, Member, PermissionGenerations,
    PreviewStamp, Reader, SharePreview, WorkspaceSummary,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use AccessError::{Conflict, Invalid, NotShareable, Stale, Unavailable};

type Result<T, E = AccessError> = std::result::Result<T, E>;
type Outcome = (AccessResponse, Invalidation);

const PREVIEW_SECONDS: i64 = 600;
const MAX_OFFER_SECONDS: i64 = 24 * 60 * 60;

#[derive(Clone, Copy)]
pub(super) struct Actor<'a> {
    pub(super) person_id: &'a str,
    pub(super) device_id: &'a str,
    pub(super) can_manage: bool,
    pub(super) rights: ChatRights,
}

#[derive(Default)]
pub(super) struct AccessFacts<'a> {
    pub(super) challenge_id: Option<&'a str>,
    // An invite requires a current managing device. A share also requires its Read ceiling.
    pub(super) issuer_is_current: bool,
    pub(super) restricted_profile_revision: Option<u64>,
    pub(super) share: Option<ShareEvidence<'a>>,
}

// Read these facts under the same authority as the access mutation. Advance the history
// revision when the previewed view or resolved history eligibility changes without an append.
#[derive(Clone, Copy)]
pub(super) struct ShareEvidence<'a> {
    pub(super) chat_id: &'a str,
    pub(super) history_tip: HistoryTip,
    pub(super) idle: bool,
    pub(super) contributors_consented: bool,
    pub(super) provider: &'a str,
    pub(super) funding: &'a str,
    pub(super) funding_revision: u64,
}

pub(super) struct Issuer<'a> {
    pub(super) person_id: &'a str,
    pub(super) device_id: &'a str,
}

#[derive(Default)]
pub(super) struct Invalidation {
    pub(super) membership: Option<MembershipInvalidation>,
    pub(super) chats: Vec<ChatInvalidation>,
}

pub(super) struct MembershipInvalidation {
    pub(super) workspace_id: String,
    pub(super) person_id: String,
    pub(super) membership_generation: u64,
}

pub(super) struct ChatInvalidation {
    pub(super) chat_id: String,
    pub(super) person_id: String,
    pub(super) audience_revision: u64,
    pub(super) audience_changed: bool,
    pub(super) access_revision: u64,
    // These are independent loss flags, not another grant. Inspect the fields directly.
    pub(super) lost_rights: ChatRights,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessState {
    workspaces: BTreeMap<String, Workspace>,
    agents: BTreeMap<String, Agent>,
    chats: BTreeMap<String, Chat>,
    invites: BTreeMap<String, Invite>,
    shares: BTreeMap<String, ShareIntent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace {
    name: String,
    owner_id: String,
    default_agent_id: String,
    membership_counter: u64,
    members: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    workspace_id: String,
    name: String,
    revision: u64,
    profile_revision: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chat {
    title: String,
    binding: Binding,
    allow_later_readers: bool,
    audience_revision: u64,
    access_revision: u64,
    grants: BTreeMap<String, Grant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) binding_id: String,
    pub(super) workspace_id: String,
    pub(super) agent_id: String,
    pub(super) session_id: String,
    pub(super) branch_id: String,
    pub(super) profile_revision: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    rights: ChatRights,
    generations: PermissionGenerations,
    generation: u64,
    membership_generation: u64,
    consent: Option<ShareConsent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareConsent {
    preview_id: String,
    stamp: PreviewStamp,
    rights: ChatRights,
    future_audience: FutureAudience,
    provider: String,
    funding: String,
    issuer_device_id: String,
    accepted_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    workspace_id: String,
    issuer_id: String,
    issuer_device_id: String,
    recipient_id: String,
    expires_at: i64,
    phase: InvitePhase,
    challenge: Option<Challenge>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    id: String,
    device_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareIntent {
    preview: SharePreview,
    issuer_device_id: String,
    expires_at: i64,
    offered: bool,
}

impl AccessState {
    pub(super) fn apply(
        &mut self,
        actor: Actor<'_>,
        now: i64,
        action: AccessAction,
        facts: AccessFacts<'_>,
    ) -> Result<Outcome> {
        use AccessAction::*;
        let response = match action {
            Catalog {} => AccessResponse::Catalog {
                workspaces: self
                    .workspaces
                    .iter()
                    .filter_map(|(id, workspace)| self.workspace_summary(actor, id, workspace).ok())
                    .collect(),
            },
            OpenChat { chat_id } => self.open_chat(actor, &chat_id)?,
            InspectAgent { agent_id } => self.inspect_agent(actor, &agent_id)?,
            CreateWorkspace { name, default_agent_name } => {
                self.create_workspace(actor, name, default_agent_name, facts.restricted_profile_revision)?
            }
            CreateRestrictedChat { workspace_id, agent_id, title, allow_later_readers } => {
                self.create_chat(actor, &workspace_id, agent_id.as_deref(), title, allow_later_readers)?
            }
            RenameAgent { agent_id, name } => return self.rename_agent(actor, agent_id, name),
            CreateInvite { workspace_id, recipient_id, expires_at } => {
                self.create_invite(actor, now, workspace_id, recipient_id, expires_at)?
            }
            BindInvite { invite_id } => self.bind_invite(actor, now, &invite_id, &facts)?,
            ReadInvite { invite_id } => self.read_invite(actor, now, &invite_id, &facts)?,
            ApproveInvite { invite_id, challenge_id } => {
                self.approve_invite(actor, now, &invite_id, &challenge_id)?
            }
            ClaimInvite { invite_id } => self.claim_invite(actor, now, &invite_id, &facts)?,
            JoinWorkspace { invite_id } => self.join_workspace(actor, now, &invite_id, &facts)?,
            CancelInvite { invite_id } => self.end_invite(actor, now, &invite_id, &facts, false)?,
            DeclineInvite { invite_id } => self.end_invite(actor, now, &invite_id, &facts, true)?,
            PreviewShare { chat_id, recipient_id, rights } => {
                self.preview_share(actor, now, &chat_id, &recipient_id, rights, facts.share)?
            }
            OfferShare { chat_id, preview_id, expires_at } => {
                self.offer_share(actor, now, &chat_id, &preview_id, expires_at, facts.share)?
            }
            ReadShareOffer { chat_id, offer_id } => {
                let intent = self.share_for_recipient(actor, now, &chat_id, &offer_id, &facts)?;
                AccessResponse::ShareOffer { preview: intent.preview.clone(), expires_at: intent.expires_at }
            }
            AcceptShare { chat_id, offer_id } => {
                return self.accept_share(actor, now, &chat_id, &offer_id, &facts);
            }
            CancelShare { chat_id, offer_id } => self.end_share(actor, now, &chat_id, &offer_id, false)?,
            DeclineShare { chat_id, offer_id } => self.end_share(actor, now, &chat_id, &offer_id, true)?,
            RevokeChatRights { chat_id, person_id, grant_generation, retain } => {
                return self.revoke_chat_rights(actor, &chat_id, &person_id, grant_generation, retain);
            }
            RemoveMember { workspace_id, person_id, membership_generation } => {
                return self.remove_member(actor, &workspace_id, &person_id, membership_generation);
            }
        };
        Ok((response, Invalidation::default()))
    }

    pub(super) fn agent_name(&self, chat_id: &str) -> Option<&str> {
        self.agents.get(&self.binding(chat_id)?.agent_id).map(|agent| agent.name.as_str())
    }

    pub(super) fn binding(&self, chat_id: &str) -> Option<&Binding> {
        self.chats.get(chat_id).map(|chat| &chat.binding)
    }

    pub(super) fn invite_expires_at(&self, invite_id: &str) -> Option<i64> {
        self.invites.get(invite_id).map(|invite| invite.expires_at)
    }

    pub(super) fn issuer_for(&self, action: &AccessAction) -> Option<Issuer<'_>> {
        use AccessAction::*;
        match action {
            BindInvite { invite_id } | ReadInvite { invite_id } | ClaimInvite { invite_id }
            | JoinWorkspace { invite_id } => {
                let invite = self.invites.get(invite_id)?;
                Some(Issuer { person_id: &invite.issuer_id, device_id: &invite.issuer_device_id })
            }
            ReadShareOffer { chat_id, offer_id } | AcceptShare { chat_id, offer_id } => {
                let share = self.shares.get(offer_id).filter(|share| &share.preview.chat_id == chat_id)?;
                Some(Issuer { person_id: &share.preview.issuer_id, device_id: &share.issuer_device_id })
            }
            _ => None,
        }
    }

    pub(super) fn authorize(
        &self,
        actor: Actor<'_>,
        chat_id: &str,
        permission: ChatPermission,
        expected: Option<AccessStamp>,
    ) -> Result<AccessStamp> {
        let chat = self.chats.get(chat_id).ok_or(Unavailable)?;
        let (workspace, _, membership_generation) = self.chat_context(actor, chat)?;
        let permission_generation = if permission == ChatPermission::Manage {
            workspace.require_manager(actor)?;
            1
        } else {
            let grant = chat.grants.get(actor.person_id).ok_or(Unavailable)?;
            if grant.membership_generation != membership_generation
                || !grant.rights.intersect(actor.rights).allows(permission)
            {
                return Err(Unavailable);
            }
            grant.generations.get(permission)
        };
        let stamp = AccessStamp { audience_revision: chat.audience_revision, membership_generation, permission_generation };
        if expected.is_some_and(|expected| expected != stamp) {
            return Err(Stale);
        }
        Ok(stamp)
    }

    pub(super) fn readers(&self, actor: Actor<'_>, chat_id: &str) -> Result<Vec<Reader>> {
        let chat = self.chats.get(chat_id).ok_or(Unavailable)?;
        let (workspace, _, _, _) = self.read_context(actor, chat)?;
        Ok(chat.readers(workspace))
    }

    pub(super) fn managed_workspace(&self, actor: Actor<'_>, workspace_id: &str) -> Result<Vec<Member>> {
        let workspace = self.workspaces.get(workspace_id).ok_or(Unavailable)?;
        workspace.require_manager(actor)?;
        Ok(workspace.members())
    }

    pub(super) fn readable_chats<'a>(&'a self, actor: Actor<'a>) -> impl Iterator<Item = &'a str> + 'a {
        self.chats.iter().filter_map(move |(id, chat)| {
            self.read_context(actor, chat).ok().map(|_| id.as_str())
        })
    }

    pub(super) fn chat_in_workspace(&self, chat_id: &str, workspace_id: &str) -> bool {
        self.binding(chat_id).is_some_and(|binding| binding.workspace_id == workspace_id)
    }

    pub(super) fn accepts_contributions(&self, actor: Actor<'_>, chat_id: &str) -> bool {
        if self.authorize(actor, chat_id, ChatPermission::Read, None).is_err() {
            return false;
        }
        let chat = &self.chats[chat_id];
        // A fixed-audience chat cannot admit a later reader. Otherwise the
        // owner opted in at creation and each new reader accepted the terms.
        !chat.allow_later_readers || self.workspaces[&chat.binding.workspace_id].owner_id == actor.person_id
            || chat.grants[actor.person_id].consent.is_some()
    }

    fn chat_context<'a>(&'a self, actor: Actor<'_>, chat: &Chat) -> Result<(&'a Workspace, &'a Agent, u64)> {
        let workspace = self.workspaces.get(&chat.binding.workspace_id).ok_or(Unavailable)?;
        let membership_generation = workspace.generation(actor.person_id)?;
        let agent = self.agents.get(&chat.binding.agent_id).ok_or(Unavailable)?;
        if agent.workspace_id != chat.binding.workspace_id || agent.profile_revision != chat.binding.profile_revision {
            return Err(Unavailable);
        }
        Ok((workspace, agent, membership_generation))
    }

    fn read_context<'a>(&'a self, actor: Actor<'_>, chat: &'a Chat) -> Result<(&'a Workspace, &'a Agent, u64, &'a Grant)> {
        if !actor.rights.read {
            return Err(Unavailable);
        }
        let (workspace, agent, membership_generation) = self.chat_context(actor, chat)?;
        let grant = chat.active_grant(actor.person_id, membership_generation)
            .filter(|grant| grant.rights.read).ok_or(Unavailable)?;
        Ok((workspace, agent, membership_generation, grant))
    }

    fn chat_summary(&self, actor: Actor<'_>, chat_id: &str, chat: &Chat) -> Result<ChatSummary> {
        let (workspace, agent, membership_generation, grant) = self.read_context(actor, chat)?;
        let permissions = grant.rights.intersect(actor.rights);
        Ok(ChatSummary {
            chat_id: chat_id.to_owned(),
            workspace_id: chat.binding.workspace_id.clone(),
            title: chat.title.clone(),
            agent: agent.summary(&chat.binding.agent_id),
            rights: permissions,
            audience_revision: chat.audience_revision,
            membership_generation,
            permission_generations: grant.visible_generations(permissions, workspace.is_manager(actor)),
        })
    }

    fn open_chat(&self, actor: Actor<'_>, chat_id: &str) -> Result<AccessResponse> {
        let chat = self.chats.get(chat_id).ok_or(Unavailable)?;
        let summary = self.chat_summary(actor, chat_id, chat)?;
        let readers = chat.readers(&self.workspaces[&chat.binding.workspace_id]);
        Ok(AccessResponse::Chat { chat: summary, readers })
    }

    fn workspace_summary(&self, actor: Actor<'_>, workspace_id: &str, workspace: &Workspace) -> Result<WorkspaceSummary> {
        let membership_generation = workspace.generation(actor.person_id)?;
        let managed = workspace.is_manager(actor);
        Ok(WorkspaceSummary {
            workspace_id: workspace_id.to_owned(),
            name: workspace.name.clone(),
            membership_generation,
            members: managed.then(|| workspace.members()),
            activity: Default::default(),
            default_agent: if managed {
                self.agents.get(&workspace.default_agent_id).map(|agent| agent.summary(&workspace.default_agent_id))
            } else {
                None
            },
            chats: self.chats.iter()
                .filter(|(_, chat)| chat.binding.workspace_id == workspace_id)
                .filter_map(|(id, chat)| self.chat_summary(actor, id, chat).ok())
                .collect(),
        })
    }

    fn inspect_agent(&self, actor: Actor<'_>, agent_id: &str) -> Result<AccessResponse> {
        let agent = self.agents.get(agent_id).ok_or(Unavailable)?;
        let workspace = self.workspaces.get(&agent.workspace_id).ok_or(Unavailable)?;
        let chats: Vec<_> = self.chats.iter().filter(|(_, chat)| chat.binding.agent_id == agent_id)
            .filter_map(|(id, chat)| self.chat_summary(actor, id, chat).ok()).collect();
        if chats.is_empty() && !workspace.is_manager(actor) {
            return Err(Unavailable);
        }
        Ok(AccessResponse::Agent { agent: agent.summary(agent_id), chats })
    }

    fn create_workspace(&mut self, actor: Actor<'_>, name: String, default_agent_name: String, profile_revision: Option<u64>) -> Result<AccessResponse> {
        if !actor.can_manage {
            return Err(Unavailable);
        }
        let profile_revision = profile_revision.filter(|value| *value != 0).ok_or(Unavailable)?;
        check_label(&name)?;
        check_label(&default_agent_name)?;
        let workspace_id = new_id();
        let default_agent_id = new_id();
        let agent = Agent { workspace_id: workspace_id.clone(), name: default_agent_name, revision: 1, profile_revision };
        let workspace = Workspace {
            owner_id: actor.person_id.to_owned(), name, default_agent_id: default_agent_id.clone(),
            membership_counter: 1, members: BTreeMap::from([(actor.person_id.to_owned(), 1)]),
        };
        self.agents.insert(default_agent_id, agent);
        self.workspaces.insert(workspace_id.clone(), workspace);
        Ok(AccessResponse::Workspace {
            workspace: self.workspace_summary(actor, &workspace_id, &self.workspaces[&workspace_id]).expect("new owner is a member"),
        })
    }

    fn create_chat(&mut self, actor: Actor<'_>, workspace_id: &str, agent_id: Option<&str>, title: String, allow_later_readers: bool) -> Result<AccessResponse> {
        let workspace = self.workspaces.get(workspace_id).ok_or(Unavailable)?;
        workspace.require_manager(actor)?;
        if !actor.rights.read {
            return Err(Unavailable);
        }
        let membership_generation = workspace.generation(actor.person_id)?;
        let agent_id = agent_id.unwrap_or(&workspace.default_agent_id);
        let agent = self.agents.get(agent_id).filter(|agent| agent.workspace_id == workspace_id).ok_or(Unavailable)?;
        check_label(&title)?;
        let chat_id = new_id();
        let chat = Chat {
            title,
            binding: Binding {
                binding_id: new_id(), workspace_id: workspace_id.to_owned(), agent_id: agent_id.to_owned(),
                session_id: new_id(), branch_id: new_id(), profile_revision: agent.profile_revision,
            },
            allow_later_readers, audience_revision: 1, access_revision: 1,
            grants: BTreeMap::from([(actor.person_id.to_owned(), Grant::new(ChatRights::ALL, 1, membership_generation, None))]),
        };
        self.chats.insert(chat_id.clone(), chat);
        Ok(self.open_chat(actor, &chat_id).expect("creator can read new chat"))
    }

    fn rename_agent(&mut self, actor: Actor<'_>, agent_id: String, name: String) -> Result<Outcome> {
        let agent = self.agents.get_mut(&agent_id).ok_or(Unavailable)?;
        self.workspaces.get(&agent.workspace_id).ok_or(Unavailable)?.require_manager(actor)?;
        check_label(&name)?;
        if agent.name == name {
            return Ok((self.inspect_agent(actor, &agent_id)?, Invalidation::default()));
        }
        agent.revision = advance(agent.revision)?;
        agent.name = name;
        Ok((
            self.inspect_agent(actor, &agent_id).expect("agent manager can inspect renamed agent"),
            Invalidation::default(),
        ))
    }

    fn create_invite(&mut self, actor: Actor<'_>, now: i64, workspace_id: String, recipient_id: String, expires_at: i64) -> Result<AccessResponse> {
        let workspace = self.workspaces.get(&workspace_id).ok_or(Unavailable)?;
        workspace.require_manager(actor)?;
        check_expiry(now, expires_at)?;
        if recipient_id.is_empty() || workspace.members.contains_key(&recipient_id) {
            return Err(Conflict);
        }
        let invite_id = new_id();
        let invite = Invite {
            workspace_id, issuer_id: actor.person_id.to_owned(), issuer_device_id: actor.device_id.to_owned(),
            recipient_id, expires_at, phase: InvitePhase::Issued, challenge: None,
        };
        let response = invite.view(&invite_id, workspace);
        self.invites.retain(|_, invite| invite.expires_at > now);
        self.invites.insert(invite_id, invite);
        Ok(response)
    }

    fn invite_context(&self, id: &str, now: i64) -> Result<(&Invite, &Workspace)> {
        let invite = self.invites.get(id).filter(|invite| invite.expires_at > now).ok_or(Unavailable)?;
        let workspace = self.workspaces.get(&invite.workspace_id).ok_or(Unavailable)?;
        if workspace.owner_id != invite.issuer_id || workspace.members.contains_key(&invite.recipient_id) {
            return Err(Unavailable);
        }
        Ok((invite, workspace))
    }

    fn bind_invite(&mut self, actor: Actor<'_>, now: i64, id: &str, facts: &AccessFacts<'_>) -> Result<AccessResponse> {
        let (invite, _) = self.invite_context(id, now)?;
        let challenge_id = facts.challenge_id.filter(|id| !id.is_empty()).ok_or(Unavailable)?;
        if !facts.issuer_is_current || invite.recipient_id != actor.person_id || invite.phase != InvitePhase::Issued {
            return Err(Unavailable);
        }
        let invite = self.invites.get_mut(id).expect("validated invite");
        invite.phase = InvitePhase::Bound;
        invite.challenge = Some(Challenge { id: challenge_id.to_owned(), device_id: actor.device_id.to_owned() });
        Ok(invite.view(id, &self.workspaces[&invite.workspace_id]))
    }

    fn read_invite(&self, actor: Actor<'_>, now: i64, id: &str, facts: &AccessFacts<'_>) -> Result<AccessResponse> {
        let (invite, workspace) = self.invite_context(id, now)?;
        if !workspace.is_manager(actor) && (!facts.issuer_is_current || !invite.is_viewing_recipient(actor, facts.challenge_id)) {
            return Err(Unavailable);
        }
        Ok(invite.view(id, workspace))
    }

    fn approve_invite(&mut self, actor: Actor<'_>, now: i64, id: &str, challenge_id: &str) -> Result<AccessResponse> {
        let (invite, workspace) = self.invite_context(id, now)?;
        workspace.require_manager(actor)?;
        if invite.issuer_device_id != actor.device_id || invite.phase != InvitePhase::Bound
            || !invite.challenge.as_ref().is_some_and(|challenge| challenge.id == challenge_id)
        {
            return Err(Unavailable);
        }
        let invite = self.invites.get_mut(id).expect("validated invite");
        invite.phase = InvitePhase::Approved;
        Ok(invite.view(id, &self.workspaces[&invite.workspace_id]))
    }

    fn claim_invite(&mut self, actor: Actor<'_>, now: i64, id: &str, facts: &AccessFacts<'_>) -> Result<AccessResponse> {
        let (invite, _) = self.invite_context(id, now)?;
        if !facts.issuer_is_current || invite.phase != InvitePhase::Approved || !invite.is_viewing_recipient(actor, facts.challenge_id) {
            return Err(Unavailable);
        }
        let invite = self.invites.get_mut(id).expect("validated invite");
        invite.phase = InvitePhase::Claimed;
        Ok(invite.view(id, &self.workspaces[&invite.workspace_id]))
    }

    fn join_workspace(&mut self, actor: Actor<'_>, now: i64, id: &str, facts: &AccessFacts<'_>) -> Result<AccessResponse> {
        let (invite, workspace) = self.invite_context(id, now)?;
        if !facts.issuer_is_current || invite.phase != InvitePhase::Claimed || invite.recipient_id != actor.person_id {
            return Err(Unavailable);
        }
        let generation = advance(workspace.membership_counter)?;
        let workspace_id = invite.workspace_id.clone();
        let workspace = self.workspaces.get_mut(&workspace_id).expect("validated workspace");
        workspace.membership_counter = generation;
        workspace.members.insert(actor.person_id.to_owned(), generation);
        self.invites.retain(|_, invite| invite.workspace_id != workspace_id || invite.recipient_id != actor.person_id);
        Ok(AccessResponse::Workspace {
            workspace: self.workspace_summary(actor, &workspace_id, &self.workspaces[&workspace_id]).expect("joined member can list workspace"),
        })
    }

    fn end_invite(&mut self, actor: Actor<'_>, now: i64, id: &str, facts: &AccessFacts<'_>, decline: bool) -> Result<AccessResponse> {
        let (invite, workspace) = self.invite_context(id, now)?;
        if decline {
            if !invite.is_viewing_recipient(actor, facts.challenge_id) {
                return Err(Unavailable);
            }
        } else {
            workspace.require_manager(actor)?;
        }
        self.invites.remove(id);
        Ok(AccessResponse::Updated {})
    }

    fn share_snapshot<'a, 'b>(
        &'a self,
        chat_id: &str,
        recipient_id: &str,
        rights: ChatRights,
        evidence: Option<ShareEvidence<'b>>,
    ) -> Result<ShareSnapshot<'a, 'b>> {
        let chat = self.chats.get(chat_id).ok_or(Unavailable)?;
        let workspace = self.workspaces.get(&chat.binding.workspace_id).ok_or(Unavailable)?;
        let agent = self.agents.get(&chat.binding.agent_id).filter(|agent| {
            agent.workspace_id == chat.binding.workspace_id && agent.profile_revision == chat.binding.profile_revision
        }).ok_or(Unavailable)?;
        let recipient_membership_generation = workspace.generation(recipient_id)?;
        if recipient_id == workspace.owner_id {
            return Err(Conflict);
        }
        if !rights.read {
            return Err(Invalid);
        }
        if let Some(grant) = chat.grants.get(recipient_id) {
            if grant.membership_generation == recipient_membership_generation
                && (grant.rights == rights || grant.rights.intersect(rights) != grant.rights)
            {
                return Err(Conflict);
            }
        }
        let evidence = evidence.filter(|evidence| {
            evidence.chat_id == chat_id && evidence.idle && evidence.contributors_consented
        }).ok_or(NotShareable)?;
        if !chat.allow_later_readers {
            return Err(NotShareable);
        }
        Ok(ShareSnapshot {
            chat, workspace, agent, evidence,
            stamp: PreviewStamp {
                history_tip: evidence.history_tip,
                audience_revision: chat.audience_revision,
                access_revision: chat.access_revision,
                recipient_membership_generation,
                agent_revision: agent.revision,
                funding_revision: evidence.funding_revision,
            },
        })
    }

    fn preview_share(
        &mut self,
        actor: Actor<'_>,
        now: i64,
        chat_id: &str,
        recipient_id: &str,
        rights: ChatRights,
        evidence: Option<ShareEvidence<'_>>,
    ) -> Result<AccessResponse> {
        self.authorize(actor, chat_id, ChatPermission::Manage, None)?;
        self.authorize(actor, chat_id, ChatPermission::Read, None)?;
        let snapshot = self.share_snapshot(chat_id, recipient_id, rights, evidence)?;
        let expires_at = now.checked_add(PREVIEW_SECONDS).ok_or(Invalid)?;
        let id = new_id();
        let preview = SharePreview {
            preview_id: id.clone(),
            workspace_id: snapshot.chat.binding.workspace_id.clone(),
            chat_id: chat_id.to_owned(),
            title: snapshot.chat.title.clone(),
            agent: snapshot.agent.summary(&snapshot.chat.binding.agent_id),
            issuer_id: actor.person_id.to_owned(),
            recipient_id: recipient_id.to_owned(),
            rights,
            readers: snapshot.chat.readers(snapshot.workspace),
            provider: snapshot.evidence.provider.to_owned(),
            funding: snapshot.evidence.funding.to_owned(),
            future_audience: FutureAudience::EntirePublishedHistory,
            stamp: snapshot.stamp,
        };
        self.shares.retain(|_, intent| {
            intent.expires_at > now
                && (intent.offered || intent.preview.chat_id != chat_id || intent.preview.recipient_id != recipient_id
                    || intent.issuer_device_id != actor.device_id)
        });
        self.shares.insert(id, ShareIntent {
            preview: preview.clone(),
            issuer_device_id: actor.device_id.to_owned(),
            expires_at,
            offered: false,
        });
        Ok(AccessResponse::SharePreview { preview })
    }

    fn offer_share(
        &mut self,
        actor: Actor<'_>,
        now: i64,
        chat_id: &str,
        preview_id: &str,
        expires_at: i64,
        evidence: Option<ShareEvidence<'_>>,
    ) -> Result<AccessResponse> {
        self.authorize(actor, chat_id, ChatPermission::Manage, None)?;
        self.authorize(actor, chat_id, ChatPermission::Read, None)?;
        let intent = self.share_intent(chat_id, preview_id, now)?;
        if intent.offered || intent.preview.issuer_id != actor.person_id || intent.issuer_device_id != actor.device_id {
            return Err(Unavailable);
        }
        check_expiry(now, expires_at)?;
        self.revalidate_share(intent, evidence)?;
        let intent = self.shares.get_mut(preview_id).expect("validated share preview");
        intent.offered = true;
        intent.expires_at = expires_at;
        Ok(AccessResponse::ShareOffer { preview: intent.preview.clone(), expires_at })
    }

    fn share_intent(&self, chat_id: &str, id: &str, now: i64) -> Result<&ShareIntent> {
        self.shares.get(id).filter(|intent| intent.expires_at > now && intent.preview.chat_id == chat_id).ok_or(Unavailable)
    }

    fn revalidate_share(&self, intent: &ShareIntent, evidence: Option<ShareEvidence<'_>>) -> Result<()> {
        let preview = &intent.preview;
        let current = self.share_snapshot(&preview.chat_id, &preview.recipient_id, preview.rights, evidence)
            .map_err(|_| Stale)?;
        if current.workspace.owner_id != preview.issuer_id || current.stamp != preview.stamp
            || current.evidence.provider != preview.provider || current.evidence.funding != preview.funding
        {
            return Err(Stale);
        }
        Ok(())
    }

    fn share_for_recipient(&self, actor: Actor<'_>, now: i64, chat_id: &str, offer_id: &str, facts: &AccessFacts<'_>) -> Result<&ShareIntent> {
        let intent = self.share_intent(chat_id, offer_id, now)?;
        if !intent.offered || intent.preview.recipient_id != actor.person_id || !actor.rights.read || !facts.issuer_is_current {
            return Err(Unavailable);
        }
        self.revalidate_share(intent, facts.share).map_err(|_| Unavailable)?;
        Ok(intent)
    }

    fn accept_share(&mut self, actor: Actor<'_>, now: i64, chat_id: &str, offer_id: &str, facts: &AccessFacts<'_>) -> Result<Outcome> {
        let intent = self.share_for_recipient(actor, now, chat_id, offer_id, facts)?;
        let mut change = self.chats[chat_id].prepare_grant_change(
            chat_id, actor.person_id, intent.preview.rights, intent.preview.stamp.recipient_membership_generation,
        )?;
        let intent = self.shares.remove(offer_id).expect("validated share offer");
        let preview = intent.preview;
        change.grant.as_mut().expect("accepted share grants Read").consent = Some(ShareConsent {
            preview_id: preview.preview_id,
            stamp: preview.stamp,
            rights: preview.rights,
            future_audience: preview.future_audience,
            provider: preview.provider,
            funding: preview.funding,
            issuer_device_id: intent.issuer_device_id,
            accepted_at: now,
        });
        let effect = self.apply_grant_change(change);
        self.shares.retain(|_, intent| intent.preview.chat_id != chat_id);
        Ok((
            self.open_chat(actor, chat_id).expect("recipient has accepted Read"),
            Invalidation { chats: vec![effect], ..Invalidation::default() },
        ))
    }

    fn end_share(&mut self, actor: Actor<'_>, now: i64, chat_id: &str, id: &str, decline: bool) -> Result<AccessResponse> {
        let intent = self.share_intent(chat_id, id, now)?;
        if decline {
            if !intent.offered || intent.preview.recipient_id != actor.person_id {
                return Err(Unavailable);
            }
        } else {
            self.authorize(actor, chat_id, ChatPermission::Manage, None)?;
        }
        self.shares.remove(id);
        Ok(AccessResponse::Updated {})
    }

    fn revoke_chat_rights(
        &mut self,
        actor: Actor<'_>,
        chat_id: &str,
        person_id: &str,
        grant_generation: u64,
        retain: ChatRights,
    ) -> Result<Outcome> {
        self.authorize(actor, chat_id, ChatPermission::Manage, None)?;
        let chat = &self.chats[chat_id];
        let workspace = &self.workspaces[&chat.binding.workspace_id];
        if workspace.owner_id == person_id {
            return Err(Unavailable);
        }
        let membership_generation = workspace.generation(person_id)?;
        let grant = chat.active_grant(person_id, membership_generation).ok_or(Unavailable)?;
        if grant.generation != grant_generation {
            return Err(Stale);
        }
        if (!retain.read && retain != ChatRights::default()) || grant.rights.intersect(retain) != retain {
            return Err(Invalid);
        }
        if grant.rights == retain {
            return Ok((AccessResponse::Updated {}, Invalidation::default()));
        }
        let change = chat.prepare_grant_change(chat_id, person_id, retain, membership_generation)?;
        let effect = self.apply_grant_change(change);
        self.shares.retain(|_, intent| intent.preview.chat_id != chat_id);
        Ok((AccessResponse::Updated {}, Invalidation { chats: vec![effect], ..Invalidation::default() }))
    }

    fn remove_member(&mut self, actor: Actor<'_>, workspace_id: &str, person_id: &str, membership_generation: u64) -> Result<Outcome> {
        let workspace = self.workspaces.get(workspace_id).ok_or(Unavailable)?;
        workspace.require_manager(actor)?;
        if person_id == workspace.owner_id {
            return Err(Unavailable);
        }
        if membership_generation != workspace.generation(person_id)? {
            return Err(Stale);
        }
        let changes = self.chats.iter()
            .filter(|(_, chat)| chat.binding.workspace_id == workspace_id && chat.grants.contains_key(person_id))
            .map(|(id, chat)| chat.prepare_grant_change(id, person_id, ChatRights::default(), membership_generation))
            .collect::<Result<Vec<_>>>()?;
        self.workspaces.get_mut(workspace_id).expect("validated workspace").members.remove(person_id);
        let chats = changes.into_iter().map(|change| self.apply_grant_change(change)).collect();
        self.invites.retain(|_, invite| invite.workspace_id != workspace_id || invite.recipient_id != person_id);
        self.shares.retain(|_, intent| {
            intent.preview.workspace_id != workspace_id
                || (intent.preview.recipient_id != person_id
                    && self.chats[&intent.preview.chat_id].access_revision == intent.preview.stamp.access_revision)
        });
        Ok((
            AccessResponse::Updated {},
            Invalidation {
                membership: Some(MembershipInvalidation {
                    workspace_id: workspace_id.to_owned(), person_id: person_id.to_owned(), membership_generation,
                }),
                chats,
            },
        ))
    }

    fn apply_grant_change(&mut self, change: GrantChange) -> ChatInvalidation {
        let effect = change.effect;
        let chat = self.chats.get_mut(&effect.chat_id).expect("validated chat");
        chat.audience_revision = effect.audience_revision;
        chat.access_revision = effect.access_revision;
        if let Some(mut grant) = change.grant {
            if grant.consent.is_none() {
                grant.consent = chat.grants.get_mut(&effect.person_id).and_then(|prior| prior.consent.take());
            }
            chat.grants.insert(effect.person_id.clone(), grant);
        } else {
            chat.grants.remove(&effect.person_id);
        }
        effect
    }
}

struct ShareSnapshot<'a, 'b> {
    chat: &'a Chat,
    workspace: &'a Workspace,
    agent: &'a Agent,
    evidence: ShareEvidence<'b>,
    stamp: PreviewStamp,
}

struct GrantChange {
    grant: Option<Grant>,
    effect: ChatInvalidation,
}

impl Workspace {
    fn members(&self) -> Vec<Member> {
        self.members.iter().map(|(person_id, generation)| Member {
            person_id: person_id.clone(), membership_generation: *generation,
        }).collect()
    }

    fn generation(&self, person_id: &str) -> Result<u64> {
        self.members.get(person_id).copied().ok_or(Unavailable)
    }

    fn is_manager(&self, actor: Actor<'_>) -> bool {
        actor.can_manage && self.owner_id == actor.person_id && self.members.contains_key(actor.person_id)
    }

    fn require_manager(&self, actor: Actor<'_>) -> Result<()> {
        self.is_manager(actor).then_some(()).ok_or(Unavailable)
    }
}

impl Agent {
    fn summary(&self, id: &str) -> AgentSummary {
        AgentSummary { agent_id: id.to_owned(), name: self.name.clone() }
    }
}

impl Chat {
    fn active_grant(&self, person_id: &str, membership_generation: u64) -> Option<&Grant> {
        self.grants.get(person_id).filter(|grant| grant.membership_generation == membership_generation)
    }

    fn readers(&self, workspace: &Workspace) -> Vec<Reader> {
        self.grants.iter().filter(|(person_id, grant)| {
            grant.rights.read && workspace.members.get(*person_id) == Some(&grant.membership_generation)
        }).map(|(person_id, grant)| Reader {
            person_id: person_id.clone(), rights: grant.rights, grant_generation: grant.generation,
        }).collect()
    }

    fn prepare_grant_change(&self, chat_id: &str, person_id: &str, rights: ChatRights, membership_generation: u64) -> Result<GrantChange> {
        let prior = self.active_grant(person_id, membership_generation);
        let old = prior.map_or(ChatRights::default(), |grant| grant.rights);
        let access_revision = advance(self.access_revision)?;
        let audience_changed = old.read != rights.read;
        let audience_revision = if audience_changed { advance(self.audience_revision)? } else { self.audience_revision };
        let lost_rights = ChatRights {
            read: old.read && !rights.read,
            discuss: old.discuss && !rights.discuss,
            prompt: old.prompt && !rights.prompt,
            answer: old.answer && !rights.answer,
        };
        Ok(GrantChange {
            grant: rights.read.then(|| Grant::new(rights, access_revision, membership_generation, prior)),
            effect: ChatInvalidation {
                chat_id: chat_id.to_owned(), person_id: person_id.to_owned(), audience_revision,
                audience_changed, access_revision, lost_rights,
            },
        })
    }
}

impl Grant {
    fn new(rights: ChatRights, generation: u64, membership_generation: u64, previous: Option<&Self>) -> Self {
        let generations = previous.map_or(PermissionGenerations::default(), |grant| grant.generations);
        let keep = |allowed: bool, old| {
            if !allowed {
                0
            } else if old != 0 {
                old
            } else {
                generation
            }
        };
        Self {
            rights, generation, membership_generation,
            consent: None,
            generations: PermissionGenerations {
                read: keep(rights.read, generations.read),
                discuss: keep(rights.discuss, generations.discuss),
                prompt: keep(rights.prompt, generations.prompt),
                answer: keep(rights.answer, generations.answer),
                manage: 0,
            },
        }
    }

    fn visible_generations(&self, effective: ChatRights, manages: bool) -> PermissionGenerations {
        PermissionGenerations {
            read: self.generations.read,
            discuss: if effective.discuss { self.generations.discuss } else { 0 },
            prompt: if effective.prompt { self.generations.prompt } else { 0 },
            answer: if effective.answer { self.generations.answer } else { 0 },
            manage: u64::from(manages),
        }
    }
}

impl Invite {
    fn is_viewing_recipient(&self, actor: Actor<'_>, challenge_id: Option<&str>) -> bool {
        self.recipient_id == actor.person_id
            && (self.phase == InvitePhase::Claimed || self.challenge.as_ref().is_some_and(|challenge| {
                actor.device_id == challenge.device_id && challenge_id == Some(challenge.id.as_str())
            }))
    }

    fn view(&self, id: &str, workspace: &Workspace) -> AccessResponse {
        AccessResponse::Invite { invite: InviteView {
            invite_id: id.to_owned(),
            workspace_id: self.workspace_id.clone(),
            workspace_name: workspace.name.clone(),
            issuer_id: self.issuer_id.clone(),
            recipient_id: self.recipient_id.clone(),
            challenge_id: self.challenge.as_ref().map(|challenge| challenge.id.clone()),
            phase: self.phase,
            expires_at: self.expires_at,
        } }
    }
}

fn new_id() -> String {
    Uuid::new_v4().simple().to_string()
}

fn advance(revision: u64) -> Result<u64> {
    revision.checked_add(1).ok_or(Conflict)
}

fn check_label(label: &str) -> Result<()> {
    if label.trim().is_empty() || label.len() > 240 || label.chars().any(char::is_control) {
        return Err(Invalid);
    }
    Ok(())
}

fn check_expiry(now: i64, expiry: i64) -> Result<()> {
    if expiry <= now || expiry.saturating_sub(now) > MAX_OFFER_SECONDS {
        return Err(Invalid);
    }
    Ok(())
}

#[cfg(test)]
#[path = "access/tests.rs"]
mod tests;
