use super::*;
use omp_core::collaboration::access::AccessAction::*;

const MIRA: Actor<'static> = Actor {
    person_id: "mira",
    device_id: "laptop",
    can_manage: true,
    rights: ChatRights::ALL,
};
const JULES: Actor<'static> = Actor {
    person_id: "jules",
    device_id: "jules-laptop",
    can_manage: false,
    rights: ChatRights::ALL,
};
const LEE: Actor<'static> = Actor {
    person_id: "lee",
    device_id: "lee-laptop",
    can_manage: false,
    rights: ChatRights::ALL,
};
const NOW: i64 = 10;
const EXPIRES: i64 = 120;

fn run(state: &mut AccessState, actor: Actor<'_>, action: AccessAction) -> AccessResponse {
    state.apply(actor, NOW, action, AccessFacts::default()).unwrap().0
}

fn workspace(state: &mut AccessState) -> WorkspaceSummary {
    let (AccessResponse::Workspace { workspace }, _) = state.apply(
        MIRA, NOW, CreateWorkspace { name: "Atlas".into(), default_agent_name: "Rowan".into() },
        AccessFacts { restricted_profile_revision: Some(1), ..AccessFacts::default() },
    ).unwrap() else { panic!("expected a new workspace") };
    workspace
}

fn create_chat(state: &mut AccessState, workspace_id: &str, title: &str, allow_later_readers: bool) -> ChatSummary {
    let AccessResponse::Chat { chat, .. } = run(state, MIRA, CreateRestrictedChat {
        workspace_id: workspace_id.into(), agent_id: None, title: title.into(), allow_later_readers,
    }) else { panic!("expected a new chat") };
    chat
}

fn create_invite(state: &mut AccessState, workspace_id: &str, recipient: Actor<'_>) -> String {
    let AccessResponse::Invite { invite } = run(state, MIRA, CreateInvite {
        workspace_id: workspace_id.into(), recipient_id: recipient.person_id.into(), expires_at: EXPIRES,
    }) else { panic!("expected an invitation") };
    invite.invite_id
}

fn invite_facts(challenge_id: Option<&str>) -> AccessFacts<'_> {
    AccessFacts { challenge_id, issuer_is_current: true, ..AccessFacts::default() }
}

fn claim_invite(state: &mut AccessState, invite_id: &str, recipient: Actor<'_>) {
    state.apply(recipient, NOW, BindInvite { invite_id: invite_id.into() }, invite_facts(Some("proof"))).unwrap();
    run(state, MIRA, ApproveInvite { invite_id: invite_id.into(), challenge_id: "proof".into() });
    state.apply(recipient, NOW, ClaimInvite { invite_id: invite_id.into() }, invite_facts(Some("proof"))).unwrap();
}

fn join(state: &mut AccessState, workspace_id: &str, recipient: Actor<'_>) -> WorkspaceSummary {
    let invite_id = create_invite(state, workspace_id, recipient);
    claim_invite(state, &invite_id, recipient);
    let (AccessResponse::Workspace { workspace }, _) = state.apply(
        recipient, NOW, JoinWorkspace { invite_id }, invite_facts(None),
    ).unwrap() else { panic!("expected membership") };
    workspace
}

fn share_facts(chat_id: &str) -> AccessFacts<'_> {
    AccessFacts {
        issuer_is_current: true,
        share: Some(ShareEvidence {
            chat_id, history_tip: HistoryTip { sequence: 4, revision: 8 }, idle: true,
            contributors_consented: true, provider: "Synthetic", funding: "No allowance", funding_revision: 5,
        }),
        ..AccessFacts::default()
    }
}

fn preview(state: &mut AccessState, chat_id: &str, recipient: Actor<'_>, rights: ChatRights) -> SharePreview {
    let (AccessResponse::SharePreview { preview }, _) = state.apply(MIRA, NOW, PreviewShare {
        chat_id: chat_id.into(), recipient_id: recipient.person_id.into(), rights,
    }, share_facts(chat_id)).unwrap() else { panic!("expected share preview") };
    preview
}

fn offer_action(chat_id: &str, preview_id: &str) -> AccessAction {
    OfferShare { chat_id: chat_id.into(), preview_id: preview_id.into(), expires_at: EXPIRES }
}

fn create_offer(state: &mut AccessState, chat_id: &str, recipient: Actor<'_>, rights: ChatRights) -> String {
    let preview = preview(state, chat_id, recipient, rights);
    state.apply(MIRA, NOW, offer_action(chat_id, &preview.preview_id), share_facts(chat_id)).unwrap();
    preview.preview_id
}

fn accept_action(chat_id: &str, offer_id: &str) -> AccessAction {
    AcceptShare { chat_id: chat_id.into(), offer_id: offer_id.into() }
}

fn share(state: &mut AccessState, chat_id: &str, recipient: Actor<'_>, rights: ChatRights) -> Invalidation {
    let id = create_offer(state, chat_id, recipient, rights);
    state.apply(recipient, NOW, accept_action(chat_id, &id), share_facts(chat_id)).unwrap().1
}

fn unavailable(state: &mut AccessState, actor: Actor<'_>, action: AccessAction, facts: AccessFacts<'_>) {
    assert_eq!(state.apply(actor, NOW, action, facts).err(), Some(Unavailable));
}

fn generation(state: &mut AccessState, chat_id: &str, person_id: &str) -> u64 {
    let AccessResponse::Chat { readers, .. } = run(state, MIRA, OpenChat { chat_id: chat_id.into() }) else {
        panic!("expected chat readers")
    };
    readers.iter().find(|reader| reader.person_id == person_id).unwrap().grant_generation
}

#[test]
fn catalogs_and_direct_opens_omit_the_unshared_chat_after_rename_and_restore() {
    let mut state = AccessState::default();
    let studio = workspace(&mut state);
    let home = workspace(&mut state);
    let rowan = studio.default_agent.unwrap();
    let release = create_chat(&mut state, &studio.workspace_id, "Release notes", true);
    let launch = create_chat(&mut state, &studio.workspace_id, "Launch review", true);
    create_chat(&mut state, &home.workspace_id, "Launch review", true);
    let release_binding = state.binding(&release.chat_id).unwrap();
    let launch_binding = state.binding(&launch.chat_id).unwrap();
    assert_ne!(release_binding.binding_id, launch_binding.binding_id);
    assert_ne!(release_binding.session_id, launch_binding.session_id);
    assert_ne!(release_binding.branch_id, launch_binding.branch_id);
    assert_eq!(release_binding.agent_id, launch_binding.agent_id);
    let release_session_id = release_binding.session_id.clone();
    assert!(join(&mut state, &studio.workspace_id, JULES).chats.is_empty());
    unavailable(&mut state, JULES, InspectAgent { agent_id: rowan.agent_id.clone() }, AccessFacts::default());
    let effect = share(&mut state, &release.chat_id, JULES, ChatRights::READ);
    assert!(effect.chats[0].audience_changed);
    assert_eq!(effect.chats[0].person_id, JULES.person_id);
    run(&mut state, MIRA, RenameAgent { agent_id: rowan.agent_id.clone(), name: "Rowan Updated".into() });
    let bytes = serde_json::to_vec(&state).unwrap();
    let mut state: AccessState = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(state.binding(&release.chat_id).unwrap().session_id, release_session_id);
    assert!(state.accepts_contributions(JULES, &release.chat_id));

    let AccessResponse::Catalog { workspaces } = run(&mut state, JULES, Catalog {}) else {
        panic!("expected catalog")
    };
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0].workspace_id, studio.workspace_id);
    assert_eq!(workspaces[0].chats.iter().map(|chat| chat.title.as_str()).collect::<Vec<_>>(), ["Release notes"]);
    assert!(workspaces[0].members.is_none());
    assert!(workspaces[0].default_agent.is_none());
    for (actor, expected) in [(JULES, vec!["Release notes"]), (MIRA, vec!["Launch review", "Release notes"])] {
        let AccessResponse::Agent { agent, chats } = run(&mut state, actor, InspectAgent { agent_id: rowan.agent_id.clone() }) else {
            panic!("expected agent links")
        };
        assert_eq!(agent.agent_id, rowan.agent_id);
        assert_eq!(agent.name, "Rowan Updated");
        let mut titles = chats.iter().map(|chat| chat.title.as_str()).collect::<Vec<_>>();
        titles.sort_unstable();
        assert_eq!(titles, expected);
    }
    for chat_id in [launch.chat_id, "missing-chat".into()] {
        unavailable(&mut state, JULES, OpenChat { chat_id }, AccessFacts::default());
    }
}

#[test]
fn immutable_lookups_follow_read_and_workspace_management_scope() {
    let mut state = AccessState::default();
    let studio = workspace(&mut state);
    let home = workspace(&mut state);
    let release = create_chat(&mut state, &studio.workspace_id, "Release notes", true);
    let launch = create_chat(&mut state, &studio.workspace_id, "Launch review", true);
    let membership = join(&mut state, &studio.workspace_id, JULES);
    join(&mut state, &studio.workspace_id, LEE);
    share(&mut state, &release.chat_id, JULES, ChatRights::READ);

    assert_eq!(state.readable_chats(JULES).collect::<Vec<_>>(), [release.chat_id.as_str()]);
    assert!(state.readable_chats(LEE).next().is_none());
    assert_eq!(
        state.readers(JULES, &release.chat_id).unwrap().iter()
            .map(|reader| reader.person_id.as_str()).collect::<Vec<_>>(),
        [JULES.person_id, MIRA.person_id],
    );
    for hidden in [launch.chat_id.as_str(), "missing"] {
        assert_eq!(state.readers(JULES, hidden), Err(Unavailable));
    }
    let no_read = Actor { rights: ChatRights::default(), ..JULES };
    assert!(state.readable_chats(no_read).next().is_none());
    assert_eq!(state.readers(no_read, &release.chat_id), Err(Unavailable));

    let members = state.managed_workspace(MIRA, &studio.workspace_id).unwrap();
    assert_eq!(members.iter().map(|member| member.person_id.as_str()).collect::<Vec<_>>(),
        [JULES.person_id, LEE.person_id, MIRA.person_id]);
    assert_eq!(members[0].membership_generation, membership.membership_generation);
    let owner_without_management = Actor { can_manage: false, ..MIRA };
    let unrelated_manager = Actor { can_manage: true, ..JULES };
    for actor in [JULES, owner_without_management, unrelated_manager] {
        for hidden in [studio.workspace_id.as_str(), "missing"] {
            assert_eq!(state.managed_workspace(actor, hidden), Err(Unavailable));
        }
    }

    assert!(state.chat_in_workspace(&launch.chat_id, &studio.workspace_id));
    assert!(!state.chat_in_workspace(&launch.chat_id, &home.workspace_id));
    assert!(!state.chat_in_workspace("missing", &studio.workspace_id));
}

#[test]
fn invitation_binds_recipient_device_and_exact_approver_before_separate_join() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let id = create_invite(&mut state, &workspace.workspace_id, JULES);
    let bind = || BindInvite { invite_id: id.clone() };
    let claim = || ClaimInvite { invite_id: id.clone() };
    let join = || JoinWorkspace { invite_id: id.clone() };
    let approve = |challenge: &str| ApproveInvite { invite_id: id.clone(), challenge_id: challenge.into() };
    let mira_phone = Actor { device_id: "mira-phone", ..MIRA };
    let jules_phone = Actor { device_id: "jules-phone", ..JULES };
    let issuer = state.issuer_for(&bind()).unwrap();
    assert_eq!((issuer.person_id, issuer.device_id), (MIRA.person_id, MIRA.device_id));
    unavailable(&mut state, LEE, bind(), invite_facts(Some("proof")));
    unavailable(&mut state, JULES, bind(), invite_facts(None));
    unavailable(&mut state, JULES, bind(), AccessFacts { challenge_id: Some("proof"), ..AccessFacts::default() });
    state.apply(JULES, NOW, bind(), invite_facts(Some("proof"))).unwrap();
    unavailable(&mut state, JULES, claim(), invite_facts(Some("proof")));
    unavailable(&mut state, mira_phone, approve("proof"), AccessFacts::default());
    unavailable(&mut state, MIRA, approve("wrong"), AccessFacts::default());
    run(&mut state, MIRA, approve("proof"));
    unavailable(&mut state, LEE, claim(), invite_facts(Some("proof")));
    unavailable(&mut state, jules_phone, claim(), invite_facts(Some("proof")));
    unavailable(&mut state, JULES, claim(), invite_facts(Some("wrong")));
    unavailable(&mut state, JULES, claim(), AccessFacts { challenge_id: Some("proof"), ..AccessFacts::default() });
    unavailable(&mut state, JULES, join(), invite_facts(None));
    state.apply(JULES, NOW, claim(), invite_facts(Some("proof"))).unwrap();
    unavailable(&mut state, JULES, claim(), invite_facts(Some("proof")));
    assert_eq!(run(&mut state, JULES, Catalog {}), AccessResponse::Catalog { workspaces: vec![] });
    unavailable(&mut state, LEE, join(), invite_facts(None));
    unavailable(&mut state, JULES, join(), AccessFacts::default());
    state.apply(jules_phone, NOW, join(), invite_facts(None)).unwrap();
    unavailable(&mut state, JULES, join(), invite_facts(None));
}

#[test]
fn expired_canceled_and_declined_invites_cannot_be_redeemed() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let expired = create_invite(&mut state, &workspace.workspace_id, JULES);
    claim_invite(&mut state, &expired, JULES);
    assert_eq!(state.apply(JULES, EXPIRES, JoinWorkspace { invite_id: expired }, invite_facts(None)).err(), Some(Unavailable));

    let canceled = create_invite(&mut state, &workspace.workspace_id, JULES);
    claim_invite(&mut state, &canceled, JULES);
    run(&mut state, MIRA, CancelInvite { invite_id: canceled.clone() });
    unavailable(&mut state, JULES, JoinWorkspace { invite_id: canceled }, invite_facts(None));

    let declined = create_invite(&mut state, &workspace.workspace_id, JULES);
    state.apply(JULES, NOW, BindInvite { invite_id: declined.clone() }, invite_facts(Some("proof"))).unwrap();
    state.apply(JULES, NOW, DeclineInvite { invite_id: declined.clone() }, invite_facts(Some("proof"))).unwrap();
    unavailable(&mut state, MIRA, ApproveInvite { invite_id: declined, challenge_id: "proof".into() }, AccessFacts::default());
}

#[test]
fn exact_preview_rejects_changed_history_policy_consent_and_name() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let chat = create_chat(&mut state, &workspace.workspace_id, "Release notes", true);
    let private = create_chat(&mut state, &workspace.workspace_id, "Owner only", false);
    assert!(state.accepts_contributions(MIRA, &private.chat_id));
    assert!(!state.accepts_contributions(JULES, &private.chat_id));
    join(&mut state, &workspace.workspace_id, JULES);
    let preview = preview(&mut state, &chat.chat_id, JULES, ChatRights::READ);
    assert_eq!(preview.stamp.history_tip, HistoryTip { sequence: 4, revision: 8 });
    assert_eq!(preview.readers.len(), 1);
    assert_eq!(preview.readers[0].person_id, MIRA.person_id);
    let offer = || offer_action(&chat.chat_id, &preview.preview_id);
    let original = share_facts(&chat.chat_id).share.unwrap();
    let cases = [
        ShareEvidence { history_tip: HistoryTip { sequence: 4, revision: 9 }, ..original },
        ShareEvidence { history_tip: HistoryTip { sequence: 5, revision: 8 }, ..original },
        ShareEvidence { funding_revision: 6, ..original },
        ShareEvidence { funding: "Different allowance", ..original },
        ShareEvidence { provider: "Another provider", ..original },
        ShareEvidence { idle: false, ..original },
        ShareEvidence { contributors_consented: false, ..original },
        ShareEvidence { chat_id: &private.chat_id, ..original },
    ];
    for changed in cases {
        assert_eq!(state.apply(MIRA, NOW, offer(), AccessFacts { share: Some(changed), ..AccessFacts::default() }).err(), Some(Stale));
    }
    assert_eq!(state.apply(MIRA, NOW, PreviewShare {
        chat_id: private.chat_id.clone(), recipient_id: JULES.person_id.into(), rights: ChatRights::READ,
    }, share_facts(&private.chat_id)).err(), Some(NotShareable));
    for name in ["Temporary", "Rowan"] {
        run(&mut state, MIRA, RenameAgent { agent_id: chat.agent.agent_id.clone(), name: name.into() });
    }
    assert_eq!(state.apply(MIRA, NOW, offer(), share_facts(&chat.chat_id)).err(), Some(Stale));
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Read, None), Err(Unavailable));
}

#[test]
fn stale_share_offer_and_wrong_subject_do_not_disclose_title_or_change_access() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let chat = create_chat(&mut state, &workspace.workspace_id, "Release notes", true);
    join(&mut state, &workspace.workspace_id, JULES);
    join(&mut state, &workspace.workspace_id, LEE);
    let offer = create_offer(&mut state, &chat.chat_id, JULES, ChatRights::READ);
    let read = || ReadShareOffer { chat_id: chat.chat_id.clone(), offer_id: offer.clone() };
    let accept = || accept_action(&chat.chat_id, &offer);
    let issuer = state.issuer_for(&accept()).unwrap();
    assert_eq!((issuer.person_id, issuer.device_id), (MIRA.person_id, MIRA.device_id));
    unavailable(&mut state, LEE, read(), share_facts(&chat.chat_id));
    unavailable(&mut state, LEE, accept(), share_facts(&chat.chat_id));
    let mut stale = share_facts(&chat.chat_id);
    stale.share.as_mut().unwrap().history_tip.revision += 1;
    unavailable(&mut state, JULES, read(), stale);
    let mut stale = share_facts(&chat.chat_id);
    stale.share.as_mut().unwrap().history_tip.revision += 1;
    unavailable(&mut state, JULES, accept(), stale);
    let mut revoked = share_facts(&chat.chat_id);
    revoked.issuer_is_current = false;
    unavailable(&mut state, JULES, read(), revoked);
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Read, None), Err(Unavailable));
    share(&mut state, &chat.chat_id, LEE, ChatRights::READ);
    unavailable(&mut state, JULES, read(), share_facts(&chat.chat_id));
    unavailable(&mut state, JULES, accept(), share_facts(&chat.chat_id));
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Read, None), Err(Unavailable));
    share(&mut state, &chat.chat_id, JULES, ChatRights::READ);
    assert!(state.authorize(JULES, &chat.chat_id, ChatPermission::Read, None).is_ok());
}

#[test]
fn revoking_prompt_preserves_other_rights_and_prompt_regrant_fences_the_old_generation() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let chat = create_chat(&mut state, &workspace.workspace_id, "Release notes", true);
    join(&mut state, &workspace.workspace_id, JULES);
    share(&mut state, &chat.chat_id, JULES, ChatRights::ALL);
    let stamp = |state: &AccessState, permission| state.authorize(JULES, &chat.chat_id, permission, None).unwrap();
    let prompt = stamp(&state, ChatPermission::Prompt);
    let surviving = [ChatPermission::Read, ChatPermission::Discuss, ChatPermission::Answer].map(|permission| (permission, stamp(&state, permission)));
    let grant_generation = generation(&mut state, &chat.chat_id, JULES.person_id);
    let (_, effect) = state.apply(MIRA, NOW, RevokeChatRights {
        chat_id: chat.chat_id.clone(), person_id: JULES.person_id.into(), grant_generation,
        retain: ChatRights { prompt: false, ..ChatRights::ALL },
    }, AccessFacts::default()).unwrap();
    let changed = &effect.chats[0];
    assert!(!changed.audience_changed);
    assert_eq!(changed.audience_revision, prompt.audience_revision);
    assert_eq!(changed.lost_rights, ChatRights { prompt: true, ..ChatRights::default() });
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Prompt, Some(prompt)), Err(Unavailable));
    for (permission, stamp) in surviving {
        assert_eq!(state.authorize(JULES, &chat.chat_id, permission, Some(stamp)), Ok(stamp));
    }
    share(&mut state, &chat.chat_id, JULES, ChatRights::ALL);
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Prompt, Some(prompt)), Err(Stale));
    let limited = Actor { rights: ChatRights::READ, ..JULES };
    assert_eq!(state.authorize(limited, &chat.chat_id, ChatPermission::Prompt, None), Err(Unavailable));
    assert_eq!(state.authorize(JULES, &chat.chat_id, ChatPermission::Manage, None), Err(Unavailable));
    assert!(state.accepts_contributions(JULES, &chat.chat_id));
}

#[test]
fn revoking_one_chat_invalidates_its_composer_without_removing_workspace_membership() {
    let mut state = AccessState::default();
    let workspace = workspace(&mut state);
    let release = create_chat(&mut state, &workspace.workspace_id, "Release notes", true);
    let launch = create_chat(&mut state, &workspace.workspace_id, "Launch review", true);
    let membership = join(&mut state, &workspace.workspace_id, JULES);
    share(&mut state, &release.chat_id, JULES, ChatRights::ALL);
    share(&mut state, &launch.chat_id, JULES, ChatRights::READ);
    let owner = state.authorize(MIRA, &release.chat_id, ChatPermission::Discuss, None).unwrap();
    let launch_stamp = state.authorize(JULES, &launch.chat_id, ChatPermission::Read, None).unwrap();
    let grant_generation = generation(&mut state, &release.chat_id, JULES.person_id);
    let (_, effect) = state.apply(MIRA, NOW, RevokeChatRights {
        chat_id: release.chat_id.clone(), person_id: JULES.person_id.into(), grant_generation,
        retain: ChatRights::default(),
    }, AccessFacts::default()).unwrap();
    assert!(effect.membership.is_none());
    assert_eq!(state.authorize(MIRA, &release.chat_id, ChatPermission::Discuss, Some(owner)), Err(Stale));
    assert_eq!(state.authorize(JULES, &launch.chat_id, ChatPermission::Read, Some(launch_stamp)), Ok(launch_stamp));
    unavailable(&mut state, JULES, OpenChat { chat_id: release.chat_id }, AccessFacts::default());
    let AccessResponse::Catalog { workspaces } = run(&mut state, JULES, Catalog {}) else {
        panic!("expected catalog")
    };
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0].membership_generation, membership.membership_generation);
    assert_eq!(workspaces[0].chats.iter().map(|chat| chat.title.as_str()).collect::<Vec<_>>(), ["Launch review"]);
}

#[test]
fn removed_members_lose_all_grants_and_offers_but_can_rejoin_without_restoring_them() {
    let mut state = AccessState::default();
    let studio = workspace(&mut state);
    let home = workspace(&mut state);
    let release = create_chat(&mut state, &studio.workspace_id, "Release notes", true);
    let launch = create_chat(&mut state, &studio.workspace_id, "Launch review", true);
    let other = create_chat(&mut state, &home.workspace_id, "Home chat", true);
    let old_member = join(&mut state, &studio.workspace_id, JULES);
    join(&mut state, &home.workspace_id, JULES);
    share(&mut state, &release.chat_id, JULES, ChatRights::ALL);
    share(&mut state, &other.chat_id, JULES, ChatRights::READ);
    let grant = generation(&mut state, &release.chat_id, JULES.person_id);
    let stamp = state.authorize(JULES, &release.chat_id, ChatPermission::Read, None).unwrap();
    let pending = create_offer(&mut state, &launch.chat_id, JULES, ChatRights::READ);
    let remove = || RemoveMember {
        workspace_id: studio.workspace_id.clone(), person_id: JULES.person_id.into(), membership_generation: old_member.membership_generation,
    };
    let (_, effect) = state.apply(MIRA, NOW, remove(), AccessFacts::default()).unwrap();
    let membership = effect.membership.unwrap();
    assert_eq!((membership.workspace_id, membership.person_id, membership.membership_generation),
        (studio.workspace_id.clone(), JULES.person_id.to_owned(), old_member.membership_generation));
    assert_eq!(effect.chats.len(), 1);
    assert_eq!(effect.chats[0].chat_id, release.chat_id);
    assert_eq!(effect.chats[0].lost_rights, ChatRights::ALL);
    assert!(effect.chats[0].audience_changed);
    unavailable(&mut state, JULES, OpenChat { chat_id: release.chat_id.clone() }, AccessFacts::default());
    assert!(state.authorize(JULES, &other.chat_id, ChatPermission::Read, None).is_ok());
    let new_member = join(&mut state, &studio.workspace_id, JULES);
    assert!(new_member.chats.is_empty());
    assert_ne!(new_member.membership_generation, old_member.membership_generation);
    unavailable(&mut state, JULES, accept_action(&launch.chat_id, &pending), share_facts(&launch.chat_id));
    assert_eq!(state.apply(MIRA, NOW, remove(), AccessFacts::default()).err(), Some(Stale));
    share(&mut state, &release.chat_id, JULES, ChatRights::ALL);
    assert_eq!(state.authorize(JULES, &release.chat_id, ChatPermission::Read, Some(stamp)), Err(Stale));
    assert_eq!(state.apply(MIRA, NOW, RevokeChatRights {
        chat_id: release.chat_id, person_id: JULES.person_id.into(), grant_generation: grant, retain: ChatRights::default(),
    }, AccessFacts::default()).err(), Some(Stale));
}

#[test]
fn access_wire_rejects_injected_identity_scope_and_private_conversion() {
    for text in [
        r#"{"kind":"catalog","person_id":"mira"}"#,
        r#"{"kind":"claim_invite","invite_id":"invite","device_id":"laptop"}"#,
        r#"{"kind":"accept_share","chat_id":"chat","offer_id":"offer","audience_revision":1}"#,
        r#"{"kind":"create_restricted_chat","workspace_id":"ws","title":"new","allow_later_readers":true,"session_id":"private"}"#,
        r#"{"kind":"convert_private_chat","session_id":"private"}"#,
        r#"{"kind":"preview_share","chat_id":"chat","recipient_id":"jules","rights":{"read":true,"discuss":false,"prompt":false,"answer":false,"manage":true}}"#,
    ] {
        assert!(serde_json::from_str::<AccessAction>(text).is_err(), "accepted {text}");
    }
    let action: AccessAction = serde_json::from_str(r#"{"kind":"open_chat","chat_id":"chat"}"#).unwrap();
    assert_eq!(action.chat_id(), Some("chat"));
}
