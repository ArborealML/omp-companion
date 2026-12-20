# Agent Handoff: Implementing `omp-companion`

This repository was initialized from an earlier design conversation in `omp-antigravity`. Read [README.md](./README.md) and [ARCHITECTURE.md](./ARCHITECTURE.md) first, then proceed with owner alignment and implementation.

## Local Environment Context (Discover, Don't Assume)

- **OMP installation:** Oh My Pi `19.8.2`, built from local fork `~/src/arboreal/oh-my-pi` (`ArborealML/oh-my-pi`, `arboreal` branch).
  - Key reference files in `~/src/arboreal/oh-my-pi`:
    - `docs/collab.md` — Collab protocol, `collab.autoStart`, `~/.omp/run/collab-hosts` IPC, `omp collab list --json`, `omp collab link`
    - `packages/wire/src/index.ts` — canonical `GuestFrame`, `HostFrame`, `SessionEntry`, `COLLAB_PROTO`, envelope constants
    - `packages/collab-web/src/lib/client.ts` & `socket.ts` — reference AES-256-GCM Collab guest implementation
    - `packages/coding-agent/src/collab/registry.ts` — host-side Unix-socket registry format (`snapshot` / `link`)
    - `packages/coding-agent/src/extensibility/extensions/types.ts` — `tool_approval_requested`, `plan_review_requested`, `agent_end`, `tool_execution_start`
- **Existing OMP config (`~/.omp/agent/config.yml`):** Already has a Tailscale `collab.relayUrl` configured (currently `collab.autoStart: "off"`). Inspect where the Tailscale Collab relay runs on this host before designing `omp-hub` deployment/ports so they coexist cleanly.
- **Sibling extensions:**
  - `~/src/arboreal/omp-antigravity` (`ArborealML/omp-antigravity`)
  - `~/src/arboreal/omp-auto-approve` (`ArborealML/omp-auto-approve`) — handles automatic tool approval via `@approval` role; only escalated approvals should trigger companion notifications.

## Decisions to Confirm with the Owner First

1. **Client framework:** **Flutter** vs. **Avalonia** (see trade-off table in [ARCHITECTURE.md](./ARCHITECTURE.md#4-client-framework-trade-offs-flutter-vs-avalonia)). Check what SDKs (Flutter/Android SDK/.NET SDK) are already installed on the host.
2. **Relay & `omp-hub` hosting:** Confirm where the existing Tailscale Collab relay runs (reverse proxy / Caddy / Tailscale Serve) so `omp-hub` can sit alongside it cleanly over HTTPS/WSS on Tailscale.
3. **Notification transport on Android:**
   - Direct Tailscale WebSocket/SSE Android foreground service (100% private, zero FCM), and/or
   - UnifiedPush / self-hosted `ntfy` fallback when backgrounded aggressively by Android Doze.
4. **Remote host-only commands:** Whether to keep stock Collab guest permissions initially, or also add opt-in Tailscale-owner permissions on `ArborealML/oh-my-pi` (`arboreal` branch) for `/model`, `/compact`, `/resume`, and spawning new tmux OMP sessions.

## Suggested Milestone Order

1. **Milestone 1 — Host Control Plane (`hub/` + `omp-notify` extension):**
   - Implement `omp-notify` OMP extension (hooks `ask`, escalated `tool_approval_requested`, `plan_review_requested`, `agent_end` errors/completions; per-session `/notify` command + state).
   - Implement `omp-hub` daemon (watches `~/.omp/run/collab-hosts` + receives `omp-notify` events; serves `/api/sessions`, `/api/sessions/:id/notify`, `/api/sessions/:id/link`, `/api/events` SSE/WS over Tailscale).
   - Validate live against real local OMP sessions (`collab.autoStart: "control"`).
2. **Milestone 2 — Client Protocol Core (Flutter or Avalonia):**
   - Implement `omp-hub` REST + SSE/WS client and session list screen with per-session notification toggles.
   - Implement native AES-256-GCM Collab WebSocket client matching `packages/wire/src/index.ts` and validate against `packages/collab-web`'s mock host and a live local OMP session.
3. **Milestone 3 — Android Notifications & Deep-Link Driving:**
   - Wire Android notification service (listening on `/api/events`, distinct notification channels for `input-required` vs `completed` vs `error`, tap-to-open directly into the session).
   - Implement transcript view, tool cards, `ask`/approval/plan interactive response cards, composer + interrupt, and Agent Hub drawer.
4. **Milestone 4 — Multi-Platform Packaging:**
   - Verify builds on Android (APK), Linux Desktop, Web, and iOS project readiness.
