# omp-companion — Architecture & Protocol Brief

**Date:** 2026-12-20
**Verified against:** Oh My Pi `19.8.2` (`ArborealML/oh-my-pi`, `arboreal` branch)

---

## 1. What OMP 19.8.2 Already Provides (Verified from Source)

### 1.1 Why NOT OMP Desktop (*Tern*) / TSP
- **Tern** (`stencil.so/tern`, built by Stencil Labs) is **closed-source** (Rust desktop app + iOS/iPadOS companion; no open-source Android client to fork).
- Its wire protocol, **Tern Surface Protocol (TSP)** (`packages/wire/src/tsp.ts`), defines 52 semantic UI node kinds (`md`, `code`, `diff`, `math`, `chart`, `picker`, `prefs`, `tool`, `agent`, `editor`, `shell`, plus embedded CSS stylesheets over PTY APC escapes). Implementing a full TSP engine from scratch is disproportionate for a companion client.

### 1.2 Why NOT `omp --mode rpc` for primary driving
- `omp --mode rpc` (`docs/rpc.md`) is designed for a client that owns headless OMP subprocesses. It cannot co-drive an already-running interactive tmux/SSH terminal TUI session simultaneously.

### 1.3 Recommended Wire Layer: OMP Collab (`@oh-my-pi/pi-wire`) + Local Host Registry
OMP 19.8.2 already ships an end-to-end encrypted, multi-client session-sharing protocol and a local discovery registry specifically designed for external dashboards and bridges (`docs/collab.md`):

1. **Auto-hosting every session:**
   - Setting `collab.autoStart: "control"` and `collab.relayUrl: "wss://<your-tailscale-relay>"` causes every interactive OMP session to host an E2EE Collab room automatically and publish a private Unix-socket entry under `~/.omp/run/collab-hosts`.
2. **Local session discovery & link minting:**
   - `omp collab list --json` returns `{"version": 1, "hosts": [...]}` across all terminals/projects on the host, with:
     - `instanceId` (stable per OMP process), `generation` (bumps on `/new`, `/resume`, `/fork`), `pid`, `sessionId`, `name`, `cwd`, `model`, `startedAt`, `participants`, `connected`, `access` (`"view" | "control"`)
     - `busy`: `true` while a turn is streaming/running tools, `false` when idle (`true -> false` edge signals turn stop)
     - `inputRequired`: `boolean`
     - `inputKind`: `"approval" | "ask" | "dialog" | null`
   - `omp collab link <instanceId> --json` mints a generation-checked full-control link (`https://<relay>/#<roomId>.<key>` where `<key>` is 48 bytes base64url: 32-byte AES-256-GCM key + 16-byte write token).
   - Direct Unix-socket IPC (`~/.omp/run/collab-hosts`) supports the exact same authenticated newline-delimited JSON `snapshot` and `link` operations without shelling out per poll.
3. **Collab guest capabilities (`packages/wire/src/index.ts`, `packages/collab-web/src/lib/client.ts`):**
   - Full back-transcript snapshot + live streaming entries, assistant text/thinking deltas, tool calls, notices, and status/context/cost updates.
   - Prompting and interrupting (`Esc`).
   - Subagent Agent Hub control: live roster, steering/chat, kill, revive, on-demand subagent transcripts.
   - Answering host interactive dialogs (`select` / `editor` — covers `ask` questions, tool approvals, and plan reviews); the first answer from either local terminal or a writable guest settles the dialog and dismisses the others.
   - **Reference implementation:** `packages/collab-web/src/lib/client.ts`, `packages/collab-web/src/lib/socket.ts`, `packages/collab-web/src/components/shell/AskOptions.tsx`, and `packages/collab-web/src/components/shell/Composer.tsx` in `ArborealML/oh-my-pi`.
4. **Known Collab gaps (optional future enhancements on `ArborealML/oh-my-pi` `arboreal` branch):**
   - Host-only slash commands (`/model`, `/compact`, `/resume`, `/branch`) are currently blocked for Collab guests by default.
   - Starting a *brand-new* OMP session remotely requires the host control plane (e.g., spawning `omp` inside a managed tmux window/session).
   - The collab host registry intentionally omits prompt text/question previews/error details — those come from the optional tiny `omp-notify` OMP extension hook.

---

## 2. Decoupled System Architecture

Keep the **Host Control Plane** completely independent of the UI framework so the client toolkit choice (Flutter vs. Avalonia) never locks in the server protocol:

```text
Linux Dev Host (on Tailscale)
├── Live OMP sessions (tmux / SSH / interactive)
│   ├── collab.autoStart = "control"  --> ~/.omp/run/collab-hosts (Unix sockets)
│   │                                 --> Self-hosted Collab WS Relay (wss://<tailscale-host>)
│   ├── omp-auto-approve (separate repo) --> auto-approves safe tools, escalates risky ones
│   └── omp-notify (tiny companion hook extension)
│       ├── Captures rich payloads (ask question text, approval summary, plan title, error text)
│       ├── Stores per-session notification policy (/notify all|input|errors|off, minDurationMs)
│       └── Pushes events to local omp-hub daemon over Unix socket / localhost HTTP
│
└── omp-hub (Host Control Plane daemon, Tailscale-only)
    ├── Watches ~/.omp/run/collab-hosts + omp-notify events
    ├── Tracks state transitions (busy->idle, inputRequired, errors, host exit)
    ├── Applies per-session & global notification rules + dedup/debounce
    ├── HTTP/JSON + SSE/WebSocket API over Tailscale:
    │   ├── GET  /api/sessions                 (live sessions + state + notify prefs)
    │   ├── PATCH /api/sessions/:id/notify     (toggle per-session notifications from mobile)
    │   ├── POST /api/sessions/:id/link        (mint fresh Collab E2EE room link)
    │   ├── POST /api/sessions                 (optional: spawn new tmux OMP session in repo)
    │   └── GET  /api/events                   (real-time notification/state stream)
    └── Optional push adapters (direct Tailscale WS/SSE foreground service, ntfy/UnifiedPush, Web Push)

Client App (Android / iOS / Desktop / Web — Flutter or Avalonia)
├── Session Hub screen (live list of OMP sessions, busy/waiting badges, per-session notify toggles)
├── Background Notification Service (Android foreground service over Tailscale SSE/WS — zero FCM)
├── Native Collab E2EE Session View (AES-256-GCM WebSocket directly to Collab relay using minted link)
│   ├── Streaming transcript (Markdown, code blocks, diffs, tool cards, Mermaid/images)
│   ├── Interactive prompt composer, interrupt (Esc), quick-answer cards (ask / approval / plan)
│   └── Subagent Agent Hub drawer
└── Deep link: tapping Android notification opens directly into the waiting session
```

---

## 3. Notification Requirements

Must support all stop/wait events and be **configurable per-session** (both from `/notify` inside OMP and from the companion UI):

| Event | Trigger source | Default | Payload |
| --- | --- | --- | --- |
| Agent asks a question | `omp-notify` (`tool_execution_start` on `ask`) + registry `inputKind: "ask"` | On (high priority) | Session name, project, question preview, deep link |
| Tool approval escalated | `omp-notify` (`tool_approval_requested` not resolved by `omp-auto-approve`) + registry `inputKind: "approval"` | On (high priority) | Session name, tool name, summary, deep link |
| Plan ready for review | `omp-notify` (`plan_review_requested`) | On (high priority) | Session name, project, plan title, deep link |
| Interactive console wait | `omp-notify` / registry `inputKind: "dialog"` (`pty` wait) | On | Session name, prompt/summary, deep link |
| Agent stops on error | `omp-notify` (`agent_end` with error stopReason) | On (high priority) | Session name, error summary, deep link |
| Turn completed | `omp-notify` (`agent_end` main session) + registry `busy: true -> false` | On (configurable min duration, e.g. `>= 15s`) | Session name, duration, brief last-line preview |

Subagent turns should **not** trigger standalone notifications unless they escalate a human-blocking approval/question.

---

## 4. Client Framework Trade-Offs: Flutter vs. Avalonia

The owner wants a portable client targeting **Android, iOS, Desktop (Linux/macOS/Windows), and Web**, choosing between **Flutter** and **Avalonia**:

| Criterion | Flutter (Dart) | Avalonia UI (C# / .NET) |
| --- | --- | --- |
| **Android & iOS UX** | First-class (Impeller/Skia, native keyboard/IME handling, smooth scrolling, strong text selection). | Supported (`Avalonia.Android` / `Avalonia.iOS`), but mobile keyboard/IME, scrolling feel, and text-selection ergonomics require more custom work. |
| **Desktop (Linux/Win/macOS)** | Strong native binaries across all three. | Very strong (especially Linux/Windows); native C#/.NET ecosystem. |
| **Web target** | CanvasKit / Skia Wasm — works well, heavier bundle & slightly non-native browser text selection. | Browser Wasm — large cold-load payload (~10–25 MB) and weaker mobile-browser UX. |
| **Android background notifications (Tailscale, no FCM)** | Mature plugins (`flutter_local_notifications`, `flutter_background_service`, `unifiedpush`) with straightforward Kotlin channel glue. | Direct C# bindings to `Android.App.NotificationManager` & foreground `Service`; works cleanly but less turnkey ecosystem. |
| **Crypto (AES-256-GCM for Collab E2EE)** | Clean via `cryptography` / native BoringSSL/PlatformCrypto. | Built-in `System.Security.Cryptography.AesGcm` (excellent, zero deps). |
| **Rich Markdown, code diffs, Mermaid, images** | Good Markdown & syntax highlighters; Mermaid/KaTeX typically use a lightweight WebView or SVG renderer. | Limited off-the-shelf rich Markdown/diff/Mermaid controls; likely requires custom Skia rendering or embedded WebView. |
| **Owner stack alignment** | New language (Dart), fast UI iteration. | Direct match with owner's C#/.NET experience. |

**Recommendation for the next session:**
1. Build the **Host Control Plane (`omp-hub` + `omp-notify`)** first — it is framework-agnostic and immediately testable with `curl` / CLI / existing `collab-web`.
2. Align with the owner on **Flutter vs. Avalonia** (default recommendation: **Flutter** for Android-first + iOS/Desktop/Web parity, unless staying in C#/.NET is a hard preference) before scaffolding `client/`.
