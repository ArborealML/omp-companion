# omp-companion

Cross-platform companion app and local host control plane for driving live **Oh My Pi (OMP)** sessions over **Tailscale**, with reliable mobile notifications (starting with Android) and portability to **Android, iOS, Desktop, and Web**.

> **Status:** Repository initialized with verified OMP 19.8.2 protocol research, architecture notes ([ARCHITECTURE.md](./ARCHITECTURE.md)), and an agent handoff brief ([HANDOFF.md](./HANDOFF.md)). Implementation is ready to be picked up in a dedicated session after final UI framework selection (**Flutter** vs. **Avalonia**).

## Goals

- **Live session driving over Tailscale:** Attach to already-running interactive OMP terminal/tmux sessions on a Linux host without killing or replacing the terminal view — read streaming transcripts, tool calls, diffs, Mermaid diagrams, and images; send prompts and interrupts; manage subagents (Agent Hub); and answer interactive `ask` questions, escalated tool approvals, and plan reviews.
- **Reliable Android notifications (per-session configurable):** Immediate push/local notifications when OMP stops or waits on the operator:
  - Agent asks a question (`ask` tool)
  - Tool approval escalated to human (not auto-approved by `omp-auto-approve`)
  - Plan ready for review (`plan_review_requested`)
  - Agent finishes a turn (with optional minimum duration threshold)
  - Agent stops on an error
  - Any additional actionable wait/stop states (e.g., interactive PTY console wait)
  - Tapping a notification opens directly into the waiting OMP session.
- **Local-first / Tailscale-first:** No third-party cloud relay, analytics, or mandatory Google FCM dependency (Tailscale SSE/WebSocket foreground service on Android, optional UnifiedPush/ntfy/Web Push fallback).
- **Portable client:** Target **Flutter** or **Avalonia** (see [ARCHITECTURE.md](./ARCHITECTURE.md#4-client-framework-trade-offs-flutter-vs-avalonia)) backed by a clean, toolkit-agnostic host control plane.

## Arbalest on Windows: brightness flicker with G-SYNC

If the whole display changes brightness when you hover over buttons or move the
text cursor with the arrow keys, try excluding just `arbalest.exe` from G-SYNC.
This leaves global G-SYNC and other applications alone. Avoid forcing **Fixed
Refresh**: it can cause flicker when moving the mouse over other windows.

From the repository root in 64-bit Windows PowerShell with the NVIDIA driver installed:

```powershell
.\scripts\Set-ArbalestGSyncExclusion.ps1 -WhatIf  # preview without saving
.\scripts\Set-ArbalestGSyncExclusion.ps1
```

Fully quit and reopen Arbalest. Check button hover, cursor movement and mouse
movement with another app focused. The script won't overwrite an existing
NVIDIA profile. To undo, run `.\scripts\Set-ArbalestGSyncExclusion.ps1 -Remove`
and restart Arbalest. This removes only the unmodified profile created by the script.

## Related ArborealML repositories

- `ArborealML/oh-my-pi` — Local-first OMP fork (`main`: upstream minus telemetry; `arboreal`: enhancements including Mermaid/image rendering in `collab-web`).
- `ArborealML/omp-antigravity` — Local Google Antigravity ACP extension for OMP.
- `ArborealML/omp-auto-approve` — Standalone model-backed tool auto-approval extension for OMP (escalates risky/ambiguous tool calls to human/companion).
