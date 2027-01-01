# omp-companion

This repository contains [Arbalest Hub](hub/) and the [shared Rust code](core/) for Arbalest 0.2.87. The hub connects clients to local Oh My Pi (OMP) sessions. The desktop app and the CLI are separate programs. The architecture and handoff notes describe the original proposal.

## Build the hub

Install Git, rustup and a C/C++ toolchain. On Windows, install Visual Studio Build Tools with Desktop development with C++ and use Git Bash. From the repository root, run:

```sh
sh bootstrap.sh
cargo build --locked -p omp-hub
```

The script fetches a pinned [Tern](https://github.com/stencil-hq/tern) revision and applies the terminal patch. See the [Tern license](tern-LICENSE). Run the script again after `cargo clean`.

The default build serves personal sessions. The Linux `restricted-chat` feature adds support for shared chats. Building it does not enable sharing. Hosting requires separate local enrollment, a restricted writer and a verified model service. This repository does not include those programs. Do not substitute a personal CLI or give guests private pairing keys.

Paired personal clients can request remaining quota. The hub runs `omp usage --json --redact --no-extensions` and checks Antigravity separately with `agy usage --json` when installed. It shares a one-minute cache across devices and sends quota windows and billing information without account names or raw provider responses.

The hub keeps a limited history of quota readings in memory for paired clients. It does not send account identifiers. A restart clears the history. An updated CLI can also supply message IDs for replies in the current chat.

To link a phone from a verified laptop, set `OMP_HUB_PRIVATE_LINKING=1` on a `--paired-only` personal hub without sharing. Compare the confirmation phrase on both devices. Shell access requires separate approval from a device with shell permission. Each device gets a separate key. Disabling linking does not revoke issued keys. Keep the latest `private-link-denials.json` when restoring the registry. Restoring an old copy of the entire device directory can undo revocations.

On Windows, the build produces `target/debug/omp-hub.exe`. Run `cargo test --locked -p omp-core --test windows_host` for the Windows host checks. Submit fixes against `main`. Include the failing command and the result after the fix. Do not post tokens or private session data.

On Windows, confirming an administrator task requests UAC consent on the
computer running the hub. Specify an absolute path to an existing `.exe`.
Use the separate Windows window for input or to stop the elevated program;
closing the Arbalest terminal does not stop an already elevated process.
The hub itself stays unelevated. The agent receives only the program's exit
status or a cancellation if you decline UAC or no exit could be confirmed.

## Original project goals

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
