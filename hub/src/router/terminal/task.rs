use super::*;
use crate::router::handoffs::LaunchPeers;
use omp_core::terminal::Invocation;
use std::path::Path;
use tokio::sync::oneshot;

pub(super) const SUDO: &str = "/usr/bin/sudo";
type Ready = oneshot::Sender<oneshot::Sender<LaunchPeers>>;

pub(super) struct Execution {
    pub cwd: String,
    pub command: Invocation,
    pub administrator: Option<String>,
    pub approval: Approval,
    pub exit: oneshot::Sender<i32>,
}

pub(super) enum Approval {
    Live(Ready),
    #[cfg(test)]
    Fixture,
}

impl Approval {
    pub(super) fn authorized(self) -> bool {
        match self {
            Self::Live(ready) => {
                let (permit, grant) = oneshot::channel();
                ready.send(permit).is_ok()
                    && grant.blocking_recv().is_ok_and(LaunchPeers::begin)
            }
            #[cfg(test)]
            Self::Fixture => true,
        }
    }
}

// Pass literal arguments; never add a shell. With a command, -k ignores
// cached credentials and does not update the sudo timestamp.
pub(super) fn program<'a>(
    command: &'a Invocation,
    administrator: Option<&'a str>,
) -> (&'a str, Vec<&'a str>) {
    let mut args = command.argv.iter().map(String::as_str);
    if let Some(administrator) = administrator {
        (administrator, ["-k", "--"].into_iter().chain(args).collect())
    } else {
        (args.next().unwrap(), args.collect())
    }
}

impl Hub {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn launch_task(
        &mut self,
        peer: PeerId,
        request: String,
        project: String,
        access: Arc<Access>,
        id: String,
        revision: u64,
        cwd: String,
        command: Invocation,
    ) {
        let manager = self.manager.as_ref().unwrap().clone();
        if manager.terminal_workspace(&cwd) != Some(project.as_str())
            || !command.valid()
            || !Path::new(&command.argv[0]).is_absolute()
        {
            return self.terminal_event(
                peer,
                request,
                project,
                failure("This command or working directory is unavailable on the hub."),
            );
        }
        let administrator = SUDO;
        #[cfg(test)]
        let administrator = self.terminals.administrator.as_deref().unwrap_or(administrator);
        // Refuse before claiming the single-use request if sudo cannot run.
        if command.elevated {
            #[cfg(target_os = "linux")]
            if administrator == SUDO && !worker::sudo_available() {
                return self.terminal_event(
                    peer,
                    request,
                    project,
                    failure("The hub service blocks sudo. Ask the host administrator to enable private sudo tasks."),
                );
            }
            if !Path::new(administrator).is_file() {
                return self.terminal_event(
                    peer,
                    request,
                    project,
                    failure("The hub has no sudo executable."),
                );
            }
        }
        let administrator = command.elevated.then(|| administrator.to_owned());
        let weak = self.weak.clone();
        tokio::task::spawn_local(async move {
            let claim = Hub::claim_terminal_task(
                weak.clone(),
                peer,
                cwd.clone(),
                id.clone(),
                revision,
                command.clone(),
            )
            .await;
            let Some(hub) = weak.upgrade() else { return };
            let mut hub = hub.borrow_mut();
            let claim = match claim {
                Ok(claim) => claim,
                Err(message) => return hub.terminal_event(peer, request, project, failure(message)),
            };
            let current = terminal_device(&hub.peers, hub.terminal_grants.as_ref(), peer)
                == Some(access.origin.id.as_str())
                && access.active(None)
                && hub.manager.as_ref().is_some_and(|m| {
                    manager.same_workspace(m, &project) && manager.same_workspace(m, &cwd)
                });
            if !current {
                return hub.terminal_event(peer, request, project, failure(DENIED));
            }
            let (exit, outcome) = oneshot::channel();
            let (ready, waiting_for_worker) = oneshot::channel();
            let execution = Execution {
                cwd,
                command,
                administrator,
                approval: Approval::Live(ready),
                exit,
            };
            match hub.start_terminal(
                peer,
                &request,
                &project,
                access,
                manager,
                String::new(),
                Kind::Task,
                80,
                24,
                Some(execution),
            ) {
                Ok((tab, reply, lease)) => {
                    // A worker queued before a stop, branch change or disconnect
                    // may prepare its directory, but cannot execute before this
                    // final live authorization. Once launched it belongs to the hub,
                    // not to the approving phone's socket.
                    tokio::task::spawn_local(async move {
                        let Ok(permit) = waiting_for_worker.await else { return };
                        let Ok(peers) = claim.hand_off() else { return };
                        let _ = permit.send(peers);
                        let result = outcome.await.ok();
                        if let Some(hub) = weak.upgrade() {
                            hub.borrow_mut().finish_terminal_task(id, result);
                        }
                    });
                    hub.finish_terminal(peer, request, project, tab, reply, lease, Acquire::Start)
                }
                Err(message) => hub.terminal_event(peer, request, project, failure(message)),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elevated_task_keeps_literal_arguments_and_never_opens_a_shell() {
        let mut invocation = Invocation {
            argv: vec![
                "/usr/bin/printf".into(),
                "$(echo hidden); *".into(),
                String::new(),
            ],
            elevated: true,
        };
        assert!(invocation.valid());
        let (exe, args) = program(&invocation, Some(SUDO));
        assert_eq!(exe, "/usr/bin/sudo");
        assert_eq!(
            args,
            ["-k", "--", "/usr/bin/printf", "$(echo hidden); *", ""]
        );
        for invalid in [
            "printf",
            "/bin/sh",
            "/usr/bin/sudo",
            "/bin/ls\u{202e}",
            "/bin/ls\n",
        ] {
            invocation.argv[0] = invalid.into();
            assert!(!invocation.valid());
        }
    }
}
