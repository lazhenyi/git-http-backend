use super::command::{GitCommand, GitOperation, LfsAuthenticateCommand, SshCommand};
use super::error::SshError;
use crate::actix::pktline::{PushInputObserver, ReportStatus};
use crate::actix::route::{GitEndpoint, GitRoute};
use crate::actix::smart_http::{require_bare_repository, resolve_repository};
use crate::auth::{
    GitAccess, GitAuthOutcome, GitAuthorizationContext, GitPrincipal, SshAuthContext, SshLfsContext,
};
use crate::config::SshConfig;
use crate::hooks::PushEvent;
use crate::lfs::encode_segment;
use crate::GitConfig;
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session};
use russh::{Channel, ChannelId, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const MAX_CHANNEL_MESSAGE: usize = 32 * 1024;

pub(crate) struct SshHandler<T: GitConfig + 'static> {
    state: Arc<T>,
    config: Arc<SshConfig>,
    identity: Option<GitPrincipal>,
    channels: HashMap<ChannelId, ChannelState>,
    shutdown: watch::Receiver<bool>,
}

enum ChannelState {
    Pending {
        channel: Channel<Msg>,
        git_protocol: Option<String>,
    },
    Running {
        task: AbortTask,
    },
}

struct AbortTask(JoinHandle<()>);

impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T: GitConfig + 'static> SshHandler<T> {
    pub(crate) fn new(
        state: Arc<T>,
        config: Arc<SshConfig>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            state,
            config,
            identity: None,
            channels: HashMap::new(),
            shutdown,
        }
    }

    fn username_allowed(&self, username: &str) -> bool {
        if username.is_empty() {
            return false;
        }
        match self.config.username.as_deref() {
            Some(expected) => username == expected,
            None => true,
        }
    }

    fn prune_channels(&mut self) {
        self.channels.retain(|_, state| match state {
            ChannelState::Pending { .. } => true,
            ChannelState::Running { task } => !task.0.is_finished(),
        });
    }

    fn reject_channel(session: &mut Session, channel: ChannelId, message: &str) {
        let _ = session.channel_failure(channel);
        let _ = session.extended_data(channel, 1, message.as_bytes().to_vec());
        let _ = session.exit_status_request(channel, 1);
        let _ = session.eof(channel);
        let _ = session.close(channel);
    }
}

impl<T: GitConfig + 'static> Handler for SshHandler<T> {
    type Error = SshError;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if *self.shutdown.borrow() || !self.username_allowed(user) {
            return Ok(Auth::reject());
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.identity = None;
        if *self.shutdown.borrow() || !self.username_allowed(user) {
            return Ok(Auth::reject());
        }
        let Ok(public_key_text) = public_key.to_openssh() else {
            return Ok(Auth::reject());
        };
        let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
        let context = SshAuthContext {
            username: user,
            fingerprint: &fingerprint,
            public_key: public_key_text.as_str(),
        };
        let authenticator = self.state.ssh_authenticator();
        let result = tokio::time::timeout(
            self.config.auth_timeout,
            authenticator.authenticate(&context),
        )
        .await;
        match result {
            Ok(GitAuthOutcome::Allowed(principal)) => {
                self.identity = Some(principal);
                Ok(Auth::Accept)
            }
            Ok(GitAuthOutcome::Unauthenticated | GitAuthOutcome::Forbidden) => Ok(Auth::reject()),
            Err(_) => {
                tracing::warn!(%user, "SSH public-key authentication timed out");
                Ok(Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.prune_channels();
        if self.identity.is_none()
            || *self.shutdown.borrow()
            || self.channels.len() >= self.config.max_channels_per_connection
        {
            return Ok(());
        }
        let id = channel.id();
        reply.accept().await;
        self.channels.insert(
            id,
            ChannelState::Pending {
                channel,
                git_protocol: None,
            },
        );
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if variable_name != "GIT_PROTOCOL"
            || !matches!(variable_value, "version=0" | "version=1" | "version=2")
        {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        if let Some(ChannelState::Pending { git_protocol, .. }) = self.channels.get_mut(&channel) {
            *git_protocol = Some(variable_value.to_owned());
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(identity) = self.identity.clone() else {
            Self::reject_channel(session, channel_id, "ERROR: Access denied.\n");
            return Ok(());
        };
        if *self.shutdown.borrow() {
            Self::reject_channel(session, channel_id, "ERROR: SSH server shutting down.\n");
            return Ok(());
        }
        if data.len() > self.config.max_command_bytes {
            Self::reject_channel(session, channel_id, "ERROR: Command too long.\n");
            return Ok(());
        }
        let command = match SshCommand::parse(data) {
            Ok(command) => command,
            Err(error) => {
                Self::reject_channel(session, channel_id, error.client_message());
                return Ok(());
            }
        };
        let Some(ChannelState::Pending {
            channel,
            git_protocol,
        }) = self.channels.remove(&channel_id)
        else {
            Self::reject_channel(session, channel_id, "ERROR: Invalid channel state.\n");
            return Ok(());
        };
        let _ = session.channel_success(channel_id);
        let (reader, writer) = channel.split();
        let state = Arc::clone(&self.state);
        let config = Arc::clone(&self.config);
        let task = tokio::spawn(async move {
            match command {
                SshCommand::Git(command) => {
                    run_git(
                        state,
                        config,
                        identity,
                        command,
                        git_protocol,
                        reader,
                        writer,
                    )
                    .await;
                }
                SshCommand::LfsAuthenticate(command) => {
                    run_lfs(state, config, identity, command, reader, writer).await;
                }
            }
        });
        self.channels.insert(
            channel_id,
            ChannelState::Running {
                task: AbortTask(task),
            },
        );
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        Self::reject_channel(
            session,
            channel,
            "This service only supports Git and Git LFS over SSH.\n",
        );
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        Self::reject_channel(session, channel, "ERROR: Subsystems are not supported.\n");
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }
}

fn route_for(owner: &str, repository: &str, endpoint: GitEndpoint) -> GitRoute {
    GitRoute {
        owner: owner.to_owned(),
        repo: repository.to_owned(),
        base_path: format!("/{owner}/{repository}"),
        endpoint,
    }
}

async fn authorize_ssh<T: GitConfig>(
    state: &T,
    principal: &GitPrincipal,
    route: &GitRoute,
    access: GitAccess,
) -> Result<GitPrincipal, SshError> {
    let context = GitAuthorizationContext {
        principal,
        route,
        access,
    };
    match state.authorizer().authorize(&context).await {
        GitAuthOutcome::Allowed(principal) => Ok(principal),
        GitAuthOutcome::Unauthenticated | GitAuthOutcome::Forbidden => Err(SshError::AccessDenied),
    }
}

async fn resolve_ssh_repository<T: GitConfig>(
    state: &T,
    route: &GitRoute,
) -> Result<std::path::PathBuf, SshError> {
    resolve_repository(state, route)
        .await
        .map_err(|_| SshError::RepositoryUnavailable)
}

enum OutputEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutDone,
    StderrDone,
    ReadFailed,
}

enum InputOutcome {
    Complete,
    WriteFailed,
    Disconnected,
}

#[allow(clippy::too_many_arguments)]
async fn run_git<T: GitConfig + 'static>(
    state: Arc<T>,
    config: Arc<SshConfig>,
    principal: GitPrincipal,
    command: GitCommand,
    git_protocol: Option<String>,
    reader: ChannelReadHalf,
    writer: ChannelWriteHalf<Msg>,
) {
    if let Err(error) = run_git_inner(
        state,
        config,
        principal,
        command,
        git_protocol,
        reader,
        &writer,
    )
    .await
    {
        finish_error(&writer, error.client_message()).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_git_inner<T: GitConfig + 'static>(
    state: Arc<T>,
    config: Arc<SshConfig>,
    principal: GitPrincipal,
    command: GitCommand,
    git_protocol: Option<String>,
    mut reader: ChannelReadHalf,
    writer: &ChannelWriteHalf<Msg>,
) -> Result<(), SshError> {
    let endpoint = match command.operation {
        GitOperation::ReceivePack => GitEndpoint::ReceivePack,
        GitOperation::UploadPack | GitOperation::UploadArchive => GitEndpoint::UploadPack,
    };
    let route = route_for(&command.owner, &command.repository, endpoint);
    let principal = authorize_ssh(
        state.as_ref(),
        &principal,
        &route,
        command.operation.access(),
    )
    .await?;
    let repo_path = resolve_ssh_repository(state.as_ref(), &route).await?;
    if command.operation == GitOperation::ReceivePack {
        require_bare_repository(&repo_path)
            .await
            .map_err(|_| SshError::AccessDenied)?;
    }
    let lock_guard = if command.operation == GitOperation::ReceivePack {
        Some(
            state
                .push_locks()
                .acquire(&repo_path.to_string_lossy(), state.options().push_lock_wait)
                .await
                .map_err(|_| SshError::PushBusy)?,
        )
    } else {
        None
    };

    let mut process = Command::new("git");
    process
        .arg(command.operation.git_arg())
        .arg(".")
        .current_dir(&repo_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match git_protocol.as_deref() {
        Some(value) => {
            process.env("GIT_PROTOCOL", value);
        }
        None => {
            process.env_remove("GIT_PROTOCOL");
        }
    }
    let mut child = process.spawn().map_err(|error| {
        tracing::warn!(%error, "failed to spawn git for SSH session");
        SshError::Other("git spawn failed".to_owned())
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| SshError::Other("git stdin unavailable".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SshError::Other("git stdout unavailable".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SshError::Other("git stderr unavailable".to_owned()))?;

    let (output_tx, mut output_rx) = mpsc::channel::<OutputEvent>(16);
    let stdout_task = tokio::spawn(forward_output(stdout, output_tx.clone(), true));
    let stderr_task = tokio::spawn(forward_output(stderr, output_tx, false));

    let observer = Arc::new(Mutex::new(PushInputObserver::new()));
    let observer_input =
        (command.operation == GitOperation::ReceivePack).then(|| Arc::clone(&observer));
    let (input_tx, mut input_rx) = mpsc::channel::<InputOutcome>(1);
    let input_task = tokio::spawn(async move {
        let mut stdin = stdin;
        loop {
            match reader.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    if let Some(observer) = &observer_input {
                        if let Ok(mut observer) = observer.lock() {
                            observer.feed(&data);
                        }
                    }
                    if stdin.write_all(&data).await.is_err() {
                        let _ = input_tx.send(InputOutcome::WriteFailed).await;
                        return;
                    }
                }
                Some(ChannelMsg::Eof) => {
                    let _ = stdin.shutdown().await;
                    let _ = input_tx.send(InputOutcome::Complete).await;
                    return;
                }
                Some(ChannelMsg::Close) | None => {
                    let _ = input_tx.send(InputOutcome::Disconnected).await;
                    return;
                }
                Some(_) => {}
            }
        }
    });

    let mut report = if command.operation == GitOperation::ReceivePack {
        ReportStatus::new_ssh()
    } else {
        ReportStatus::new()
    };
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut input_done = false;
    let mut timed_out = false;
    let mut client_gone = false;
    let mut read_failed = false;
    let deadline = config
        .command_timeout
        .map(|duration| tokio::time::Instant::now() + duration);
    let timeout = async {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(timeout);

    while !(stdout_done && stderr_done) {
        tokio::select! {
            () = &mut timeout => {
                timed_out = true;
                break;
            }
            event = output_rx.recv() => {
                match event {
                    Some(OutputEvent::Stdout(data)) => {
                        if command.operation == GitOperation::ReceivePack {
                            report.feed(&data);
                        }
                        if writer.data_bytes(data).await.is_err() {
                            client_gone = true;
                            break;
                        }
                    }
                    Some(OutputEvent::Stderr(data)) => {
                        if writer.extended_data_bytes(1, data).await.is_err() {
                            client_gone = true;
                            break;
                        }
                    }
                    Some(OutputEvent::StdoutDone) => stdout_done = true,
                    Some(OutputEvent::StderrDone) => stderr_done = true,
                    Some(OutputEvent::ReadFailed) => {
                        read_failed = true;
                        break;
                    }
                    None => {
                        stdout_done = true;
                        stderr_done = true;
                    }
                }
            }
            outcome = input_rx.recv(), if !input_done => {
                input_done = true;
                if matches!(outcome, Some(InputOutcome::Disconnected) | None) {
                    client_gone = true;
                    break;
                }
            }
        }
    }

    if timed_out || client_gone || read_failed {
        input_task.abort();
        stdout_task.abort();
        stderr_task.abort();
        let _ = child.start_kill();
        let _ = child.wait().await;
        let _ = input_task.await;
        let _ = stdout_task.await;
        let _ = stderr_task.await;
        if timed_out {
            return Err(SshError::CommandTimeout);
        }
        if read_failed {
            return Err(SshError::Other("git output read failed".to_owned()));
        }
        return Ok(());
    }

    input_task.abort();
    let _ = input_task.await;
    let _ = stdout_task.await;
    let _ = stderr_task.await;
    let status = match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(SshError::CommandTimeout);
        }
    };
    let exit_code = status.code();
    if exit_code != Some(0) {
        tracing::warn!(
            operation = command.operation.git_arg(),
            ?exit_code,
            "SSH git process exited unsuccessfully"
        );
    }

    if command.operation == GitOperation::ReceivePack {
        let commands = observer
            .lock()
            .map(|observer| observer.commands().to_vec())
            .unwrap_or_default();
        let updates = report.updates(&commands);
        let success = exit_code == Some(0) && !report.unpack_failed();
        let event = PushEvent {
            owner: command.owner.clone(),
            repository: command.repository.clone(),
            repo_path: repo_path.clone(),
            principal: principal.clone(),
            success,
            exit_code,
            updates,
        };
        let hooks = state.push_hooks();
        let hook = async {
            if let Err(error) = hooks.after_push(&event).await {
                tracing::warn!(%error, "SSH after_push hook failed");
            }
        };
        let mut hook = Box::pin(hook);
        match deadline {
            Some(deadline) => {
                if tokio::time::timeout_at(deadline, &mut hook).await.is_err() {
                    tracing::warn!("SSH after_push hook timed out");
                }
            }
            None => hook.await,
        }
    }

    drop(lock_guard);
    let code = exit_code.unwrap_or(1).max(0) as u32;
    writer.exit_status(code).await?;
    writer.eof().await?;
    writer.close().await?;
    Ok(())
}

async fn forward_output(
    mut stream: impl tokio::io::AsyncRead + Unpin + Send,
    sender: mpsc::Sender<OutputEvent>,
    is_stdout: bool,
) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                let data = buffer[..read.min(MAX_CHANNEL_MESSAGE)].to_vec();
                let event = if is_stdout {
                    OutputEvent::Stdout(data)
                } else {
                    OutputEvent::Stderr(data)
                };
                if sender.send(event).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                tracing::debug!(%error, is_stdout, "SSH git output read failed");
                if is_stdout {
                    let _ = sender.send(OutputEvent::ReadFailed).await;
                }
                return;
            }
        }
    }
    let done = if is_stdout {
        OutputEvent::StdoutDone
    } else {
        OutputEvent::StderrDone
    };
    let _ = sender.send(done).await;
}

async fn run_lfs<T: GitConfig + 'static>(
    state: Arc<T>,
    config: Arc<SshConfig>,
    principal: GitPrincipal,
    command: LfsAuthenticateCommand,
    _reader: ChannelReadHalf,
    writer: ChannelWriteHalf<Msg>,
) {
    if let Err(error) = run_lfs_inner(state, config, principal, command, &writer).await {
        finish_error(&writer, error.client_message()).await;
    }
}

#[derive(Serialize)]
struct LfsAuthenticateJson<'a> {
    href: &'a str,
    header: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<&'a str>,
}

async fn run_lfs_inner<T: GitConfig + 'static>(
    state: Arc<T>,
    config: Arc<SshConfig>,
    principal: GitPrincipal,
    command: LfsAuthenticateCommand,
    writer: &ChannelWriteHalf<Msg>,
) -> Result<(), SshError> {
    let route = route_for(&command.owner, &command.repository, GitEndpoint::LfsBatch);
    let access = command.operation.access();
    let principal = authorize_ssh(state.as_ref(), &principal, &route, access).await?;
    let _repo_path = resolve_ssh_repository(state.as_ref(), &route).await?;
    let issuer = state.ssh_lfs_token_issuer();
    let token = match issuer
        .issue(&SshLfsContext {
            principal: &principal,
            route: &route,
            access,
        })
        .await
    {
        Ok(token) => token,
        Err(_) => {
            return Err(SshError::AccessDenied);
        }
    };
    let base = config
        .lfs_base_url
        .clone()
        .or_else(|| state.options().lfs_base_url.clone())
        .ok_or(SshError::LfsBaseUrlMissing)?;
    let href = format!(
        "{}/{}/{}/info/lfs",
        base.trim_end_matches('/'),
        encode_segment(&command.owner),
        encode_segment(&command.repository)
    );
    let response = LfsAuthenticateJson {
        href: &href,
        header: &token.header,
        expires_at: token.expires_at.as_deref(),
    };
    let body = serde_json::to_vec(&response)
        .map_err(|error| SshError::Other(format!("serialize LFS response: {error}")))?;
    writer.data_bytes(body).await?;
    writer.exit_status(0).await?;
    writer.eof().await?;
    writer.close().await?;
    Ok(())
}

async fn finish_error(writer: &ChannelWriteHalf<Msg>, message: &str) {
    let _ = writer
        .extended_data_bytes(1, message.as_bytes().to_vec())
        .await;
    let _ = writer.exit_status(1).await;
    let _ = writer.eof().await;
    let _ = writer.close().await;
}
