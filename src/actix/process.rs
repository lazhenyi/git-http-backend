use crate::actix::body::{InputError, RequestBody};
use crate::actix::error::GitHttpError;
use crate::actix::pktline::{PushInputObserver, RefCommand, ReportStatus};
use crate::actix::route::GitService;
use crate::auth::GitPrincipal;
use crate::hooks::{GitPushHooks, PushEvent};
use crate::locks::PushLockGuard;
use actix_web::web::Bytes;
use futures_util::Stream;
use std::fmt;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, warn};

/// Push hook context and lock held for the lifetime of a receive-pack transfer.
pub(crate) struct ReceiveHookConfig {
    pub hooks: Arc<dyn GitPushHooks>,
    pub owner: String,
    pub repository: String,
    pub repo_path: PathBuf,
    pub principal: GitPrincipal,
    pub _lock_guard: PushLockGuard,
}

impl fmt::Debug for ReceiveHookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveHookConfig")
            .field("owner", &self.owner)
            .field("repository", &self.repository)
            .field("repo_path", &self.repo_path)
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

/// One smart HTTP transfer request.
pub(crate) struct TransferRequest {
    pub repo_path: PathBuf,
    pub service: GitService,
    pub protocol_raw: Option<String>,
    pub input: RequestBody,
    pub request_timeout: Option<Duration>,
    pub receive: Option<ReceiveHookConfig>,
}

impl fmt::Debug for TransferRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferRequest")
            .field("repo_path", &self.repo_path)
            .field("service", &self.service)
            .field("protocol_raw", &self.protocol_raw)
            .field("request_timeout", &self.request_timeout)
            .field("receive", &self.receive.is_some())
            .finish_non_exhaustive()
    }
}

/// A started smart HTTP transfer response.
pub(crate) enum TransferResponse {
    Stream(GuardedStream),
    Empty,
}

impl fmt::Debug for TransferResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(_) => f.write_str("TransferResponse::Stream(..)"),
            Self::Empty => f.write_str("TransferResponse::Empty"),
        }
    }
}

/// Response stream that aborts the transfer task (and kills the child) when dropped.
pub(crate) struct GuardedStream {
    receiver: mpsc::Receiver<Result<Bytes, GitHttpError>>,
    _guard: AbortGuard,
}

impl fmt::Debug for GuardedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedStream").finish_non_exhaustive()
    }
}

impl Stream for GuardedStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(chunk))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(std::io::Error::other(error)))),
        }
    }
}

struct AbortGuard {
    handle: Option<tokio::task::AbortHandle>,
}

impl AbortGuard {
    fn new(handle: tokio::task::AbortHandle) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

impl Drop for AbortGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

enum FirstEvent {
    Data,
    Error(GitHttpError),
    Completed,
}

#[derive(Debug)]
enum StdinOutcome {
    Complete,
    InputError(InputError),
    WriteFailed,
}

/// Start a transfer, waiting for the first stdout chunk or pre-header error.
pub(crate) async fn start_transfer(
    request: TransferRequest,
) -> Result<TransferResponse, GitHttpError> {
    let (sender, receiver) = mpsc::channel::<Result<Bytes, GitHttpError>>(16);
    let (first_sender, first_receiver) = oneshot::channel::<FirstEvent>();
    let handle = actix_web::rt::spawn(run_transfer(request, sender, Some(first_sender)));
    let abort_handle = handle.abort_handle();
    let guard = AbortGuard::new(abort_handle);
    drop(handle);

    match first_receiver.await {
        Ok(FirstEvent::Data) => Ok(TransferResponse::Stream(GuardedStream {
            receiver,
            _guard: guard,
        })),
        Ok(FirstEvent::Error(error)) => Err(error),
        Ok(FirstEvent::Completed) => Ok(TransferResponse::Empty),
        Err(_) => Err(GitHttpError::BadGateway),
    }
}

fn send_first_error(sender: &mut Option<oneshot::Sender<FirstEvent>>, error: GitHttpError) {
    if let Some(sender) = sender.take() {
        let _ = sender.send(FirstEvent::Error(error));
    }
}

fn send_first_completed(sender: &mut Option<oneshot::Sender<FirstEvent>>) {
    if let Some(sender) = sender.take() {
        let _ = sender.send(FirstEvent::Completed);
    }
}

fn input_error_to_http(error: InputError) -> GitHttpError {
    match error {
        InputError::TooLarge => GitHttpError::PayloadTooLarge,
        InputError::Timeout => GitHttpError::BodyTimeout,
        InputError::Invalid => GitHttpError::BadRequest,
    }
}

async fn run_transfer(
    request: TransferRequest,
    sender: mpsc::Sender<Result<Bytes, GitHttpError>>,
    mut first_sender: Option<oneshot::Sender<FirstEvent>>,
) {
    let TransferRequest {
        repo_path,
        service,
        protocol_raw,
        input,
        request_timeout,
        receive,
    } = request;

    let mut command = Command::new("git");
    command
        .arg(service.name())
        .arg("--stateless-rpc")
        .arg(".")
        .current_dir(&repo_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(raw) = protocol_raw.as_deref() {
        command.env("GIT_PROTOCOL", raw);
    } else {
        command.env_remove("GIT_PROTOCOL");
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(spawn_error) => {
            error!(error = %spawn_error, "failed to start git {}", service.name());
            send_first_error(&mut first_sender, GitHttpError::Internal);
            return;
        }
    };

    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        error!("git {} did not provide piped stdio", service.name());
        let _ = child.start_kill();
        let _ = child.wait().await;
        send_first_error(&mut first_sender, GitHttpError::Internal);
        return;
    };

    let stderr_handle = tokio::spawn(async move {
        let mut tail = Vec::new();
        let mut buffer = [0_u8; 4096];
        let mut reader = stderr;
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    tail.extend_from_slice(&buffer[..read]);
                    if tail.len() > 8192 {
                        let excess = tail.len() - 8192;
                        tail.drain(..excess);
                    }
                }
            }
        }
        tail
    });
    let stderr_abort = stderr_handle.abort_handle();
    let _stderr_guard = AbortGuard::new(stderr_abort.clone());

    let input_observer = receive
        .as_ref()
        .map(|_| Arc::new(Mutex::new(PushInputObserver::new())));
    let observer_for_input = input_observer.clone();
    let (stdin_sender, mut stdin_receiver) = oneshot::channel::<StdinOutcome>();
    let input_handle = actix_web::rt::spawn(async move {
        let mut body = input;
        let mut stdin = stdin;
        let outcome = loop {
            match body.next_chunk().await {
                Some(Ok(chunk)) => {
                    if let Some(observer) = &observer_for_input {
                        let mut observer = observer
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        observer.feed(&chunk);
                    }
                    if stdin.write_all(&chunk).await.is_err() {
                        break StdinOutcome::WriteFailed;
                    }
                }
                Some(Err(error)) => break StdinOutcome::InputError(error),
                None => {
                    if stdin.shutdown().await.is_err() {
                        break StdinOutcome::WriteFailed;
                    }
                    break StdinOutcome::Complete;
                }
            }
        };
        let _ = stdin_sender.send(outcome);
    });
    let input_abort = input_handle.abort_handle();
    let _input_guard = AbortGuard::new(input_abort.clone());
    drop(input_handle);

    let deadline = request_timeout.map(|duration| Instant::now() + duration);
    let timeout_future = async move {
        match deadline {
            Some(deadline) => {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(timeout_future);

    let mut output_observer = receive.as_ref().map(|_| ReportStatus::new());
    let mut stdout = stdout;
    let mut stdout_buffer = vec![0_u8; 16 * 1024];
    let mut first_sent = false;
    let mut input_pending = true;
    let mut input_incomplete = false;
    let mut timed_out = false;
    let mut client_gone = false;
    let mut input_error: Option<InputError> = None;
    let mut process_error: Option<GitHttpError> = None;

    loop {
        tokio::select! {
            _ = &mut timeout_future => {
                timed_out = true;
                break;
            }
            _ = sender.closed() => {
                client_gone = true;
                break;
            }
            read = stdout.read(&mut stdout_buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(read) => {
                        let chunk = Bytes::copy_from_slice(&stdout_buffer[..read]);
                        if let Some(observer) = output_observer.as_mut() {
                            observer.feed(&chunk);
                        }
                        if !first_sent {
                            first_sent = true;
                            if let Some(sender) = first_sender.take() {
                                let _ = sender.send(FirstEvent::Data);
                            }
                        }
                        if sender.send(Ok(chunk)).await.is_err() {
                            client_gone = true;
                            break;
                        }
                    }
                    Err(read_error) => {
                        warn!(error = %read_error, "failed reading git {} stdout", service.name());
                        process_error = Some(GitHttpError::BadGateway);
                        break;
                    }
                }
            }
            outcome = &mut stdin_receiver, if input_pending => {
                input_pending = false;
                match outcome {
                    Ok(StdinOutcome::InputError(error)) => {
                        input_error = Some(error);
                        break;
                    }
                    Ok(StdinOutcome::Complete) => {}
                    Ok(StdinOutcome::WriteFailed) | Err(_) => input_incomplete = true,
                }
            }
        }
    }

    if timed_out {
        let _ = child.start_kill();
        input_abort.abort();
        stderr_abort.abort();
        if first_sent {
            let _ = sender.try_send(Err(GitHttpError::RequestTimeout));
        } else {
            send_first_error(&mut first_sender, GitHttpError::RequestTimeout);
        }
        drop(receive);
        return;
    }

    if let Some(input_error) = input_error {
        let _ = child.start_kill();
        input_abort.abort();
        let _ = child.wait().await;
        stderr_abort.abort();
        let http_error = input_error_to_http(input_error);
        if first_sent {
            let _ = sender.try_send(Err(http_error));
        } else {
            send_first_error(&mut first_sender, http_error);
        }
        drop(receive);
        return;
    }

    if let Some(process_error) = process_error {
        let _ = child.start_kill();
        input_abort.abort();
        let _ = child.wait().await;
        stderr_abort.abort();
        if first_sent {
            let _ = sender.try_send(Err(process_error));
        } else {
            send_first_error(&mut first_sender, process_error);
        }
        drop(receive);
        return;
    }

    if client_gone {
        input_abort.abort();
        let _ = child.start_kill();
        let _ = child.wait().await;
        stderr_abort.abort();
        drop(receive);
        return;
    }

    // Check for an already completed input outcome before stopping the stdin task.
    if input_pending {
        use futures_util::FutureExt;
        match (&mut stdin_receiver).now_or_never() {
            Some(Ok(StdinOutcome::InputError(error))) => input_error = Some(error),
            Some(Ok(StdinOutcome::Complete)) => {}
            Some(Ok(StdinOutcome::WriteFailed)) | Some(Err(_)) => input_incomplete = true,
            None => input_incomplete = true,
        }
    }
    input_abort.abort();
    if let Some(input_error) = input_error {
        let _ = child.start_kill();
        let _ = child.wait().await;
        stderr_abort.abort();
        let http_error = input_error_to_http(input_error);
        if first_sent {
            let _ = sender.try_send(Err(http_error));
        } else {
            send_first_error(&mut first_sender, http_error);
        }
        drop(receive);
        return;
    }

    let status = match child.wait().await {
        Ok(status) => status,
        Err(wait_error) => {
            error!(error = %wait_error, "failed waiting for git {}", service.name());
            stderr_abort.abort();
            if first_sent {
                let _ = sender.try_send(Err(GitHttpError::BadGateway));
            } else {
                send_first_error(&mut first_sender, GitHttpError::BadGateway);
            }
            drop(receive);
            return;
        }
    };
    let stderr_tail = stderr_handle.await.unwrap_or_default();
    if !status.success() && !stderr_tail.is_empty() {
        warn!(
            service = service.name(),
            status = ?status.code(),
            stderr = %String::from_utf8_lossy(&stderr_tail),
            "git exited with an error"
        );
    }

    let commands: Vec<RefCommand> = input_observer
        .as_ref()
        .map(|observer| {
            observer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .commands()
                .to_vec()
        })
        .unwrap_or_default();
    if !input_incomplete && !commands.is_empty() {
        if let Some(receive) = receive {
            let report = output_observer.take().unwrap_or_default();
            let updates = report.updates(&commands);
            let exit_code = status.code();
            let push_success = exit_code == Some(0) && !report.unpack_failed();
            if !report.sideband_errors().is_empty() {
                debug!(
                    errors = ?report.sideband_errors(),
                    "git receive-pack sideband errors"
                );
            }
            let event = PushEvent {
                owner: receive.owner.clone(),
                repository: receive.repository.clone(),
                repo_path: receive.repo_path.clone(),
                principal: receive.principal.clone(),
                success: push_success,
                exit_code,
                updates,
            };
            let hooks = receive.hooks.clone();
            let hook_future = hooks.after_push(&event);
            let hook_result = match deadline {
                Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                    Some(remaining) => match tokio::time::timeout(remaining, hook_future).await {
                        Ok(result) => result,
                        Err(_) => {
                            warn!("after_push hook timed out");
                            if first_sent {
                                let _ = sender.try_send(Err(GitHttpError::RequestTimeout));
                            } else {
                                send_first_error(&mut first_sender, GitHttpError::RequestTimeout);
                            }
                            drop(receive);
                            return;
                        }
                    },
                    None => {
                        if first_sent {
                            let _ = sender.try_send(Err(GitHttpError::RequestTimeout));
                        } else {
                            send_first_error(&mut first_sender, GitHttpError::RequestTimeout);
                        }
                        drop(receive);
                        return;
                    }
                },
                None => hook_future.await,
            };
            if let Err(hook_error) = hook_result {
                warn!(error = %hook_error, "after_push hook failed");
            }
            drop(receive);
        }
    }

    if first_sent {
        if !status.success() {
            let _ = sender.try_send(Err(GitHttpError::BadGateway));
        }
    } else if status.success() {
        send_first_completed(&mut first_sender);
    } else {
        send_first_error(&mut first_sender, GitHttpError::BadGateway);
    }
}
