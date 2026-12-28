mod common;

use common::*;
use git_http_backend::config::GitHttpOptions;
use git_http_backend::hooks::RefOutcome;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const EMPTY_PACK: &[u8] = &[
    0x50, 0x41, 0x43, 0x4b, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x9d, 0x08, 0x82,
    0x3b, 0xd8, 0xa8, 0xea, 0xb5, 0x10, 0xad, 0x6a, 0xc7, 0x5c, 0x82, 0x3c, 0xfd, 0x3e, 0xd3, 0x1e,
];

fn pkt_line(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
    out.extend_from_slice(payload);
    out
}

#[actix_web::test]
async fn push_lock_busy_returns_503_and_releases_for_next_push() {
    let temp = tempfile::tempdir().unwrap();
    init_bare(temp.path(), "test", "test.git");
    let options = GitHttpOptions {
        push_lock_wait: Duration::from_secs(1),
        body_idle_timeout: Duration::from_secs(2),
        ..GitHttpOptions::default()
    };
    let hooks = Arc::new(RecordingHooks::new());
    let server = start_server(
        Template::new(temp.path())
            .with_options(options)
            .with_hooks(hooks.clone()),
    )
    .await;
    let path = "/test/test.git/git-receive-pack";

    let mut holder = TcpStream::connect(&server.addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 1024\r\n\r\n",
        server.addr
    );
    holder.write_all(head.as_bytes()).await.unwrap();
    holder.write_all(b"w").await.unwrap();
    holder.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let busy = request(
        &server.addr,
        "POST",
        path,
        &[("Content-Type", "application/x-git-receive-pack-request")],
        Some(b""),
    )
    .await;
    status_is(&busy, 503);
    assert_eq!(busy.header("retry-after"), Some("1"));
    assert_eq!(busy.header("cache-control"), Some("no-store"));
    assert_eq!(busy.header("x-content-type-options"), Some("nosniff"));

    drop(holder);
    tokio::time::sleep(Duration::from_millis(2300)).await;

    let work = tempfile::tempdir().unwrap();
    let commit = init_work(work.path(), "file.txt", "content");
    let push = git_push(
        &server.url("/test/test.git"),
        work.path(),
        "HEAD:refs/heads/main",
        &[],
    )
    .await;
    assert_git_success(&push, "push after lock release");
    let events = hooks.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].updates.len(), 1);
    assert_eq!(events[0].updates[0].new_oid, commit);
    assert_eq!(events[0].updates[0].outcome, RefOutcome::Accepted);

    server.stop().await;
}

#[actix_web::test]
async fn concurrent_pushes_serialize_and_hooks_see_accepted_updates() {
    let temp = tempfile::tempdir().unwrap();
    let bare = init_bare(temp.path(), "test", "test.git");
    init_work(tempfile::tempdir().unwrap().path(), "ignored.txt", "x");
    let hooks = Arc::new(RecordingHooks::delayed(Duration::from_millis(300)));
    let options = GitHttpOptions {
        push_lock_wait: Duration::from_secs(10),
        ..GitHttpOptions::default()
    };
    let server = start_server(
        Template::new(temp.path())
            .with_options(options)
            .with_hooks(hooks.clone()),
    )
    .await;

    let ls_remote = git_cmd(vec!["ls-remote".to_owned(), server.url("/test/test.git")]).await;
    assert_git_success(&ls_remote, "git ls-remote");
    assert!(hooks.events().is_empty(), "upload-pack must not fire hooks");

    let work_a = tempfile::tempdir().unwrap();
    let commit_a = init_work(work_a.path(), "a.txt", "a");
    let work_b = tempfile::tempdir().unwrap();
    let commit_b = init_work(work_b.path(), "b.txt", "b");
    let zero = "0".repeat(commit_a.len());
    let url = server.url("/test/test.git");

    let (push_a, push_b) = tokio::join!(
        git_push(&url, work_a.path(), "HEAD:refs/heads/main", &[]),
        git_push(&url, work_b.path(), "HEAD:refs/heads/other", &[]),
    );
    assert_git_success(&push_a, "concurrent push main");
    assert_git_success(&push_b, "concurrent push other");

    let events = hooks.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        hooks.max_active.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    for event in &events {
        assert!(event.success);
        assert_eq!(event.exit_code, Some(0));
        assert_eq!(event.owner, "test");
        assert_eq!(event.repository, "test.git");
        assert_eq!(event.repo_path, std::fs::canonicalize(&bare).unwrap());
        assert_eq!(event.updates.len(), 1);
        assert_eq!(event.updates[0].old_oid, zero);
        assert_eq!(event.updates[0].outcome, RefOutcome::Accepted);
    }
    let updates: Vec<(&str, &str)> = events
        .iter()
        .map(|event| {
            (
                event.updates[0].ref_name.as_str(),
                event.updates[0].new_oid.as_str(),
            )
        })
        .collect();
    assert!(updates.contains(&("refs/heads/main", commit_a.as_str())));
    assert!(updates.contains(&("refs/heads/other", commit_b.as_str())));

    server.stop().await;
}

#[actix_web::test]
async fn rejected_ref_is_reported_and_hook_failure_does_not_fail_push() {
    let temp = tempfile::tempdir().unwrap();
    let bare = init_bare(temp.path(), "test", "test.git");
    git_ok(&[
        "--git-dir",
        bare.to_str().unwrap(),
        "config",
        "receive.denyNonFastForwards",
        "true",
    ]);
    let hooks = Arc::new(RecordingHooks::new());
    let server = start_server(Template::new(temp.path()).with_hooks(hooks.clone())).await;
    let url = server.url("/test/test.git");
    let work = tempfile::tempdir().unwrap();
    let first = init_work(work.path(), "a.txt", "a");
    let push = git_push(&url, work.path(), "HEAD:refs/heads/main", &[]).await;
    assert_git_success(&push, "first push");

    let second = commit_file(work.path(), "a.txt", "b", "second");
    let push = git_push(&url, work.path(), "HEAD:refs/heads/main", &[]).await;
    assert_git_success(&push, "second push");

    git_ok(&[
        "-C",
        work.path().to_str().unwrap(),
        "update-ref",
        "refs/heads/older",
        &first,
    ]);
    let rejected_push = git_push(
        &url,
        work.path(),
        "refs/heads/older:refs/heads/main",
        &["--force"],
    )
    .await;
    assert!(
        !rejected_push.status.success(),
        "server-side non-fast-forward must fail client push"
    );
    let events = hooks.events();
    assert_eq!(events.len(), 3);
    let last = events.last().unwrap();
    assert_eq!(last.updates.len(), 1);
    assert_eq!(last.updates[0].ref_name, "refs/heads/main");
    assert_eq!(last.updates[0].old_oid, second);
    assert_eq!(last.updates[0].new_oid, first);
    match &last.updates[0].outcome {
        RefOutcome::Rejected(reason) => {
            assert!(
                reason.contains("non-fast-forward"),
                "unexpected rejection reason: {reason}"
            );
        }
        other => panic!("expected rejected update, got {other:?}"),
    }
    server.stop().await;

    let temp2 = tempfile::tempdir().unwrap();
    init_bare(temp2.path(), "test", "test.git");
    let failing_hooks = Arc::new(RecordingHooks::failing());
    let server = start_server(Template::new(temp2.path()).with_hooks(failing_hooks.clone())).await;
    let url = server.url("/test/test.git");
    let work2 = tempfile::tempdir().unwrap();
    init_work(work2.path(), "f.txt", "f");
    let push = git_push(&url, work2.path(), "HEAD:refs/heads/main", &[]).await;
    assert_git_success(&push, "push with failing hook");
    let events = failing_hooks.events();
    assert_eq!(events.len(), 1);
    assert!(events[0].success);
    assert_eq!(events[0].updates[0].outcome, RefOutcome::Accepted);
    server.stop().await;
}

#[actix_web::test]
async fn missing_report_status_marks_updates_unconfirmed() {
    let temp = tempfile::tempdir().unwrap();
    init_bare(temp.path(), "test", "test.git");
    let hooks = Arc::new(RecordingHooks::new());
    let server = start_server(Template::new(temp.path()).with_hooks(hooks.clone())).await;
    let url = server.url("/test/test.git");
    let work = tempfile::tempdir().unwrap();
    let commit = init_work(work.path(), "x.txt", "x");
    let push = git_push(&url, work.path(), "HEAD:refs/heads/main", &[]).await;
    assert_git_success(&push, "seed push");
    assert_eq!(hooks.events().len(), 1);

    let zero = "0".repeat(commit.len());
    let command = format!("{commit} {zero} refs/heads/main\0\n");
    let mut body = pkt_line(command.as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(EMPTY_PACK);

    let response = request(
        &server.addr,
        "POST",
        "/test/test.git/git-receive-pack",
        &[("Content-Type", "application/x-git-receive-pack-request")],
        Some(&body),
    )
    .await;
    status_is(&response, 200);
    assert_eq!(
        response.header("content-type"),
        Some("application/x-git-receive-pack-result")
    );
    assert!(response.body.is_empty());

    let events = hooks.events();
    assert_eq!(events.len(), 2);
    let last = events.last().unwrap();
    assert!(last.success);
    assert_eq!(last.exit_code, Some(0));
    assert_eq!(last.updates.len(), 1);
    assert_eq!(last.updates[0].ref_name, "refs/heads/main");
    assert_eq!(last.updates[0].old_oid, commit);
    assert_eq!(last.updates[0].new_oid, zero);
    assert_eq!(last.updates[0].outcome, RefOutcome::Unconfirmed);

    server.stop().await;
}

#[actix_web::test]
async fn authenticated_push_propagates_principal_to_hook() {
    let temp = tempfile::tempdir().unwrap();
    init_bare(temp.path(), "test", "test.git");
    let auth = Arc::new(TestAuth::new(AuthMode::RequireUser));
    let hooks = Arc::new(RecordingHooks::new());
    let server = start_server(
        Template::new(temp.path())
            .with_auth(auth)
            .with_hooks(hooks.clone()),
    )
    .await;
    let url = format!("http://alice:secret@{}/test/test.git", server.addr);
    let work = tempfile::tempdir().unwrap();
    init_work(work.path(), "auth.txt", "auth");
    let push = git_push(&url, work.path(), "HEAD:refs/heads/main", &[]).await;
    assert_git_success(&push, "authenticated push");
    let events = hooks.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].principal.id, "alice");
    assert_eq!(events[0].principal.name, "alice");
    server.stop().await;
}
