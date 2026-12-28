mod common;

use common::*;
use git_http_backend::config::GitHttpOptions;
use std::time::Duration;

fn repository_fixture() -> (tempfile::TempDir, String) {
    let temp = tempfile::tempdir().unwrap();
    let (_, commit) = push_repo(temp.path(), "test", "test.git");
    (temp, commit)
}

#[actix_web::test]
async fn discovery_framing_headers_and_route_errors() {
    let (temp, commit) = repository_fixture();
    let server = start_server(Template::new(temp.path())).await;

    let v0 = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[],
        None,
    )
    .await;
    status_is(&v0, 200);
    assert_eq!(
        v0.header("content-type"),
        Some("application/x-git-upload-pack-advertisement")
    );
    assert_eq!(
        v0.header("cache-control"),
        Some("no-cache, no-store, max-age=0")
    );
    assert_eq!(v0.header("pragma"), Some("no-cache"));
    assert_eq!(v0.header("x-content-type-options"), Some("nosniff"));
    assert!(v0.header("vary").unwrap().contains("Git-Protocol"));
    assert!(v0.body.starts_with(b"001e# service=git-upload-pack\n0000"));
    assert!(v0.text().contains(&commit));

    let v1 = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[("Git-Protocol", "version=1")],
        None,
    )
    .await;
    status_is(&v1, 200);
    assert!(v1.body.starts_with(b"001e# service=git-upload-pack\n0000"));

    let v2 = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[("Git-Protocol", "version=2")],
        None,
    )
    .await;
    status_is(&v2, 200);
    assert!(v2.body.starts_with(b"000eversion 2\n"));
    assert!(!v2.text().contains("# service=git-upload-pack"));

    let receive = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-receive-pack",
        &[],
        None,
    )
    .await;
    status_is(&receive, 200);
    assert_eq!(
        receive.header("content-type"),
        Some("application/x-git-receive-pack-advertisement")
    );
    assert!(receive
        .body
        .starts_with(b"001f# service=git-receive-pack\n0000"));

    let wrong_method = request(
        &server.addr,
        "POST",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[],
        Some(b""),
    )
    .await;
    status_is(&wrong_method, 405);
    assert_eq!(wrong_method.header("allow"), Some("GET"));

    let missing_query = request(&server.addr, "GET", "/test/test.git/info/refs", &[], None).await;
    status_is(&missing_query, 400);

    let extra_query = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack&extra=1",
        &[],
        None,
    )
    .await;
    status_is(&extra_query, 400);

    let unknown_service = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-unknown",
        &[],
        None,
    )
    .await;
    status_is(&unknown_service, 403);

    let get_on_post = request(
        &server.addr,
        "GET",
        "/test/test.git/git-upload-pack",
        &[],
        None,
    )
    .await;
    status_is(&get_on_post, 405);
    assert_eq!(get_on_post.header("allow"), Some("POST"));

    let query_on_post = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack?x=1",
        &[("Content-Type", "application/x-git-upload-pack-request")],
        Some(b""),
    )
    .await;
    status_is(&query_on_post, 400);

    let duplicate_protocol = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[("Git-Protocol", "version=2"), ("Git-Protocol", "version=1")],
        None,
    )
    .await;
    status_is(&duplicate_protocol, 400);

    let missing_repo = request(
        &server.addr,
        "GET",
        "/test/missing.git/info/refs?service=git-upload-pack",
        &[],
        None,
    )
    .await;
    status_is(&missing_repo, 404);

    server.stop().await;
}

#[actix_web::test]
async fn smart_post_validates_types_encoding_and_limits() {
    let (temp, _) = repository_fixture();
    let server = start_server(Template::new(temp.path())).await;

    let bad_type = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[("Content-Type", "text/plain")],
        Some(b""),
    )
    .await;
    status_is(&bad_type, 415);

    let bad_encoding = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[
            ("Content-Type", "application/x-git-upload-pack-request"),
            ("Content-Encoding", "br"),
        ],
        Some(b""),
    )
    .await;
    status_is(&bad_encoding, 415);

    let bad_gzip = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[
            ("Content-Type", "application/x-git-upload-pack-request"),
            ("Content-Encoding", "gzip"),
        ],
        Some(b"not gzip"),
    )
    .await;
    status_is(&bad_gzip, 400);

    let wrong_protocol = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[
            ("Content-Type", "application/x-git-upload-pack-request"),
            ("Git-Protocol", "version=3"),
        ],
        Some(b""),
    )
    .await;
    status_is(&wrong_protocol, 400);

    server.stop().await;

    let options = GitHttpOptions {
        max_request_body_bytes: 128,
        ..GitHttpOptions::default()
    };
    let server = start_server(Template::new(temp.path()).with_options(options)).await;
    let oversized = send_partial(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[("Content-Type", "application/x-git-upload-pack-request")],
        b"partial",
        10_000,
    )
    .await;
    status_is(&oversized, 413);
    assert_eq!(oversized.header("x-content-type-options"), Some("nosniff"));
    server.stop().await;
}

#[actix_web::test]
async fn streaming_upload_pack_chunked_gzip_and_client_interop() {
    let (temp, commit) = repository_fixture();
    let server = start_server(Template::new(temp.path())).await;
    let request_body = make_upload_request(&commit, &[]);

    let plain = request(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[("Content-Type", "application/x-git-upload-pack-request")],
        Some(&request_body),
    )
    .await;
    status_is(&plain, 200);
    assert_eq!(
        plain.header("content-type"),
        Some("application/x-git-upload-pack-result")
    );
    assert_eq!(
        plain.header("cache-control"),
        Some("no-cache, no-store, max-age=0")
    );
    assert_eq!(plain.header("pragma"), Some("no-cache"));
    assert!(plain.header("vary").unwrap().contains("Git-Protocol"));
    assert_eq!(plain.header("x-content-type-options"), Some("nosniff"));
    assert!(!plain
        .header("connection")
        .is_some_and(|v| v == "keep-alive"));
    assert!(plain.body.windows(4).any(|window| window == b"PACK"));

    let compressed = gzip(&request_body).await;
    let chunks: Vec<Vec<u8>> = compressed.chunks(8).map(|chunk| chunk.to_vec()).collect();
    let gzip_response = send_chunked(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[
            ("Content-Type", "application/x-git-upload-pack-request"),
            ("Content-Encoding", "gzip"),
        ],
        chunks,
        Duration::from_millis(2),
    )
    .await;
    status_is(&gzip_response, 200);
    assert_eq!(
        gzip_response.header("content-type"),
        Some("application/x-git-upload-pack-result")
    );
    assert!(gzip_response
        .body
        .windows(4)
        .any(|window| window == b"PACK"));

    let clone_dir = tempfile::tempdir().unwrap();
    let clone_target = clone_dir.path().join("clone");
    let clone = git_cmd(vec![
        "clone".to_owned(),
        server.url("/test/test.git"),
        clone_target.to_str().unwrap().to_owned(),
    ])
    .await;
    assert_git_success(&clone, "git clone over smart HTTP");
    assert_eq!(
        std::fs::read_to_string(clone_target.join("README.md")).unwrap(),
        "hello\n"
    );

    let fetch = git_cmd(vec![
        "-C".to_owned(),
        clone_target.to_str().unwrap().to_owned(),
        "fetch".to_owned(),
        "origin".to_owned(),
    ])
    .await;
    assert_git_success(&fetch, "git fetch over smart HTTP");

    server.stop().await;
}

#[actix_web::test]
async fn idle_body_timeout_and_disconnect_cleanup() {
    let (temp, _) = repository_fixture();
    let options = GitHttpOptions {
        body_idle_timeout: Duration::from_secs(1),
        ..GitHttpOptions::default()
    };
    let server = start_server(Template::new(temp.path()).with_options(options)).await;

    let timed_out = send_partial(
        &server.addr,
        "POST",
        "/test/test.git/git-upload-pack",
        &[("Content-Type", "application/x-git-upload-pack-request")],
        b"",
        1024,
    )
    .await;
    status_is(&timed_out, 408);

    send_and_drop(
        &server.addr,
        "/test/test.git/git-upload-pack",
        &[("Content-Type", "application/x-git-upload-pack-request")],
        1024,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let healthy = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[],
        None,
    )
    .await;
    status_is(&healthy, 200);

    server.stop().await;
}

#[actix_web::test]
async fn non_bare_push_is_forbidden_and_invalid_options_are_500() {
    let temp = tempfile::tempdir().unwrap();
    let non_bare = init_bare(temp.path(), "test", "plain");
    git_ok(&[
        "-C",
        non_bare.to_str().unwrap(),
        "config",
        "core.bare",
        "false",
    ]);
    let server = start_server(Template::new(temp.path())).await;
    let response = request(
        &server.addr,
        "POST",
        "/test/plain/git-receive-pack",
        &[("Content-Type", "application/x-git-receive-pack-request")],
        Some(b""),
    )
    .await;
    status_is(&response, 403);
    server.stop().await;

    let options = GitHttpOptions {
        auth_realm: String::new(),
        ..GitHttpOptions::default()
    };
    let server = start_server(Template::new(temp.path()).with_options(options)).await;
    let invalid = request(&server.addr, "GET", "/test/plain/HEAD", &[], None).await;
    status_is(&invalid, 500);
    server.stop().await;
}
