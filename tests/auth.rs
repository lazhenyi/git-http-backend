mod common;

use common::*;
use git_http_backend::auth::GitAccess;

#[actix_web::test]
async fn basic_bearer_and_custom_authenticator_outcomes() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let auth = std::sync::Arc::new(TestAuth::new(AuthMode::RequireUser));
    let options = git_http_backend::config::GitHttpOptions {
        auth_realm: "test-realm".to_owned(),
        ..git_http_backend::config::GitHttpOptions::default()
    };
    let server = start_server(
        Template::new(temp.path())
            .with_options(options)
            .with_auth(auth.clone()),
    )
    .await;
    let path = "/test/test.git/info/refs?service=git-upload-pack";

    let anonymous = request(&server.addr, "GET", path, &[], None).await;
    status_is(&anonymous, 401);
    assert_eq!(
        anonymous.header("www-authenticate"),
        Some("Basic realm=\"test-realm\", charset=\"UTF-8\"")
    );
    assert_eq!(
        anonymous.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(anonymous.header("cache-control"), Some("no-store"));
    assert_eq!(anonymous.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(anonymous.text(), "Unauthorized");

    let duplicate = request(
        &server.addr,
        "GET",
        path,
        &[
            ("Authorization", &basic("alice", "secret")),
            ("Authorization", &basic("alice", "secret")),
        ],
        None,
    )
    .await;
    status_is(&duplicate, 401);

    let recorded_before = auth.accesses().len();
    let bad_base64 = request(
        &server.addr,
        "GET",
        path,
        &[("Authorization", "Basic !!!")],
        None,
    )
    .await;
    status_is(&bad_base64, 401);
    assert_eq!(auth.accesses().len(), recorded_before);

    let basic_ok = request(
        &server.addr,
        "GET",
        path,
        &[("Authorization", &basic("alice", "secret"))],
        None,
    )
    .await;
    status_is(&basic_ok, 200);
    assert!(basic_ok.text().contains("# service=git-upload-pack"));

    let bearer_ok = request(
        &server.addr,
        "GET",
        path,
        &[("Authorization", "Bearer good")],
        None,
    )
    .await;
    status_is(&bearer_ok, 200);
    assert_eq!(bearer_ok.header("x-content-type-options"), Some("nosniff"));

    let forbidden = request(
        &server.addr,
        "GET",
        path,
        &[("Authorization", "Bearer forbidden")],
        None,
    )
    .await;
    status_is(&forbidden, 403);
    assert_eq!(
        forbidden.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(forbidden.header("cache-control"), Some("no-store"));
    assert_eq!(forbidden.header("x-content-type-options"), Some("nosniff"));
    assert!(!forbidden.text().contains("forbidden"));
    assert!(!forbidden.text().contains("secret"));

    let invalid_bearer = request(
        &server.addr,
        "GET",
        path,
        &[("Authorization", "Bearer wrong")],
        None,
    )
    .await;
    status_is(&invalid_bearer, 401);
    assert!(!invalid_bearer.text().contains("wrong"));

    assert!(auth.accesses().contains(&GitAccess::Read));
    server.stop().await;
}

#[actix_web::test]
async fn access_mapping_records_read_and_write() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let auth = std::sync::Arc::new(TestAuth::new(AuthMode::RequireUser));
    let server = start_server(Template::new(temp.path()).with_auth(auth.clone())).await;
    let authorization = basic("alice", "secret");

    let upload = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[("Authorization", &authorization)],
        None,
    )
    .await;
    status_is(&upload, 200);

    let receive = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-receive-pack",
        &[("Authorization", &authorization)],
        None,
    )
    .await;
    status_is(&receive, 200);

    let dumb = request(
        &server.addr,
        "GET",
        "/test/test.git/HEAD",
        &[("Authorization", &authorization)],
        None,
    )
    .await;
    status_is(&dumb, 200);

    let accesses = auth.accesses();
    assert_eq!(accesses[0], GitAccess::Read);
    assert_eq!(accesses[1], GitAccess::Write);
    assert_eq!(accesses[2], GitAccess::Read);

    server.stop().await;
}

#[actix_web::test]
async fn read_only_auth_rejects_receive_discovery_and_allows_dumb_read() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let auth = std::sync::Arc::new(TestAuth::new(AuthMode::ReadOnly));
    let server = start_server(Template::new(temp.path()).with_auth(auth.clone())).await;

    let receive = request(
        &server.addr,
        "GET",
        "/test/test.git/info/refs?service=git-receive-pack",
        &[],
        None,
    )
    .await;
    status_is(&receive, 401);

    let dumb = request(&server.addr, "GET", "/test/test.git/HEAD", &[], None).await;
    status_is(&dumb, 200);

    assert_eq!(auth.accesses(), vec![GitAccess::Write, GitAccess::Read]);
    server.stop().await;
}
