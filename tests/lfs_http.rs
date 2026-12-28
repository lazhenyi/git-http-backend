mod common;

use common::*;
use git_http_backend::auth::GitAccess;
use git_http_backend::config::GitHttpOptions;
use git_http_backend::lfs::{FsLfsStore, OpenDalLfsStore};
use serde_json::{json, Value};
use std::sync::Arc;

fn lfs_headers(authorization: Option<&str>) -> Vec<(&str, &str)> {
    let mut headers = vec![("Content-Type", "application/vnd.git-lfs+json")];
    if let Some(auth) = authorization {
        headers.push(("Authorization", auth));
    }
    headers
}

#[actix_web::test]
async fn batch_object_roundtrip_validation_and_href_encoding() {
    let temp = tempfile::tempdir().unwrap();
    let owner = "owner";
    let repo_name = "repo name.git";
    init_bare(temp.path(), owner, repo_name);
    let repo = lfs_repo(temp.path(), owner, repo_name);
    let content = b"hello lfs";
    let existing_oid = lfs_put(&FsLfsStore, &repo, content).await;
    let missing_oid = sha256_hex(b"missing");
    let new_content = b"uploaded over http";
    let new_oid = sha256_hex(new_content);
    let encoded_path = "/owner/repo%20name.git";

    let server = start_server(Template::new(temp.path())).await;

    let download = json!({
        "operation": "download",
        "transfers": ["basic"],
        "objects": [
            {"oid": existing_oid, "size": content.len()},
            {"oid": missing_oid, "size": 7}
        ]
    });
    let response = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &lfs_headers(None),
        Some(&serde_json::to_vec(&download).unwrap()),
    )
    .await;
    status_is(&response, 200);
    assert_eq!(
        response.header("content-type"),
        Some("application/vnd.git-lfs+json")
    );
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    let body = response.json();
    assert_eq!(body["transfer"], "basic");
    assert_eq!(body["hash_algo"], "sha256");
    let objects = body["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 2);
    assert_eq!(objects[0]["oid"], existing_oid);
    assert_eq!(objects[0]["size"], content.len());
    assert_eq!(objects[0]["authenticated"], true);
    let expected_href = format!(
        "http://{}{encoded_path}/info/lfs/objects/{}",
        server.addr, existing_oid
    );
    assert_eq!(objects[0]["actions"]["download"]["href"], expected_href);
    assert!(objects[0]["actions"]["download"].get("header").is_none());
    assert_eq!(objects[1]["oid"], missing_oid);
    assert!(objects[1].get("actions").is_none());
    assert_eq!(objects[1]["error"]["code"], 404);
    assert_eq!(objects[1]["error"]["message"], "Object does not exist");

    let upload = json!({
        "operation": "upload",
        "objects": [
            {"oid": existing_oid, "size": content.len()},
            {"oid": missing_oid, "size": 7}
        ]
    });
    let response = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &lfs_headers(None),
        Some(&serde_json::to_vec(&upload).unwrap()),
    )
    .await;
    status_is(&response, 200);
    let body = response.json();
    let objects = body["objects"].as_array().unwrap();
    assert_eq!(objects[0]["authenticated"], true);
    assert!(objects[0].get("actions").is_none());
    assert_eq!(
        objects[1]["actions"]["upload"]["href"],
        format!(
            "http://{}{encoded_path}/info/lfs/objects/{}",
            server.addr, missing_oid
        )
    );

    let put_path = format!("{encoded_path}/info/lfs/objects/{new_oid}");
    let put = request(
        &server.addr,
        "PUT",
        &put_path,
        &[("Content-Type", "application/octet-stream")],
        Some(new_content),
    )
    .await;
    status_is(&put, 200);
    assert_eq!(
        put.header("content-type"),
        Some("application/vnd.git-lfs+json")
    );
    let put_json = put.json();
    assert_eq!(put_json["oid"], new_oid);
    assert_eq!(put_json["size"], new_content.len());

    let get = request(&server.addr, "GET", &put_path, &[], None).await;
    status_is(&get, 200);
    assert_eq!(get.header("content-type"), Some("application/octet-stream"));
    assert_eq!(
        get.header("cache-control"),
        Some("private, max-age=31536000, immutable")
    );
    assert_eq!(get.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        get.header("content-length"),
        Some(new_content.len().to_string().as_str())
    );
    assert_eq!(get.body, new_content);

    let head = request(&server.addr, "HEAD", &put_path, &[], None).await;
    status_is(&head, 200);
    assert_eq!(
        head.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        head.header("content-length"),
        Some(new_content.len().to_string().as_str())
    );
    assert!(head.body.is_empty());

    let missing_get = request(
        &server.addr,
        "GET",
        &format!("{encoded_path}/info/lfs/objects/{missing_oid}"),
        &[],
        None,
    )
    .await;
    status_is(&missing_get, 404);

    let wrong_oid_body = b"content that does not match";
    let wrong_oid_path = format!(
        "{encoded_path}/info/lfs/objects/{}",
        sha256_hex(b"another content")
    );
    let wrong_oid = request(
        &server.addr,
        "PUT",
        &wrong_oid_path,
        &[("Content-Type", "application/octet-stream")],
        Some(wrong_oid_body),
    )
    .await;
    status_is(&wrong_oid, 422);
    let wrong_oid_json = wrong_oid.json();
    assert!(wrong_oid_json["message"].is_string());
    let not_published = request(&server.addr, "GET", &wrong_oid_path, &[], None).await;
    status_is(&not_published, 404);

    let wrong_type = request(
        &server.addr,
        "PUT",
        &put_path,
        &[("Content-Type", "text/plain")],
        Some(b"x"),
    )
    .await;
    status_is(&wrong_type, 415);

    let wrong_encoding = request(
        &server.addr,
        "PUT",
        &put_path,
        &[
            ("Content-Type", "application/octet-stream"),
            ("Content-Encoding", "gzip"),
        ],
        Some(b"x"),
    )
    .await;
    status_is(&wrong_encoding, 415);

    let no_length = request(
        &server.addr,
        "PUT",
        &put_path,
        &[("Content-Type", "application/octet-stream")],
        None,
    )
    .await;
    status_is(&no_length, 411);

    let bad_batch_type = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &[("Content-Type", "text/plain")],
        Some(b"{}"),
    )
    .await;
    status_is(&bad_batch_type, 415);

    let bad_encoding = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Content-Encoding", "gzip"),
        ],
        Some(b"{}"),
    )
    .await;
    status_is(&bad_encoding, 415);

    let malformed = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &lfs_headers(None),
        Some(b"not json"),
    )
    .await;
    status_is(&malformed, 400);

    let bad_operation = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &lfs_headers(None),
        Some(br#"{"operation":"verify","objects":[{"oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}"#),
    )
    .await;
    status_is(&bad_operation, 422);

    server.stop().await;

    let options = GitHttpOptions {
        lfs_base_url: Some("http://lfs.example/base/".to_owned()),
        ..GitHttpOptions::default()
    };
    let server = start_server(Template::new(temp.path()).with_options(options)).await;
    let href_batch = json!({
        "operation": "upload",
        "objects": [{"oid": missing_oid, "size": 7}]
    });
    let response = request(
        &server.addr,
        "POST",
        &format!("{encoded_path}/info/lfs/objects/batch"),
        &lfs_headers(None),
        Some(&serde_json::to_vec(&href_batch).unwrap()),
    )
    .await;
    status_is(&response, 200);
    let body = response.json();
    assert_eq!(
        body["objects"][0]["actions"]["upload"]["href"],
        format!("http://lfs.example/base{encoded_path}/info/lfs/objects/{missing_oid}")
    );
    server.stop().await;
}

#[actix_web::test]
async fn object_put_rejects_oversized_body() {
    let temp = tempfile::tempdir().unwrap();
    init_bare(temp.path(), "owner", "repo name.git");
    let oid = sha256_hex(b"big");
    let options = GitHttpOptions {
        max_request_body_bytes: 128,
        ..GitHttpOptions::default()
    };
    let server = start_server(Template::new(temp.path()).with_options(options)).await;
    let data = vec![b'x'; 256];
    let response = request(
        &server.addr,
        "PUT",
        &format!("/owner/repo%20name.git/info/lfs/objects/{oid}"),
        &[("Content-Type", "application/octet-stream")],
        Some(&data),
    )
    .await;
    status_is(&response, 413);
    assert_eq!(
        response.header("content-type"),
        Some("application/vnd.git-lfs+json; charset=utf-8")
    );
    server.stop().await;
}

#[actix_web::test]
async fn lfs_access_mapping_and_auth_failures_use_lfs_json() {
    let temp = tempfile::tempdir().unwrap();
    init_bare(temp.path(), "owner", "repo.git");
    let auth = Arc::new(TestAuth::new(AuthMode::ReadOnly));
    let server = start_server(Template::new(temp.path()).with_auth(auth.clone())).await;
    let base = "/owner/repo.git/info/lfs";
    let oid = sha256_hex(b"auth object");
    let uuid = "00000000-0000-4000-8000-000000000000";

    let download = json!({
        "operation": "download",
        "objects": [{"oid": oid, "size": 5}]
    });
    let response = request(
        &server.addr,
        "POST",
        &format!("{base}/objects/batch"),
        &lfs_headers(None),
        Some(&serde_json::to_vec(&download).unwrap()),
    )
    .await;
    status_is(&response, 200);

    let upload = json!({
        "operation": "upload",
        "objects": [{"oid": oid, "size": 5}]
    });
    let response = request(
        &server.addr,
        "POST",
        &format!("{base}/objects/batch"),
        &lfs_headers(None),
        Some(&serde_json::to_vec(&upload).unwrap()),
    )
    .await;
    status_is(&response, 401);
    assert!(response
        .header("content-type")
        .unwrap()
        .starts_with("application/vnd.git-lfs+json"));
    assert!(response.header("www-authenticate").is_some());
    assert_eq!(response.json()["message"], "Unauthorized");

    let get_object = request(
        &server.addr,
        "GET",
        &format!("{base}/objects/{oid}"),
        &[],
        None,
    )
    .await;
    status_is(&get_object, 404);

    let put_object = request(
        &server.addr,
        "PUT",
        &format!("{base}/objects/{oid}"),
        &[("Content-Type", "application/octet-stream")],
        Some(b""),
    )
    .await;
    status_is(&put_object, 401);

    let list = request(&server.addr, "GET", &format!("{base}/locks"), &[], None).await;
    status_is(&list, 200);
    assert_eq!(list.json()["locks"].as_array().unwrap().len(), 0);

    let create = request(
        &server.addr,
        "POST",
        &format!("{base}/locks"),
        &lfs_headers(None),
        Some(br#"{"path":"a"}"#),
    )
    .await;
    status_is(&create, 401);

    let verify = request(
        &server.addr,
        "POST",
        &format!("{base}/locks/verify"),
        &lfs_headers(None),
        Some(b"{}"),
    )
    .await;
    status_is(&verify, 401);

    let unlock = request(
        &server.addr,
        "POST",
        &format!("{base}/locks/{uuid}/unlock"),
        &[],
        None,
    )
    .await;
    status_is(&unlock, 401);

    let accesses = auth.accesses();
    assert_eq!(accesses[0], GitAccess::Read);
    assert_eq!(accesses[1], GitAccess::Write);
    assert_eq!(accesses[2], GitAccess::Read);
    assert_eq!(accesses[3], GitAccess::Write);
    assert_eq!(accesses[4], GitAccess::Read);
    assert_eq!(accesses[5], GitAccess::Write);
    assert_eq!(accesses[6], GitAccess::Write);
    assert_eq!(accesses[7], GitAccess::Write);

    server.stop().await;
}

#[actix_web::test]
async fn lock_lifecycle_list_verify_unlock_and_persistence() {
    let temp = tempfile::tempdir().unwrap();
    let bare = init_bare(temp.path(), "owner", "repo.git");
    let auth = Arc::new(TestAuth::new(AuthMode::RequireUser));
    let server = start_server(Template::new(temp.path()).with_auth(auth.clone())).await;
    let base = "/owner/repo.git/info/lfs/locks";
    let alice = basic("alice", "secret");
    let bob = basic("bob", "secret");

    let create = request(
        &server.addr,
        "POST",
        base,
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(br#"{"path":"dir/a.txt"}"#),
    )
    .await;
    status_is(&create, 201);
    assert_eq!(
        create.header("content-type"),
        Some("application/vnd.git-lfs+json")
    );
    let create_json = create.json();
    let a_id = create_json["lock"]["id"].as_str().unwrap().to_owned();
    assert_eq!(create_json["lock"]["path"], "dir/a.txt");
    assert_eq!(create_json["lock"]["owner"]["name"], "alice");
    assert!(create_json["lock"]["owner"].get("id").is_none());
    assert!(create_json["lock"]["locked_at"]
        .as_str()
        .unwrap()
        .ends_with('Z'));

    let again = request(
        &server.addr,
        "POST",
        base,
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(br#"{"path":"dir/a.txt"}"#),
    )
    .await;
    status_is(&again, 200);
    assert_eq!(again.json()["lock"]["id"], a_id);

    let conflict = request(
        &server.addr,
        "POST",
        base,
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &bob),
        ],
        Some(br#"{"path":"dir/a.txt"}"#),
    )
    .await;
    status_is(&conflict, 409);
    assert_eq!(conflict.json()["message"], "lock already exists");
    assert_eq!(conflict.json()["lock"]["owner"]["name"], "alice");

    let create_b = request(
        &server.addr,
        "POST",
        base,
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &bob),
        ],
        Some(br#"{"path":"dir/b.txt"}"#),
    )
    .await;
    status_is(&create_b, 201);
    let b_id = create_b.json()["lock"]["id"].as_str().unwrap().to_owned();

    let locks_file = bare.join("lfs").join("locks.json");
    let persisted: Value = serde_json::from_slice(&std::fs::read(&locks_file).unwrap()).unwrap();
    let records = persisted.as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert!(records.iter().any(|record| record["id"] == a_id
        && record["owner"]["id"] == "alice"
        && record["owner"]["name"] == "alice"));
    assert!(records
        .iter()
        .any(|record| record["id"] == b_id && record["owner"]["id"] == "bob"));

    let list = request(
        &server.addr,
        "GET",
        base,
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&list, 200);
    assert_eq!(list.json()["locks"].as_array().unwrap().len(), 2);

    let filtered = request(
        &server.addr,
        "GET",
        &format!("{base}?path=dir%2Fa.txt"),
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&filtered, 200);
    let filtered_json = filtered.json();
    assert_eq!(filtered_json["locks"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_json["locks"][0]["path"], "dir/a.txt");

    let first_page = request(
        &server.addr,
        "GET",
        &format!("{base}?limit=1"),
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&first_page, 200);
    let first_json = first_page.json();
    assert_eq!(first_json["locks"].as_array().unwrap().len(), 1);
    let cursor = first_json["next_cursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();

    let second_page = request(
        &server.addr,
        "GET",
        &format!("{base}?limit=1&cursor={cursor}"),
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&second_page, 200);
    let second_json = second_page.json();
    assert_eq!(second_json["locks"].as_array().unwrap().len(), 1);
    assert!(second_json.get("next_cursor").is_none());

    for bad_query in ["?unknown=1", "?limit=1&limit=2", "?cursor=abc", "?limit="] {
        let bad = request(
            &server.addr,
            "GET",
            &format!("{base}{bad_query}"),
            &[("Authorization", &alice)],
            None,
        )
        .await;
        status_is(&bad, 400);
    }

    let verify = request(
        &server.addr,
        "POST",
        &format!("{base}/verify"),
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(b"   "),
    )
    .await;
    status_is(&verify, 200);
    let verify_json = verify.json();
    assert_eq!(verify_json["ours"].as_array().unwrap().len(), 1);
    assert_eq!(verify_json["ours"][0]["path"], "dir/a.txt");
    assert_eq!(verify_json["theirs"].as_array().unwrap().len(), 1);
    assert_eq!(verify_json["theirs"][0]["path"], "dir/b.txt");

    let unlock_forbidden = request(
        &server.addr,
        "POST",
        &format!("{base}/{a_id}/unlock"),
        &[("Authorization", &bob)],
        None,
    )
    .await;
    status_is(&unlock_forbidden, 403);
    assert_eq!(unlock_forbidden.json()["message"], "Forbidden");

    let unlock_forced = request(
        &server.addr,
        "POST",
        &format!("{base}/{a_id}/unlock?force=true"),
        &[("Authorization", &bob)],
        None,
    )
    .await;
    status_is(&unlock_forced, 200);
    assert_eq!(unlock_forced.json()["lock"]["id"], a_id);

    let unlock_missing = request(
        &server.addr,
        "POST",
        &format!("{base}/{a_id}/unlock"),
        &[("Authorization", &bob)],
        None,
    )
    .await;
    status_is(&unlock_missing, 404);

    let create_c = request(
        &server.addr,
        "POST",
        base,
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(br#"{"path":"dir/c.txt"}"#),
    )
    .await;
    status_is(&create_c, 201);
    let c_id = create_c.json()["lock"]["id"].as_str().unwrap().to_owned();

    let whitespace_force = request(
        &server.addr,
        "POST",
        &format!("{base}/{c_id}/unlock?force=1"),
        &[("Authorization", &bob)],
        Some(b"   "),
    )
    .await;
    status_is(&whitespace_force, 200);

    let body_force = request(
        &server.addr,
        "POST",
        &format!("{base}/{b_id}/unlock"),
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(br#"{"force":true}"#),
    )
    .await;
    status_is(&body_force, 200);
    assert_eq!(body_force.json()["lock"]["id"], b_id);

    let bad_id = request(
        &server.addr,
        "POST",
        &format!("{base}/not-a-uuid/unlock"),
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&bad_id, 400);

    let bad_force_query = request(
        &server.addr,
        "POST",
        &format!("{base}/{b_id}/unlock?force=maybe"),
        &[("Authorization", &alice)],
        None,
    )
    .await;
    status_is(&bad_force_query, 400);

    let bad_body = request(
        &server.addr,
        "POST",
        &format!("{base}/{b_id}/unlock"),
        &[
            ("Content-Type", "application/vnd.git-lfs+json"),
            ("Authorization", &alice),
        ],
        Some(b"not json"),
    )
    .await;
    status_is(&bad_body, 400);

    let remaining: Value = serde_json::from_slice(&std::fs::read(&locks_file).unwrap()).unwrap();
    assert!(remaining.as_array().unwrap().is_empty());

    server.stop().await;
}

#[actix_web::test]
async fn opendal_local_store_roundtrip_over_http() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let store = Arc::new(
        OpenDalLfsStore::local(temp.path().join("opendal-lfs")).expect("local OpenDAL store"),
    );
    let server = start_server(Template::new(temp.path()).with_lfs(store)).await;
    let content = b"opendal local lfs content";
    let oid = sha256_hex(content);
    let base = "/test/test.git/info/lfs/objects";

    let put = request(
        &server.addr,
        "PUT",
        &format!("{base}/{oid}"),
        &[("Content-Type", "application/octet-stream")],
        Some(content),
    )
    .await;
    status_is(&put, 200);
    assert_eq!(put.json()["oid"], oid);
    assert_eq!(put.json()["size"], content.len());

    let reupload = request(
        &server.addr,
        "PUT",
        &format!("{base}/{oid}"),
        &[("Content-Type", "application/octet-stream")],
        Some(content),
    )
    .await;
    status_is(&reupload, 200);

    let get = request(&server.addr, "GET", &format!("{base}/{oid}"), &[], None).await;
    status_is(&get, 200);
    assert_eq!(get.body, content);

    let head = request(&server.addr, "HEAD", &format!("{base}/{oid}"), &[], None).await;
    status_is(&head, 200);
    let expected_length = content.len().to_string();
    assert_eq!(
        head.header("content-length"),
        Some(expected_length.as_str())
    );

    server.stop().await;
}
