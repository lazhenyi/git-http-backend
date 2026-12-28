mod common;

use common::*;
use std::path::Path;

fn pack_file(repo: &Path, extension: &str) -> String {
    let pack_dir = repo.join("objects").join("pack");
    let entry = std::fs::read_dir(&pack_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|name| name.ends_with(extension))
        .expect("pack file exists");
    entry
}

#[actix_web::test]
async fn dumb_http_serves_old_endpoints_with_headers_and_conditional_requests() {
    let temp = tempfile::tempdir().unwrap();
    let (bare, _) = push_repo(temp.path(), "test", "test.git");
    let server = start_server(Template::new(temp.path())).await;

    let head = request(&server.addr, "GET", "/test/test.git/HEAD", &[], None).await;
    status_is(&head, 200);
    assert_eq!(
        head.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        head.header("cache-control"),
        Some("no-cache, no-store, max-age=0, must-revalidate")
    );
    assert_eq!(head.header("pragma"), Some("no-cache"));
    assert_eq!(
        head.header("expires"),
        Some("Fri, 01 Jan 1980 00:00:00 GMT")
    );
    assert_eq!(head.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(head.text(), "ref: refs/heads/main\n");
    let last_modified = head
        .header("last-modified")
        .expect("Last-Modified")
        .to_owned();

    let head_method = request(&server.addr, "HEAD", "/test/test.git/HEAD", &[], None).await;
    status_is(&head_method, 200);
    assert!(head_method.header("content-length").is_some());
    assert!(head_method.body.is_empty());

    let info_packs = request(
        &server.addr,
        "GET",
        "/test/test.git/objects/info/packs",
        &[],
        None,
    )
    .await;
    status_is(&info_packs, 200);
    assert_eq!(
        info_packs.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        info_packs.header("cache-control"),
        Some("no-cache, no-store, max-age=0, must-revalidate")
    );
    assert!(info_packs.text().starts_with("P pack-"));

    let pack = pack_file(&bare, ".pack");
    let idx = pack_file(&bare, ".idx");
    let pack_response = request(
        &server.addr,
        "GET",
        &format!("/test/test.git/objects/pack/{pack}"),
        &[],
        None,
    )
    .await;
    status_is(&pack_response, 200);
    assert_eq!(
        pack_response.header("content-type"),
        Some("application/x-git-packed-objects")
    );
    assert_eq!(
        pack_response.header("cache-control"),
        Some("public, max-age=86400")
    );
    assert_eq!(
        pack_response.header("x-content-type-options"),
        Some("nosniff")
    );
    assert!(pack_response.body.starts_with(b"PACK"));

    let idx_response = request(
        &server.addr,
        "GET",
        &format!("/test/test.git/objects/pack/{idx}"),
        &[],
        None,
    )
    .await;
    status_is(&idx_response, 200);
    assert_eq!(
        idx_response.header("content-type"),
        Some("application/x-git-packed-objects-toc")
    );
    assert_eq!(
        idx_response.header("cache-control"),
        Some("public, max-age=86400")
    );

    let range = request(
        &server.addr,
        "GET",
        &format!("/test/test.git/objects/pack/{pack}"),
        &[("Range", "bytes=0-9")],
        None,
    )
    .await;
    status_is(&range, 206);
    assert_eq!(range.body.len(), 10);
    assert!(range
        .header("content-range")
        .unwrap()
        .starts_with("bytes 0-9/"));

    let not_modified = request(
        &server.addr,
        "GET",
        "/test/test.git/HEAD",
        &[("If-Modified-Since", &last_modified)],
        None,
    )
    .await;
    status_is(&not_modified, 304);
    assert!(not_modified.body.is_empty());

    let post = request(&server.addr, "POST", "/test/test.git/HEAD", &[], Some(b"")).await;
    status_is(&post, 405);
    assert_eq!(post.header("allow"), Some("GET, HEAD"));

    let query = request(&server.addr, "GET", "/test/test.git/HEAD?x=1", &[], None).await;
    status_is(&query, 400);

    let traversal = request(
        &server.addr,
        "GET",
        "/test/test.git/objects/info/../config",
        &[],
        None,
    )
    .await;
    assert!(
        traversal.status == 400 || traversal.status == 404,
        "unexpected traversal status {}",
        traversal.status
    );

    let encoded_traversal = request(
        &server.addr,
        "GET",
        "/test/test.git/objects/info/%2e%2e/config",
        &[],
        None,
    )
    .await;
    status_is(&encoded_traversal, 400);

    let missing_info = request(
        &server.addr,
        "GET",
        "/test/test.git/objects/info/alternates",
        &[],
        None,
    )
    .await;
    status_is(&missing_info, 404);

    let bad_pack = request(
        &server.addr,
        "GET",
        "/test/test.git/objects/pack/pack-xyz.pack",
        &[],
        None,
    )
    .await;
    status_is(&bad_pack, 404);

    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "outside").unwrap();
    let link = bare.join("objects").join("info").join("escaped");
    let linked = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, &link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&secret, &link).is_ok()
        }
    };
    if linked {
        let escaped = request(
            &server.addr,
            "GET",
            "/test/test.git/objects/info/escaped",
            &[],
            None,
        )
        .await;
        status_is(&escaped, 404);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&link);
        #[cfg(windows)]
        let _ = std::fs::remove_file(&link);
    } else {
        // Windows without symlink privileges: use a directory junction.
        let dir_link = bare.join("objects").join("info").join("escaped_dir");
        let dir_linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(outside.path(), &dir_link).is_ok()
            }
            #[cfg(windows)]
            {
                std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&dir_link)
                    .arg(outside.path())
                    .status()
                    .map(|status| status.success())
                    .unwrap_or(false)
            }
        };
        assert!(dir_linked, "could not create an escape link for the test");
        let escaped = request(
            &server.addr,
            "GET",
            "/test/test.git/objects/info/escaped_dir/secret.txt",
            &[],
            None,
        )
        .await;
        status_is(&escaped, 404);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&dir_link);
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&dir_link);
    }

    server.stop().await;
}
