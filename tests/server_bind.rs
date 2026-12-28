mod common;

use common::*;
use std::process::Stdio;
use std::time::Duration;
use tokio::net::TcpStream;

#[actix_web::test]
async fn cli_binds_configured_addr_and_port() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_server"))
        .args([
            "--root",
            temp.path().to_str().unwrap(),
            "--addr",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--no-ssh",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server binary");
    let addr = format!("127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..100 {
        if TcpStream::connect(&addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "server did not listen on configured address");

    let response = request(
        &addr,
        "GET",
        "/test/test.git/info/refs?service=git-upload-pack",
        &[],
        None,
    )
    .await;
    status_is(&response, 200);
    assert!(response
        .body
        .starts_with(b"001e# service=git-upload-pack\n0000"));

    let _ = child.kill().await;
    let _ = child.wait().await;
}
