//! Runs the shared identity suite (`conformance/identity-scenarios`) against
//! the identity harness served from this test process, so `cargo llvm-cov`
//! counts the library code the scenarios reach. It runs when
//! `UDIBO_SHARED_SUITES=1`, as in the coverage job, which installs the runner.

#![cfg(feature = "aws-lc-rs")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::process::Command;

#[test]
fn passes_the_shared_identity_suite_served_from_this_process() {
    if std::env::var("UDIBO_SHARED_SUITES").as_deref() != Ok("1") {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let router = udibo_oauth2_conformance::identity::router(origin.clone());
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, router).await.unwrap();
            });
    });
    let runner = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../conformance/runner");
    let status = Command::new("node")
        .args(["src/cli.ts", "--identity-target", &origin, "--lang", "rust"])
        .current_dir(runner)
        .status()
        .expect("node runs the conformance runner");
    assert!(
        status.success(),
        "the shared identity suite failed: {status}"
    );
}
