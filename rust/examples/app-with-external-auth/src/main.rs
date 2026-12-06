//! Serves the app-with-external-auth example; see the crate docs.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line program reports on its own streams"
)]

use std::net::SocketAddr;
use std::process::ExitCode;

use example_app_with_external_auth::{App, Config};

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::from_lookup(|name| std::env::var(name).ok()) {
        Ok(config) => config,
        Err(problems) => {
            eprintln!("Invalid configuration:");
            for problem in problems {
                eprintln!("- {problem}");
            }
            return ExitCode::FAILURE;
        }
    };
    let address = SocketAddr::new(config.host, config.port);
    let router = match App::new(config).and_then(|app| app.router()) {
        Ok(router) => router,
        Err(error) => {
            eprintln!("could not build the app: {error}");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("could not listen on {address}: {error}");
            return ExitCode::FAILURE;
        }
    };
    match listener.local_addr() {
        Ok(address) => println!("Listening on http://{address}"),
        Err(error) => {
            eprintln!("could not read the bound address: {error}");
            return ExitCode::FAILURE;
        }
    }
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    match axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server failed: {error}");
            ExitCode::FAILURE
        }
    }
}
