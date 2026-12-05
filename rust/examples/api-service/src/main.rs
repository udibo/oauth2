//! Serves the api-service example; see the crate docs.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line program reports on its own streams"
)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use example_api_service::{Config, app, introspecting_server};

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::from_lookup(|name| std::env::var(name).ok()) {
        Ok(config) => config,
        Err(problems) => {
            for problem in problems {
                eprintln!("{problem}");
            }
            return ExitCode::FAILURE;
        }
    };
    let server = match introspecting_server(&config) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("could not build the resource server: {error}");
            return ExitCode::FAILURE;
        }
    };
    let listener =
        match tokio::net::TcpListener::bind(SocketAddr::new(config.host, config.port)).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!(
                    "could not listen on {}:{}: {error}",
                    config.host, config.port
                );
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
    let app = match app(Arc::new(server)) {
        Ok(app) => app,
        Err(error) => {
            eprintln!("could not build the routes: {error}");
            return ExitCode::FAILURE;
        }
    };
    match axum::serve(listener, app)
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
