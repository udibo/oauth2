//! The process contract both harnesses share (`conformance/HARNESS.md`,
//! _Process_): listen on `127.0.0.1`, print `Listening on <url>`, and exit
//! when standard input closes under `--exit-with-stdin`.

use std::io::Write as _;
use std::process::ExitCode;

use axum::Router;

/// The command line a harness accepts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The port to listen on; `0` lets the operating system pick.
    pub port: u16,
    /// Exit when standard input closes.
    pub exit_with_stdin: bool,
}

impl Options {
    /// Parses `--port <n>` and `--exit-with-stdin`.
    ///
    /// # Errors
    ///
    /// Why the arguments were refused.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut options = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--port" => {
                    let port = args.next().ok_or("--port needs a value")?;
                    options.port = port
                        .parse()
                        .map_err(|_| format!("--port {port} is not a port number"))?;
                }
                "--exit-with-stdin" => options.exit_with_stdin = true,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(options)
    }
}

/// Runs the harness `make` builds for its own origin until the process is
/// stopped. `SIGINT` exits even when the shell started the harness with it
/// ignored (a background job); `SIGTERM` keeps its default action.
pub fn run(make: impl FnOnce(String) -> Router) -> ExitCode {
    match serve(make) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(std::io::stderr(), "{message}");
            ExitCode::FAILURE
        }
    }
}

fn serve(make: impl FnOnce(String) -> Router) -> Result<(), String> {
    let options = Options::parse(std::env::args().skip(1))?;
    tracing::subscriber::set_global_default(crate::log::StderrLog)
        .map_err(|error| format!("could not install the log: {error}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("could not start the runtime: {error}"))?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", options.port))
            .await
            .map_err(|error| format!("could not listen on port {}: {error}", options.port))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("could not read the listening address: {error}"))?;
        let origin = format!("http://{address}");
        let router = make(origin.clone());
        let mut stdout = std::io::stdout();
        writeln!(stdout, "Listening on {origin}")
            .and_then(|()| stdout.flush())
            .map_err(|error| format!("could not write to standard output: {error}"))?;
        tokio::spawn(async {
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(0);
            }
        });
        if options.exit_with_stdin {
            std::thread::spawn(|| {
                let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
                std::process::exit(0);
            });
        }
        axum::serve(listener, router)
            .await
            .map_err(|error| format!("the server stopped: {error}"))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn parses_the_port_and_the_stdin_flag() {
        assert_eq!(Options::parse(args(&[])).unwrap(), Options::default());
        assert_eq!(
            Options::parse(args(&["--port", "8080", "--exit-with-stdin"])).unwrap(),
            Options {
                port: 8080,
                exit_with_stdin: true
            }
        );
    }

    #[test]
    fn refuses_a_missing_or_bad_port_and_unknown_arguments() {
        for bad in [
            &["--port"][..],
            &["--port", "x"],
            &["--port", "70000"],
            &["--verbose"],
        ] {
            assert!(Options::parse(args(bad)).is_err(), "{bad:?}");
        }
    }
}
