//! The identity conformance harness. It prints `Listening on <url>`; see
//! `conformance/HARNESS.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    udibo_oauth2_conformance::serve::run(udibo_oauth2_conformance::identity::router)
}
