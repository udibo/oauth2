//! The `udibo-oauth2` command line: the one-off operator commands a
//! deployment needs, so generating key material never means pasting a
//! scratch script into a terminal.
//!
//! ```sh
//! udibo-oauth2 oidc keygen
//! udibo-oauth2 oidc rotate --keys keys.json --out keys.json --token-lifetime 3600
//! udibo-oauth2 idp dev
//! ```
//!
//! Only `oidc rotate --out` writes to disk. `idp dev` serves a socket and
//! reads its config file and `OIDC_SIGNING_KEY` from the environment.

mod arguments;
mod cli;
mod idp;
mod keygen;
mod rotate;

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(_) => {
                let _ = writeln!(io::stderr(), "error: arguments must be UTF-8");
                return ExitCode::FAILURE;
            }
        }
    }
    let code = cli::run(&args, &mut io::stdout().lock(), &mut io::stderr().lock());
    ExitCode::from(code)
}
