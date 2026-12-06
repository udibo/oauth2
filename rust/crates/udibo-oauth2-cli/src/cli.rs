use std::io::Write;

use crate::arguments::shown_arguments;
use crate::{idp, keygen, rotate};

/// What a command writes to: stdout for its result, stderr for guidance.
pub(crate) struct Output<'a> {
    pub(crate) stdout: &'a mut dyn Write,
    pub(crate) stderr: &'a mut dyn Write,
}

/// Why a command failed, as `error: <message>` on stderr.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CommandError(pub(crate) String);

impl CommandError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<std::io::Error> for CommandError {
    fn from(error: std::io::Error) -> Self {
        Self(format!("could not write the output ({error})"))
    }
}

type Run = fn(&[String], &mut Output<'_>) -> Result<(), CommandError>;

struct Command {
    name: &'static str,
    summary: &'static str,
    /// The command's own help: its arguments and options.
    help: fn() -> String,
    run: Run,
}

const COMMANDS: &[Command] = &[
    Command {
        name: "oidc keygen",
        summary: "Generate an OIDC signing key for OIDC_SIGNING_KEY (--alg, ES256 by default).",
        help: keygen::help,
        run: keygen::run,
    },
    Command {
        name: "oidc rotate",
        summary: "Replace one algorithm's signing key in a key set file, keeping the old one as previous.",
        help: rotate::help,
        run: rotate::run,
    },
    Command {
        name: "idp dev",
        summary: "Run a local identity provider for development and CI.",
        help: idp::help,
        run: idp::run,
    },
];

fn usage() -> String {
    let width = COMMANDS
        .iter()
        .map(|command| command.name.len())
        .max()
        .unwrap_or(0)
        .max("-V, --version".len());
    let mut lines = vec![
        "udibo-oauth2: operator commands for OAuth2/OIDC deployments.".to_owned(),
        String::new(),
        "Usage:".to_owned(),
        "  udibo-oauth2 <command>".to_owned(),
        String::new(),
        "Commands:".to_owned(),
    ];
    for command in COMMANDS {
        lines.push(format!("  {:width$}  {}", command.name, command.summary));
    }
    lines.push(String::new());
    lines.push("Options:".to_owned());
    lines.push(format!(
        "  {:width$}  Show this help, or a command's options after its name.",
        "-h, --help"
    ));
    lines.push(format!("  {:width$}  Show the version.", "-V, --version"));
    lines.join("\n")
}

fn find(args: &[String]) -> Option<(&'static Command, &[String])> {
    [2, 1].into_iter().find_map(|depth| {
        let named = args.get(..depth)?.join(" ");
        let command = COMMANDS.iter().find(|command| command.name == named)?;
        Some((command, args.get(depth..).unwrap_or_default()))
    })
}

/// Runs one invocation and returns the process exit code: 0 when the
/// command succeeded or help was asked for, 1 for no command, an unknown
/// command, a bad argument or a failure. Help goes to stdout; usage after a
/// mistake and every error go to stderr.
pub(crate) fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    if args.is_empty() {
        let _ = writeln!(stderr, "{}", usage());
        return 1;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let help = find(args).map_or_else(usage, |(command, _)| (command.help)());
        return u8::from(writeln!(stdout, "{help}").is_err());
    }
    if let [only] = args
        && (only == "--version" || only == "-V")
    {
        let version = writeln!(stdout, "udibo-oauth2 {}", env!("CARGO_PKG_VERSION"));
        return u8::from(version.is_err());
    }
    let Some((command, rest)) = find(args) else {
        let _ = writeln!(
            stderr,
            "error: unknown command \"{}\"\n\n{}",
            shown_arguments(args),
            usage()
        );
        return 1;
    };
    let mut output = Output { stdout, stderr };
    match (command.run)(rest, &mut output) {
        Ok(()) => 0,
        Err(CommandError(message)) => {
            let _ = writeln!(output.stderr, "error: {message}");
            1
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct Ran {
        pub(crate) code: u8,
        pub(crate) stdout: String,
        pub(crate) stderr: String,
    }

    pub(crate) fn run_with(args: &[&str]) -> Ran {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&args, &mut stdout, &mut stderr);
        Ran {
            code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
        }
    }

    #[test]
    fn prints_usage_to_stderr_and_fails_when_no_command_is_given() {
        let ran = run_with(&[]);
        assert_eq!(ran.code, 1);
        assert!(ran.stdout.is_empty());
        assert!(ran.stderr.contains("Usage:"));
    }

    #[test]
    fn lists_every_command_in_usage() {
        let ran = run_with(&["--help"]);
        for command in COMMANDS {
            assert!(ran.stdout.contains(command.name), "{}", command.name);
        }
    }

    #[test]
    fn prints_usage_to_stdout_on_help() {
        let ran = run_with(&["-h"]);
        assert_eq!(ran.code, 0);
        assert!(ran.stdout.contains("Usage:"));
        assert!(ran.stderr.is_empty());
    }

    #[test]
    fn prints_a_commands_options_after_its_name() {
        let ran = run_with(&["oidc", "rotate", "--help"]);
        assert_eq!(ran.code, 0);
        for flag in ["--keys", "--out", "--stdout", "--token-lifetime", "--alg"] {
            assert!(ran.stdout.contains(flag), "{flag}");
        }
        let ran = run_with(&["oidc", "keygen", "-h"]);
        assert!(
            ran.stdout
                .contains("--alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>")
        );
    }

    #[test]
    fn prints_the_version() {
        for flag in ["--version", "-V"] {
            let ran = run_with(&[flag]);
            assert_eq!(ran.code, 0);
            assert_eq!(
                ran.stdout,
                format!("udibo-oauth2 {}\n", env!("CARGO_PKG_VERSION"))
            );
        }
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn run_with_broken_stderr(args: &[&str]) -> (u8, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let mut stdout = Vec::new();
        let code = run(&args, &mut stdout, &mut Broken);
        (code, String::from_utf8(stdout).unwrap())
    }

    pub(crate) fn run_with_broken_stdout(args: &[&str]) -> (u8, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let mut stderr = Vec::new();
        let code = run(&args, &mut Broken, &mut stderr);
        (code, String::from_utf8(stderr).unwrap())
    }

    #[test]
    fn fails_on_an_unknown_command() {
        let ran = run_with(&["oidc", "teleport"]);
        assert_eq!(ran.code, 1);
        assert!(
            ran.stderr
                .starts_with("error: unknown command \"oidc teleport\"")
        );
    }

    #[test]
    fn does_not_repeat_an_unknown_command_that_looks_like_a_pasted_key() {
        let ran = run_with(&["oidc", "eyJrdHkiOiJFQyIsImQiOiJwcml2YXRlLXNjYWxhciJ9"]);
        assert_eq!(ran.code, 1);
        assert!(
            ran.stderr
                .starts_with("error: unknown command \"oidc (not shown)\"")
        );
    }
}
