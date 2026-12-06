//! `oidc keygen`: the signing key an OIDC provider persists as
//! `OIDC_SIGNING_KEY`, ES256 unless `--alg` asks for another.

use udibo_oauth2::authorization::signing_keys::SigningKey;
use udibo_oauth2::models::SigningAlgorithm;

use crate::arguments::{shown_argument, shown_arguments};
use crate::cli::{CommandError, Output};

const GUIDANCE: &str = "Store the JWK printed on stdout as the OIDC_SIGNING_KEY secret in your
production secret store. It contains private key material: never commit it,
never paste it into a log, and give every instance the same value so they
all sign consistently.

Leave OIDC_SIGNING_KEY unset in dev and test — the server falls back to an
ephemeral per-process key there.";

/// `oidc keygen --help`.
pub(crate) fn help() -> String {
    format!(
        "Usage: udibo-oauth2 oidc keygen [--alg <{}>]

Prints a new private signing JWK as one line on stdout, for the
OIDC_SIGNING_KEY secret, and guidance on stderr. Writes nothing to disk.

Options:
  --alg <alg>  The key's algorithm. Default: ES256.",
        algorithm_names("|")
    )
}

pub(crate) fn algorithm_names(separator: &str) -> String {
    SigningAlgorithm::ALL
        .iter()
        .map(|alg| alg.as_str())
        .collect::<Vec<_>>()
        .join(separator)
}

pub(crate) fn parse_algorithm(value: &str) -> Option<SigningAlgorithm> {
    SigningAlgorithm::ALL
        .iter()
        .copied()
        .find(|alg| alg.as_str() == value)
}

fn parse_args(args: &[String]) -> Result<SigningAlgorithm, CommandError> {
    let value = match args {
        [] => return Ok(SigningAlgorithm::Es256),
        [inline] if inline.starts_with("--alg=") => inline.get("--alg=".len()..),
        [flag, value] if flag == "--alg" => Some(value.as_str()),
        _ => None,
    };
    let Some(value) = value else {
        return Err(CommandError::new(format!(
            "oidc keygen takes only --alg <{}>, got: {}",
            algorithm_names("|"),
            shown_arguments(args)
        )));
    };
    parse_algorithm(value).ok_or_else(|| {
        CommandError::new(format!(
            "oidc keygen --alg must be one of {}, got: {}",
            algorithm_names(", "),
            shown_argument(value)
        ))
    })
}

/// Generates a signing key, prints its private JWK as one line on stdout
/// and operator guidance on stderr. Writes nothing to disk.
pub(crate) fn run(args: &[String], output: &mut Output<'_>) -> Result<(), CommandError> {
    let alg = parse_args(args)?;
    let key = SigningKey::generate(alg).map_err(|error| CommandError::new(error.to_string()))?;
    let jwk = key
        .to_jwk()
        .map_err(|error| CommandError::new(error.to_string()))?;
    let line = serde_json::to_string(&jwk).map_err(|error| CommandError::new(error.to_string()))?;
    writeln!(output.stdout, "{line}")?;
    let _ = writeln!(
        output.stderr,
        "Generated an {alg} OIDC signing key (kid {}).\n\n{GUIDANCE}",
        key.kid()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value};
    use udibo_oauth2::authorization::signing_keys::{VerifyJwtOptions, verify_jwt};

    use crate::cli::tests::run_with;

    use super::*;

    fn printed_key(stdout: &str) -> Map<String, Value> {
        serde_json::from_str(stdout.trim_end()).unwrap()
    }

    #[test]
    fn prints_a_jwk_the_signing_key_loader_imports_and_signs_with() {
        let ran = run_with(&["oidc", "keygen"]);
        assert_eq!(ran.code, 0);
        let jwk = printed_key(&ran.stdout);
        assert_eq!(jwk["alg"], "ES256");
        let key = SigningKey::from_jwk(&jwk).unwrap();
        let token = key.sign_jwt(&Map::new(), &Map::new()).unwrap();
        assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_some());
    }

    #[test]
    fn prints_the_jwk_as_one_line_on_stdout() {
        let ran = run_with(&["oidc", "keygen"]);
        assert_eq!(ran.stdout.matches('\n').count(), 1);
        assert!(ran.stdout.ends_with('\n'));
    }

    #[test]
    fn emits_a_kid_so_the_published_jwks_keeps_it() {
        let ran = run_with(&["oidc", "keygen"]);
        let jwk = printed_key(&ran.stdout);
        let kid = jwk["kid"].as_str().unwrap();
        assert_eq!(SigningKey::from_jwk(&jwk).unwrap().kid(), kid);
        assert!(ran.stderr.contains(&format!("(kid {kid})")));
    }

    #[test]
    fn keeps_guidance_on_stderr_out_of_the_pasted_secret() {
        let ran = run_with(&["oidc", "keygen"]);
        assert!(ran.stderr.contains("OIDC_SIGNING_KEY"));
        assert!(!ran.stdout.contains("OIDC_SIGNING_KEY"));
        assert!(!ran.stderr.contains("\"d\""));
    }

    #[test]
    fn generates_a_different_key_on_every_run() {
        assert_ne!(
            run_with(&["oidc", "keygen"]).stdout,
            run_with(&["oidc", "keygen"]).stdout
        );
    }

    #[test]
    fn generates_every_algorithm_by_name() {
        for alg in SigningAlgorithm::ALL {
            let ran = run_with(&["oidc", "keygen", "--alg", alg.as_str()]);
            assert_eq!(ran.code, 0, "{alg}: {}", ran.stderr);
            assert_eq!(
                SigningKey::from_jwk(&printed_key(&ran.stdout))
                    .unwrap()
                    .alg(),
                *alg
            );
        }
        let ran = run_with(&["oidc", "keygen", "--alg=RS256"]);
        assert_eq!(printed_key(&ran.stdout)["alg"], "RS256");
    }

    #[test]
    fn rejects_arguments_instead_of_guessing_what_they_meant() {
        let ran = run_with(&["oidc", "keygen", "--out", "key.json"]);
        assert_eq!(ran.code, 1);
        assert!(ran.stdout.is_empty());
        assert_eq!(
            ran.stderr,
            "error: oidc keygen takes only --alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>, got: --out key.json\n"
        );
        let ran = run_with(&["oidc", "keygen", "--alg", "HS256"]);
        assert_eq!(
            ran.stderr,
            "error: oidc keygen --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87, got: HS256\n"
        );
        assert_eq!(run_with(&["oidc", "keygen", "--alg"]).code, 1);
    }

    #[test]
    fn does_not_repeat_an_argument_that_looks_like_a_pasted_key() {
        let pasted = "{\"kty\":\"EC\",\"d\":\"private-scalar\"}";
        let quoted = format!("'{pasted}'");
        let first = run_with(&["oidc", "keygen", pasted]);
        let second = run_with(&["oidc", "keygen", "--alg", &quoted]);
        assert_eq!(
            first.stderr,
            "error: oidc keygen takes only --alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>, got: (not shown)\n"
        );
        assert_eq!(
            second.stderr,
            "error: oidc keygen --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87, got: (not shown)\n"
        );
        assert!(!first.stderr.contains("private-scalar"));
        assert!(!second.stderr.contains("private-scalar"));
    }
}
