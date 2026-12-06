//! `oidc rotate`: replaces one algorithm's current signing key with a new
//! one and moves the old key to `previous`, so it stays published while the
//! tokens it signed expire.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use udibo_oauth2::authorization::signing_keys::SigningKey;
use udibo_oauth2::models::SigningAlgorithm;

use crate::arguments::{looks_like_json, shown_argument};
use crate::cli::{CommandError, Output};
use crate::keygen::{algorithm_names, parse_algorithm};

const REMOVAL_MARGIN_SECONDS: u64 = 300;
const MAX_TOKEN_LIFETIME_SECONDS: u64 = 315_360_000;
const FLAGS: &[&str] = &["--keys", "--out", "--alg", "--token-lifetime"];

type Jwk = Map<String, Value>;

#[derive(Debug)]
struct Args {
    keys: String,
    out: Option<String>,
    stdout: bool,
    alg: Option<SigningAlgorithm>,
    token_lifetime: u64,
}

struct KeySet {
    current: Vec<Jwk>,
    previous: Vec<Jwk>,
}

fn error(message: impl Into<String>) -> CommandError {
    CommandError::new(message)
}

fn parse_args(args: &[String]) -> Result<Args, CommandError> {
    let mut values: Vec<(&str, &str)> = Vec::new();
    let mut stdout = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--stdout" {
            stdout = true;
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value)),
            None => (arg.as_str(), None),
        };
        if !FLAGS.contains(&flag) {
            return Err(error(format!(
                "oidc rotate does not take {}",
                shown_argument(arg)
            )));
        }
        let value = match inline {
            Some(value) => value,
            None => match rest.next() {
                Some(value) if !value.starts_with("--") => value.as_str(),
                _ => return Err(error(format!("{flag} needs a value"))),
            },
        };
        values.retain(|(seen, _)| *seen != flag);
        values.push((flag, value));
    }
    let value = |flag: &str| {
        values
            .iter()
            .find(|(seen, _)| *seen == flag)
            .map(|(_, value)| *value)
    };
    let keys = value("--keys").ok_or_else(|| error("oidc rotate needs --keys <file>"))?;
    if looks_like_json(keys) {
        return Err(error(
            "--keys takes the path of a key set file, not the key itself",
        ));
    }
    let lifetime = value("--token-lifetime")
        .ok_or_else(|| error("oidc rotate needs --token-lifetime <seconds>"))?;
    let token_lifetime = lifetime
        .parse::<u64>()
        .ok()
        .filter(|seconds| {
            !lifetime.starts_with(['0', '+']) && (1..=MAX_TOKEN_LIFETIME_SECONDS).contains(seconds)
        })
        .ok_or_else(|| {
            error(format!(
                "--token-lifetime must be a positive whole number of seconds up to {MAX_TOKEN_LIFETIME_SECONDS} (10 years), got: {}",
                shown_argument(lifetime)
            ))
        })?;
    let out = value("--out").map(str::to_owned);
    if out.is_none() && !stdout {
        return Err(error(
            "oidc rotate writes private keys: pass --out <file>, or --stdout to print them",
        ));
    }
    let alg = value("--alg")
        .map(|alg| {
            parse_algorithm(alg).ok_or_else(|| {
                error(format!(
                    "oidc rotate --alg must be one of {}, got: {}",
                    algorithm_names(", "),
                    shown_argument(alg)
                ))
            })
        })
        .transpose()?;
    Ok(Args {
        keys: keys.to_owned(),
        out,
        stdout,
        alg,
        token_lifetime,
    })
}

fn read_key_set(path: &str) -> Result<KeySet, CommandError> {
    let text = fs::read_to_string(path)
        .map_err(|cause| error(format!("could not read the --keys file ({})", cause.kind())))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| error(format!("{path} is not JSON")))?;
    let set = to_key_set(value, path)?;
    if set.current.is_empty() {
        return Err(error(format!("{path} must list at least one current key")));
    }
    for (index, jwk) in set.current.iter().enumerate() {
        let private = |name| jwk.get(name).is_some_and(Value::is_string);
        if !private("d") && !private("priv") {
            return Err(error(format!(
                "{path} must hold private signing keys: current[{index}] has no private key"
            )));
        }
    }
    Ok(set)
}

fn to_key_set(value: Value, path: &str) -> Result<KeySet, CommandError> {
    let jwks = |values: Vec<Value>| -> Result<Vec<Jwk>, CommandError> {
        values
            .into_iter()
            .map(|value| match value {
                Value::Object(jwk) => Ok(jwk),
                _ => Err(error(format!("{path} must hold JWK objects"))),
            })
            .collect()
    };
    match value {
        Value::Array(values) => Ok(KeySet {
            current: jwks(values)?,
            previous: Vec::new(),
        }),
        Value::Object(mut object) => match object.remove("current") {
            None => Ok(KeySet {
                current: vec![object],
                previous: Vec::new(),
            }),
            Some(current) => {
                let current = match current {
                    Value::Array(values) => values,
                    single => vec![single],
                };
                let previous = match object.remove("previous") {
                    None => Vec::new(),
                    Some(Value::Array(values)) => values,
                    Some(_) => {
                        return Err(error(format!("{path} previous must be a list of JWKs")));
                    }
                };
                Ok(KeySet {
                    current: jwks(current)?,
                    previous: jwks(previous)?,
                })
            }
        },
        _ => Err(error(format!(
            "{path} must hold a JWK, a list of JWKs, or {{ current, previous }}"
        ))),
    }
}

fn algorithm_of(jwk: &Jwk) -> String {
    match jwk.get("alg").and_then(Value::as_str) {
        Some(alg) => alg.to_owned(),
        None if jwk.get("kty").and_then(Value::as_str) == Some("RSA") => "RS256".to_owned(),
        None => "ES256".to_owned(),
    }
}

fn kid_of(jwk: &Jwk) -> Result<String, CommandError> {
    if let Some(kid) = jwk.get("kid").and_then(Value::as_str) {
        return Ok(kid.to_owned());
    }
    SigningKey::from_jwk(jwk)
        .map(|key| key.kid().to_owned())
        .map_err(|cause| error(format!("the key to rotate does not import: {cause}")))
}

fn write_privately(path: &str, contents: &str) -> Result<(), CommandError> {
    let target = Path::new(path);
    if fs::symlink_metadata(target).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(error(
            "--out is a symlink; pass the path of the file itself",
        ));
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let temporary = format!("{path}.{}.{nonce}.tmp", std::process::id());
    let failed =
        |cause: io::Error| error(format!("could not write the --out file ({})", cause.kind()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(failed)?;
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&temporary, target)
        });
    if let Err(cause) = written {
        let _ = fs::remove_file(&temporary);
        return Err(failed(cause));
    }
    Ok(())
}

/// Rotates one algorithm's signing key in a key set file and prints the
/// earliest time the old key can be removed. Writes the new set to `--out`
/// (mode 0600 on Unix), or prints it with `--stdout`; private keys are never
/// printed otherwise. A symlinked `--out` is refused.
pub(crate) fn run(args: &[String], output: &mut Output<'_>) -> Result<(), CommandError> {
    let args = parse_args(args)?;
    let set = read_key_set(&args.keys)?;
    let default = set.current.first().map(algorithm_of).unwrap_or_default();
    let alg = match args.alg {
        Some(alg) => alg,
        None => parse_algorithm(&default).ok_or_else(|| {
            error(format!(
                "the default key's alg is not one oidc rotate can generate: {}",
                shown_argument(&default)
            ))
        })?,
    };
    let index = set
        .current
        .iter()
        .position(|jwk| algorithm_of(jwk) == alg.as_str())
        .ok_or_else(|| error(format!("the key set has no current {alg} key to rotate")))?;
    let mut current = set.current;
    let replacement = SigningKey::generate(alg).map_err(|cause| error(cause.to_string()))?;
    let replacement_jwk = replacement
        .to_jwk()
        .map_err(|cause| error(cause.to_string()))?;
    let old = std::mem::replace(
        current
            .get_mut(index)
            .ok_or_else(|| error("the key to rotate disappeared"))?,
        replacement_jwk,
    );
    let old_kid = kid_of(&old)?;
    let mut previous = vec![old];
    previous.extend(set.previous);
    let rotated = serde_json::json!({ "current": current, "previous": previous });
    let contents =
        serde_json::to_string_pretty(&rotated).map_err(|cause| error(cause.to_string()))?;
    if let Some(out) = &args.out {
        write_privately(out, &format!("{contents}\n"))?;
    }
    if args.stdout {
        writeln!(output.stdout, "{contents}")?;
    }
    let remove_after =
        SystemTime::now() + Duration::from_secs(args.token_lifetime + REMOVAL_MARGIN_SECONDS);
    writeln!(
        output.stderr,
        "Rotated the {alg} signing key: kid {} now signs, kid {old_kid} is previous.

Deploy the new key set to every instance. Keep the previous key published
until every token it signed has expired: the token lifetime ({} s)
plus {} minutes for clock skew, counted from when the last instance
stops signing with it.
Remove kid {old_kid} from previous no earlier than {}
if you deploy now.",
        replacement.kid(),
        args.token_lifetime,
        REMOVAL_MARGIN_SECONDS / 60,
        rfc3339(remove_after),
    )?;
    Ok(())
}

/// `time` as an RFC 3339 UTC timestamp with seconds, such as
/// `2030-01-01T00:00:00Z`.
fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days = seconds / 86_400;
    let of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3_600,
        of_day % 3_600 / 60,
        of_day % 60
    )
}

/// Howard Hinnant's days-to-civil algorithm, for days since 1970-01-01.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests;
