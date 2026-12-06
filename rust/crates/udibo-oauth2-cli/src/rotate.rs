//! `oidc rotate`: replaces one algorithm's current signing key with a new
//! one and moves the old key to `previous`, so it stays published while the
//! tokens it signed expire.

use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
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
        .map_err(|cause| error(format!("could not read the --keys file ({cause})")))?;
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

/// The key's algorithm: its `alg`, else RS256 for an RSA key and ES256 for
/// a P-256 key. Any other key without `alg` is `None`, so it is never taken
/// for the default ES256 key and replaced by one.
fn algorithm_of(jwk: &Jwk) -> Option<String> {
    let member = |name| jwk.get(name).and_then(Value::as_str);
    match (member("alg"), member("kty"), member("crv")) {
        (Some(alg), _, _) => Some(alg.to_owned()),
        (None, Some("RSA"), _) => Some("RS256".to_owned()),
        (None, Some("EC"), Some("P-256")) => Some("ES256".to_owned()),
        _ => None,
    }
}

fn algorithms_of(path: &str, current: &[Jwk]) -> Result<Vec<String>, CommandError> {
    current
        .iter()
        .enumerate()
        .map(|(index, jwk)| {
            algorithm_of(jwk).ok_or_else(|| {
                error(format!(
                    "{path} current[{index}] has no alg; add the key's \"alg\""
                ))
            })
        })
        .collect()
}

/// The kid the provider publishes the key under, from importing it. The
/// message never includes the import error, which could quote key members.
fn imported_kid(jwk: &Jwk, alg: SigningAlgorithm) -> Result<String, CommandError> {
    SigningKey::from_jwk(jwk)
        .map(|key| key.kid().to_owned())
        .map_err(|_| {
            error(format!(
                "the key to rotate is not a valid {alg} private JWK"
            ))
        })
}

/// What the replacement reset on an existing `--out` file that the service
/// reading it may need: its owner, group or mode.
#[cfg(unix)]
fn reset_permissions(before: &fs::Metadata, after: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mut changed = Vec::new();
    if before.uid() != after.uid() {
        changed.push(format!("owner {}", before.uid()));
    }
    if before.gid() != after.gid() {
        changed.push(format!("group {}", before.gid()));
    }
    if before.mode() & 0o7777 != after.mode() & 0o7777 {
        changed.push(format!("mode {:o}", before.mode() & 0o7777));
    }
    (!changed.is_empty()).then(|| changed.join(", "))
}

#[cfg(not(unix))]
fn reset_permissions(_before: &fs::Metadata, _after: &fs::Metadata) -> Option<String> {
    None
}

fn random_suffix() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Replaces `path` with `contents` atomically: a new file next to it (mode
/// 0600 on Unix, the folder's access list on Windows) renamed over it. A
/// symlink or another non-regular file at `path` is refused. Returns what
/// the replaced file had that the new one does not: owner, group or mode.
fn write_privately(path: &str, contents: &str) -> Result<Option<String>, CommandError> {
    let target = Path::new(path);
    let existing = fs::symlink_metadata(target).ok();
    if let Some(metadata) = &existing {
        if metadata.file_type().is_symlink() {
            return Err(error(
                "--out is a symlink; pass the path of the file itself",
            ));
        }
        if !metadata.file_type().is_file() {
            return Err(error("--out must be a regular file or a new path"));
        }
    }
    let temporary = format!("{path}.{:016x}.tmp", random_suffix());
    let failed = |cause: io::Error| error(format!("could not write the --out file ({cause})"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(failed)?;
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(cause) = written.and_then(|()| fs::rename(&temporary, target)) {
        let _ = fs::remove_file(&temporary);
        return Err(failed(cause));
    }
    let after = fs::metadata(target).ok();
    Ok(existing
        .zip(after)
        .and_then(|(before, after)| reset_permissions(&before, &after)))
}

/// `oidc rotate --help`.
pub(crate) fn help() -> String {
    format!(
        "Usage: udibo-oauth2 oidc rotate --keys <file> (--out <file> | --stdout)
                           --token-lifetime <seconds> [--alg <alg>]

Replaces one algorithm's current signing key with a new one and moves the
old key to previous, so it stays published while the tokens it signed
expire. Prints when the old key can be removed.

Options:
  --keys <file>               Key set file: one private JWK, a list of current
                              keys (default first), or {{ current, previous }}.
  --out <file>                Write the new set here, atomically, private to
                              this user (mode 600 on Unix). May be --keys.
  --stdout                    Print the new set, private keys included.
  --token-lifetime <seconds>  Longest lifetime of a token the old key signed.
  --alg <{}>
                              The key to rotate. Default: the default key's.",
        algorithm_names("|")
    )
}

/// Rotates one algorithm's signing key in a key set file and prints the
/// earliest time the old key can be removed. Writes the new set to `--out`,
/// or prints it with `--stdout`; private keys are never printed otherwise.
pub(crate) fn run(args: &[String], output: &mut Output<'_>) -> Result<(), CommandError> {
    run_at(args, output, SystemTime::now())
}

fn run_at(args: &[String], output: &mut Output<'_>, now: SystemTime) -> Result<(), CommandError> {
    let args = parse_args(args)?;
    let set = read_key_set(&args.keys)?;
    let algorithms = algorithms_of(&args.keys, &set.current)?;
    let alg = match args.alg {
        Some(alg) => alg,
        None => {
            let default = algorithms.first().map(String::as_str).unwrap_or_default();
            parse_algorithm(default).ok_or_else(|| {
                error(format!(
                    "the default key's alg is not one oidc rotate can generate: {}",
                    shown_argument(default)
                ))
            })?
        }
    };
    let missing = || error(format!("the key set has no current {alg} key to rotate"));
    let index = algorithms
        .iter()
        .position(|found| found == alg.as_str())
        .ok_or_else(missing)?;
    let mut current = set.current;
    let old_kid = imported_kid(current.get(index).ok_or_else(missing)?, alg)?;
    let replacement = SigningKey::generate(alg).map_err(|cause| error(cause.to_string()))?;
    let replacement_jwk = replacement
        .to_jwk()
        .map_err(|cause| error(cause.to_string()))?;
    let old = std::mem::replace(current.get_mut(index).ok_or_else(missing)?, replacement_jwk);
    let mut previous = vec![old];
    previous.extend(set.previous);
    let rotated = serde_json::json!({ "current": current, "previous": previous });
    let contents =
        serde_json::to_string_pretty(&rotated).map_err(|cause| error(cause.to_string()))?;
    if args.stdout {
        writeln!(output.stdout, "{contents}")?;
    }
    let reset = match &args.out {
        Some(out) => write_privately(out, &contents)?,
        None => None,
    };
    let remove_after = now
        .checked_add(Duration::from_secs(
            args.token_lifetime + REMOVAL_MARGIN_SECONDS,
        ))
        .unwrap_or(now);
    let _ = writeln!(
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
        iso_timestamp(remove_after),
    );
    if let Some(reset) = reset {
        let _ = writeln!(
            output.stderr,
            "\nThe rewritten key file is private to this user (mode 600); it had {reset}. \
Restore what the service that reads it needs."
        );
    }
    Ok(())
}

/// `time` as an ISO 8601 UTC timestamp with milliseconds, as JavaScript's
/// `toISOString` writes it, such as `2030-01-01T00:00:00.000Z`.
fn iso_timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let days = seconds / 86_400;
    let of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3_600,
        of_day % 3_600 / 60,
        of_day % 60,
        since.subsec_millis()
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
