use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use futures_executor::block_on;
use udibo_oauth2::authorization::signing_keys::{RotatingSigningKeyProvider, SigningKeyProvider};

use super::*;
use crate::cli::tests::run_with;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "udibo-oauth2-cli-rotate-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, contents: &str) -> String {
        let path = self.path(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_jwk(alg: SigningAlgorithm) -> Jwk {
    SigningKey::generate(alg).unwrap().to_jwk().unwrap()
}

fn json(jwk: &impl serde::Serialize) -> String {
    serde_json::to_string(jwk).unwrap()
}

fn read(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn kids(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|jwk| jwk["kid"].as_str().unwrap().to_owned())
        .collect()
}

fn rotate(args: &[&str]) -> crate::cli::tests::Ran {
    let mut all = vec!["oidc", "rotate"];
    all.extend_from_slice(args);
    run_with(&all)
}

#[test]
fn promotes_a_new_key_and_moves_the_old_one_to_previous_printing_no_private_key() {
    let dir = Dir::new();
    let old = private_jwk(SigningAlgorithm::Es256);
    let keys = dir.write("keys.json", &json(&old));
    let ran = rotate(&["--keys", &keys, "--out", &keys, "--token-lifetime", "3600"]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert!(ran.stdout.is_empty());
    let rotated = read(&keys);
    let new_kid = rotated["current"][0]["kid"].as_str().unwrap().to_owned();
    assert_ne!(new_kid, old["kid"].as_str().unwrap());
    assert_eq!(
        kids(&rotated["previous"]),
        vec![old["kid"].as_str().unwrap()]
    );
    assert!(ran.stderr.contains(&format!("kid {new_kid} now signs")));
    assert!(ran.stderr.contains("(3600 s)"));
    assert!(!ran.stderr.contains(old["d"].as_str().unwrap()));
    assert!(!ran.stderr.contains("\"d\""));
    assert_eq!(dir.files(), vec!["keys.json"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn writes_a_key_set_the_rotating_provider_loads_signing_with_the_new_key() {
    let dir = Dir::new();
    let old = private_jwk(SigningAlgorithm::Es256);
    let keys = dir.write("keys.json", &json(&old));
    let out = dir.path("out.json");
    assert_eq!(
        rotate(&["--keys", &keys, "--out", &out, "--token-lifetime", "60"]).code,
        0
    );
    let rotated = read(&out);
    let load = |list: &Value| -> Vec<SigningKey> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|jwk| SigningKey::from_jwk(jwk.as_object().unwrap()).unwrap())
            .collect()
    };
    let provider =
        RotatingSigningKeyProvider::new(load(&rotated["current"]), load(&rotated["previous"]))
            .unwrap();
    let signing = block_on(provider.signing_key(None)).unwrap();
    assert_eq!(signing.kid(), rotated["current"][0]["kid"]);
    let published = block_on(provider.public_jwks()).unwrap();
    assert_eq!(published.keys.len(), 2);
}

#[test]
fn rotates_only_the_alg_key_keeping_the_others_and_earlier_previous_keys() {
    let dir = Dir::new();
    let es = private_jwk(SigningAlgorithm::Es256);
    let rs = private_jwk(SigningAlgorithm::Rs256);
    let older = private_jwk(SigningAlgorithm::Rs256);
    let keys = dir.write(
        "keys.json",
        &json(&serde_json::json!({ "current": [es, rs], "previous": [older] })),
    );
    let ran = rotate(&[
        "--keys",
        &keys,
        "--stdout",
        "--alg",
        "RS256",
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let rotated: Value = serde_json::from_str(&ran.stdout).unwrap();
    let current = kids(&rotated["current"]);
    assert_eq!(current[0], es["kid"].as_str().unwrap());
    assert_ne!(current[1], rs["kid"].as_str().unwrap());
    assert_eq!(rotated["current"][1]["alg"], "RS256");
    assert_eq!(
        kids(&rotated["previous"]),
        vec![rs["kid"].as_str().unwrap(), older["kid"].as_str().unwrap()]
    );
}

#[test]
fn accepts_a_list_of_current_keys_and_rotates_the_default_key_without_alg() {
    let dir = Dir::new();
    let es = private_jwk(SigningAlgorithm::Es256);
    let rs = private_jwk(SigningAlgorithm::Rs256);
    let keys = dir.write("keys.json", &json(&vec![es.clone(), rs.clone()]));
    let ran = rotate(&["--keys", &keys, "--stdout", "--token-lifetime", "60"]);
    let rotated: Value = serde_json::from_str(&ran.stdout).unwrap();
    assert_eq!(
        kids(&rotated["previous"]),
        vec![es["kid"].as_str().unwrap()]
    );
    assert_eq!(kids(&rotated["current"])[1], rs["kid"].as_str().unwrap());
}

#[test]
fn takes_flag_equals_value_a_single_current_key_object_and_keys_without_alg() {
    let dir = Dir::new();
    let mut rs = private_jwk(SigningAlgorithm::Rs256);
    rs.remove("alg");
    let mut es = private_jwk(SigningAlgorithm::Es256);
    es.remove("alg");
    let keys = dir.write(
        "keys.json",
        &json(&serde_json::json!({ "current": es, "previous": [rs] })),
    );
    let ran = rotate(
        &[
            "--keys=".to_owned() + &keys,
            "--stdout".to_owned(),
            "--token-lifetime=60".to_owned(),
        ]
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>(),
    );
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let rotated: Value = serde_json::from_str(&ran.stdout).unwrap();
    assert_eq!(rotated["current"][0]["alg"], "ES256");
    assert_eq!(rotated["previous"].as_array().unwrap().len(), 2);
}

#[test]
fn names_a_key_without_kid_by_the_thumbprint_the_provider_publishes_it_under() {
    let dir = Dir::new();
    let mut old = private_jwk(SigningAlgorithm::Es256);
    old.remove("kid");
    let published = SigningKey::from_jwk(&old).unwrap().kid().to_owned();
    let keys = dir.write("keys.json", &json(&old));
    let ran = rotate(&["--keys", &keys, "--stdout", "--token-lifetime", "60"]);
    assert!(
        ran.stderr.contains(&format!("kid {published} is previous")),
        "{}",
        ran.stderr
    );
}

#[test]
fn refuses_malformed_input_and_arguments_without_writing_anything() {
    let dir = Dir::new();
    let jwk = private_jwk(SigningAlgorithm::Es256);
    let good = dir.write("good.json", &json(&jwk));
    let out = dir.path("rotated.json");
    let not_json = dir.write("not.json", "{");
    let mut public = jwk.clone();
    public.remove("d");
    let public_only = dir.write("public.json", &json(&public));
    let empty = dir.write("empty.json", r#"{"current":[]}"#);
    let not_a_set = dir.write("string.json", r#""not a key""#);
    let bad_previous = dir.write(
        "bad-previous.json",
        &json(&serde_json::json!({ "current": [jwk], "previous": jwk })),
    );
    let not_a_jwk = dir.write("not-a-jwk.json", &json(&serde_json::json!([jwk, 42])));
    let missing = dir.path("missing.json");
    let not_found = std::io::Error::from_raw_os_error(2);
    let no_dir = dir.path("no-such-dir/out.json");
    let no_dir_error = std::fs::File::create(&no_dir).unwrap_err();
    let pasted = json(&jwk);
    let algs = "ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87";
    let lifetime = "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years), got:";
    let base = ["--out", out.as_str(), "--token-lifetime", "60"];
    let with = |first: &[&str], extra: &[&str]| -> Vec<String> {
        first
            .iter()
            .chain(base.iter())
            .chain(extra.iter())
            .map(|arg| (*arg).to_owned())
            .collect()
    };
    let cases: Vec<(Vec<String>, String)> = vec![
        (with(&[], &[]), "oidc rotate needs --keys <file>".into()),
        (
            vec!["--keys".into(), good.clone(), "--out".into(), out.clone()],
            "oidc rotate needs --token-lifetime <seconds>".into(),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                out.clone(),
                "--token-lifetime".into(),
                "soon".into(),
            ],
            format!("{lifetime} soon"),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                out.clone(),
                "--token-lifetime".into(),
                "0".into(),
            ],
            format!("{lifetime} 0"),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                out.clone(),
                "--token-lifetime".into(),
                "315360001".into(),
            ],
            format!("{lifetime} 315360001"),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--token-lifetime".into(),
                "60".into(),
            ],
            "oidc rotate writes private keys: pass --out <file>, or --stdout to print them".into(),
        ),
        (
            with(&["--keys", &good], &["--alg", "HS256"]),
            format!("oidc rotate --alg must be one of {algs}, got: HS256"),
        ),
        (
            with(&["--keys", &good], &["--alg", "RS256"]),
            "the key set has no current RS256 key to rotate".into(),
        ),
        (
            with(&["--keys", &good], &["--force"]),
            "oidc rotate does not take --force".into(),
        ),
        (
            with(&["--keys", &not_json], &[]),
            format!("{not_json} is not JSON"),
        ),
        (
            with(&["--keys", &public_only], &[]),
            format!("{public_only} must hold private signing keys: current[0] has no private key"),
        ),
        (
            with(&["--keys", &empty], &[]),
            format!("{empty} must list at least one current key"),
        ),
        (
            with(&["--keys", &not_a_set], &[]),
            format!("{not_a_set} must hold a JWK, a list of JWKs, or {{ current, previous }}"),
        ),
        (
            with(&["--keys", &bad_previous], &[]),
            format!("{bad_previous} previous must be a list of JWKs"),
        ),
        (
            with(&["--keys", &not_a_jwk], &[]),
            format!("{not_a_jwk} must hold JWK objects"),
        ),
        (
            with(&["--keys", &missing], &[]),
            format!("could not read the --keys file ({not_found})"),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                no_dir,
                "--token-lifetime".into(),
                "60".into(),
            ],
            format!("could not write the --out file ({no_dir_error})"),
        ),
        (
            with(&["--keys", &good], &["--alg"]),
            "--alg needs a value".into(),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                "--stdout".into(),
                "--token-lifetime".into(),
                "60".into(),
            ],
            "--out needs a value".into(),
        ),
        (
            vec![
                "--keys".into(),
                pasted.clone(),
                "--stdout".into(),
                "--token-lifetime".into(),
                "60".into(),
            ],
            "--keys takes the path of a key set file, not the key itself".into(),
        ),
        (
            vec![
                pasted.clone(),
                "--stdout".into(),
                "--token-lifetime".into(),
                "60".into(),
            ],
            "oidc rotate does not take (not shown)".into(),
        ),
        (
            with(&["--keys", &good], &["--alg", &pasted]),
            format!("oidc rotate --alg must be one of {algs}, got: (not shown)"),
        ),
        (
            vec![
                "--keys".into(),
                good.clone(),
                "--out".into(),
                out.clone(),
                "--token-lifetime".into(),
                pasted.clone(),
            ],
            format!("{lifetime} (not shown)"),
        ),
    ];
    for (args, message) in cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let ran = rotate(&args);
        assert_eq!(ran.code, 1, "{args:?}");
        assert_eq!(ran.stderr, format!("error: {message}\n"), "{args:?}");
        assert!(ran.stdout.is_empty(), "{args:?}");
    }
    assert!(!Path::new(&out).exists());
}

#[cfg(unix)]
#[test]
fn refuses_a_symlinked_out_and_leaves_no_temporary_file_behind() {
    use std::os::unix::fs::FileTypeExt;

    let dir = Dir::new();
    let keys = dir.write("keys.json", &json(&private_jwk(SigningAlgorithm::Es256)));
    let target = dir.write("target.json", "{}");
    let link = dir.path("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let ran = rotate(&["--keys", &keys, "--out", &link, "--token-lifetime", "60"]);
    assert_eq!(
        ran.stderr,
        "error: --out is a symlink; pass the path of the file itself\n"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "{}");

    let directory = dir.path("a-directory");
    fs::create_dir(&directory).unwrap();
    let ran = rotate(&[
        "--keys",
        &keys,
        "--out",
        &directory,
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(
        ran.stderr,
        "error: --out must be a regular file or a new path\n"
    );

    let fifo = dir.path("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let ran = rotate(&["--keys", &keys, "--out", &fifo, "--token-lifetime", "60"]);
    assert_eq!(
        ran.stderr,
        "error: --out must be a regular file or a new path\n"
    );
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());

    let dangling = dir.path("dangling.json");
    std::os::unix::fs::symlink(dir.path("nowhere.json"), &dangling).unwrap();
    let ran = rotate(&[
        "--keys",
        &keys,
        "--out",
        &dangling,
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(
        ran.stderr,
        "error: --out is a symlink; pass the path of the file itself\n"
    );
    assert_eq!(
        dir.files(),
        vec![
            "a-directory",
            "dangling.json",
            "fifo",
            "keys.json",
            "link.json",
            "target.json"
        ]
    );
}

#[cfg(unix)]
#[test]
fn warns_when_the_rewritten_file_loses_its_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Dir::new();
    let keys = dir.write("keys.json", &json(&private_jwk(SigningAlgorithm::Es256)));
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o640)).unwrap();
    let ran = rotate(&["--keys", &keys, "--out", &keys, "--token-lifetime", "60"]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert!(
        ran.stderr.ends_with(
            "\nThe rewritten key file is private to this user (mode 600); it had mode 640. Restore what the service that reads it needs.\n"
        ),
        "{}",
        ran.stderr
    );
    assert_eq!(
        fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let ran = rotate(&["--keys", &keys, "--out", &keys, "--token-lifetime", "60"]);
    assert!(!ran.stderr.contains("Restore"), "{}", ran.stderr);
}

#[test]
fn formats_times_as_javascript_iso_strings() {
    let at = |seconds: u64| iso_timestamp(UNIX_EPOCH + Duration::from_secs(seconds));
    assert_eq!(at(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(at(951_782_400 + 3_661), "2000-02-29T01:01:01.000Z");
    assert_eq!(at(1_893_455_999), "2029-12-31T23:59:59.000Z");
    assert_eq!(at(1_709_164_800), "2024-02-29T00:00:00.000Z");
    assert_eq!(at(4_107_456_000), "2100-02-28T00:00:00.000Z");
    assert_eq!(at(4_107_542_400), "2100-03-01T00:00:00.000Z");
    assert_eq!(at(1_735_689_600), "2025-01-01T00:00:00.000Z");
    assert_eq!(
        iso_timestamp(UNIX_EPOCH + Duration::from_millis(1_735_689_600_123)),
        "2025-01-01T00:00:00.123Z"
    );
}

fn rotate_at(args: &[&str], now: SystemTime) -> (Result<(), CommandError>, String, String) {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = run_at(
        &args,
        &mut Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        now,
    );
    (
        result,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn prints_the_whole_success_message_with_the_removal_time() {
    let dir = Dir::new();
    let old = private_jwk(SigningAlgorithm::Es256);
    let keys = dir.write("keys.json", &json(&old));
    let now = UNIX_EPOCH + Duration::from_secs(1_893_456_000);
    let (result, stdout, stderr) = rotate_at(
        &["--keys", &keys, "--stdout", "--token-lifetime", "3600"],
        now,
    );
    result.unwrap();
    let rotated: Value = serde_json::from_str(&stdout).unwrap();
    let new_kid = rotated["current"][0]["kid"].as_str().unwrap();
    let old_kid = old["kid"].as_str().unwrap();
    assert_eq!(
        stderr,
        format!(
            "Rotated the ES256 signing key: kid {new_kid} now signs, kid {old_kid} is previous.

Deploy the new key set to every instance. Keep the previous key published
until every token it signed has expired: the token lifetime (3600 s)
plus 5 minutes for clock skew, counted from when the last instance
stops signing with it.
Remove kid {old_kid} from previous no earlier than 2030-01-01T01:05:00.000Z
if you deploy now.
"
        )
    );
}

#[test]
fn writes_out_and_prints_the_same_set_when_given_both() {
    let dir = Dir::new();
    let keys = dir.write("keys.json", &json(&private_jwk(SigningAlgorithm::Es256)));
    let out = dir.path("out.json");
    let ran = rotate(&[
        "--keys",
        &keys,
        "--out",
        &out,
        "--stdout",
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let printed: Value = serde_json::from_str(&ran.stdout).unwrap();
    assert_eq!(printed, read(&out));
    assert!(fs::read_to_string(&out).unwrap().ends_with("}\n"));
}

#[test]
fn takes_the_last_of_a_repeated_flag() {
    let dir = Dir::new();
    let keys = dir.write("keys.json", &json(&private_jwk(SigningAlgorithm::Es256)));
    let ran = rotate(&[
        "--keys",
        "missing.json",
        "--keys",
        &keys,
        "--stdout",
        "--token-lifetime",
        "1",
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert!(ran.stderr.contains("(60 s)"));
}

#[test]
fn refuses_flags_and_values_it_cannot_read_as_given() {
    let lifetime = "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years), got:";
    for (args, message) in [
        (
            vec!["--keys", "k.json", "--stdout=x", "--token-lifetime", "60"],
            "oidc rotate does not take (not shown)".to_owned(),
        ),
        (
            vec![
                "--keys",
                "k.json",
                "--stdout",
                "--",
                "--token-lifetime",
                "60",
            ],
            "oidc rotate does not take --".to_owned(),
        ),
        (
            vec!["--keys", "--stdout", "--token-lifetime", "60"],
            "--keys needs a value".to_owned(),
        ),
        (
            vec!["--keys", "k.json", "--stdout", "--token-lifetime", "+60"],
            format!("{lifetime} +60"),
        ),
        (
            vec!["--keys", "k.json", "--stdout", "--token-lifetime", "060"],
            format!("{lifetime} 060"),
        ),
        (
            vec!["--keys", "k.json", "--stdout", "--token-lifetime", "60s"],
            format!("{lifetime} 60s"),
        ),
        (
            vec!["--keys", "k.json", "--stdout", "--token-lifetime="],
            format!("{lifetime} (not shown)"),
        ),
    ] {
        let ran = rotate(&args);
        assert_eq!(ran.stderr, format!("error: {message}\n"), "{args:?}");
    }
}

#[test]
fn rotates_an_ml_dsa_key() {
    let dir = Dir::new();
    let es = private_jwk(SigningAlgorithm::Es256);
    let ml = private_jwk(SigningAlgorithm::MlDsa65);
    let keys = dir.write("keys.json", &json(&vec![es, ml.clone()]));
    let ran = rotate(&[
        "--keys",
        &keys,
        "--stdout",
        "--alg",
        "ML-DSA-65",
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let rotated: Value = serde_json::from_str(&ran.stdout).unwrap();
    assert_eq!(rotated["current"][1]["alg"], "ML-DSA-65");
    assert!(rotated["current"][1]["priv"].is_string());
    assert_eq!(
        kids(&rotated["previous"]),
        vec![ml["kid"].as_str().unwrap()]
    );
}

#[test]
fn refuses_a_key_without_alg_that_is_neither_rsa_nor_p256() {
    let dir = Dir::new();
    let mut ml = private_jwk(SigningAlgorithm::MlDsa44);
    ml.remove("alg");
    let keys = dir.write("keys.json", &json(&ml));
    let ran = rotate(&["--keys", &keys, "--stdout", "--token-lifetime", "60"]);
    assert_eq!(
        ran.stderr,
        format!("error: {keys} current[0] has no alg; add the key's \"alg\"\n")
    );
    let p384 = serde_json::json!({ "kty": "EC", "crv": "P-384", "kid": "a", "d": "x", "x": "x", "y": "y" });
    let keys = dir.write("p384.json", &json(&p384));
    let ran = rotate(&["--keys", &keys, "--stdout", "--token-lifetime", "60"]);
    assert_eq!(
        ran.stderr,
        format!("error: {keys} current[0] has no alg; add the key's \"alg\"\n")
    );
    assert!(ran.stdout.is_empty());
}

#[test]
fn never_echoes_a_malformed_private_key_member() {
    let dir = Dir::new();
    let marker = "SECRETMARKER";
    let good = private_jwk(SigningAlgorithm::Es256);
    let ml = private_jwk(SigningAlgorithm::MlDsa44);
    let cases = [
        (&good, "d", marker.to_owned()),
        (&good, "d", format!("{marker}!!not-base64")),
        (
            &good,
            "d",
            format!("{}{marker}", good["d"].as_str().unwrap()),
        ),
        (&ml, "priv", format!("{marker}AAAA")),
    ];
    for (index, (base, member, value)) in cases.into_iter().enumerate() {
        let mut jwk = base.clone();
        jwk.insert(member.to_owned(), Value::from(value));
        let keys = dir.write(&format!("bad-{index}.json"), &json(&jwk));
        let ran = rotate(&["--keys", &keys, "--stdout", "--token-lifetime", "60"]);
        assert_eq!(ran.code, 1, "{index}");
        assert!(
            ran.stderr
                .starts_with("error: the key to rotate is not a valid "),
            "{}",
            ran.stderr
        );
        assert!(!ran.stderr.contains(marker), "{}", ran.stderr);
        assert!(ran.stdout.is_empty());
    }
}

#[test]
fn reports_success_even_when_the_summary_cannot_be_written() {
    use crate::cli::tests::{run_with_broken_stderr, run_with_broken_stdout};

    let dir = Dir::new();
    let keys = dir.write("keys.json", &json(&private_jwk(SigningAlgorithm::Es256)));
    let before = fs::read_to_string(&keys).unwrap();
    let (code, _) = run_with_broken_stderr(&[
        "oidc",
        "rotate",
        "--keys",
        &keys,
        "--out",
        &keys,
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(code, 0);
    assert_ne!(fs::read_to_string(&keys).unwrap(), before);

    let rotated = fs::read_to_string(&keys).unwrap();
    let (code, stderr) = run_with_broken_stdout(&[
        "oidc",
        "rotate",
        "--keys",
        &keys,
        "--out",
        &keys,
        "--stdout",
        "--token-lifetime",
        "60",
    ]);
    assert_eq!(code, 1);
    assert!(
        stderr.starts_with("error: could not write the output"),
        "{stderr}"
    );
    assert_eq!(fs::read_to_string(&keys).unwrap(), rotated);
}
