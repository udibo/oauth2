//! The Rust agent skill targets the workspace version and links to files that exist.

use std::path::Path;

const SKILL: &str = include_str!("../../udibo-oauth2/skills/udibo-oauth2-rust/SKILL.md");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO_BLOB: &str = "https://github.com/udibo/oauth2/blob/main/";

#[test]
fn the_skill_targets_the_workspace_version() {
    assert!(SKILL.contains(&format!("  version: \"{VERSION}\"\n")));
    assert!(SKILL.contains(&format!("  targets: \"udibo-oauth2@{VERSION}\"\n")));
    for pin in SKILL.split("version = \"=").skip(1) {
        assert!(
            pin.starts_with(&format!("{VERSION}\"")),
            "stale pin: {pin:.20}"
        );
    }
}

#[test]
fn every_repository_link_in_the_skill_exists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut links = 0;
    for rest in SKILL.split(REPO_BLOB).skip(1) {
        let path = &rest[..rest.find(')').expect("link closes")];
        assert!(root.join(path).is_file(), "missing {path}");
        links += 1;
    }
    assert!(links > 0);
}
