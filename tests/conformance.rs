#![forbid(unsafe_code)]

use std::process::{Command, Output};

use spine_rules::golden_rules_suite;

const BIN: &str = env!("CARGO_BIN_EXE_cmdrvl");
const CONTRACT: &str = include_str!("../operator.json");

golden_rules_suite! {
    binary: BIN,
    operator_json: CONTRACT,
    source_files: &["src/main.rs", "src/control.rs", "src/workflows.rs"],
    fixture_refusal_args: &["diff", "old.csv", "new.txt", "--json"],
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

#[test]
fn discovery_is_consistent() {
    assert_eq!(run(&["--describe"]).stdout, CONTRACT.as_bytes());
    assert_eq!(
        run(&["--schema"]).stdout,
        spine_rules::doctor::DOCTOR_V1_SCHEMA.as_bytes()
    );
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("cmdrvl ", env!("CARGO_PKG_VERSION"))
    );
    let triage = run(&["--robot-triage"]);
    assert!(triage.status.success());
    assert_eq!(triage.stdout, run(&["doctor", "triage", "--json"]).stdout);
    let guide = run(&["robot-docs", "guide"]);
    assert!(guide.status.success());
    assert!(
        String::from_utf8(guide.stdout)
            .unwrap()
            .contains("cmdrvl diff")
    );
}

#[test]
fn refuses_missing_tools_and_invalid_plugins() {
    let missing = Command::new(BIN)
        .env("PATH", "")
        .args(["diff", "old.csv", "new.csv", "--json"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let body: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(body["refusal"]["code"], "E_TOOL_MISSING");
    let plugin = run(&["../invalid"]);
    assert_eq!(plugin.status.code(), Some(2));
    assert!(
        String::from_utf8(plugin.stderr)
            .unwrap()
            .contains("E_PLUGIN_NAME")
    );
}
