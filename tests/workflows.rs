#![forbid(unsafe_code)]

use std::{fs, path::Path, process::Command};

use evidence_protocol::v0::control::{Control, State};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_cmdrvl");

fn run(root: &Path, args: &[&str], code: i32) -> Vec<u8> {
    let output = Command::new(BIN)
        .env("PATH", "")
        .env("CMDRVL_STATE_DIR", root)
        .env("EPISTEMIC_WITNESS", root.join("absent.jsonl"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn orient_is_read_only_and_paginates_missing_tools() {
    let root = tempfile::tempdir().unwrap().keep();
    let brief = run(&root, &["orient", "--json"], 0);
    let report: Control = serde_json::from_slice(&brief).unwrap();
    assert_eq!(report.state, State::Clean);
    assert_eq!(report.verdict, "ORIENTED");
    assert_eq!(report.answer["fleet"]["available"], serde_json::json!([]));
    assert_eq!(
        report.next_actions[0].invocation.argv,
        ["install", "cmdrvl/tap/shape"]
    );
    assert!(brief.len() < 2_000);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

    let first: Control =
        serde_json::from_slice(&run(&root, &["orient", "--view", "frontier", "--json"], 0))
            .unwrap();
    let cursor = first.refs.frontier_cursor.unwrap().to_string();
    let next: Control = serde_json::from_slice(&run(
        &root,
        &[
            "orient", "--view", "frontier", "--cursor", &cursor, "--json",
        ],
        0,
    ))
    .unwrap();
    assert_eq!(first.unknowns.len(), 4);
    assert_eq!(next.unknowns.len(), 4);
    assert!(
        first
            .unknowns
            .iter()
            .all(|item| !next.unknowns.contains(item))
    );
}

#[test]
fn delta_is_small_and_load_refuses_an_altered_checkpoint() {
    let root = tempfile::tempdir().unwrap().keep();
    let full = run(
        &root,
        &["orient", "--view", "full", "--checkpoint", "--json"],
        0,
    );
    let saved: Control = serde_json::from_slice(&full).unwrap();
    let reference = saved.refs.handoff.unwrap();
    let ref_str = reference.as_str();
    let delta = run(
        &root,
        &["orient", "--view", "delta", "--since", ref_str, "--json"],
        0,
    );
    assert!(delta.len() * 5 <= full.len());
    let delta: Control = serde_json::from_slice(&delta).unwrap();
    let delta = delta.delta.unwrap();
    assert_eq!(delta.prev_ref, reference);
    assert!(delta.resolved.is_empty() && delta.new_regressions.is_empty());
    let loaded: Control =
        serde_json::from_slice(&run(&root, &["handoff", "load", ref_str, "--json"], 0)).unwrap();
    assert_eq!(loaded.run_id, saved.run_id);

    let file = root
        .join("handoffs")
        .join(format!("{}.json", &ref_str[7..]));
    let mut bytes = fs::read(&file).unwrap();
    bytes.push(b'\n');
    fs::write(file, bytes).unwrap();
    let refusal: Value =
        serde_json::from_slice(&run(&root, &["handoff", "load", ref_str, "--json"], 2)).unwrap();
    assert_eq!(refusal["refusal"]["code"], "E_HANDOFF_DRIFT");
}
