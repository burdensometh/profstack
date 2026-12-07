//! End-to-end CLI tests for the calibration merge command and the
//! calibration-aware `replay`/`validate` integration.

use std::process::Command;

const MANIFEST_DIR: &str = env!("CARGO_MANIFEST_DIR");
const BIN: &str = env!("CARGO_BIN_EXE_profstack");

fn run_args(args: &[&str]) -> (std::process::Output, String) {
    let output = Command::new(BIN)
        .args(args)
        .current_dir(MANIFEST_DIR)
        .output()
        .expect("running profstack binary");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, stdout)
}

fn sample(name: &str) -> String {
    format!("{MANIFEST_DIR}/samples/{name}")
}

#[test]
fn merge_v3_sample_v1_reports_undecidable_without_dropping_events() {
    let trace = sample("v3-multi-collector.trace");
    let (output, stdout) = run_args(&["merge", &trace, "--version", "1"]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("MERGE version=1"), "{stdout}");
    assert!(stdout.contains("events=10"), "{stdout}");
    assert!(stdout.contains("sources=2"), "{stdout}");
    assert!(stdout.contains("undecidable=1"), "{stdout}");
    assert!(stdout.contains("UNDECIDABLE id=1"), "{stdout}");
    assert!(stdout.contains("pid=201"), "{stdout}");
    assert!(stdout.contains("address=0x2000"), "{stdout}");
    assert!(stdout.contains("impact=alloc_free_resolution"), "{stdout}");
    assert!(stdout.contains("candidate_state=[g1:alloc#2->release#3:freed]"), "{stdout}");
    assert!(stdout.contains("swapped_state=[g1:alloc#2->release#-:live]"), "{stdout}");
    // Every event is still listed in the order report when requested.
    let (_out, shown) = run_args(&["merge", &trace, "--version", "1", "--show-order"]);
    assert_eq!(shown.matches("\nORDER ").count(), 10);
}

#[test]
fn supplementary_calibration_v2_resolves_and_version_flag_keeps_v1() {
    let trace = sample("v3-multi-collector.trace");
    let supplement = sample("v3-calibration-supplement.cal");

    let (output, stdout) = run_args(&["merge", &trace, "--calibration", &supplement]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("MERGE version=2"), "{stdout}");
    assert!(stdout.contains("undecidable=0"), "{stdout}");
    assert!(stdout.contains("source=collector-a revision=a-refine-v2"), "{stdout}");

    let (output, v1) = run_args(&[
        "merge", &trace, "--calibration", &supplement, "--version", "1",
    ]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(v1.contains("MERGE version=1"), "{v1}");
    assert!(v1.contains("undecidable=1"), "{v1}");
    assert!(v1.contains("UNDECIDABLE"), "{v1}");
}

#[test]
fn merge_multiple_collector_files_with_calibration_batches() {
    let a = sample("collector-a.trace");
    let b = sample("collector-b.trace");
    let cal1 = sample("calibration-v1.cal");
    let cal2 = sample("calibration-v2.cal");

    let (output, stdout) = run_args(&["merge", &a, &b, "--calibration", &cal1]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("MERGE version=1"), "{stdout}");
    assert!(stdout.contains("events=10"), "{stdout}");
    assert!(stdout.contains("sources=2"), "{stdout}");
    assert!(stdout.contains("undecidable=1"), "{stdout}");
    assert!(stdout.contains("UNDECIDABLE id=1"), "{stdout}");

    let (output, refined) = run_args(&[
        "merge", &a, &b, "--calibration", &cal1, "--calibration", &cal2,
    ]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(refined.contains("MERGE version=2"), "{refined}");
    assert!(refined.contains("undecidable=0"), "{refined}");
}

#[test]
fn replay_on_calibrated_trace_surfaces_undecidable_anomaly_and_canonical_cutoff() {
    let trace = sample("v3-multi-collector.trace");
    let (output, stdout) = run_args(&["replay", &trace, "--at", "220"]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("RETENTION cutoff=220 live_objects=2 sampled_bytes=16"), "{stdout}");
    assert!(stdout.contains("ANOMALY kind=undecidable_order"), "{stdout}");
    assert!(stdout.contains("address=0x2000"), "{stdout}");
}

#[test]
fn validate_reports_v3_sources_and_merge_requires_input() {
    let trace = sample("v3-multi-collector.trace");
    let (output, stdout) = run_args(&["validate", &trace]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("events=10 processes=4 sources=2"), "{stdout}");
    assert!(stdout.contains("v3=10"), "{stdout}");

    let (output, _stdout) = run_args(&["merge"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing trace path"), "{stderr}");
}

#[test]
fn legacy_v2_commands_remain_unchanged() {
    let trace = sample("v2-interleaved.trace");
    let (output, stdout) = run_args(&["replay", &trace, "--at", "220", "--top", "3"]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("RETENTION cutoff=220 live_objects=1 sampled_bytes=24 estimated_bytes=36"), "{stdout}");

    let (output, timeline) = run_args(&["timeline", &trace]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(timeline.contains("TIMELINE points="), "{timeline}");
}
