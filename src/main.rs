use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots, diff_stacks};
use profstack::ingest::{
    canonical_line, legacy_sample, merge_readers, parse_address, parse_reader, parse_reader_named,
    render_merged, validate_trace, MergedTrace,
};
use profstack::lifecycle::{build_timeline, replay, ReplayConfig};
use profstack::reference::{audit_trace, generate_workload, reference_at, WorkloadConfig};
use profstack::report::{explain_address, render_diff, render_explanation, render_retention, render_validation};
use profstack::{ErrorKind, ProfError, Result};
use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;
use std::time::Instant;

fn main() {
    if let Err(error) = run(env::args().skip(1).collect()) {
        eprintln!("profstack: {error}");
        std::process::exit(2);
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let command = args.first().map(String::as_str).unwrap_or("help");
    match command {
        "replay" => command_replay(&args[1..]),
        "diff" => command_diff(&args[1..]),
        "merge" => command_merge(&args[1..]),
        "explain" => command_explain(&args[1..]),
        "validate" => command_validate(&args[1..]),
        "canonicalize" => command_canonicalize(&args[1..]),
        "reference" => command_reference(&args[1..]),
        "audit" => command_audit(&args[1..]),
        "timeline" => command_timeline(&args[1..]),
        "stack-diff" => command_stack_diff(&args[1..]),
        "legacy-sample" => command_legacy_sample(&args[1..]),
        "generate" => command_generate(&args[1..]),
        "benchmark" => command_benchmark(&args[1..]),
        "help" | "--help" | "-h" => { print_help(); Ok(()) }
        other => Err(ProfError::new(ErrorKind::Query, format!("unknown command {other:?}"))),
    }
}

fn command_replay(args: &[String]) -> Result<()> {
    let paths = positional_paths(args)?;
    let cutoff = option_u64(args, "--at")?.unwrap_or(u64::MAX);
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let top = option_usize(args, "--top")?.unwrap_or(10);
    let merged = load_merged(&paths, window)?;
    let state = replay(&merged.events, ReplayConfig::default());
    let retention = aggregate_live(&state.index, cutoff)?;
    // Replay re-emits merge conflicts attached to the affected object; count
    // the distinct anomaly records instead of summing both anomaly vectors.
    let anomaly_count = state.anomalies.len() + merged.anomalies.iter().filter(|value| {
        !matches!(value.kind, profstack::model::AnomalyKind::MergeConflict)
    }).count();
    print!("{}", render_retention(&retention, anomaly_count, top));
    print_merge_evidence(&merged);
    for anomaly in state.anomalies.iter().take(50) {
        println!("ANOMALY kind={} pid={} tid={} timestamp={} address={} detail={}", anomaly.kind,
            anomaly.pid, anomaly.tid, anomaly.order.timestamp,
            anomaly.address.map(|value| format!("0x{value:x}")).unwrap_or_else(|| "-".to_owned()),
            anomaly.detail.replace(' ', "\\s"));
    }
    Ok(())
}

fn command_diff(args: &[String]) -> Result<()> {
    let from = parse_u64(required(args, 0, "from timestamp")?, "from timestamp")?;
    let to = parse_u64(required(args, 1, "to timestamp")?, "to timestamp")?;
    let paths = positional_paths(&args[2..])?;
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let merged = load_merged(&paths, window)?;
    let state = replay(&merged.events, ReplayConfig::default());
    let before = capture_snapshot(&state.index, from)?;
    let after = capture_snapshot(&state.index, to)?;
    print!("{}", render_diff(&diff_snapshots(&before, &after)?));
    print_merge_evidence(&merged);
    Ok(())
}

fn command_merge(args: &[String]) -> Result<()> {
    let output = option_value(args, "--output")?;
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let paths = positional_paths(args)?;
    let merged = load_merged(&paths, window)?;
    let rendered = render_merged(&merged);
    match output {
        Some(path) => write_new(path, rendered.as_bytes())?,
        None => print!("{rendered}"),
    }
    print_merge_evidence(&merged);
    Ok(())
}

fn command_explain(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let pid = parse_u32(required(args, 1, "pid")?, "pid")?;
    let address = parse_address(required(args, 2, "address")?)?;
    let (ordered, _) = load(path, 0)?;
    let state = replay(&ordered, ReplayConfig::default());
    print!("{}", render_explanation(&explain_address(&state.index, pid, address)));
    Ok(())
}

fn command_validate(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let file = File::open(path)?;
    let parsed = parse_reader(BufReader::new(file))?;
    print!("{}", render_validation(&validate_trace(&parsed.events)));
    Ok(())
}

fn command_canonicalize(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    for event in ordered { println!("{}", canonical_line(&event)); }
    Ok(())
}

fn command_reference(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let cutoff = option_u64(args, "--at")?.unwrap_or(u64::MAX);
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let value = reference_at(&ordered, cutoff)?;
    println!("REFERENCE cutoff={} live_objects={} sampled_bytes={} estimated_bytes={} unknown_frees={} overwritten={}",
        cutoff, value.objects.len(), value.sampled_bytes, value.estimated_bytes, value.unknown_frees, value.overwritten);
    for object in value.objects.values() {
        println!("OBJECT id={} size={} estimated_bytes={} stack={}", object.id, object.size, object.estimated, object.stack.folded().replace(' ', "\\s"));
    }
    Ok(())
}

fn command_audit(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let every_event = args.iter().any(|value| value == "--every-event");
    let report = audit_trace(&ordered, every_event)?;
    println!("AUDIT checked_cutoffs={} checked_objects={} mismatches={} production_final_estimated={} reference_final_estimated={} status={}",
        report.checked_cutoffs, report.checked_objects, report.mismatches.len(),
        report.production_final_estimated, report.reference_final_estimated,
        if report.is_match() { "match" } else { "mismatch" });
    for mismatch in report.mismatches {
        println!("MISMATCH cutoff={} field={} production={} reference={}", mismatch.cutoff, mismatch.field, mismatch.production, mismatch.reference);
    }
    Ok(())
}

fn command_timeline(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let state = replay(&ordered, ReplayConfig::default());
    let timeline = build_timeline(&state.index)?;
    println!("TIMELINE points={} peak_sampled_bytes={} peak_sampled_at={} peak_estimated_bytes={} peak_estimated_at={}",
        timeline.points.len(), timeline.peak_sampled_bytes,
        timeline.peak_sampled_at.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()),
        timeline.peak_estimated_bytes,
        timeline.peak_estimated_at.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()));
    for point in timeline.points {
        println!("POINT timestamp={} live_objects={} sampled_bytes={} estimated_bytes={} processes={}",
            point.timestamp, point.live_objects, point.sampled_bytes, point.estimated_bytes, point.processes.len());
    }
    Ok(())
}

fn command_stack_diff(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let from = parse_u64(required(args, 1, "from timestamp")?, "from timestamp")?;
    let to = parse_u64(required(args, 2, "to timestamp")?, "to timestamp")?;
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let state = replay(&ordered, ReplayConfig::default());
    let diff = diff_stacks(&capture_snapshot(&state.index, from)?, &capture_snapshot(&state.index, to)?)?;
    println!("STACK_DIFF from={} to={} growing={} shrinking={} unchanged={}", diff.from, diff.to, diff.growing_stacks, diff.shrinking_stacks, diff.unchanged_stacks);
    for entry in diff.entries {
        println!("STACK frames={} before_objects={} after_objects={} object_delta={} before_sampled={} after_sampled={} sampled_delta={} before_estimated={} after_estimated={} estimated_delta={}",
            entry.stack.folded().replace(' ', "\\s"), entry.before_objects, entry.after_objects, entry.object_delta,
            entry.before_sampled_bytes, entry.after_sampled_bytes, entry.sampled_delta,
            entry.before_estimated_bytes, entry.after_estimated_bytes, entry.estimated_delta);
    }
    Ok(())
}

fn command_legacy_sample(args: &[String]) -> Result<()> {
    let output = required(args, 0, "output path")?;
    write_new(output, legacy_sample().as_bytes())
}

fn command_generate(args: &[String]) -> Result<()> {
    let output = required(args, 0, "output path")?;
    let config = WorkloadConfig {
        processes: option_u32(args, "--processes")?.unwrap_or(4),
        objects_per_process: option_u32(args, "--objects")?.unwrap_or(1000),
        reuse_every: option_u32(args, "--reuse")?.unwrap_or(7),
        sampling_denominator: option_u64(args, "--sampling-denominator")?.unwrap_or(16),
        seed: option_u64(args, "--seed")?.unwrap_or(1),
    };
    write_new(output, generate_workload(config).as_bytes())
}

fn command_benchmark(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let iterations = option_usize(args, "--iterations")?.unwrap_or(10).max(1);
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let reference = reference_at(&ordered, u64::MAX)?;
    let started = Instant::now();
    let mut observed = None;
    for _ in 0..iterations {
        let state = replay(&ordered, ReplayConfig::default());
        let summary = aggregate_live(&state.index, u64::MAX)?.summary;
        observed = Some((summary.sampled_bytes, summary.estimated_bytes));
    }
    let elapsed = started.elapsed();
    let observed = observed.unwrap();
    if observed.0 != reference.sampled_bytes || observed.1 != reference.estimated_bytes {
        return Err(ProfError::new(ErrorKind::Query, "benchmark production result differs from independent reference"));
    }
    println!("BENCHMARK iterations={} events={} elapsed_ns={} ns_per_iteration={} sampled_bytes={} estimated_bytes={} reference=match",
        iterations, ordered.len(), elapsed.as_nanos(), elapsed.as_nanos() / iterations as u128,
        reference.sampled_bytes, reference.estimated_bytes);
    Ok(())
}

fn load(path: &str, window_ns: u64) -> Result<(Vec<profstack::model::TraceEvent>, usize)> {
    let label = source_labels(&[path.to_owned()]).remove(0);
    let parsed = parse_reader_named(BufReader::new(File::open(path)?), &label)?;
    let merged = profstack::ingest::merge_single(label, parsed, window_ns)?;
    let count = merged.anomalies.len();
    Ok((merged.events, count))
}

/// Positional trace paths. Option names and their values are skipped so flags
/// may appear in any position. At least one path is required.
fn positional_paths(args: &[String]) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut skip_next = false;
    const OPTIONS_WITH_VALUE: &[&str] = &["--at", "--window", "--top", "--output"];
    for arg in args {
        if skip_next { skip_next = false; continue; }
        if OPTIONS_WITH_VALUE.iter().any(|name| arg.as_str() == *name) {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--") { continue; }
        paths.push(arg.clone());
    }
    if paths.is_empty() {
        return Err(ProfError::new(ErrorKind::Query, "missing trace path"));
    }
    Ok(paths)
}

/// Stable provenance label: file name when unique, full path otherwise.
fn source_labels(paths: &[String]) -> Vec<String> {
    let mut names = std::collections::BTreeMap::<String, usize>::new();
    for path in paths {
        let name = Path::new(path).file_name()
            .and_then(|value| value.to_str()).unwrap_or(path.as_str()).to_owned();
        *names.entry(name).or_default() += 1;
    }
    paths.iter().map(|path| {
        let name = Path::new(path).file_name()
            .and_then(|value| value.to_str()).unwrap_or(path.as_str()).to_owned();
        if names[&name] > 1 { path.clone() } else { name }
    }).collect()
}

/// Merge entry shared by every multi-file command. A single file goes through
/// the same pipeline, so single- and multi-file semantics never drift.
fn load_merged(paths: &[String], window_ns: u64) -> Result<MergedTrace> {
    let labels = source_labels(paths);
    let mut unique = BTreeSet::new();
    for label in &labels {
        if !unique.insert(label.clone()) {
            return Err(ProfError::new(ErrorKind::Query, format!("collection source label {label:?} is not unique")));
        }
    }
    let mut inputs: Vec<(String, BufReader<File>)> = Vec::new();
    for (path, label) in paths.iter().zip(labels) {
        inputs.push((label, BufReader::new(File::open(path)?)));
    }
    merge_readers(&mut inputs, window_ns)
}

fn print_merge_evidence(merged: &MergedTrace) {
    let report = &merged.report;
    println!("MERGE sources={} input_events={} adopted_events={} suppressed_duplicates={} conflicts={} quarantined_objects={}",
        report.sources.len(), report.input_events, report.adopted_events,
        report.suppressed_duplicates, report.conflict_count, report.quarantined_identities);
    for duplicate in &report.duplicates {
        println!("DUPLICATE identity={} adopted={} suppressed={}",
            duplicate.identity, duplicate.adopted_origin.tag(), duplicate.duplicate_origin.tag());
    }
    for conflict in &report.conflicts {
        println!("CONFLICT id={} identity={} quarantine={} reason={} adopted={}",
            conflict.conflict_id, conflict.identity, conflict.quarantines_object,
            conflict.reason.replace(' ', "\\s"), conflict.adopted_origin.tag());
        for variant in &conflict.variants {
            println!("VARIANT conflict={} origin={} adopted={} payload={}",
                conflict.conflict_id, variant.origin.tag(), variant.adopted,
                variant.payload.replace(' ', "\\s").replace('|', "\\p"));
        }
    }
}

fn write_new(path: &str, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options.open(Path::new(path))?;
    file.write_all(contents)?;
    println!("WROTE path={} bytes={}", path, contents.len());
    Ok(())
}

fn required<'a>(args: &'a [String], index: usize, label: &str) -> Result<&'a str> {
    args.get(index).map(String::as_str).filter(|value| !value.starts_with("--"))
        .ok_or_else(|| ProfError::new(ErrorKind::Query, format!("missing {label}")))
}

fn option_value<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>> {
    match args.iter().position(|arg| arg == name) {
        Some(index) => args.get(index + 1).map(String::as_str).map(Some)
            .ok_or_else(|| ProfError::new(ErrorKind::Query, format!("missing value for {name}"))),
        None => Ok(None),
    }
}

fn option_u64(args: &[String], name: &str) -> Result<Option<u64>> { option_value(args, name)?.map(|value| parse_u64(value, name)).transpose() }
fn option_u32(args: &[String], name: &str) -> Result<Option<u32>> { option_value(args, name)?.map(|value| parse_u32(value, name)).transpose() }
fn option_usize(args: &[String], name: &str) -> Result<Option<usize>> {
    option_value(args, name)?.map(|value| value.parse::<usize>().map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {name}")))).transpose()
}
fn parse_u64(value: &str, label: &str) -> Result<u64> { value.parse().map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {label}"))) }
fn parse_u32(value: &str, label: &str) -> Result<u32> { value.parse().map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {label}"))) }

fn print_help() {
    println!("ProfStack allocation lifecycle reconstruction\n\nCommands:\n  replay TRACE... [--at NS] [--window NS] [--top N]\n  diff FROM_NS TO_NS TRACE... [--window NS]\n  merge TRACE... [--output FILE] [--window NS]\n  stack-diff TRACE FROM_NS TO_NS [--window NS]\n  timeline TRACE [--window NS]\n  explain TRACE PID ADDRESS\n  validate TRACE\n  canonicalize TRACE [--window NS]\n  reference TRACE [--at NS]\n  audit TRACE [--every-event]\n  legacy-sample OUTPUT\n  generate OUTPUT [--processes N] [--objects N] [--reuse N] [--seed N]\n  benchmark TRACE [--iterations N] [--window NS]\n\nMultiple TRACE paths merge overlapping collection logs: byte-identical records\ncollapse into one adopted fact with full provenance, contradictory records\nquarantine the affected object while other objects keep replaying.");
}
