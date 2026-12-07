use profstack::aggregate::aggregate_live;
use profstack::calibration::{
    parse_calibration_reader, CalibrationBatch, CalibrationBook, OrderingVersionId,
};
use profstack::diff::{capture_snapshot, diff_snapshots, diff_stacks};
use profstack::ingest::{
    canonical_line_sourced, legacy_sample, order_events, parse_address, parse_reader,
    validate_trace, ReorderConfig,
};
use profstack::lifecycle::{build_timeline, replay, ReplayConfig};
use profstack::reference::{audit_trace, generate_workload, reference_at, WorkloadConfig};
use profstack::report::{
    explain_address, render_anomaly_line, render_diff, render_explanation,
    render_merge_report, render_retention, render_validation,
};
use profstack::model::{Anomaly, SourceId};
use profstack::{ErrorKind, ProfError, Result};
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
        "merge" | "calibrate" | "merge-traces" | "adjudicate" => command_merge(&args[1..]),
        "diff" => command_diff(&args[1..]),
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
    let path = required(args, 0, "trace path")?;
    let cutoff = option_u64(args, "--at")?.unwrap_or(u64::MAX);
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let top = option_usize(args, "--top")?.unwrap_or(10);
    let loaded = load_merged(path, window)?;
    let mut state = replay(&loaded.events, ReplayConfig::default());
    for verdict in &loaded.undecidable {
        state.anomalies.push(verdict.to_anomaly());
    }
    let retention = aggregate_live(&state.index, cutoff)?;
    print!("{}", render_retention(&retention, state.anomalies.len() + loaded.reorder_anomalies.len(), top));
    for anomaly in state.anomalies.iter().take(50) {
        println!("{}", render_anomaly_line(anomaly));
    }
    Ok(())
}

/// `profstack merge TRACE [TRACE...] [--calibration FILE]... [--version N]
/// [--at NS] [--top N] [--show-order]`
///
/// Merges one or more collector traces under a versioned calibration book and
/// prints the adjudication report. Each positional trace is one collector when
/// it is a legacy v1/v2 file (the file stem becomes its source id); v3 traces
/// carry explicit per-event sources and embedded CAL records.
fn command_merge(args: &[String]) -> Result<()> {
    let mut paths: Vec<String> = Vec::new();
    let mut calibration_files: Vec<String> = Vec::new();
    let mut at: Option<u64> = None;
    let mut version: Option<u64> = None;
    let mut top = 10usize;
    let mut show_order = false;

    let mut index = 0usize;
    while index < args.len() {
        let arg = args.get(index).map(String::as_str).unwrap_or_default();
        match arg {
            "--at" => {
                index += 1;
                at = Some(parse_u64(next_value(args, index, "--at")?, "--at")?);
            }
            "--version" => {
                index += 1;
                version = Some(parse_u64(next_value(args, index, "--version")?, "--version")?);
            }
            "--top" => {
                index += 1;
                top = next_value(args, index, "--top")?
                    .parse::<usize>()
                    .map_err(|_| ProfError::new(ErrorKind::Query, "invalid --top"))?;
            }
            "--calibration" => {
                index += 1;
                calibration_files.push(next_value(args, index, "--calibration")?.to_owned());
            }
            "--show-order" => show_order = true,
            other if other.starts_with("--") => {
                return Err(ProfError::new(ErrorKind::Query, format!("unknown merge option {other:?}")));
            }
            path => paths.push(path.to_owned()),
        }
        index += 1;
    }
    if paths.is_empty() {
        return Err(ProfError::new(ErrorKind::Query, "missing trace path"));
    }

    let mut all_events: Vec<profstack::model::TraceEvent> = Vec::new();
    let mut book = CalibrationBook::new();
    let mut global_sequence = 0u64;
    for path in &paths {
        let parsed = parse_reader(BufReader::new(File::open(path)?))?;
        let file_source = Path::new(path)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|stem| !stem.is_empty())
            .unwrap_or("collector")
            .to_owned();
        for mut event in parsed.events {
            // Legacy v1/v2 files describe one collector each: tag them with
            // the file stem unless the wire format already declared a source.
            if event.source.as_str() == SourceId::LOCAL {
                event.source = SourceId::new(file_source.clone());
            }
            event.order.sequence = global_sequence;
            global_sequence = global_sequence
                .checked_add(1)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "event sequence overflow"))?;
            all_events.push(event);
        }
        if !parsed.calibrations.is_empty() {
            book.push(CalibrationBatch::labeled(
                format!("embedded:{path}"),
                parsed.calibrations,
            ));
        }
    }
    for calibration_file in &calibration_files {
        let declarations = parse_calibration_reader(BufReader::new(File::open(calibration_file)?))?;
        book.push(CalibrationBatch::labeled(
            format!("file:{calibration_file}"),
            declarations,
        ));
    }

    let version_id = match version {
        Some(value) => OrderingVersionId(value),
        None => book.latest_id().ok_or_else(|| {
            ProfError::new(
                ErrorKind::Query,
                "no calibration declared: add v3|CAL records to the trace or pass --calibration FILE",
            )
        })?,
    };
    let merged = book.merge(&all_events, version_id)?;
    let state = replay(&merged.events, ReplayConfig::default());
    print!("{}", render_merge_report(&merged, &state.anomalies, show_order));
    if let Some(cutoff) = at {
        let retention = aggregate_live(&state.index, cutoff)?;
        print!(
            "{}",
            render_retention(
                &retention,
                state.anomalies.len() + merged.undecidable.len(),
                top
            )
        );
    }
    Ok(())
}

fn next_value<'a>(args: &'a [String], index: usize, option: &str) -> Result<&'a str> {
    args.get(index)
        .map(String::as_str)
        .filter(|value| !value.starts_with("--"))
        .ok_or_else(|| ProfError::new(ErrorKind::Query, format!("missing value for {option}")))
}

fn command_diff(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let from = parse_u64(required(args, 1, "from timestamp")?, "from timestamp")?;
    let to = parse_u64(required(args, 2, "to timestamp")?, "to timestamp")?;
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let (ordered, _) = load(path, window)?;
    let state = replay(&ordered, ReplayConfig::default());
    let before = capture_snapshot(&state.index, from)?;
    let after = capture_snapshot(&state.index, to)?;
    print!("{}", render_diff(&diff_snapshots(&before, &after)?));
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
    for event in ordered {
        println!("{}", canonical_line_sourced(&event));
    }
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

struct LoadedTrace {
    events: Vec<profstack::model::TraceEvent>,
    reorder_anomalies: Vec<Anomaly>,
    undecidable: Vec<profstack::calibration::UndecidableOrder>,
}

/// Loads a trace and produces the deterministic ordering the rest of the CLI
/// replays. Legacy traces without calibration records keep the exact
/// `(timestamp, sequence)` stable-sort path. Traces carrying v3 CAL records
/// are merged through calibration version 1 (the embedded batch); the dedicated
/// `merge` command supports supplementary `--calibration` versions.
fn load_merged(path: &str, window_ns: u64) -> Result<LoadedTrace> {
    let parsed = parse_reader(BufReader::new(File::open(path)?))?;
    if parsed.calibrations.is_empty() {
        let ordered = order_events(parsed.events, ReorderConfig { window_ns });
        return Ok(LoadedTrace {
            events: ordered.events,
            reorder_anomalies: ordered.anomalies,
            undecidable: Vec::new(),
        });
    }
    let mut book = CalibrationBook::new();
    book.push(CalibrationBatch::labeled(format!("embedded:{path}"), parsed.calibrations));
    let merged = book.merge_latest(&parsed.events)?;
    let reorder_anomalies = late_event_anomalies(&merged.events, window_ns);
    Ok(LoadedTrace {
        events: merged.events,
        reorder_anomalies,
        undecidable: merged.undecidable,
    })
}

fn load(path: &str, window_ns: u64) -> Result<(Vec<profstack::model::TraceEvent>, usize)> {
    let loaded = load_merged(path, window_ns)?;
    Ok((loaded.events, loaded.reorder_anomalies.len()))
}

/// Same late-event rule as `ingest::order_events`, evaluated on an already
/// canonically ordered sequence (watermark advances in merged order).
fn late_event_anomalies(events: &[profstack::model::TraceEvent], window_ns: u64) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut high_watermark = 0u64;
    for event in events {
        if event.timestamp().saturating_add(window_ns) < high_watermark {
            anomalies.push(Anomaly {
                kind: profstack::model::AnomalyKind::LateEvent,
                order: event.order,
                pid: event.pid(),
                tid: event.kind.tid(),
                address: match &event.kind {
                    profstack::model::EventKind::Allocate(value) => Some(value.address),
                    profstack::model::EventKind::Free(value) => Some(value.address),
                    _ => None,
                },
                detail: format!(
                    "event timestamp {} is behind watermark {} with window {}",
                    event.timestamp(), high_watermark, window_ns
                ),
            });
        }
        high_watermark = high_watermark.max(event.timestamp());
    }
    anomalies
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
    println!("ProfStack allocation lifecycle reconstruction\n\nCommands:\n  replay TRACE [--at NS] [--window NS] [--top N]\n  merge TRACE [TRACE...] [--calibration FILE]... [--version N] [--at NS] [--top N] [--show-order]\n  diff TRACE FROM_NS TO_NS [--window NS]\n  stack-diff TRACE FROM_NS TO_NS [--window NS]\n  timeline TRACE [--window NS]\n  explain TRACE PID ADDRESS\n  validate TRACE\n  canonicalize TRACE [--window NS]\n  reference TRACE [--at NS]\n  audit TRACE [--every-event]\n  legacy-sample OUTPUT\n  generate OUTPUT [--processes N] [--objects N] [--reuse N] [--seed N]\n  benchmark TRACE [--iterations N] [--window NS]\n\nCalibration (multi-collector clocks): traces may contain\n  v3|CAL|source|revision|local_lo|local_hi|canonical_lo|canonical_hi|error_ns\nrecords; `merge` aligns sources by these independent ranges, marks state-changing\norder overlaps as UNDECIDABLE, and keeps append-only ordering versions selectable\nwith --version. Supplementary calibration files each create a new version.");
}
