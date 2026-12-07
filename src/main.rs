use profstack::aggregate::aggregate_live;
use profstack::checkpoint::{CheckpointStore, ChunkOptions, ChunkReplayer, DEFAULT_CHUNK_SIZE};
use profstack::diff::{capture_snapshot, diff_snapshots, diff_stacks};
use profstack::ingest::{
    canonical_line, legacy_sample, order_events, parse_address, parse_reader, validate_trace,
    ReorderConfig,
};
use profstack::lifecycle::{build_timeline, replay, ReplayConfig, ReplayResult};
use profstack::reference::{audit_trace, generate_workload, reference_at, WorkloadConfig};
use profstack::report::{
    explain_address, render_diff, render_explanation, render_retention, render_validation,
};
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
        "resume" | "checkpoint-replay" => command_resume(&args[1..]),
        "checkpoint-inspect" | "inspect-checkpoint" | "ckpt-inspect" => {
            command_checkpoint_inspect(&args[1..])
        }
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
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(ProfError::new(
            ErrorKind::Query,
            format!("unknown command {other:?}"),
        )),
    }
}

fn command_replay(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let cutoff = option_u64(args, "--at")?.unwrap_or(u64::MAX);
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let top = option_usize(args, "--top")?.unwrap_or(10);
    let checkpoint_path = option_value(args, "--checkpoint")?;
    let chunk_size = option_usize(args, "--chunk-size")?
        .unwrap_or(DEFAULT_CHUNK_SIZE)
        .max(1);
    let (ordered, reorder_anomalies) = load(path, window)?;
    let state = match checkpoint_path {
        Some(checkpoint) => {
            let options = ChunkOptions::new(chunk_size, ReplayConfig::default());
            let mut driver = ChunkReplayer::open(&ordered, options, &checkpoint)?;
            let resumed = driver.resumed_from_checkpoint();
            driver.run_to_end()?;
            eprintln!(
                "CHECKPOINT_REPLAY checkpoint={checkpoint} chunk_size={chunk_size} cursor={}/{} resumed={resumed}",
                driver.cursor(),
                ordered.len()
            );
            driver.into_result()
        }
        None => replay(&ordered, ReplayConfig::default()),
    };
    print_replay_report(&state, reorder_anomalies, cutoff, top)
}

/// Chunked replay with a recoverable checkpoint.
///
/// `profstack resume TRACE CHECKPOINT [--chunk-size N] [--window N] [--at NS]
/// [--top N] [--max-chunks N]`. A valid checkpoint resumes at its bound cursor;
/// a half-written/corrupt checkpoint is discarded and replay restarts from zero
/// (with a stderr warning). With `--max-chunks` only that many new chunks are
/// committed and a `RESUME_PARTIAL` line is printed; rerunning without it
/// continues to the endpoint and emits the normal replay report on stdout.
fn command_resume(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let checkpoint_path = required(args, 1, "checkpoint path")?;
    let cutoff = option_u64(args, "--at")?.unwrap_or(u64::MAX);
    let window = option_u64(args, "--window")?.unwrap_or(0);
    let top = option_usize(args, "--top")?.unwrap_or(10);
    let chunk_size = option_usize(args, "--chunk-size")?
        .unwrap_or(DEFAULT_CHUNK_SIZE)
        .max(1);
    let max_chunks = option_usize(args, "--max-chunks")?;
    let (ordered, reorder_anomalies) = load(path, window)?;

    let options = ChunkOptions::new(chunk_size, ReplayConfig::default());
    let (mut driver, discarded) =
        ChunkReplayer::open_or_restart(&ordered, options, checkpoint_path)?;
    if let Some(error) = discarded {
        eprintln!("profstack: warning: checkpoint {checkpoint_path} is unusable ({error}); restarting from the beginning");
    }
    let resumed = driver.resumed_from_checkpoint();
    let mut processed = 0usize;
    match max_chunks {
        Some(limit) => {
            while processed < limit {
                let Some(chunk) = driver.next_chunk() else {
                    break;
                };
                driver.commit_chunk(chunk.id)?;
                processed += 1;
            }
        }
        None => {
            driver.run_to_end()?;
        }
    }

    if driver.is_complete() {
        let chunks = driver.last_chunk_id().map_or(0u64, |id| id + 1);
        eprintln!(
            "RESUME status=complete trace={path} checkpoint={checkpoint_path} cursor={}/{} chunks={chunks} chunk_size={chunk_size} resumed={resumed}",
            driver.cursor(),
            ordered.len()
        );
        let state = driver.into_result();
        print_replay_report(&state, reorder_anomalies, cutoff, top)?;
    } else {
        eprintln!(
            "RESUME status=partial trace={path} checkpoint={checkpoint_path} cursor={}/{} chunks_this_run={processed} last_chunk={:?} chunk_size={chunk_size} resumed={resumed}",
            driver.cursor(),
            ordered.len(),
            driver.last_chunk_id()
        );
        println!(
            "RESUME_PARTIAL checkpoint={checkpoint_path} cursor={} events={} chunks_processed={processed}",
            driver.cursor(),
            ordered.len()
        );
    }
    Ok(())
}

/// Validate and summarize a checkpoint file without replaying the trace.
/// A half-written or corrupt checkpoint makes the command fail (exit 2).
fn command_checkpoint_inspect(args: &[String]) -> Result<()> {
    let path = required(args, 0, "checkpoint path")?;
    let store = CheckpointStore::new(path);
    match store.load()? {
        None => println!("CHECKPOINT_ABSENT path={path}"),
        Some(checkpoint) => {
            let position = &checkpoint.position;
            println!("CHECKPOINT path={path} version={}", checkpoint.version);
            println!(
                "BINDING cursor={}/{} chunk_size={} chunk_id={:?} chunks_committed={} fingerprint=0x{:016x}",
                position.cursor,
                position.total_events,
                position.chunk_size,
                position.chunk_id,
                position.chunks_committed,
                position.fingerprint.0
            );
            println!(
                "CONFIG cutoff={:?} keep_future_events={}",
                checkpoint.config.cutoff, checkpoint.config.keep_future_events
            );
            println!(
                "STATE generations={} anomalies={} snapshot_markers={} allocations={} frees={} gaps={}",
                checkpoint.result.index.len(),
                checkpoint.result.anomalies.len(),
                checkpoint.result.snapshots.len(),
                checkpoint.result.stats.allocations,
                checkpoint.result.stats.frees,
                checkpoint.result.stats.gaps
            );
            println!(
                "AGGREGATE consumed={} allocations={} sampled_bytes={} estimated_bytes={}",
                checkpoint.aggregates.consumed_events,
                checkpoint.aggregates.allocations,
                checkpoint.aggregates.sampled_bytes,
                checkpoint.aggregates.estimated_bytes
            );
            println!("CHECKPOINT_VALID status=ok");
        }
    }
    Ok(())
}

fn print_replay_report(
    state: &ReplayResult,
    reorder_anomalies: usize,
    cutoff: u64,
    top: usize,
) -> Result<()> {
    let retention = aggregate_live(&state.index, cutoff)?;
    print!(
        "{}",
        render_retention(&retention, state.anomalies.len() + reorder_anomalies, top)
    );
    for anomaly in state.anomalies.iter().take(50) {
        println!(
            "ANOMALY kind={} pid={} tid={} timestamp={} address={} detail={}",
            anomaly.kind,
            anomaly.pid,
            anomaly.tid,
            anomaly.order.timestamp,
            anomaly
                .address
                .map(|value| format!("0x{value:x}"))
                .unwrap_or_else(|| "-".to_owned()),
            anomaly.detail.replace(' ', "\\s")
        );
    }
    Ok(())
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
    print!(
        "{}",
        render_explanation(&explain_address(&state.index, pid, address))
    );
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
        println!("{}", canonical_line(&event));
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
        println!(
            "OBJECT id={} size={} estimated_bytes={} stack={}",
            object.id,
            object.size,
            object.estimated,
            object.stack.folded().replace(' ', "\\s")
        );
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
        println!(
            "MISMATCH cutoff={} field={} production={} reference={}",
            mismatch.cutoff, mismatch.field, mismatch.production, mismatch.reference
        );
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
        println!(
            "POINT timestamp={} live_objects={} sampled_bytes={} estimated_bytes={} processes={}",
            point.timestamp,
            point.live_objects,
            point.sampled_bytes,
            point.estimated_bytes,
            point.processes.len()
        );
    }
    Ok(())
}

fn command_stack_diff(args: &[String]) -> Result<()> {
    let path = required(args, 0, "trace path")?;
    let from = parse_u64(required(args, 1, "from timestamp")?, "from timestamp")?;
    let to = parse_u64(required(args, 2, "to timestamp")?, "to timestamp")?;
    let (ordered, _) = load(path, option_u64(args, "--window")?.unwrap_or(0))?;
    let state = replay(&ordered, ReplayConfig::default());
    let diff = diff_stacks(
        &capture_snapshot(&state.index, from)?,
        &capture_snapshot(&state.index, to)?,
    )?;
    println!(
        "STACK_DIFF from={} to={} growing={} shrinking={} unchanged={}",
        diff.from, diff.to, diff.growing_stacks, diff.shrinking_stacks, diff.unchanged_stacks
    );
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
        return Err(ProfError::new(
            ErrorKind::Query,
            "benchmark production result differs from independent reference",
        ));
    }
    println!("BENCHMARK iterations={} events={} elapsed_ns={} ns_per_iteration={} sampled_bytes={} estimated_bytes={} reference=match",
        iterations, ordered.len(), elapsed.as_nanos(), elapsed.as_nanos() / iterations as u128,
        reference.sampled_bytes, reference.estimated_bytes);
    Ok(())
}

fn load(path: &str, window_ns: u64) -> Result<(Vec<profstack::model::TraceEvent>, usize)> {
    let parsed = parse_reader(BufReader::new(File::open(path)?))?;
    let ordered = order_events(parsed.events, ReorderConfig { window_ns });
    let count = ordered.anomalies.len();
    Ok((ordered.events, count))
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
    args.get(index)
        .map(String::as_str)
        .filter(|value| !value.starts_with("--"))
        .ok_or_else(|| ProfError::new(ErrorKind::Query, format!("missing {label}")))
}

fn option_value<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>> {
    match args.iter().position(|arg| arg == name) {
        Some(index) => args
            .get(index + 1)
            .map(String::as_str)
            .map(Some)
            .ok_or_else(|| ProfError::new(ErrorKind::Query, format!("missing value for {name}"))),
        None => Ok(None),
    }
}

fn option_u64(args: &[String], name: &str) -> Result<Option<u64>> {
    option_value(args, name)?
        .map(|value| parse_u64(value, name))
        .transpose()
}
fn option_u32(args: &[String], name: &str) -> Result<Option<u32>> {
    option_value(args, name)?
        .map(|value| parse_u32(value, name))
        .transpose()
}
fn option_usize(args: &[String], name: &str) -> Result<Option<usize>> {
    option_value(args, name)?
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {name}")))
        })
        .transpose()
}
fn parse_u64(value: &str, label: &str) -> Result<u64> {
    value
        .parse()
        .map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {label}")))
}
fn parse_u32(value: &str, label: &str) -> Result<u32> {
    value
        .parse()
        .map_err(|_| ProfError::new(ErrorKind::Query, format!("invalid {label}")))
}

fn print_help() {
    println!("ProfStack allocation lifecycle reconstruction\n\nCommands:\n  replay TRACE [--at NS] [--window NS] [--top N] [--checkpoint FILE] [--chunk-size N]\n  resume TRACE CHECKPOINT [--chunk-size N] [--window NS] [--at NS] [--top N] [--max-chunks N]\n  checkpoint-inspect CHECKPOINT\n  diff TRACE FROM_NS TO_NS [--window NS]\n  stack-diff TRACE FROM_NS TO_NS [--window NS]\n  timeline TRACE [--window NS]\n  explain TRACE PID ADDRESS\n  validate TRACE\n  canonicalize TRACE [--window NS]\n  reference TRACE [--at NS]\n  audit TRACE [--every-event]\n  legacy-sample OUTPUT\n  generate OUTPUT [--processes N] [--objects N] [--reuse N] [--seed N]\n  benchmark TRACE [--iterations N] [--window NS]\n\nCheckpointed replay commits every --chunk-size ordered events to FILE with an\natomic, checksummed record binding the consumed cursor, address generations and\nexact aggregates. Interrupted runs resume with `resume`; a half-written\ncheckpoint is rejected (or discarded by `resume`, which restarts from zero).");
}
