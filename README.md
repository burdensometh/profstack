# ProfStack

ProfStack replays sampled allocation and free events into process-scoped address generations. It reports sampled bytes, exact rational estimated bytes, stack ownership, anomaly evidence, and object-level changes between two time cutoffs. The input is a deterministic local text protocol; the program never inspects another process.

## Build and test

```bash
cargo test --all-targets
cargo build --release
```

## Quick run

```bash
cargo run -- replay samples/v2-interleaved.trace --at 220 --top 10
cargo run -- diff samples/v2-interleaved.trace 120 220
cargo run -- stack-diff samples/v2-interleaved.trace 120 220
cargo run -- timeline samples/v2-interleaved.trace
cargo run -- explain samples/v2-interleaved.trace 100 0x1000
cargo run -- validate samples/v1-legacy.trace
cargo run -- reference samples/v2-interleaved.trace --at 220
cargo run -- audit samples/v2-interleaved.trace --every-event
cargo run -- merge samples/v3-multi-collector.trace --version 1
cargo run -- merge samples/v3-multi-collector.trace --calibration samples/v3-calibration-supplement.cal
cargo run -- merge samples/collector-a.trace samples/collector-b.trace \
    --calibration samples/calibration-v1.cal --calibration samples/calibration-v2.cal
```

`replay` and `reference` are independent implementations: the former builds the production lifecycle index, while the latter uses a flat live map and separate weight arithmetic. Matching summaries provide a useful correctness check without sharing the main algorithm.

## Protocol

Fields are separated by `|`; stacks use `;` between frames. Timestamps are unsigned nanoseconds and addresses may be decimal or hexadecimal.

```text
v2|ALLOC|pid|tid|timestamp|address|size|probability_numerator|probability_denominator|frame;frame
v2|FREE|pid|tid|timestamp|address
v2|SNAPSHOT|pid|tid|timestamp|label
v2|GAP|pid|tid|timestamp|lost_event_count|reason
v1|A|pid|tid|timestamp|address|size|sample_rate|frame;frame
v1|F|pid|tid|timestamp|address
```

The v1 `sample_rate=N` means probability `1/N`; v2 stores probability directly. A free is scoped by process, not by thread. Reusing an address creates a new generation. An allocation that overwrites a still-live address closes the old generation as `overwritten` and records an anomaly rather than silently merging the objects.

Events are stable-sorted by `(timestamp, original sequence)`. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Multi-collector clock calibration

Several collectors run different monotonic clocks, so raw timestamps from different sources must not be merged by a single global sort. Protocol v3 tags every event with its collector source and lets each source declare one or more independent calibration ranges:

```text
v3|ALLOC|source|pid|tid|timestamp|address|size|probability_numerator|probability_denominator|frame;frame
v3|FREE|source|pid|tid|timestamp|address
v3|SNAPSHOT|source|pid|tid|timestamp|label
v3|GAP|source|pid|tid|timestamp|lost_event_count|reason
v3|CAL|source|revision|local_lo|local_hi|canonical_lo|canonical_hi|error_ns
```

A `CAL` record anchors the affine map from the source clock to the canonical merge clock over `[local_lo, local_hi]` (`canonical = canonical_lo + (local-local_lo)*(canonical_hi-canonical_lo)/(local_hi-local_lo)`, evaluated with exact rationals) and gives a symmetric uncertainty half-width `error_ns` in canonical nanoseconds. Several ranges per source are allowed; for an event the tightest covering declaration wins (ties follow declaration order), and events outside every range are extrapolated with a visible `WARNING` instead of being dropped. Legacy v1/v2 traces are treated as one implicit `local` source with an identity calibration, so all existing behavior is unchanged; when several legacy files are passed to `merge`, each file stem becomes its source id.

The `merge` command produces a versioned ordering (`profstack::calibration::CalibrationBook` in the library):

1. **Determined order is placed by the calibration.** Each event gets an exact canonical center and interval `[center-error, center+error]`. Events are ordered by canonical center with stable sequence/index tie-breaks; the calibrated copies carry rounded canonical u64 timestamps into the ordinary replay/aggregation/diff pipeline. For an adjacent `ALLOC`/`FREE` (or `ALLOC`/`ALLOC`, `FREE`/`FREE`) chain on the same `(pid, address)`, cross-source pairs whose intervals are strictly disjoint are adjudicated by the calibration. Events from the same source keep the order of that source's monotonic clock even when their error intervals overlap.
2. **State-changing overlap is `UNDECIDABLE` (不可裁决).** If cross-source uncertainty intervals overlap, ProfStack replays the isolated address chain under both orders with the production lifecycle engine. When the reconstructed object state differs (which generation the free closes, live-vs-freed at a cutoff, generation attribution), the pair is emitted as an `UndecidableOrder` record (and as an `undecidable_order` anomaly through `replay`): both counterfactual states and both intervals are printed. Overlaps that cannot change object state become `NOTE` records. Every input event remains in the merged ordering exactly once, and the header reports `undecidable=N` and `uncertain_events=N`; uncertain events are never silently discarded. The provisional center order is still replayed so summaries stay concrete, while the verdict makes the ambiguity explicit.
3. **Supplementary calibration creates a new ordering version.** Pushing another calibration batch (an extra `--calibration FILE`, or a second embedded batch in the library) appends a frozen cumulative version; version 1 is never mutated. `merge --version N` selects any version. An `OrderingSnapshot` (version + ordered event keys + undecidable keys) can be recomputed against the same book after newer versions were added and reproduces the original ordering and verdict exactly.

The shipped fixtures demonstrate the full cycle: `samples/v3-multi-collector.trace` embeds version-1 calibrations with one determinable cross-clock pair (`pid=200/0x1000`, disjoint intervals after mapping) and one undecidable pair (`pid=201/0x2000`, overlapping wide intervals with order-dependent state); `samples/v3-calibration-supplement.cal` tightens the ambiguous region so version 2 resolves it while `--version 1` still reproduces the verdict. `samples/collector-a.trace` + `collector-b.trace` with `samples/calibration-v1.cal` / `calibration-v2.cal` show the same flow for separate collector files.

```bash
# Version 1 (embedded calibration): the pid 201 pair is UNDECIDABLE.
cargo run -- merge samples/v3-multi-collector.trace --version 1
# Supplementary calibration -> new version 2: the pair becomes determined.
cargo run -- merge samples/v3-multi-collector.trace \
    --calibration samples/v3-calibration-supplement.cal
# Replay already understands embedded calibrations and surfaces the verdict.
cargo run -- replay samples/v3-multi-collector.trace --at 220
```

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

