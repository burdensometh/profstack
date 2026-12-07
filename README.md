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

## Bounded (out-of-core) ordering

When a trace is larger than memory, pass a non-zero `--budget BYTES` to `replay`, `diff`, `stack-diff`, `timeline`, `canonicalize`, `reference`, `audit` or `benchmark` to switch ingest to a bounded external merge sort:

```bash
cargo run -- release -- replay large.trace --at 5000 --budget 67108864 --sort-dir /tmp
```

* Events are buffered up to the byte budget, sorted, and spilled as crash-safe run segments. Runs are merged with a bounded-fan-in k-way merge (multiple merge passes when needed). The final order is identical to the in-memory path.
* A segment is written to `<name>.part`, completed with a count and checksum trailer, synced, and only then renamed to `<name>.dat`. A `.part` file is never treated as a run; a merge interrupted midway removes the whole private session directory, so no partial result is ever published.
* `--sort-dir` chooses the scratch directory (`$TMPDIR` by default). The private session directory is removed when the sort finishes (or is dropped on error).
* Events that fall behind the reorder window are **kept**, still sorted into place, and reported as `late_event` anomalies — they are never silently dropped. `late_count` and the anomaly stream are available on the returned trace.
* The environment variable `PROFSTACK_SORT_FAIL` (e.g. `spill=5,merge=10`) injects a failure while writing a segment or merged output; used to verify that interrupted writes never publish partial results.


## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

