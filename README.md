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

## Stack residency table

Deep stacks repeat the same frame strings on every allocation. The production engine routes every parsed stack through `profstack::stack::StackTable`, a content-addressed residency table with two layers:

* frame strings are interned by value (`FrameId`), so identical text is stored once;
* ordered frame sequences are interned (`StackId`), so equal stacks share one canonical `StackTrace` handle backed by a reference-counted frame slice.

`StackTrace` keeps its previous value semantics — equality, hashing and `Ord` are still lexicographic over frames — so stack identity and every deterministic sort tie-break (retention ranking, stack diff ordering, canonical output) are unchanged. Intern ids are first-seen handles and are never used for ordering. The table is process-agnostic: the same stack in different pids shares one resident entry, while per-process object/byte counts remain keyed by pid in the aggregation maps.

Residency follows the handles. The replay result owns the table for the whole run, and every generation, snapshot, diff entry and explanation clones the shared `StackTrace` handle. Closing a generation through `FREE` or overwrite does not drop its frames while a snapshot or the replay result (with its anomaly evidence) still references them. The independent `reference` engine deliberately keeps its own flat `StackTrace` copies and does not use the table; `benchmark` and `audit` fail on any disagreement with it.

On the reproducible 8-process / 10,000-object workload the table cuts peak RSS roughly a third; on a 120,000-allocation trace with one repeated 48-frame stack the peak RSS drops from about 1.12 GiB (baseline) to about 56 MiB while all reported totals stay identical.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

