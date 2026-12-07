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
cargo run -- epochs samples/v2-epochs.trace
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
v2|EPOCH|pid|tid|timestamp|epoch_id|probability_numerator|probability_denominator|reason
v2|SNAPSHOT|pid|tid|timestamp|label
v2|GAP|pid|tid|timestamp|lost_event_count|reason
v1|A|pid|tid|timestamp|address|size|sample_rate|frame;frame
v1|F|pid|tid|timestamp|address
```

The v1 `sample_rate=N` means probability `1/N`; v2 stores probability directly. A free is scoped by process, not by thread. Reusing an address creates a new generation. An allocation that overwrites a still-live address closes the old generation as `overwritten` and records an anomaly rather than silently merging the objects.

Events are stable-sorted by `(timestamp, original sequence)`. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Sampling epochs

The sampling rate can change while a process runs. An `EPOCH` event declares, per process, that a named sampling epoch with an exact rational probability is in effect from its replay position onward. Epoch ids are positive; id `0` is the implicit epoch applied to allocations replayed before any explicit declaration in that process (including every v1 trace).

Two auditability rules govern the design:

* **Pinning.** Each object records the epoch id active for its process when the allocation is replayed and keeps the probability embedded on its `ALLOC` event for its whole lifetime. A later `EPOCH` event only moves the per-process cursor; it never mutates an existing `ObjectLifetime`, so old records are always reweighted by their original probability. If an allocation's embedded probability differs from the probability its epoch declares, a `sampling_epoch_mismatch` anomaly is recorded and the object still keeps the embedded value.
* **Late declarations.** Events are always replayed in the deterministic `(timestamp, sequence)` order, regardless of file arrival order. An epoch declaration that physically arrives late is classified as a `late_event` via `--window`, but because objects pin their own probability it cannot retroactively rewrite anything already allocated. Re-declaring an existing epoch id for the same process raises a `duplicate_sampling_epoch` anomaly.

The `epochs` command prints the full declaration log (timestamp, sequence, probability and reason) plus the duplicate/mismatch evidence. `replay` emits one `EPOCH` contribution row per `(pid, epoch)`, and `diff` emits signed `EPOCH_DELTA` rows. Folding those rows reproduces the headline totals exactly; this conservation is asserted inside `aggregate_live` and `diff_snapshots` and cross-checked by `audit`, whose independent reference oracle maintains its own epoch cursor and compares the epoch pinned on every object.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- generate /tmp/profstack-epochs.trace --processes 4 --objects 2000 --epoch-interval 250 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. `--epoch-interval N` inserts a per-process `EPOCH` event every N allocations, cycling through denominators that always match the emitted allocations; `0` (the default) disables explicit epochs. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

