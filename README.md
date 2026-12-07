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
cargo run -- explain samples/v3-restart.trace 100 0x1000 --epoch 2
cargo run -- validate samples/v1-legacy.trace
cargo run -- reference samples/v2-interleaved.trace --at 220
cargo run -- audit samples/v2-interleaved.trace --every-event
```

`replay` and `reference` are independent implementations: the former builds the production lifecycle index, while the latter uses a flat live map and separate weight arithmetic. Matching summaries provide a useful correctness check without sharing the main algorithm.

## Protocol

Fields are separated by `|`; stacks use `;` between frames. Timestamps are unsigned nanoseconds and addresses may be decimal or hexadecimal.

```text
v3|ALLOC|pid|epoch|tid|timestamp|address|size|probability_numerator|probability_denominator|frame;frame
v3|FREE|pid|epoch|tid|timestamp|address
v3|SNAPSHOT|pid|epoch|tid|timestamp|label
v3|GAP|pid|epoch|tid|timestamp|lost_event_count|reason
v2|ALLOC|pid|tid|timestamp|address|size|probability_numerator|probability_denominator|frame;frame
v2|FREE|pid|tid|timestamp|address
v2|SNAPSHOT|pid|tid|timestamp|label
v2|GAP|pid|tid|timestamp|lost_event_count|reason
v1|A|pid|tid|timestamp|address|size|sample_rate|frame;frame
v1|F|pid|tid|timestamp|address
```

The v1 `sample_rate=N` means probability `1/N`; v2 stores probability directly. A free is scoped by process, not by thread. Reusing an address creates a new generation. An allocation that overwrites a still-live address closes the old generation as `overwritten` and records an anomaly rather than silently merging the objects.

### Process epochs

Operating systems recycle pids after a restart, so a pid alone does not identify an address space. v3 records an explicit `epoch` on every event; `epoch` may also be the literal `-` to say "unspecified". The first event of a new epoch ends the previous incarnation: any objects still live in it are closed with `restarted` at the boundary and are never released by a later free. Address generations restart at `1` in each epoch, so numbering stays continuous *within* an incarnation while the full identity `pid@epoch:address:generation` distinguishes incarnations.

Legacy v1/v2 records carry no epoch. All events for a pid in a legacy trace share one implicit address space, so their replay is identical to the pre-epoch behavior. A mixed file keeps the two worlds separate: legacy records of a pid never merge with, or free into, an explicitly-epoched record. `canonicalize` preserves each record's dialect (v2 without epoch, v3 with epoch) so a round trip never changes the replay. `explain TRACE PID ADDRESS --epoch N` restricts an explanation to a single incarnation.

Events are stable-sorted by `(timestamp, original sequence)`. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

