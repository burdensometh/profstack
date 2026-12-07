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
v2|FREE|pid|tid|timestamp|address|release_size
v2|SNAPSHOT|pid|tid|timestamp|label
v2|GAP|pid|tid|timestamp|lost_event_count|reason
v1|A|pid|tid|timestamp|address|size|sample_rate|frame;frame
v1|F|pid|tid|timestamp|address
```

The v1 `sample_rate=N` means probability `1/N`; v2 stores probability directly. A free is scoped by process, not by thread. Reusing an address creates a new generation. An allocation that overwrites a still-live address closes the old generation as `overwritten` and records an anomaly rather than silently merging the objects.

### Optional release size

A v2 `FREE` may carry a seventh `release_size` field. When present it is matched against the bytes still releasable on the live generation (allocation size minus bytes already released), producing one of three outcomes:

- **exact** — the claim equals the remaining bytes; the generation closes normally, with no anomaly.
- **partial** — the claim is smaller than the remaining bytes. Only the verified bytes leave the heap; the generation stays live with its identity and stack, and a `partial_free` anomaly records the claim together with the remaining bytes. Further sized frees accumulate on the same generation.
- **conflict** — the claim overshoots the remaining bytes. The generation still closes (a free always releases the address), but only the bytes actually still live are deducted; the overshoot is never charged and a `free_size_conflict` anomaly keeps both numbers as evidence.

A free without the seventh field is the legacy whole-object free and keeps its original behavior exactly; v1 frees are always sizeless. Releasable bytes are deducted once per claim from the running `released_bytes` total, so accounting can never go negative or double-deduct. Cross-thread frees still close the generation while recording `cross_thread_free` evidence. Diff and anomaly reports surface both the remaining live bytes and the conflicting claim; retained objects whose bytes were partially released show a non-zero sampled and estimated delta between cutoffs.

Events are stable-sorted by `(timestamp, original sequence)`. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

