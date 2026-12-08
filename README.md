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
cargo run -- ownership samples/v3-ownership.trace 110 130
cargo run -- stack-diff samples/v2-interleaved.trace 120 220
cargo run -- timeline samples/v2-interleaved.trace
cargo run -- explain samples/v3-ownership.trace 200 0x3000 --at 130
cargo run -- validate samples/v1-legacy.trace
cargo run -- reference samples/v2-interleaved.trace --at 220
cargo run -- audit samples/v2-interleaved.trace --every-event
```

`replay` and `reference` are independent implementations: the former builds the production lifecycle index, while the latter uses a flat live map and separate weight arithmetic. Matching summaries provide a useful correctness check without sharing the main algorithm.

## Protocol

Fields are separated by `|`; stacks use `;` between frames. Timestamps are unsigned nanoseconds and addresses may be decimal or hexadecimal.

```text
v2|ALLOC|pid|tid|timestamp|address|size|probability_numerator|probability_denominator|frame;frame[|holder]
v2|FREE|pid|tid|timestamp|address
v2|HANDOFF|pid|tid|timestamp|address|holder[|generation]
v2|SNAPSHOT|pid|tid|timestamp|label
v2|GAP|pid|tid|timestamp|lost_event_count|reason
v1|A|pid|tid|timestamp|address|size|sample_rate|frame;frame[|holder]
v1|F|pid|tid|timestamp|address
v1|H|pid|tid|timestamp|address|holder[|generation]
```

The v1 `sample_rate=N` means probability `1/N`; v2 stores probability directly. A free is scoped by process, not by thread. Reusing an address creates a new generation. An allocation that overwrites a still-live address closes the old generation as `overwritten` and records an anomaly rather than silently merging the objects.

Events are stable-sorted by `(timestamp, original sequence)`. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Ownership

Objects may name a `holder` on allocation, and `HANDOFF` transfers a live object to a new holder. Ownership starts `unknown` unless the trace states it; the allocating or freeing thread is never assumed to be the owner.

- A handoff applies only to the generation that is live at its timestamp. Without a `generation` field it binds to whatever generation is live then.
- A handoff that names a `generation` that has already been closed by a free or by address reuse is rejected (`stale_handoff`) and never rewrites the newer object; it is not applied to the object now occupying the address.
- A handoff with no live object at the address in the same process records `unknown_handoff`.
- Historical queries resolve the holder as it was at their cutoff: `explain --at T` reports the holder effective at `T`, while the chain shows every applied transfer.

`ownership FROM TO` explains the change between two cutoffs by holder. Growth (new objects and new generations), release (free and replaced generations), and same-object transfers are listed in distinct categories. Object-level entries, the per-process summary, and the per-holder summary all reconcile to the same net sampled delta.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

