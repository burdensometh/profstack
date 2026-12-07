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

## Recoverable checkpoints for chunked replay

A long trace can be replayed in fixed-size chunks with a durable commit point after every chunk. Each checkpoint is one atomically written, CRC-32-framed record that binds three things together:

1. **Consumed event position** — the cursor into the stable-sorted event slice, the last event `(timestamp, sequence)`, the chunk boundary, and a 64-bit fingerprint of the whole ordered stream (a checkpoint from another trace or chunk size is refused).
2. **Address-generation state** — the complete `LifecycleIndex`: every process/address history and every generation with its allocation order, size, exact sampling probability, stack, release order/tid and closure reason, plus the anomaly vector, snapshot markers and replay stats.
3. **Exact aggregate values** — integer sampled-byte sum and the normalized rational estimated-byte sum (`size * denominator / numerator`) over all consumed allocations. On load the aggregates are recomputed from the restored generation state and compared, so the three bindings cannot disagree.

The file is written to a unique temporary name in the same directory, fsynced, and renamed over the checkpoint path (atomic on POSIX); the header carries the body length and a CRC-32. A truncated or half-written file fails length/checksum/decoding validation and is never restored (`CheckpointError`); `resume` discards such a checkpoint with a warning and restarts from zero.

Chunk submission is cursor-gated and idempotent: an already committed chunk id is reported as `AlreadyCommitted` and its events are not applied again, so retrying a chunk can never create a second allocation or free. Resuming from the last durable cursor and replaying the remaining chunks yields a `ReplayResult` equal to a single one-shot `replay`; consequently endpoint snapshots, diffs and anomaly output are byte-for-byte the same.

Library entry points (`profstack::checkpoint`):

```rust
use profstack::checkpoint::{replay_chunks, ChunkReplayer, ChunkOptions, CheckpointStore};
use profstack::lifecycle::ReplayConfig;

// One call: resume if `ckpt.bin` exists and is valid, otherwise start fresh.
let state = replay_chunks(&ordered.events, 256, "ckpt.bin")?;

// Stepwise driver for explicit interruption/retry control:
let mut driver = ChunkReplayer::open(&ordered.events, ChunkOptions::default(), "ckpt.bin")?;
while let Some(chunk) = driver.next_chunk() {
    driver.commit_chunk(chunk.id)?; // idempotent for repeated ids
}
let state = driver.into_result();
```

CLI:

```bash
# Chunked replay with checkpoints; stdout is identical to plain `replay`.
cargo run -- replay samples/v2-interleaved.trace --at 220 \
    --checkpoint /tmp/profstack.ckpt --chunk-size 64

# Interrupt after a bounded number of new chunks (deterministic pause point):
cargo run -- resume samples/v2-interleaved.trace /tmp/profstack.ckpt \
    --chunk-size 64 --max-chunks 10

# Continue to the endpoint (prints the normal replay report on stdout):
cargo run -- resume samples/v2-interleaved.trace /tmp/profstack.ckpt \
    --chunk-size 64 --at 220 --top 10

# Validate and inspect a checkpoint (exit 2 on a half-written/corrupt file):
cargo run -- checkpoint-inspect /tmp/profstack.ckpt
```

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

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

