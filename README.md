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

## Merging overlapping collection logs

Several collection files can cover the same run and record the same physical
allocation or free under different file names. `replay`, `diff` and the
dedicated `merge` entry accept any number of trace paths:

```bash
cargo run -- merge collector-a.trace collector-b.trace --output merged.trace
cargo run -- replay collector-a.trace collector-b.trace --at 220
cargo run -- diff 120 220 collector-a.trace collector-b.trace
```

The merge entry is a pure function of the record set, with these guarantees:

- **Provenance retained.** Every adopted event keeps its collection source and
  original in-file event sequence (`EventOrigin { source, sequence, line }`).
  Object lifetimes, heap snapshots and diff entries carry the adopted origin,
  so any byte change traces back to one adopted collection fact.
- **Same event counted once.** Records are keyed by a source-independent
  `EventIdentity` (operation, process, address, timestamp; snapshots and gaps
  key without an address). Byte-identical records collapse into one adopted
  event whose `duplicate_origins` lists every suppressed record, so an object's
  sampled and estimated bytes change exactly once.
- **Conflicts preserved, affected object stopped.** Records sharing an
  identity but carrying different bytes are a collection conflict. All
  contradictory variants stay on the `MergeReport`, and the affected object is
  *quarantined*: it remains in the index as evidence with closure
  `quarantined` and a `merge_conflict` anomaly, but is never live and
  contributes zero bytes. Allocation and free conflicts quarantine an object;
  snapshot and gap conflicts are evidence only. Other objects keep replaying.
- **Order independence.** Grouping uses ordered maps and the global order is
  `(timestamp, event kind, canonical payload, origin)`; files may be handed
  over in any order and events may be disordered inside a file without
  changing the adopted facts, the conflicts or the byte totals.

`merge` writes a canonical stream with provenance comments
(`# origin=source#sequence duplicates=... conflict=... quarantine=...`). The
parser restores those markers, so re-reading a merged file (including through
`merge` again) preserves quarantine and provenance; re-merging is idempotent.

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

Events are stable-sorted by `(timestamp, original sequence)`. Across a multi-file merge the sequence is reassigned globally after deduplication using the order-independent tie-break `(timestamp, event kind, canonical payload, source, original sequence)`, while each event's original in-file sequence stays attached as provenance. `--window` changes late-event classification, not this deterministic final order. An object is visible at cutoff `T` when it was allocated at or before `T` and was not released at or before `T`.

## Reproducible workload

```bash
cargo run -- generate /tmp/profstack.trace --processes 8 --objects 10000 --reuse 31 --seed 42
cargo run -- benchmark /tmp/profstack.trace --iterations 20
```

The generator is deterministic. The benchmark refuses to report success if the production result disagrees with the independent reference summary.

## Safety and scope

ProfStack only reads files explicitly named by the caller and only creates output files with create-new semantics. It does not attach to processes, read `/proc`, send signals, access the network, or execute trace contents.

