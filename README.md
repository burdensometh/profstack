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
cargo run -- gaps samples/v2-interleaved.trace
cargo run -- stack-diff samples/v2-interleaved.trace 120 220
cargo run -- timeline samples/v2-interleaved.trace
cargo run -- explain samples/v2-interleaved.trace 100 0x1000
cargo run -- validate samples/v1-legacy.trace
cargo run -- reference samples/v2-interleaved.trace --at 220
cargo run -- audit samples/v2-interleaved.trace --every-event
```

`replay` and `reference` are independent implementations: the former builds the production lifecycle index, while the latter uses a flat live map and separate weight arithmetic. Matching summaries provide a useful correctness check without sharing the main algorithm.

## Collection gaps and credible ranges

A `GAP` record only states that `lost` events were not collected; the contents of those events are unknown. ProfStack therefore never turns the lost count into a point estimate. The `gaps` command (and the `GAP_REPORT` section appended to `replay` when a cutoff covers a gap) reconciles each gap against the known allocations and frees on both sides and reports:

- `objects=[lo,hi]` — a provable closed interval for the true live-object count at the cutoff. The exact count `K` from observed events is the baseline; each unattributable residual lost event can move the count by at most one, so a process with `R` residual events gets `[max(0, K-R), K+R]` (intervals are summed across processes).
- `GAP ... at_gap=[lo,hi]` — the range immediately after the lost block, using the known state just before the marker.
- `GAP_ANCHOR` lines — evidence that attributes part of the lost budget. A known free at an address with no known allocation at or before it is a *missing-allocation anchor*: its object must have been created by a lost allocation and is released by that known free, so the forced event contributes zero net objects at the cutoff.
- `GAP_RESIDUAL ... events=R` — the unattributable residual lost events, listed separately. If the evidence forces more lost allocations than the marker reports, attribution is rejected (`inconsistent=true`, `GAP_NOTE`) and the full reported budget is carried as residual instead of guessing.

Events after a gap are replayed and stacked exactly as usual; gap accounting only adds the uncertainty envelope and never removes or rewrites observed objects. Unknown sizes and sampling weights of lost allocations cannot be bounded from the protocol, so byte totals stay exact for observed objects and are not fabricated for the gap.

`diff` keeps the exact observed-event `DIFF`/`OBJECT` report and appends an `INTERVAL_DIFF` section that propagates the two endpoint ranges through interval subtraction (`[after.lo-before.hi, after.hi-before.lo]`), plus per-process `INTERVAL_PROCESS` lines. `net_change` is a definite integer only when the delta interval is a singleton (`exact=true`); otherwise it is `indeterminate` and the bracketed range is the answer. A gap lying outside the `[from,to]` window leaves that endpoint exact.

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

