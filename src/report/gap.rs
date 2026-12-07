//! Text rendering for gap-aware bounds and interval-propagated diffs.
//!
//! Output follows the project's stable `KEY=value` line protocol so the
//! credible ranges are greppable and testable by both humans and tooling.

use crate::gap::{CutoffBounds, IntervalDiff};
use std::fmt::Write;

pub fn render_gap_report(value: &CutoffBounds) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "GAP_REPORT cutoff={} gaps={} known_objects={} objects={} exact={} residual_events={}",
        value.cutoff,
        value.accounts.len(),
        value.known_objects,
        value.objects,
        value.exact(),
        value.residual_events,
    )
    .unwrap();
    for process in value.per_process.values() {
        writeln!(
            out,
            "GAP_PROCESS pid={} known_objects={} objects={} exact={} residual_events={}",
            process.pid,
            process.known_objects,
            process.objects,
            process.objects.is_exact(),
            process.residual_events,
        )
        .unwrap();
    }
    for account in &value.accounts {
        let marker = &account.marker;
        writeln!(
            out,
            "GAP pid={} timestamp={} lost={} reason={} known_live_before={} attributed_events={} \
             residual_events={} at_gap={} exact_at_gap={} inconsistent={}",
            marker.pid,
            marker.timestamp,
            marker.lost,
            escape(&marker.reason),
            account.known_live_before,
            account.attributed_events,
            account.residual_events,
            account.at_gap,
            account.at_gap.is_exact(),
            account.inconsistent,
        )
        .unwrap();
        for anchor in &account.anchors {
            writeln!(
                out,
                "GAP_ANCHOR pid={} timestamp={} address=0x{:x} kind={} forces={} detail={}",
                anchor.pid,
                anchor.timestamp,
                anchor.address,
                anchor.kind,
                anchor.forced_lost_events,
                escape(&anchor.detail),
            )
            .unwrap();
        }
        writeln!(
            out,
            "GAP_RESIDUAL pid={} timestamp={} events={} scope=unattributable \
             note=lost_events_without_matching_known_allocation_or_release_evidence",
            marker.pid, marker.timestamp, account.residual_events,
        )
        .unwrap();
        for note in &account.notes {
            writeln!(
                out,
                "GAP_NOTE pid={} timestamp={} note={}",
                marker.pid,
                marker.timestamp,
                escape(note),
            )
            .unwrap();
        }
    }
    out
}

pub fn render_interval_diff(value: &IntervalDiff) -> String {
    let mut out = String::new();
    let definite = value
        .definite_object_delta
        .map(|delta| delta.to_string())
        .unwrap_or_else(|| "indeterminate".to_owned());
    writeln!(
        out,
        "INTERVAL_DIFF from={} to={} objects_before={} objects_after={} object_delta={} \
         net_change={} exact={} residual_events_before={} residual_events_after={}",
        value.from,
        value.to,
        value.before.objects,
        value.after.objects,
        value.object_delta,
        definite,
        value.exact,
        value.before.residual_events,
        value.after.residual_events,
    )
    .unwrap();
    for (pid, delta, exact) in value.process_deltas() {
        let before = value
            .before
            .per_process
            .get(&pid)
            .map(|process| process.objects)
            .unwrap_or_else(|| crate::gap::CountRange::exact(0));
        let after = value
            .after
            .per_process
            .get(&pid)
            .map(|process| process.objects)
            .unwrap_or_else(|| crate::gap::CountRange::exact(0));
        let definite = delta.definite().map(|value| value.to_string()).unwrap_or_else(|| "indeterminate".to_owned());
        writeln!(
            out,
            "INTERVAL_PROCESS pid={} before={} after={} delta={} net_change={} exact={}",
            pid, before, after, delta, definite, exact,
        )
        .unwrap();
    }
    out
}

fn escape(value: &str) -> String {
    value.replace(' ', "\\s").replace('|', "\\p")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gap::interval_diff;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    fn sample_diff() -> IntervalDiff {
        let parsed = parse_str(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\n\
             v2|GAP|1|1|20|2|overrun\n\
             v2|FREE|1|1|30|0x20",
        )
        .unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let state = replay(&ordered.events, ReplayConfig::default());
        interval_diff(&ordered.events, &state.index, &state.anomalies, 10, 30).unwrap()
    }

    #[test]
    fn gap_report_and_interval_diff_render_stable_lines() {
        let diff = sample_diff();
        let report = render_gap_report(&diff.after);
        assert!(report.contains("GAP_REPORT cutoff=30 gaps=1 known_objects=1 objects=[0,2] exact=false residual_events=1"));
        assert!(report.contains("GAP pid=1 timestamp=20 lost=2 reason=overrun "));
        assert!(report.contains("GAP_ANCHOR pid=1 timestamp=30 address=0x20 kind=missing_allocation forces=1"));
        assert!(report.contains("GAP_RESIDUAL pid=1 timestamp=20 events=1 "));

        let rendered = render_interval_diff(&diff);
        assert!(rendered.contains("INTERVAL_DIFF from=10 to=30 objects_before=[1,1] objects_after=[0,2] object_delta=[-1,1] net_change=indeterminate exact=false"));
        assert!(rendered.contains("INTERVAL_PROCESS pid=1 before=[1,1] after=[0,2] delta=[-1,1] net_change=indeterminate exact=false"));
    }
}
