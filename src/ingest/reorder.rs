use crate::model::{Anomaly, AnomalyKind, TraceEvent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReorderConfig {
    pub window_ns: u64,
}

impl Default for ReorderConfig {
    fn default() -> Self { Self { window_ns: 0 } }
}

#[derive(Clone, Debug)]
pub struct OrderedTrace {
    pub events: Vec<TraceEvent>,
    pub anomalies: Vec<Anomaly>,
}

pub fn order_events(mut events: Vec<TraceEvent>, config: ReorderConfig) -> OrderedTrace {
    let mut anomalies = Vec::new();
    let mut high_watermark = 0u64;
    for event in &events {
        if event.timestamp().saturating_add(config.window_ns) < high_watermark {
            anomalies.push(Anomaly {
                kind: AnomalyKind::LateEvent,
                order: event.order,
                pid: event.pid(),
                tid: event.kind.tid(),
                address: match &event.kind {
                    crate::model::EventKind::Allocate(value) => Some(value.address),
                    crate::model::EventKind::Free(value) => Some(value.address),
                    crate::model::EventKind::Handoff(value) => Some(value.address),
                    _ => None,
                },
                detail: format!("event timestamp {} is behind watermark {} with window {}", event.timestamp(), high_watermark, config.window_ns),
            });
        }
        high_watermark = high_watermark.max(event.timestamp());
    }
    events.sort_by(|left, right| {
        left.order.timestamp.cmp(&right.order.timestamp)
            .then_with(|| left.order.sequence.cmp(&right.order.sequence))
    });
    OrderedTrace { events, anomalies }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::parse_str;

    #[test]
    fn reports_events_beyond_window_but_orders_deterministically() {
        let parsed = parse_str("v2|FREE|1|1|20|1\nv2|FREE|1|1|10|2").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig { window_ns: 5 });
        assert_eq!(ordered.events[0].timestamp(), 10);
        assert_eq!(ordered.anomalies.len(), 1);
    }
}
