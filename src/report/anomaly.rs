use crate::model::{Address, Anomaly, ProcessId};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnomalyGroupKey {
    pub kind: String,
    pub pid: ProcessId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyGroup {
    pub key: AnomalyGroupKey,
    pub count: usize,
    pub first_timestamp: u64,
    pub last_timestamp: u64,
    pub addresses: Vec<Address>,
    pub sample_details: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalySummary {
    pub total: usize,
    pub groups: Vec<AnomalyGroup>,
    pub truncated_addresses: usize,
    pub truncated_details: usize,
}

pub fn anomaly_summary(anomalies: &[Anomaly], per_group_limit: usize) -> AnomalySummary {
    let mut groups = BTreeMap::<AnomalyGroupKey, AnomalyGroup>::new();
    let mut truncated_addresses = 0usize;
    let mut truncated_details = 0usize;
    for anomaly in anomalies {
        let key = AnomalyGroupKey { kind: anomaly.kind.to_string(), pid: anomaly.process.pid };
        let group = groups.entry(key.clone()).or_insert_with(|| AnomalyGroup {
            key,
            count: 0,
            first_timestamp: anomaly.order.timestamp,
            last_timestamp: anomaly.order.timestamp,
            addresses: Vec::new(),
            sample_details: Vec::new(),
        });
        group.count += 1;
        group.first_timestamp = group.first_timestamp.min(anomaly.order.timestamp);
        group.last_timestamp = group.last_timestamp.max(anomaly.order.timestamp);
        if let Some(address) = anomaly.address {
            if !group.addresses.contains(&address) {
                if group.addresses.len() < per_group_limit { group.addresses.push(address); }
                else { truncated_addresses += 1; }
            }
        }
        if group.sample_details.len() < per_group_limit { group.sample_details.push(anomaly.detail.clone()); }
        else { truncated_details += 1; }
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    for group in &mut groups { group.addresses.sort_unstable(); }
    groups.sort_by(|left, right| right.count.cmp(&left.count).then_with(|| left.key.cmp(&right.key)));
    AnomalySummary { total: anomalies.len(), groups, truncated_addresses, truncated_details }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Anomaly, AnomalyKind, EventOrder};

    #[test]
    fn groups_by_kind_and_process_with_bounds() {
        let anomalies: Vec<_> = (0..3).map(|index| Anomaly {
            kind: AnomalyKind::UnknownFree,
            order: EventOrder::new(index, index), process: crate::model::ProcessIdentity::legacy(1), tid: 2,
            address: Some(10 + index), detail: format!("detail-{index}"),
        }).collect();
        let value = anomaly_summary(&anomalies, 2);
        assert_eq!(value.groups[0].count, 3);
        assert_eq!(value.groups[0].addresses.len(), 2);
        assert_eq!(value.truncated_details, 1);
    }
}
