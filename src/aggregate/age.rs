use crate::lifecycle::LifecycleIndex;
use crate::model::Fraction;
use crate::{ErrorKind, ProfError, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgeBand {
    pub lower_inclusive_ns: u64,
    pub upper_exclusive_ns: Option<u64>,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
}

impl AgeBand {
    fn contains(&self, age: u64) -> bool {
        age >= self.lower_inclusive_ns && self.upper_exclusive_ns.map_or(true, |upper| age < upper)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgeDistribution {
    pub cutoff: u64,
    pub bands: Vec<AgeBand>,
    pub total_objects: usize,
    pub total_sampled_bytes: u128,
    pub total_estimated_bytes: Fraction,
}

pub fn age_distribution(index: &LifecycleIndex, cutoff: u64, boundaries: &[u64]) -> Result<AgeDistribution> {
    let mut sorted = boundaries.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.first().copied() != Some(0) { sorted.insert(0, 0); }
    let mut bands = Vec::new();
    for (index, lower) in sorted.iter().copied().enumerate() {
        bands.push(AgeBand {
            lower_inclusive_ns: lower,
            upper_exclusive_ns: sorted.get(index + 1).copied(),
            live_objects: 0,
            sampled_bytes: 0,
            estimated_bytes: Fraction::ZERO,
        });
    }
    let mut total_objects = 0usize;
    let mut total_sampled_bytes = 0u128;
    let mut total_estimated_bytes = Fraction::ZERO;
    for lifetime in index.iter().filter(|value| value.is_live_at(cutoff)) {
        let age = cutoff.saturating_sub(lifetime.allocation.timestamp);
        let band = bands.iter_mut().rev().find(|band| band.contains(age))
            .ok_or_else(|| ProfError::new(ErrorKind::Query, "age did not fit a configured band"))?;
        band.live_objects += 1;
        band.sampled_bytes = band.sampled_bytes.checked_add(lifetime.remaining_size_at(cutoff) as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "age sampled byte overflow"))?;
        let estimated = lifetime.weighted_bytes_at(cutoff)?;
        band.estimated_bytes = band.estimated_bytes.checked_add(estimated)?;
        total_objects += 1;
        total_sampled_bytes = total_sampled_bytes.checked_add(lifetime.remaining_size_at(cutoff) as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "age total byte overflow"))?;
        total_estimated_bytes = total_estimated_bytes.checked_add(estimated)?;
    }
    Ok(AgeDistribution { cutoff, bands, total_objects, total_sampled_bytes, total_estimated_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn buckets_are_half_open_and_conserve_bytes() {
        let parsed = parse_str("v2|ALLOC|1|1|10|1|4|1|1|a\nv2|ALLOC|1|1|19|2|7|1|1|b").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replayed = replay(&ordered.events, ReplayConfig::default());
        let value = age_distribution(&replayed.index, 20, &[0, 5, 10]).unwrap();
        assert_eq!(value.bands[0].sampled_bytes, 7);
        assert_eq!(value.bands[2].sampled_bytes, 4);
        assert_eq!(value.total_sampled_bytes, 11);
    }
}
