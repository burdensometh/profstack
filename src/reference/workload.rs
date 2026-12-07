#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub processes: u32,
    pub objects_per_process: u32,
    pub reuse_every: u32,
    pub sampling_denominator: u64,
    pub seed: u64,
    /// Emit an `EPOCH` event every N allocations per process, cycling the
    /// sampling denominator. Zero disables explicit epochs entirely.
    pub epoch_interval: u32,
}

impl Default for WorkloadConfig {
    fn default() -> Self {
        Self {
            processes: 4, objects_per_process: 1_000, reuse_every: 7,
            sampling_denominator: 16, seed: 1, epoch_interval: 0,
        }
    }
}

/// Denominators cycled through when explicit epochs are enabled. Every value
/// divides cleanly so generated allocations always match the active epoch.
const EPOCH_DENOMINATORS: [u64; 4] = [16, 8, 4, 2];

pub fn generate_workload(config: WorkloadConfig) -> String {
    let mut output = String::new();
    let mut rng = XorShift64::new(config.seed);
    let mut timestamp = 1u64;
    for pid_offset in 0..config.processes {
        let pid = 10_000 + pid_offset;
        let mut epoch_id = 0u64;
        for index in 0..config.objects_per_process {
            let denominator = if config.epoch_interval > 0 {
                let stage = index / config.epoch_interval;
                EPOCH_DENOMINATORS[(stage as usize) % EPOCH_DENOMINATORS.len()]
            } else {
                config.sampling_denominator.max(1)
            };
            if config.epoch_interval > 0 && index > 0 && index % config.epoch_interval == 0 {
                epoch_id += 1;
                output.push_str(&format!(
                    "v2|EPOCH|{pid}|{}|{timestamp}|{epoch_id}|1|{denominator}|scheduled-rotation-{epoch_id}\n",
                    pid * 10,
                ));
                timestamp += 1;
            }
            let slot = if config.reuse_every > 0 { index % config.reuse_every } else { index };
            let address = 0x1000u64 + slot as u64 * 0x20;
            let size = 8 + (rng.next() % 4089);
            let tid = pid * 10 + (index % 4);
            output.push_str(&format!("v2|ALLOC|{pid}|{tid}|{timestamp}|0x{address:x}|{size}|1|{denominator}|svc{};path{}\n",
                index % 13, index % 29));
            timestamp += 2;
            if config.reuse_every == 0 || index % 3 != 0 {
                output.push_str(&format!("v2|FREE|{pid}|{}|{}|0x{address:x}\n", pid * 10 + ((index + 1) % 4), timestamp));
                timestamp += 1;
            }
            if index % 97 == 0 {
                output.push_str(&format!("v2|SNAPSHOT|{pid}|{tid}|{timestamp}|p{pid}-i{index}\n"));
                timestamp += 1;
            }
        }
    }
    output
}

struct XorShift64 { state: u64 }
impl XorShift64 {
    fn new(seed: u64) -> Self { Self { state: if seed == 0 { 0x9e3779b97f4a7c15 } else { seed } } }
    fn next(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::parse_str;

    #[test]
    fn generated_workload_is_deterministic_and_parseable() {
        let config = WorkloadConfig { processes: 2, objects_per_process: 20, ..WorkloadConfig::default() };
        let left = generate_workload(config);
        assert_eq!(left, generate_workload(config));
        assert!(parse_str(&left).unwrap().events.len() > 40);
    }

    #[test]
    fn epoch_workload_declares_consistent_probabilities() {
        let config = WorkloadConfig {
            processes: 2, objects_per_process: 40, epoch_interval: 10, ..WorkloadConfig::default()
        };
        let text = generate_workload(config);
        let parsed = parse_str(&text).unwrap();
        let epoch_events = parsed.events.iter()
            .filter(|event| matches!(event.kind, crate::model::EventKind::Epoch(_)))
            .count();
        // Two processes, each switches at indices 10, 20, 30.
        assert_eq!(epoch_events, 6);
        let ordered = crate::ingest::order_events(parsed.events, crate::ingest::ReorderConfig::default());
        let report = crate::reference::audit_trace(&ordered.events, false).unwrap();
        assert!(report.is_match(), "{:?}", report.mismatches);
    }
}
