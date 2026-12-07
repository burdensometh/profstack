use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub processes: u32,
    pub objects_per_process: u32,
    pub reuse_every: u32,
    pub sampling_denominator: u64,
    pub seed: u64,
}

impl Default for WorkloadConfig {
    fn default() -> Self {
        Self { processes: 4, objects_per_process: 1_000, reuse_every: 7, sampling_denominator: 16, seed: 1 }
    }
}

pub fn generate_workload(config: WorkloadConfig) -> String {
    let mut output = String::new();
    let mut rng = XorShift64::new(config.seed);
    let mut timestamp = 1u64;
    for pid_offset in 0..config.processes {
        let pid = 10_000 + pid_offset;
        // Remaining releasable bytes per slot, so sized frees can be matched exactly
        // or deliberately exercise partial-release and conflict paths.
        let mut open_remaining: BTreeMap<u64, u64> = BTreeMap::new();
        for index in 0..config.objects_per_process {
            let slot = if config.reuse_every > 0 { index % config.reuse_every } else { index };
            let address = 0x1000u64 + slot as u64 * 0x20;
            let size = 8 + (rng.next() % 4089);
            let tid = pid * 10 + (index % 4);
            output.push_str(&format!("v2|ALLOC|{pid}|{tid}|{timestamp}|0x{address:x}|{size}|1|{}|svc{};path{}\n",
                config.sampling_denominator.max(1), index % 13, index % 29));
            open_remaining.insert(address, size);
            timestamp += 2;
            if config.reuse_every == 0 || index % 3 != 0 {
                let free_tid = pid * 10 + ((index + 1) % 4);
                let claimed = match open_remaining.get(&address).copied() {
                    None => size,
                    Some(remaining) => match index % 7 {
                        0 | 1 => remaining / 2,                       // partial release
                        2 => remaining.saturating_add(1 + (index % 5) as u64), // overshoot conflict
                        _ => remaining,                               // exact release
                    },
                };
                output.push_str(&format!("v2|FREE|{pid}|{free_tid}|{timestamp}|0x{address:x}|{claimed}\n"));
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
}
