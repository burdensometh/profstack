use crate::{ErrorKind, ProfError, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub type Timestamp = u64;
pub type ProcessId = u32;
pub type ThreadId = u32;
pub type Address = u64;
pub type ProcessEpochValue = u64;

/// Identifies one incarnation (generation) of a process id.
///
/// The operating system may recycle a pid after a restart, so a pid alone does
/// not identify an address space. A trace that spans a restart records an
/// explicit epoch on every v3 event. Events from legacy v1/v2 traces carry
/// [`ProcessEpoch::Unspecified`] instead, which keeps their historical replay
/// semantics: all such events share one implicit address space per pid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProcessEpoch {
    #[default]
    Unspecified,
    Specified(ProcessEpochValue),
}

impl ProcessEpoch {
    pub const fn explicit(value: ProcessEpochValue) -> Self { Self::Specified(value) }

    pub const fn is_specified(self) -> bool { matches!(self, Self::Specified(_)) }

    pub const fn value(self) -> Option<ProcessEpochValue> {
        match self {
            Self::Unspecified => None,
            Self::Specified(value) => Some(value),
        }
    }
}

impl fmt::Display for ProcessEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unspecified => f.write_str("-"),
            Self::Specified(value) => write!(f, "{value}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventOrder {
    pub timestamp: Timestamp,
    pub sequence: u64,
}

impl EventOrder {
    pub fn new(timestamp: Timestamp, sequence: u64) -> Self {
        Self { timestamp, sequence }
    }

    pub fn is_visible_at(self, cutoff: Timestamp) -> bool {
        self.timestamp <= cutoff
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StackTrace {
    frames: Vec<String>,
}

impl StackTrace {
    pub fn new(frames: Vec<String>) -> Self {
        Self { frames }
    }

    pub fn unknown() -> Self {
        Self { frames: Vec::new() }
    }

    pub fn parse(raw: &str) -> Self {
        if raw.trim().is_empty() || raw == "-" {
            return Self::unknown();
        }
        let frames = raw
            .split(';')
            .map(str::trim)
            .filter(|frame| !frame.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Self::new(frames)
    }

    pub fn frames(&self) -> &[String] {
        &self.frames
    }

    pub fn is_unknown(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn folded(&self) -> String {
        if self.frames.is_empty() { "<unknown>".to_owned() } else { self.frames.join(";") }
    }
}

impl fmt::Display for StackTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.folded())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SamplingProbability {
    numerator: u64,
    denominator: u64,
}

impl SamplingProbability {
    pub fn new(numerator: u64, denominator: u64) -> Result<Self> {
        if numerator == 0 {
            return Err(ProfError::new(ErrorKind::InvalidEvent, "sampling numerator must be non-zero"));
        }
        if denominator == 0 {
            return Err(ProfError::new(ErrorKind::InvalidEvent, "sampling denominator must be non-zero"));
        }
        if numerator > denominator {
            return Err(ProfError::new(ErrorKind::InvalidEvent, "sampling probability cannot exceed one"));
        }
        let divisor = gcd(numerator, denominator);
        Ok(Self { numerator: numerator / divisor, denominator: denominator / divisor })
    }

    pub fn always() -> Self {
        Self { numerator: 1, denominator: 1 }
    }

    pub fn numerator(self) -> u64 { self.numerator }
    pub fn denominator(self) -> u64 { self.denominator }

    pub fn inverse_weight(self) -> Fraction {
        Fraction::new(self.denominator as u128, self.numerator as u128)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fraction {
    numerator: u128,
    denominator: u128,
}

impl Fraction {
    pub const ZERO: Fraction = Fraction { numerator: 0, denominator: 1 };

    pub fn new(numerator: u128, denominator: u128) -> Self {
        assert!(denominator != 0, "fraction denominator must be non-zero");
        if numerator == 0 { return Self::ZERO; }
        let divisor = gcd128(numerator, denominator);
        Self { numerator: numerator / divisor, denominator: denominator / divisor }
    }

    pub fn from_u64(value: u64) -> Self {
        Self::new(value as u128, 1)
    }

    pub fn numerator(self) -> u128 { self.numerator }
    pub fn denominator(self) -> u128 { self.denominator }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        let left = self.numerator.checked_mul(other.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction addition overflow"))?;
        let right = other.numerator.checked_mul(self.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction addition overflow"))?;
        let numerator = left.checked_add(right)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction addition overflow"))?;
        let denominator = self.denominator.checked_mul(other.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction denominator overflow"))?;
        Ok(Self::new(numerator, denominator))
    }

    pub fn checked_sub(self, other: Self) -> Result<SignedFraction> {
        let left = self.numerator.checked_mul(other.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction subtraction overflow"))?;
        let right = other.numerator.checked_mul(self.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction subtraction overflow"))?;
        let denominator = self.denominator.checked_mul(other.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "fraction denominator overflow"))?;
        if left >= right {
            Ok(SignedFraction::new(false, left - right, denominator))
        } else {
            Ok(SignedFraction::new(true, right - left, denominator))
        }
    }

    pub fn checked_mul_u64(self, value: u64) -> Result<Self> {
        let numerator = self.numerator.checked_mul(value as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "weighted byte count overflow"))?;
        Ok(Self::new(numerator, self.denominator))
    }

    pub fn floor(self) -> u128 { self.numerator / self.denominator }
    pub fn remainder(self) -> Self { Self::new(self.numerator % self.denominator, self.denominator) }
    pub fn is_zero(self) -> bool { self.numerator == 0 }
}

impl Ord for Fraction {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_ratios(self.numerator, self.denominator, other.numerator, other.denominator)
    }
}

impl PartialOrd for Fraction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

impl fmt::Display for Fraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.denominator == 1 { write!(f, "{}", self.numerator) } else { write!(f, "{}/{}", self.numerator, self.denominator) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedFraction {
    negative: bool,
    magnitude: Fraction,
}

impl SignedFraction {
    pub fn new(negative: bool, numerator: u128, denominator: u128) -> Self {
        let magnitude = Fraction::new(numerator, denominator);
        Self { negative: negative && !magnitude.is_zero(), magnitude }
    }
    pub fn negative(self) -> bool { self.negative }
    pub fn magnitude(self) -> Fraction { self.magnitude }
}

impl fmt::Display for SignedFraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative { write!(f, "-{}", self.magnitude) } else { write!(f, "{}", self.magnitude) }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcessIdentity {
    pub pid: ProcessId,
    pub epoch: ProcessEpoch,
}

impl ProcessIdentity {
    pub const fn new(pid: ProcessId, epoch: ProcessEpoch) -> Self { Self { pid, epoch } }

    pub const fn legacy(pid: ProcessId) -> Self { Self { pid, epoch: ProcessEpoch::Unspecified } }
}

impl fmt::Display for ProcessIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.epoch {
            ProcessEpoch::Unspecified => write!(f, "{}", self.pid),
            ProcessEpoch::Specified(value) => write!(f, "{}@{}", self.pid, value),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationEvent {
    pub process: ProcessIdentity,
    pub tid: ThreadId,
    pub address: Address,
    pub size: u64,
    pub probability: SamplingProbability,
    pub stack: StackTrace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeEvent {
    pub process: ProcessIdentity,
    pub tid: ThreadId,
    pub address: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    Allocate(AllocationEvent),
    Free(FreeEvent),
    Snapshot { process: ProcessIdentity, tid: ThreadId, label: String },
    Gap { process: ProcessIdentity, tid: ThreadId, lost: u64, reason: String },
}

impl EventKind {
    pub fn pid(&self) -> ProcessId {
        self.process().pid
    }
    pub fn process(&self) -> ProcessIdentity {
        match self {
            Self::Allocate(event) => event.process,
            Self::Free(event) => event.process,
            Self::Snapshot { process, .. } | Self::Gap { process, .. } => *process,
        }
    }
    pub fn tid(&self) -> ThreadId {
        match self {
            Self::Allocate(event) => event.tid,
            Self::Free(event) => event.tid,
            Self::Snapshot { tid, .. } | Self::Gap { tid, .. } => *tid,
        }
    }
    pub fn precedence(&self) -> u8 {
        match self {
            Self::Free(_) => 0,
            Self::Allocate(_) => 1,
            Self::Gap { .. } => 2,
            Self::Snapshot { .. } => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    pub order: EventOrder,
    pub kind: EventKind,
    pub source_line: usize,
    pub protocol: ProtocolVersion,
}

impl TraceEvent {
    pub fn timestamp(&self) -> Timestamp { self.order.timestamp }
    pub fn pid(&self) -> ProcessId { self.kind.pid() }
    pub fn process(&self) -> ProcessIdentity { self.kind.process() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion { V1, V2, V3 }

impl ProtocolVersion {
    pub const fn label(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::V3 => "v3",
        }
    }
}

/// An address is only meaningful together with the process incarnation that
/// owns it. Reusing the same address after a restart opens a fresh history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId {
    pub process: ProcessIdentity,
    pub address: Address,
    pub generation: u64,
}

impl ObjectId {
    /// Legacy traces never distinguish incarnations; their address spaces are
    /// keyed by pid alone so existing results are unchanged.
    pub const fn address_space(&self) -> (ProcessId, ProcessEpoch, Address) {
        (self.process.pid, self.process.epoch, self.address)
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.process.epoch {
            ProcessEpoch::Unspecified => write!(f, "{}:0x{:x}:{}", self.process.pid, self.address, self.generation),
            ProcessEpoch::Specified(value) => write!(f, "{}@{}:0x{:x}:{}", self.process.pid, value, self.address, self.generation),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectLifetime {
    pub id: ObjectId,
    pub allocation: EventOrder,
    pub allocation_tid: ThreadId,
    pub size: u64,
    pub probability: SamplingProbability,
    pub stack: StackTrace,
    pub release: Option<EventOrder>,
    pub release_tid: Option<ThreadId>,
    pub closure: ClosureReason,
}

impl ObjectLifetime {
    pub fn is_live_at(&self, cutoff: Timestamp) -> bool {
        if self.allocation.timestamp > cutoff { return false; }
        match self.release { Some(order) => order.timestamp > cutoff, None => true }
    }

    pub fn weighted_bytes(&self) -> Result<Fraction> {
        self.probability.inverse_weight().checked_mul_u64(self.size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureReason { Live, Freed, Overwritten, Restarted }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnomalyKind {
    UnknownFree,
    OverwrittenAllocation,
    CrossThreadFree,
    LateEvent,
    MissingStack,
    ObservationGap,
}

impl fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownFree => "unknown_free",
            Self::OverwrittenAllocation => "overwritten_allocation",
            Self::CrossThreadFree => "cross_thread_free",
            Self::LateEvent => "late_event",
            Self::MissingStack => "missing_stack",
            Self::ObservationGap => "observation_gap",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    pub order: EventOrder,
    pub process: ProcessIdentity,
    pub tid: ThreadId,
    pub address: Option<Address>,
    pub detail: String,
}

impl Anomaly {
    pub fn pid(&self) -> ProcessId { self.process.pid }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceMetadata {
    pub input_lines: usize,
    pub accepted_events: usize,
    pub ignored_lines: usize,
    pub protocol_counts: BTreeMap<String, usize>,
}

fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 { let next = left % right; left = right; right = next; }
    left
}

fn gcd128(mut left: u128, mut right: u128) -> u128 {
    while right != 0 { let next = left % right; left = right; right = next; }
    left
}

/// Compares positive rational values without cross multiplication or floating point.
/// Repeated integer quotients are the continued-fraction representation. Taking a
/// reciprocal reverses ordering, which is tracked explicitly at each iteration.
fn compare_ratios(mut left_n: u128, mut left_d: u128, mut right_n: u128, mut right_d: u128) -> Ordering {
    let mut reversed = false;
    loop {
        let left_q = left_n / left_d;
        let right_q = right_n / right_d;
        if left_q != right_q {
            let result = left_q.cmp(&right_q);
            return if reversed { result.reverse() } else { result };
        }
        let left_r = left_n % left_d;
        let right_r = right_n % right_d;
        match (left_r == 0, right_r == 0) {
            (true, true) => return Ordering::Equal,
            (true, false) => return if reversed { Ordering::Greater } else { Ordering::Less },
            (false, true) => return if reversed { Ordering::Less } else { Ordering::Greater },
            (false, false) => {
                left_n = left_d;
                left_d = left_r;
                right_n = right_d;
                right_d = right_r;
                reversed = !reversed;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fraction_preserves_residual() {
        let probability = SamplingProbability::new(2, 3).unwrap();
        let weighted = probability.inverse_weight().checked_mul_u64(5).unwrap();
        assert_eq!(weighted.to_string(), "15/2");
        assert_eq!(weighted.floor(), 7);
        assert_eq!(weighted.remainder().to_string(), "1/2");
    }

    #[test]
    fn release_is_exclusive_at_timestamp() {
        let lifetime = ObjectLifetime {
            id: ObjectId { process: ProcessIdentity::legacy(1), address: 8, generation: 1 },
            allocation: EventOrder::new(10, 0), allocation_tid: 1, size: 4,
            probability: SamplingProbability::always(), stack: StackTrace::unknown(),
            release: Some(EventOrder::new(20, 1)), release_tid: Some(2), closure: ClosureReason::Freed,
        };
        assert!(lifetime.is_live_at(19));
        assert!(!lifetime.is_live_at(20));
    }

    #[test]
    fn fraction_comparison_stays_exact_near_u128_limit() {
        let left = Fraction::new(u128::MAX - 1, u128::MAX);
        let right = Fraction::new(u128::MAX - 2, u128::MAX - 1);
        assert!(left > right);
    }
}
