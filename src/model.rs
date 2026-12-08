use crate::{ErrorKind, ProfError, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub type Timestamp = u64;
pub type ProcessId = u32;
pub type ThreadId = u32;
pub type Address = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventOrder {
    pub timestamp: Timestamp,
    /// Sequence within the file the event was parsed from (see [`EventOrigin`]).
    /// Merge assigns a new global sequence after deduplication; the original
    /// sequence always stays available on the origin.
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

/// Collection provenance of one event. `source` names the collection file the
/// event was read from and `sequence` is its zero-based event index inside that
/// file, before any merge, reorder or deduplication.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventOrigin {
    pub source: String,
    pub sequence: u64,
    pub line: usize,
}

impl EventOrigin {
    pub fn single_file(sequence: u64, line: usize) -> Self {
        Self { source: "trace".to_owned(), sequence, line }
    }

    pub fn new(source: impl Into<String>, sequence: u64, line: usize) -> Self {
        Self { source: source.into(), sequence, line }
    }

    pub fn tag(&self) -> String {
        format!("{}#{}", self.source, self.sequence)
    }
}

/// Why an event or object was quarantined by the merge entry. A conflict always
/// keeps every contradictory record on [`crate::ingest::MergeConflict`]; the
/// adopted event carries this marker so replay can stop the affected object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictMarker {
    pub conflict_id: u64,
    pub reason: String,
    pub quarantines_object: bool,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationEvent {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Address,
    pub size: u64,
    pub probability: SamplingProbability,
    pub stack: StackTrace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeEvent {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    Allocate(AllocationEvent),
    Free(FreeEvent),
    Snapshot { pid: ProcessId, tid: ThreadId, label: String },
    Gap { pid: ProcessId, tid: ThreadId, lost: u64, reason: String },
}

impl EventKind {
    pub fn pid(&self) -> ProcessId {
        match self {
            Self::Allocate(event) => event.pid,
            Self::Free(event) => event.pid,
            Self::Snapshot { pid, .. } | Self::Gap { pid, .. } => *pid,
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
    /// Collection file and original in-file event sequence.
    pub origin: EventOrigin,
    /// Origins of byte-identical duplicate records suppressed at merge.
    /// The adopted record is always listed in `origin` and keeps every
    /// duplicate's provenance here, so the same physical event affects an
    /// object's byte totals exactly once.
    pub duplicate_origins: Vec<EventOrigin>,
    /// Set only by the merge entry when contradictory records share an
    /// identity. The conflict evidence itself lives on the merge report.
    pub conflict: Option<ConflictMarker>,
}

impl TraceEvent {
    pub fn timestamp(&self) -> Timestamp { self.order.timestamp }
    pub fn pid(&self) -> ProcessId { self.kind.pid() }
    pub fn is_quarantined(&self) -> bool { self.conflict.as_ref().is_some_and(|value| value.quarantines_object) }
    pub fn all_origins(&self) -> Vec<&EventOrigin> {
        let mut origins = vec![&self.origin];
        origins.extend(self.duplicate_origins.iter());
        origins
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion { V1, V2 }

/// Source-independent event identity. Two collection records describe the same
/// physical event when they are the same operation on the same process/address
/// at the same timestamp (snapshots and gaps key without an address). Payload
/// bytes not part of the identity are still compared at the merge entry, so
/// differing sizes or stacks under one identity surface as conflicts instead
/// of silent double counting.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventIdentity {
    Allocate { pid: ProcessId, timestamp: Timestamp, address: Address },
    Free { pid: ProcessId, timestamp: Timestamp, address: Address },
    Snapshot { pid: ProcessId, timestamp: Timestamp },
    Gap { pid: ProcessId, timestamp: Timestamp },
}

impl EventIdentity {
    pub fn of(event: &TraceEvent) -> Self {
        let timestamp = event.timestamp();
        match &event.kind {
            EventKind::Allocate(value) => Self::Allocate { pid: value.pid, timestamp, address: value.address },
            EventKind::Free(value) => Self::Free { pid: value.pid, timestamp, address: value.address },
            EventKind::Snapshot { pid, .. } => Self::Snapshot { pid: *pid, timestamp },
            EventKind::Gap { pid, .. } => Self::Gap { pid: *pid, timestamp },
        }
    }

    pub fn pid(&self) -> ProcessId {
        match self {
            Self::Allocate { pid, .. } | Self::Free { pid, .. }
            | Self::Snapshot { pid, .. } | Self::Gap { pid, .. } => *pid,
        }
    }

    pub fn timestamp(&self) -> Timestamp {
        match self {
            Self::Allocate { timestamp, .. } | Self::Free { timestamp, .. }
            | Self::Snapshot { timestamp, .. } | Self::Gap { timestamp, .. } => *timestamp,
        }
    }

    pub fn address(&self) -> Option<Address> {
        match self {
            Self::Allocate { address, .. } | Self::Free { address, .. } => Some(*address),
            Self::Snapshot { .. } | Self::Gap { .. } => None,
        }
    }

    /// Allocation and free contradictions poison an object; snapshot and gap
    /// contradictions are evidence only and leave every object untouched.
    pub fn quarantines_object(&self) -> bool {
        matches!(self, Self::Allocate { .. } | Self::Free { .. })
    }
}

impl fmt::Display for EventIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allocate { pid, timestamp, address } => write!(formatter, "alloc pid={pid} ts={timestamp} addr=0x{address:x}"),
            Self::Free { pid, timestamp, address } => write!(formatter, "free pid={pid} ts={timestamp} addr=0x{address:x}"),
            Self::Snapshot { pid, timestamp } => write!(formatter, "snapshot pid={pid} ts={timestamp}"),
            Self::Gap { pid, timestamp } => write!(formatter, "gap pid={pid} ts={timestamp}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId {
    pub pid: ProcessId,
    pub address: Address,
    pub generation: u64,
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:0x{:x}:{}", self.pid, self.address, self.generation)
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
    /// Collection fact adopted for the allocation, with every duplicate's
    /// provenance in `duplicate_origins`.
    pub origin: EventOrigin,
    pub duplicate_origins: Vec<EventOrigin>,
    /// Stopped because contradictory collection facts share its identity.
    /// A quarantined object stays in the index for evidence but is never
    /// live, so it contributes zero sampled or estimated bytes.
    pub quarantined: bool,
    pub quarantine_reason: Option<String>,
}

impl ObjectLifetime {
    pub fn is_live_at(&self, cutoff: Timestamp) -> bool {
        if self.quarantined { return false; }
        if self.allocation.timestamp > cutoff { return false; }
        match self.release { Some(order) => order.timestamp > cutoff, None => true }
    }

    pub fn weighted_bytes(&self) -> Result<Fraction> {
        self.probability.inverse_weight().checked_mul_u64(self.size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureReason { Live, Freed, Overwritten, Quarantined }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnomalyKind {
    UnknownFree,
    OverwrittenAllocation,
    CrossThreadFree,
    LateEvent,
    MissingStack,
    ObservationGap,
    MergeConflict,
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
            Self::MergeConflict => "merge_conflict",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    pub order: EventOrder,
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Option<Address>,
    pub detail: String,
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
            id: ObjectId { pid: 1, address: 8, generation: 1 },
            allocation: EventOrder::new(10, 0), allocation_tid: 1, size: 4,
            probability: SamplingProbability::always(), stack: StackTrace::unknown(),
            release: Some(EventOrder::new(20, 1)), release_tid: Some(2), closure: ClosureReason::Freed,
            origin: EventOrigin::single_file(0, 1), duplicate_origins: Vec::new(),
            quarantined: false, quarantine_reason: None,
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
