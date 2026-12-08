use crate::{ErrorKind, ProfError, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub type Timestamp = u64;
pub type ProcessId = u32;
pub type ThreadId = u32;
pub type Address = u64;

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

/// The logical owner of an object. Ownership starts unknown and only changes when
/// the trace explicitly records a handoff; a missing owner is never inferred from
/// the allocating or freeing thread.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Holder {
    label: String,
}

impl Holder {
    pub const UNKNOWN_LABEL: &'static str = "unknown";

    pub fn unknown() -> Self { Self { label: Self::UNKNOWN_LABEL.to_owned() } }

    pub fn new(label: impl Into<String>) -> Self {
        let label = label.into();
        if label.is_empty() || label == "-" || label.eq_ignore_ascii_case(Self::UNKNOWN_LABEL) {
            Self::unknown()
        } else {
            Self { label }
        }
    }

    pub fn parse(raw: &str) -> Self { Self::new(raw.trim()) }

    pub fn is_unknown(&self) -> bool { self.label.eq_ignore_ascii_case(Self::UNKNOWN_LABEL) }
    pub fn as_str(&self) -> &str { &self.label }
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.label) }
}

impl Default for Holder {
    fn default() -> Self { Self::unknown() }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationEvent {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Address,
    pub size: u64,
    pub probability: SamplingProbability,
    pub stack: StackTrace,
    /// Owner declared by the allocating event, if any. The allocating thread is not
    /// assumed to be the owner, so this stays unknown unless the trace states it.
    pub holder: Holder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeEvent {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Address,
}

/// An explicit transfer of a live object from its current holder to another holder.
///
/// `generation` is optional. When present it names the generation the recorder
/// believes it is transferring. A handoff that names an older, no-longer-live
/// generation is rejected and never applied to the newer object at the address.
/// When absent the handoff targets the generation that is live at its timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffEvent {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub address: Address,
    pub holder: Holder,
    pub generation: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    Allocate(AllocationEvent),
    Free(FreeEvent),
    Handoff(HandoffEvent),
    Snapshot { pid: ProcessId, tid: ThreadId, label: String },
    Gap { pid: ProcessId, tid: ThreadId, lost: u64, reason: String },
}

impl EventKind {
    pub fn pid(&self) -> ProcessId {
        match self {
            Self::Allocate(event) => event.pid,
            Self::Free(event) => event.pid,
            Self::Handoff(event) => event.pid,
            Self::Snapshot { pid, .. } | Self::Gap { pid, .. } => *pid,
        }
    }
    pub fn tid(&self) -> ThreadId {
        match self {
            Self::Allocate(event) => event.tid,
            Self::Free(event) => event.tid,
            Self::Handoff(event) => event.tid,
            Self::Snapshot { tid, .. } | Self::Gap { tid, .. } => *tid,
        }
    }
    pub fn address(&self) -> Option<Address> {
        match self {
            Self::Allocate(event) => Some(event.address),
            Self::Free(event) => Some(event.address),
            Self::Handoff(event) => Some(event.address),
            Self::Snapshot { .. } | Self::Gap { .. } => None,
        }
    }
    pub fn precedence(&self) -> u8 {
        match self {
            Self::Free(_) => 0,
            Self::Handoff(_) => 1,
            Self::Allocate(_) => 2,
            Self::Gap { .. } => 3,
            Self::Snapshot { .. } => 4,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion { V1, V2 }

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
    /// Owner declared by the allocating event, if any. This is the first link of
    /// the ownership chain; the object's initial holder is the allocation holder.
    pub allocation_holder: Holder,
    /// Chronological ownership transfers applied to this generation. Each entry is
    /// a handoff that resolved to this generation while it was the live one.
    pub handoffs: Vec<OwnershipTransfer>,
}

/// One applied ownership transfer of a single generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnershipTransfer {
    pub order: EventOrder,
    pub from: Holder,
    pub to: Holder,
    pub holder_tid: ThreadId,
}

impl ObjectLifetime {
    pub fn is_live_at(&self, cutoff: Timestamp) -> bool {
        if self.allocation.timestamp > cutoff { return false; }
        match self.release { Some(order) => order.timestamp > cutoff, None => true }
    }

    /// The holder of this generation immediately after the earliest event after
    /// `cutoff`, or the current owner at `cutoff`. A query at a historical cutoff
    /// therefore reports the holder as it was then, not the newest owner.
    ///
    /// Ownership is time-scoped: a transfer only takes effect at or before the
    /// query cutoff. Handoffs recorded after `cutoff` cannot rewrite the answer.
    pub fn holder_at(&self, cutoff: Timestamp) -> Holder {
        let mut holder = self.allocation_holder.clone();
        for transfer in &self.handoffs {
            if transfer.order.timestamp <= cutoff {
                holder = transfer.to.clone();
            } else {
                break;
            }
        }
        holder
    }

    /// The present owner, i.e. the holder after every applied transfer.
    pub fn current_holder(&self) -> Holder {
        self.handoffs.last().map(|transfer| transfer.to.clone())
            .unwrap_or_else(|| self.allocation_holder.clone())
    }

    /// Full ownership chain as `(holder_reached_at, holder)` pairs beginning with
    /// the allocation holder at the allocation timestamp.
    pub fn ownership_chain(&self) -> Vec<(Timestamp, Holder)> {
        let mut chain = vec![(self.allocation.timestamp, self.allocation_holder.clone())];
        for transfer in &self.handoffs {
            chain.push((transfer.order.timestamp, transfer.to.clone()));
        }
        chain
    }

    pub fn weighted_bytes(&self) -> Result<Fraction> {
        self.probability.inverse_weight().checked_mul_u64(self.size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureReason { Live, Freed, Overwritten }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnomalyKind {
    UnknownFree,
    OverwrittenAllocation,
    CrossThreadFree,
    LateEvent,
    MissingStack,
    ObservationGap,
    UnknownHandoff,
    StaleHandoff,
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
            Self::UnknownHandoff => "unknown_handoff",
            Self::StaleHandoff => "stale_handoff",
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
            allocation_holder: Holder::unknown(), handoffs: Vec::new(),
        };
        assert!(lifetime.is_live_at(19));
        assert!(!lifetime.is_live_at(20));
    }

    #[test]
    fn historical_holder_is_time_scoped() {
        let lifetime = ObjectLifetime {
            id: ObjectId { pid: 1, address: 8, generation: 1 },
            allocation: EventOrder::new(10, 0), allocation_tid: 1, size: 4,
            probability: SamplingProbability::always(), stack: StackTrace::unknown(),
            release: None, release_tid: None, closure: ClosureReason::Live,
            allocation_holder: Holder::unknown(),
            handoffs: vec![
                OwnershipTransfer { order: EventOrder::new(20, 2), from: Holder::unknown(), to: Holder::new("alpha"), holder_tid: 3 },
                OwnershipTransfer { order: EventOrder::new(40, 3), from: Holder::new("alpha"), to: Holder::new("beta"), holder_tid: 3 },
            ],
        };
        assert_eq!(lifetime.holder_at(10), Holder::unknown());
        assert_eq!(lifetime.holder_at(19), Holder::unknown());
        assert_eq!(lifetime.holder_at(20), Holder::new("alpha"));
        assert_eq!(lifetime.holder_at(39), Holder::new("alpha"));
        assert_eq!(lifetime.holder_at(40), Holder::new("beta"));
        assert_eq!(lifetime.current_holder(), Holder::new("beta"));
        assert_eq!(lifetime.ownership_chain(),
            vec![(10, Holder::unknown()), (20, Holder::new("alpha")), (40, Holder::new("beta"))]);
    }

    #[test]
    fn fraction_comparison_stays_exact_near_u128_limit() {
        let left = Fraction::new(u128::MAX - 1, u128::MAX);
        let right = Fraction::new(u128::MAX - 2, u128::MAX - 1);
        assert!(left > right);
    }
}
