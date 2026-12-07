//! Exact clock calibration primitives: per-source calibration ranges, affine
//! mapping between a source monotonic clock and the canonical merge clock,
//! and the uncertainty intervals produced by the declared error bound.

use crate::model::{SourceId, TraceEvent};
use crate::{ErrorKind, ProfError, Result};
use std::cmp::Ordering;
use std::fmt;
use std::io::BufRead;

/// An exact signed rational number (`negative * numerator / denominator` with
/// a positive denominator). Calibration interpolation is rational, so interval
/// overlap is decided without floating point.
#[derive(Clone, Copy, Debug)]
pub struct Ratio {
    negative: bool,
    numerator: u128,
    denominator: u128,
}

fn gcd128(mut left: u128, mut right: u128) -> u128 {
    while right != 0 {
        let next = left % right;
        left = right;
        right = next;
    }
    left
}

/// Compares two non-negative rational magnitudes via continued-fraction
/// quotients, avoiding cross multiplication that could overflow u128.
fn cmp_unsigned_ratios(mut n1: u128, mut d1: u128, mut n2: u128, mut d2: u128) -> Ordering {
    let mut reversed = false;
    loop {
        let q1 = n1 / d1;
        let q2 = n2 / d2;
        if q1 != q2 {
            let result = q1.cmp(&q2);
            return if reversed { result.reverse() } else { result };
        }
        let r1 = n1 % d1;
        let r2 = n2 % d2;
        match (r1 == 0, r2 == 0) {
            (true, true) => return Ordering::Equal,
            (true, false) => return if reversed { Ordering::Greater } else { Ordering::Less },
            (false, true) => return if reversed { Ordering::Less } else { Ordering::Greater },
            (false, false) => {
                n1 = d1;
                d1 = r1;
                n2 = d2;
                d2 = r2;
                reversed = !reversed;
            }
        }
    }
}

impl Ratio {
    pub const ZERO: Ratio = Ratio { negative: false, numerator: 0, denominator: 1 };

    pub fn new(negative: bool, numerator: u128, denominator: u128) -> Result<Self> {
        if denominator == 0 {
            return Err(ProfError::new(ErrorKind::Arithmetic, "ratio denominator must be non-zero"));
        }
        if numerator == 0 {
            return Ok(Self::ZERO);
        }
        let divisor = gcd128(numerator, denominator);
        Ok(Self {
            negative,
            numerator: numerator / divisor,
            denominator: denominator / divisor,
        })
    }

    pub fn from_u64(value: u64) -> Self {
        Self { negative: false, numerator: value as u128, denominator: 1 }
    }

    pub fn numerator(self) -> u128 { self.numerator }
    pub fn denominator(self) -> u128 { self.denominator }
    pub fn is_negative(self) -> bool { self.negative }

    pub fn negated(self) -> Self {
        if self.numerator == 0 { Self::ZERO } else { Self { negative: !self.negative, ..self } }
    }

    /// Adds a non-negative integer nanosecond offset.
    pub fn add_u64(self, value: u64) -> Result<Self> {
        let shifted = (value as u128)
            .checked_mul(self.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration ratio addition overflow"))?;
        if !self.negative {
            let numerator = self.numerator
                .checked_add(shifted)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration ratio addition overflow"))?;
            Self::new(false, numerator, self.denominator)
        } else if shifted >= self.numerator {
            Self::new(false, shifted - self.numerator, self.denominator)
        } else {
            Self::new(true, self.numerator - shifted, self.denominator)
        }
    }

    /// Subtracts a non-negative integer nanosecond offset.
    pub fn sub_u64(self, value: u64) -> Result<Self> {
        let shifted = (value as u128)
            .checked_mul(self.denominator)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration ratio subtraction overflow"))?;
        if self.negative {
            let numerator = self.numerator
                .checked_add(shifted)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration ratio subtraction overflow"))?;
            Self::new(true, numerator, self.denominator)
        } else if self.numerator >= shifted {
            Self::new(false, self.numerator - shifted, self.denominator)
        } else {
            Self::new(true, shifted - self.numerator, self.denominator)
        }
    }

    /// Nearest integer canonical nanoseconds (half rounds up). Negative values
    /// clamp to zero because trace time is unsigned.
    pub fn round_to_u64(self) -> Result<u64> {
        if self.negative {
            return Ok(0);
        }
        let quotient = self.numerator / self.denominator;
        let remainder = self.numerator % self.denominator;
        let rounded = if remainder >= self.denominator - remainder { quotient + 1 } else { quotient };
        u64::try_from(rounded)
            .map_err(|_| ProfError::new(ErrorKind::Arithmetic, "calibrated timestamp exceeds u64"))
    }

    /// Floor as unsigned nanoseconds, clamping negative values to zero.
    pub fn floor_to_u64_clamped(self) -> u64 {
        if self.negative { 0 } else { u64::try_from(self.numerator / self.denominator).unwrap_or(u64::MAX) }
    }
}

impl Ord for Ratio {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => cmp_unsigned_ratios(self.numerator, self.denominator, other.numerator, other.denominator),
            (true, true) => {
                cmp_unsigned_ratios(self.numerator, self.denominator, other.numerator, other.denominator).reverse()
            }
        }
    }
}

impl PartialOrd for Ratio {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

impl PartialEq for Ratio {
    fn eq(&self, other: &Self) -> bool { self.cmp(other) == Ordering::Equal }
}

impl Eq for Ratio {}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative { f.write_str("-")?; }
        if self.denominator == 1 {
            write!(f, "{}", self.numerator)
        } else {
            write!(f, "{}/{}", self.numerator, self.denominator)
        }
    }
}

/// Uncertainty interval on the canonical clock: every true canonical instant of
/// the event is claimed to lie within `[low, high]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub low: Ratio,
    pub high: Ratio,
}

impl Interval {
    pub fn point(value: Ratio) -> Self {
        Self { low: value, high: value }
    }

    pub fn centered(center: Ratio, error_ns: u64) -> Result<Self> {
        Ok(Self { low: center.sub_u64(error_ns)?, high: center.add_u64(error_ns)? })
    }

    /// True iff every possible instant of `self` is strictly before every
    /// possible instant of `other` (a guaranteed ordering).
    pub fn strictly_before(self, other: Self) -> bool {
        self.high < other.low
    }

    /// True iff the two uncertainty ranges admit either relative order.
    pub fn overlaps(self, other: Self) -> bool {
        !self.strictly_before(other) && !other.strictly_before(self)
    }

    pub fn intersection(self, other: Self) -> Option<Interval> {
        let low = if self.low >= other.low { self.low } else { other.low };
        let high = if self.high <= other.high { self.high } else { other.high };
        if low <= high { Some(Interval { low, high }) } else { None }
    }
}

/// Where an event's local timestamp falls relative to the declared range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Inside `[local_lo, local_hi]`; interpolation is exact.
    InRange,
    /// Before the declared range; the affine mapping is extrapolated.
    BeforeLocalRange,
    /// After the declared range; the affine mapping is extrapolated.
    AfterLocalRange,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InRange => "in-range",
            Self::BeforeLocalRange => "before-range-extrapolated",
            Self::AfterLocalRange => "after-range-extrapolated",
        }
    }
}

impl fmt::Display for Coverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}

/// One source's independent calibration range. It anchors an affine clock map
/// `canonical = canonical_lo + (local - local_lo) * (canonical_hi-canonical_lo)
/// / (local_hi-local_lo)` over `[local_lo, local_hi]`, with a symmetric
/// `error_ns` uncertainty half-width on the canonical coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibrationDecl {
    pub source: SourceId,
    pub revision: Option<String>,
    pub local_lo: u64,
    pub local_hi: u64,
    pub canonical_lo: u64,
    pub canonical_hi: u64,
    pub error_ns: u64,
}

impl CalibrationDecl {
    /// Parses a full `v3|CAL|source|revision|local_lo|local_hi|canonical_lo|canonical_hi|error_ns` line.
    pub fn parse_fields(fields: &[&str], line_number: usize) -> Result<Self> {
        let _ = line_number;
        if fields.len() != 9 {
            return Err(ProfError::new(
                ErrorKind::Parse,
                format!("v3 CAL expects 9 fields, got {}", fields.len()),
            ));
        }
        let source = SourceId::new(required_field(fields, 2, "calibration source")?);
        let revision_raw = required_field(fields, 3, "calibration revision")?;
        let revision = if revision_raw == "-" { None } else { Some(revision_raw.to_owned()) };
        let local_lo = parse_u64_field(fields, 4, "local range start")?;
        let local_hi = parse_u64_field(fields, 5, "local range end")?;
        let canonical_lo = parse_u64_field(fields, 6, "canonical range start")?;
        let canonical_hi = parse_u64_field(fields, 7, "canonical range end")?;
        let error_ns = parse_u64_field(fields, 8, "calibration error nanoseconds")?;
        if local_hi <= local_lo {
            return Err(ProfError::new(ErrorKind::InvalidEvent, "calibration local range must have a positive span"));
        }
        if canonical_hi <= canonical_lo {
            return Err(ProfError::new(ErrorKind::InvalidEvent, "calibration canonical range must have a positive span"));
        }
        Ok(Self { source, revision, local_lo, local_hi, canonical_lo, canonical_hi, error_ns })
    }

    /// Exact rational canonical center for a local timestamp (affine map,
    /// extrapolated outside the declared range).
    pub fn center(&self, local: u64) -> Result<Ratio> {
        let local_span = self.local_hi - self.local_lo;
        let canonical_span = self.canonical_hi - self.canonical_lo;
        let delta = local as i128 - self.local_lo as i128;
        let base = (self.canonical_lo as u128)
            .checked_mul(local_span as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration mapping overflow"))?;
        let movement = (delta.unsigned_abs())
            .checked_mul(canonical_span as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration mapping overflow"))?;
        if delta >= 0 {
            let numerator = base
                .checked_add(movement)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "calibration mapping overflow"))?;
            Ratio::new(false, numerator, local_span as u128)
        } else if base >= movement {
            Ratio::new(false, base - movement, local_span as u128)
        } else {
            Ratio::new(true, movement - base, local_span as u128)
        }
    }

    pub fn coverage(&self, local: u64) -> Coverage {
        if local < self.local_lo {
            Coverage::BeforeLocalRange
        } else if local > self.local_hi {
            Coverage::AfterLocalRange
        } else {
            Coverage::InRange
        }
    }

    pub fn interval_for(&self, local: u64) -> Result<Interval> {
        Interval::centered(self.center(local)?, self.error_ns)
    }

    /// Distance in local nanoseconds from `local` to this declaration's range
    /// (zero when inside).
    pub fn distance_to_range(&self, local: u64) -> u64 {
        if local < self.local_lo { self.local_lo - local }
        else if local > self.local_hi { local - self.local_hi }
        else { 0 }
    }
}

/// Stable identity of an event within a parsed stream: its collector source,
/// parser sequence and source line. Together these survive calibration and
/// identify the same observation across ordering versions.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventKey {
    pub source: SourceId,
    pub sequence: u64,
    pub source_line: usize,
}

impl EventKey {
    pub fn of(event: &TraceEvent) -> Self {
        Self { source: event.source.clone(), sequence: event.order.sequence, source_line: event.source_line }
    }
}

impl fmt::Display for EventKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#seq{}@line{}", self.source, self.sequence, self.source_line)
    }
}

/// One event after calibration: its exact canonical center, uncertainty
/// interval, the u64 canonical timestamp used by downstream cutoff queries,
/// and which calibration declaration produced it.
#[derive(Clone, Debug, PartialEq)]
pub struct CalibratedEntry {
    pub input_index: usize,
    pub key: EventKey,
    pub local_timestamp: u64,
    pub center: Ratio,
    pub interval: Interval,
    pub canonical_timestamp: u64,
    pub coverage: Coverage,
    pub calibration_position: Option<usize>,
}

/// Reads a calibration file containing `v3|CAL|...` records (blank lines and
/// `#` comments are ignored).
pub fn parse_calibration_reader<R: BufRead>(reader: R) -> Result<Vec<CalibrationDecl>> {
    let mut declarations = Vec::new();
    for (offset, raw) in reader.lines().enumerate() {
        let line_number = offset + 1;
        let raw = raw.map_err(ProfError::from)?;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.first().copied() != Some("v3") || fields.get(1).copied() != Some("CAL") {
            return Err(ProfError::new(ErrorKind::Parse, "calibration file only accepts v3|CAL records")
                .at_line(line_number));
        }
        let decl = CalibrationDecl::parse_fields(&fields, line_number)
            .map_err(|error| if error.line.is_some() { error } else { error.at_line(line_number) })?;
        declarations.push(decl);
    }
    Ok(declarations)
}

fn required_field<'a>(fields: &'a [&'a str], index: usize, label: &str) -> Result<&'a str> {
    let value = fields.get(index).copied().unwrap_or_default();
    if value.is_empty() {
        Err(ProfError::new(ErrorKind::Parse, format!("missing {label}")))
    } else {
        Ok(value)
    }
}

fn parse_u64_field(fields: &[&str], index: usize, label: &str) -> Result<u64> {
    required_field(fields, index, label)?
        .parse::<u64>()
        .map_err(|_| ProfError::new(ErrorKind::Parse, format!("invalid {label}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affine_mapping_is_exact_rational() {
        let decl = CalibrationDecl {
            source: SourceId::new("a"), revision: None,
            local_lo: 500, local_hi: 700, canonical_lo: 0, canonical_hi: 200, error_ns: 2,
        };
        assert_eq!(decl.center(600).unwrap().to_string(), "100");
        assert_eq!(decl.center(690).unwrap().to_string(), "190");
        let interval = decl.interval_for(600).unwrap();
        assert_eq!(interval.low.to_string(), "98");
        assert_eq!(interval.high.to_string(), "102");
        assert!(interval.strictly_before(Interval::centered(Ratio::from_u64(105), 2).unwrap()));
    }

    #[test]
    fn fractional_slope_keeps_exact_overlap_decisions() {
        // local span 3 -> canonical span 2: local 1 maps to 2/3.
        let decl = CalibrationDecl {
            source: SourceId::new("a"), revision: None,
            local_lo: 0, local_hi: 3, canonical_lo: 0, canonical_hi: 2, error_ns: 0,
        };
        let center = decl.center(1).unwrap();
        assert_eq!(center.to_string(), "2/3");
        assert_eq!(center.round_to_u64().unwrap(), 1);
        let earlier = Interval::point(center);
        let later = Interval::point(Ratio::from_u64(1));
        // Exact rational comparison decides precedence without quantization.
        assert!(earlier.strictly_before(later));
        assert!(!earlier.overlaps(later));
        let wide = Interval::centered(center, 1).unwrap();
        assert!(wide.overlaps(later));
    }

    #[test]
    fn ratio_ordering_matches_cross_multiplication_for_wide_values() {
        let left = Ratio::new(false, u128::MAX - 1, u128::MAX).unwrap();
        let right = Ratio::new(false, u128::MAX - 2, u128::MAX - 1).unwrap();
        assert!(left > right);
        let negative = Ratio::new(true, 5, 1).unwrap();
        assert!(negative < Ratio::from_u64(0));
    }

    #[test]
    fn parses_calibration_record_and_rejects_bad_ranges() {
        let line = "v3|CAL|collector-a|r1|10|20|100|120|3";
        let fields: Vec<&str> = line.split('|').collect();
        let decl = CalibrationDecl::parse_fields(&fields, 1).unwrap();
        assert_eq!(decl.source.as_str(), "collector-a");
        assert_eq!(decl.revision.as_deref(), Some("r1"));
        assert_eq!(decl.error_ns, 3);
        let bad = "v3|CAL|a|-|20|10|100|120|3";
        let fields: Vec<&str> = bad.split('|').collect();
        assert!(CalibrationDecl::parse_fields(&fields, 2).is_err());
    }
}
