//! Closed integer intervals used to propagate gap uncertainty through reports
//! and diffs.
//!
//! A [`CountRange`] is a closed, non-negative interval `[lower, upper]` over
//! object counts. A [`DeltaRange`] is a closed signed interval over a change
//! (for example `after - before`). Interval arithmetic is exact integer
//! arithmetic: no floating point and no point estimates are invented.

use crate::{ErrorKind, ProfError, Result};

/// A closed interval of non-negative counts `[lower, upper]` with
/// `lower <= upper`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CountRange {
    pub lower: u64,
    pub upper: u64,
}

impl CountRange {
    /// A singleton interval: the value is provably exact.
    pub fn exact(value: u64) -> Self {
        Self { lower: value, upper: value }
    }

    /// Build an interval, rejecting inverted bounds.
    pub fn new(lower: u64, upper: u64) -> Result<Self> {
        if lower > upper {
            return Err(ProfError::new(
                ErrorKind::Query,
                format!("invalid count interval [{lower}, {upper}]: lower exceeds upper"),
            ));
        }
        Ok(Self { lower, upper })
    }

    /// Width of the interval (`upper - lower`); zero means the count is exact.
    pub fn width(self) -> u64 {
        self.upper - self.lower
    }

    /// Whether the interval collapses to a single provable value.
    pub fn is_exact(self) -> bool {
        self.lower == self.upper
    }

    /// The exact value when the interval is a singleton, otherwise `None`.
    pub fn definite(self) -> Option<u64> {
        self.is_exact().then_some(self.lower)
    }

    /// Minkowski sum of two count intervals (saturating at `u64::MAX`).
    pub fn add(self, other: CountRange) -> CountRange {
        CountRange {
            lower: self.lower.saturating_add(other.lower),
            upper: self.upper.saturating_add(other.upper),
        }
    }

    /// Sum a collection of count intervals.
    pub fn sum<I>(iter: I) -> CountRange
    where
        I: IntoIterator<Item = CountRange>,
    {
        let mut total = CountRange::exact(0);
        for range in iter {
            total = total.add(range);
        }
        total
    }
}

impl std::fmt::Display for CountRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{},{}]", self.lower, self.upper)
    }
}

/// A closed interval of signed deltas `[lower, upper]` with `lower <= upper`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeltaRange {
    pub lower: i128,
    pub upper: i128,
}

impl DeltaRange {
    /// A singleton delta: the net change is provably exact.
    pub fn exact(value: i128) -> Self {
        Self { lower: value, upper: value }
    }

    /// Build a delta interval, rejecting inverted bounds.
    pub fn new(lower: i128, upper: i128) -> Result<Self> {
        if lower > upper {
            return Err(ProfError::new(
                ErrorKind::Query,
                format!("invalid delta interval [{lower}, {upper}]: lower exceeds upper"),
            ));
        }
        Ok(Self { lower, upper })
    }

    /// Propagate `after - before` where both endpoints are non-negative count
    /// intervals. Interval subtraction takes the extremes independently:
    /// `[after.lo - before.hi, after.hi - before.lo]`.
    pub fn subtract_counts(after: CountRange, before: CountRange) -> DeltaRange {
        DeltaRange {
            lower: after.lower as i128 - before.upper as i128,
            upper: after.upper as i128 - before.lower as i128,
        }
    }

    /// Minkowski sum of two delta intervals.
    pub fn add(self, other: DeltaRange) -> DeltaRange {
        DeltaRange {
            lower: self.lower.saturating_add(other.lower),
            upper: self.upper.saturating_add(other.upper),
        }
    }

    /// Whether the delta interval collapses to one provable net change.
    pub fn is_exact(self) -> bool {
        self.lower == self.upper
    }

    /// The definite net change when the interval is a singleton.
    pub fn definite(self) -> Option<i128> {
        self.is_exact().then_some(self.lower)
    }

    /// Whether zero is a possible net change.
    pub fn contains_zero(self) -> bool {
        self.lower <= 0 && 0 <= self.upper
    }
}

impl std::fmt::Display for DeltaRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{},{}]", self.lower, self.upper)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_intervals_are_singletons() {
        assert!(CountRange::exact(7).is_exact());
        assert_eq!(CountRange::exact(7).definite(), Some(7));
        assert!(!CountRange::new(0, 4).unwrap().is_exact());
        assert_eq!(CountRange::new(0, 4).unwrap().width(), 4);
        assert!(CountRange::new(5, 4).is_err());
    }

    #[test]
    fn count_interval_addition_propagates_both_ends() {
        let left = CountRange::new(0, 2).unwrap();
        let right = CountRange::new(3, 5).unwrap();
        assert_eq!(left.add(right), CountRange::new(3, 7).unwrap());
    }

    #[test]
    fn subtraction_uses_crossed_endpoints() {
        // before is exact 3, after is [0, 2] -> change in [-3, -1].
        let delta = DeltaRange::subtract_counts(CountRange::new(0, 2).unwrap(), CountRange::exact(3));
        assert_eq!(delta, DeltaRange::new(-3, -1).unwrap());
        assert!(!delta.is_exact());
        assert_eq!(delta.definite(), None);
        assert!(!delta.contains_zero());
    }

    #[test]
    fn subtraction_of_two_ranges_spans_both_uncertain_ends() {
        let delta = DeltaRange::subtract_counts(
            CountRange::new(10, 14).unwrap(),
            CountRange::new(8, 12).unwrap(),
        );
        // [10-12, 14-8] = [-2, 6]
        assert_eq!(delta, DeltaRange::new(-2, 6).unwrap());
        assert!(delta.contains_zero());
    }

    #[test]
    fn fully_known_endpoints_yield_definite_delta() {
        let delta = DeltaRange::subtract_counts(CountRange::exact(1), CountRange::exact(3));
        assert!(delta.is_exact());
        assert_eq!(delta.definite(), Some(-2));
    }
}
