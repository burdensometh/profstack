mod legacy;
mod merge;
mod normalize;
mod parser;
mod reorder;

pub use legacy::{legacy_sample, serialize_v1};
pub use merge::{
    merge_parsed, merge_readers, merge_single, render_merged, ConflictVariant, DuplicateEvidence,
    MergeConflict, MergeReport, MergeSource, MergedTrace,
};
pub use normalize::{canonical_line, parse_address, validate_trace, ValidationSummary};
pub use parser::{parse_reader, parse_reader_named, parse_str, ParsedTrace};
pub use reorder::{order_events, OrderedTrace, ReorderConfig};
