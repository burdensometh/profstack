mod legacy;
mod normalize;
mod parser;
mod reorder;

pub use legacy::{legacy_sample, serialize_v1};
pub use normalize::{
    canonical_line, canonical_line_sourced, parse_address, validate_trace, ValidationSummary,
};
pub use parser::{parse_reader, parse_str, ParsedTrace};
pub use reorder::{order_events, OrderedTrace, ReorderConfig};

