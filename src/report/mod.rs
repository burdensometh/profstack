mod anomaly;
mod gap;
mod render;
mod service;

pub use anomaly::{anomaly_summary, AnomalyGroup, AnomalySummary};
pub use gap::{render_gap_report, render_interval_diff};
pub use render::{render_diff, render_explanation, render_retention, render_validation};
pub use service::{explain_address, AddressExplanation, ExplainGeneration};
