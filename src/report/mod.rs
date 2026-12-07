mod anomaly;
mod render;
mod service;

pub use anomaly::{anomaly_summary, AnomalyGroup, AnomalySummary};
pub use render::{
    render_anomaly_line, render_diff, render_explanation, render_merge_report,
    render_retention, render_validation,
};
pub use service::{explain_address, AddressExplanation, ExplainGeneration};

