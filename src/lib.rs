//! ProfStack reconstructs sampled allocation lifetimes from deterministic text traces.
//! The production engine and the deliberately simple reference engine do not share
//! lifecycle or aggregation code, which makes their comparisons meaningful.

pub mod aggregate;
pub mod diff;
pub mod ingest;
pub mod lifecycle;
pub mod model;
pub mod reference;
pub mod report;
pub mod stack;

pub use stack::{
    FrameId, ResidentStack, StackId, StackInterner, StackResidencyTable, StackTable,
    StackTableStats,
};

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfError {
    pub kind: ErrorKind,
    pub message: String,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Io,
    Parse,
    InvalidEvent,
    Arithmetic,
    Query,
}

impl ProfError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), line: None }
    }

    pub fn at_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }
}

impl fmt::Display for ProfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{:?} at line {}: {}", self.kind, line, self.message),
            None => write!(f, "{:?}: {}", self.kind, self.message),
        }
    }
}

impl std::error::Error for ProfError {}

impl From<std::io::Error> for ProfError {
    fn from(value: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, value.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ProfError>;

