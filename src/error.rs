use thiserror::Error;

/// Unified error type for all `silicon-sca` operations.
#[derive(Debug, Error)]
pub enum ScaError {
    /// Invalid hexadecimal string or unexpected byte length.
    #[error("invalid hex input for {field}: {reason}")]
    InvalidHex { field: String, reason: String },

    /// Invalid fault specification (e.g., out-of-range coordinates or zero fault mask).
    #[error("invalid fault specification: {0}")]
    InvalidFaultSpec(String),

    /// Hardware fault countermeasure detected state divergence and suppressed output.
    #[error("dual-redundancy fault detected (divergent bytes: {divergent_bytes})")]
    FaultDetected { divergent_bytes: usize },

    /// Trace dataset is empty, ragged, or contains non-finite values.
    #[error("invalid trace set: {0}")]
    InvalidTraceSet(String),

    /// CSV trace file failed parsing or structural validation.
    #[error("invalid CSV trace at line {line}: {reason}")]
    InvalidCsv { line: usize, reason: String },

    /// Binary trace buffer failed header, version, or payload validation.
    #[error("invalid binary trace format: {0}")]
    InvalidBinaryTrace(String),

    /// Insufficient traces or samples for the requested statistical test.
    #[error("insufficient data for {operation}: {reason}")]
    InsufficientData { operation: String, reason: String },

    /// Invalid time window or parameter supplied to alignment or analysis.
    #[error("invalid analysis parameter: {0}")]
    InvalidParameter(String),

    /// Differential fault analysis could not solve for a unique or valid key.
    #[error("DFA key recovery failed: {0}")]
    DfaFailure(String),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
