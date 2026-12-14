use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identifies which execution stack reached its configured ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackKind {
    /// Function call frame stack.
    Call,
    /// Operand value stack.
    Value,
}

impl fmt::Display for StackKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call => f.write_str("call"),
            Self::Value => f.write_str("value"),
        }
    }
}

/// Runtime WebAssembly trap categories contained by the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrapKind {
    /// Division or remainder by zero.
    DivisionByZero,
    /// Signed integer division overflow (e.g., `i32::MIN / -1`).
    IntegerOverflow,
    /// Execution reached an `unreachable` instruction.
    Unreachable,
    /// Guest passed non-UTF-8 bytes to `env::host_log`.
    InvalidUtf8HostLog,
}

impl fmt::Display for TrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DivisionByZero => f.write_str("integer divide by zero"),
            Self::IntegerOverflow => f.write_str("integer overflow"),
            Self::Unreachable => f.write_str("unreachable executed"),
            Self::InvalidUtf8HostLog => f.write_str("invalid UTF-8 in host_log"),
        }
    }
}

/// Typed errors emitted when module loading, validation, or execution fails.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "error_type", rename_all = "snake_case")]
pub enum SandboxError {
    /// Execution exceeded the configured instruction fuel budget.
    #[error("CPU fuel exhausted: consumed {consumed} of {limit} units")]
    FuelExhausted {
        /// Fuel units consumed before termination.
        consumed: u64,
        /// Configured fuel budget.
        limit: u64,
    },

    /// Execution exceeded the wall-clock deadline / epoch limit.
    #[error("execution timed out after {elapsed_ms}ms (limit: {limit_ms}ms)")]
    Timeout {
        /// Observed wall-clock duration in milliseconds.
        elapsed_ms: u64,
        /// Configured wall-clock timeout in milliseconds.
        limit_ms: u64,
    },

    /// Module initial memory or `memory.grow` exceeded `max_memory_bytes`.
    #[error(
        "memory limit exceeded: requested {requested_bytes} bytes (limit: {limit_bytes} bytes)"
    )]
    MemoryLimitExceeded {
        /// Requested total linear memory size in bytes.
        requested_bytes: usize,
        /// Configured linear memory ceiling in bytes.
        limit_bytes: usize,
    },

    /// Linear memory load, store, data segment, or host read went out of bounds.
    #[error("linear memory out of bounds: range {address}..+{len} exceeds {memory_size} bytes")]
    MemoryOutOfBounds {
        /// Starting byte offset.
        address: usize,
        /// Access length in bytes.
        len: usize,
        /// Current linear memory size in bytes.
        memory_size: usize,
    },

    /// Module table size exceeded `max_table_elements`.
    #[error("table limit exceeded: requested {requested} elements (limit: {limit})")]
    TableLimitExceeded {
        /// Requested minimum table elements.
        requested: usize,
        /// Configured table element limit.
        limit: usize,
    },

    /// Call-frame stack or operand value stack exceeded configured cap.
    #[error("{kind} stack overflow: depth limit {limit} exceeded")]
    StackOverflow {
        /// Which stack overflowed.
        kind: StackKind,
        /// Configured stack depth cap.
        limit: usize,
    },

    /// Guest writes to `env::host_log` exceeded `max_output_bytes`.
    #[error(
        "host output limit exceeded: attempted {attempted_bytes} bytes (limit: {limit_bytes} bytes)"
    )]
    OutputLimitExceeded {
        /// Cumulative output byte count attempted.
        attempted_bytes: usize,
        /// Configured output buffer byte ceiling.
        limit_bytes: usize,
    },

    /// Module requested an import outside the explicit host allowlist.
    #[error("unauthorized host import denied: `{module}::{field}`")]
    UnauthorizedImport {
        /// Imported module name.
        module: String,
        /// Imported field name.
        field: String,
    },

    /// Binary WebAssembly module failed decoding or structural validation.
    #[error("invalid WebAssembly module: {reason}")]
    InvalidModule {
        /// Detailed reason for validation or decoding failure.
        reason: String,
    },

    /// WAT text input failed lexical or syntactic parsing.
    #[error("invalid WAT source: {reason}")]
    InvalidWat {
        /// Detailed WAT parse failure reason.
        reason: String,
    },

    /// Requested exported function does not exist in the module.
    #[error("exported function not found: `{name}`")]
    FunctionNotFound {
        /// Exported function name requested by caller.
        name: String,
    },

    /// Arguments or imported function signature did not match expectations.
    #[error("signature mismatch: expected {expected}, got {actual}")]
    SignatureMismatch {
        /// Expected signature description.
        expected: String,
        /// Actual signature description.
        actual: String,
    },

    /// Contained WebAssembly runtime trap.
    #[error("WebAssembly trap: {kind}")]
    Trap {
        /// Specific trap condition.
        kind: TrapKind,
    },

    /// Caller provided an invalid `ExecutionPolicy`.
    #[error("invalid execution policy: {reason}")]
    InvalidPolicy {
        /// Policy validation failure message.
        reason: String,
    },

    /// Host filesystem read error when loading a `.wasm` or `.wat` file.
    #[error("I/O error: {reason}")]
    Io {
        /// Human-readable I/O error details.
        reason: String,
    },
}

impl SandboxError {
    /// Returns a stable machine-readable code for audit tables and JSON output.
    pub fn code(&self) -> &'static str {
        match self {
            Self::FuelExhausted { .. } => "FUEL_EXHAUSTED",
            Self::Timeout { .. } => "TIMEOUT",
            Self::MemoryLimitExceeded { .. } => "MEMORY_LIMIT_EXCEEDED",
            Self::MemoryOutOfBounds { .. } => "MEMORY_OUT_OF_BOUNDS",
            Self::TableLimitExceeded { .. } => "TABLE_LIMIT_EXCEEDED",
            Self::StackOverflow { .. } => "STACK_OVERFLOW",
            Self::OutputLimitExceeded { .. } => "OUTPUT_LIMIT_EXCEEDED",
            Self::UnauthorizedImport { .. } => "UNAUTHORIZED_IMPORT",
            Self::InvalidModule { .. } => "INVALID_MODULE",
            Self::InvalidWat { .. } => "INVALID_WAT",
            Self::FunctionNotFound { .. } => "FUNCTION_NOT_FOUND",
            Self::SignatureMismatch { .. } => "SIGNATURE_MISMATCH",
            Self::Trap { .. } => "TRAP",
            Self::InvalidPolicy { .. } => "INVALID_POLICY",
            Self::Io { .. } => "IO_ERROR",
        }
    }
}
