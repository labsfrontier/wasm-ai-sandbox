use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Default maximum linear memory size (1 MiB = 16 WebAssembly pages).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 1_048_576;
/// Default CPU instruction fuel budget.
pub const DEFAULT_MAX_FUEL: u64 = 100_000;
/// Default wall-clock execution timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 500;
/// Default captured host log byte cap (4 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4_096;
/// Default maximum nested function call frames.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 64;
/// Default maximum operand value stack entries.
pub const DEFAULT_MAX_VALUE_STACK: usize = 1_024;
/// Default maximum table elements allowed in a module.
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 1_024;

/// Core WebAssembly integer value types supported by the sandbox ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValType {
    /// 32-bit integer (`i32`).
    I32,
    /// 64-bit integer (`i64`).
    I64,
}

impl fmt::Display for ValType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I32 => f.write_str("i32"),
            Self::I64 => f.write_str("i64"),
        }
    }
}

/// Typed WebAssembly runtime value passed across the sandbox boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Value {
    /// 32-bit signed/unsigned WebAssembly integer.
    I32(i32),
    /// 64-bit signed/unsigned WebAssembly integer.
    I64(i64),
}

impl Value {
    /// Returns the WebAssembly `ValType` of this value.
    pub fn val_type(self) -> ValType {
        match self {
            Self::I32(_) => ValType::I32,
            Self::I64(_) => ValType::I64,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I32(v) => write!(f, "{v}"),
            Self::I64(v) => write!(f, "{v}"),
        }
    }
}

impl FromStr for Value {
    type Err = SandboxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some(rest) = trimmed.strip_prefix("i32:") {
            let Ok(parsed) = rest.parse::<i32>() else {
                return Err(SandboxError::SignatureMismatch {
                    expected: "valid i32 integer".to_string(),
                    actual: trimmed.to_string(),
                });
            };
            return Ok(Self::I32(parsed));
        }
        if let Some(rest) = trimmed.strip_prefix("i64:") {
            let Ok(parsed) = rest.parse::<i64>() else {
                return Err(SandboxError::SignatureMismatch {
                    expected: "valid i64 integer".to_string(),
                    actual: trimmed.to_string(),
                });
            };
            return Ok(Self::I64(parsed));
        }
        if let Ok(v) = trimmed.parse::<i32>() {
            return Ok(Self::I32(v));
        }
        if let Ok(v) = trimmed.parse::<i64>() {
            return Ok(Self::I64(v));
        }
        Err(SandboxError::SignatureMismatch {
            expected: "i32 or i64 integer (e.g. `42`, `i32:-5`, `i64:100`)".to_string(),
            actual: trimmed.to_string(),
        })
    }
}

/// Strict resource and capability limits enforced on every sandbox run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    /// Maximum linear memory bytes permitted (initial and after `memory.grow`).
    pub max_memory_bytes: usize,
    /// Maximum VM instruction fuel units permitted per invocation.
    pub max_fuel: u64,
    /// Maximum wall-clock execution time in milliseconds.
    pub timeout_ms: u64,
    /// Maximum UTF-8 bytes accepted via `env::host_log`.
    pub max_output_bytes: usize,
    /// Maximum nested function call depth.
    pub max_call_depth: usize,
    /// Maximum operand value stack depth.
    pub max_value_stack: usize,
    /// Maximum table elements permitted in a WebAssembly module.
    pub max_table_elements: usize,
    /// Whether the capability-scoped `env::host_log(ptr, len)` import is enabled.
    pub allow_host_log: bool,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_fuel: DEFAULT_MAX_FUEL,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_value_stack: DEFAULT_MAX_VALUE_STACK,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            allow_host_log: true,
        }
    }
}

impl ExecutionPolicy {
    /// Validates internal invariants on the execution policy.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.max_call_depth == 0 {
            return Err(SandboxError::InvalidPolicy {
                reason: "max_call_depth must be at least 1".to_string(),
            });
        }
        if self.max_value_stack == 0 {
            return Err(SandboxError::InvalidPolicy {
                reason: "max_value_stack must be at least 1".to_string(),
            });
        }
        Ok(())
    }

    /// Sets the maximum linear memory ceiling in bytes.
    pub fn with_max_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = bytes;
        self
    }

    /// Sets the maximum CPU fuel budget.
    pub fn with_max_fuel(mut self, fuel: u64) -> Self {
        self.max_fuel = fuel;
        self
    }

    /// Sets the wall-clock timeout in milliseconds.
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Sets the maximum captured output buffer size in bytes.
    pub fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }

    /// Sets the maximum function call stack depth.
    pub fn with_max_call_depth(mut self, depth: usize) -> Self {
        self.max_call_depth = depth;
        self
    }

    /// Sets the maximum operand value stack depth.
    pub fn with_max_value_stack(mut self, depth: usize) -> Self {
        self.max_value_stack = depth;
        self
    }

    /// Sets the maximum table element ceiling.
    pub fn with_max_table_elements(mut self, elements: usize) -> Self {
        self.max_table_elements = elements;
        self
    }

    /// Enables or disables the `env::host_log` host capability.
    pub fn with_host_log(mut self, enabled: bool) -> Self {
        self.allow_host_log = enabled;
        self
    }
}

/// Structured telemetry and return values captured from a completed sandbox run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    /// Return values yielded by the invoked exported function.
    pub results: Vec<Value>,
    /// Instruction fuel units consumed during execution.
    pub fuel_consumed: u64,
    /// Remaining unused fuel units from `ExecutionPolicy::max_fuel`.
    pub fuel_remaining: u64,
    /// Elapsed wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Elapsed wall-clock execution duration in microseconds.
    pub duration_us: u64,
    /// Captured UTF-8 logs emitted via `env::host_log`.
    pub captured_output: String,
    /// Number of bytes written to `captured_output`.
    pub output_bytes: usize,
    /// Final linear memory size in bytes.
    pub memory_bytes_used: usize,
    /// Final linear memory size in 64 KiB WebAssembly pages.
    pub memory_pages: u32,
    /// Peak call stack depth observed during execution.
    pub peak_call_depth: usize,
    /// Peak operand value stack depth observed during execution.
    pub peak_value_stack: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_from_str_parses_typed_and_inferred_integers() -> Result<(), SandboxError> {
        if Value::from_str("42")? != Value::I32(42) {
            return Err(SandboxError::InvalidPolicy {
                reason: "expected i32(42)".to_string(),
            });
        }
        if Value::from_str("i32:-7")? != Value::I32(-7) {
            return Err(SandboxError::InvalidPolicy {
                reason: "expected i32(-7)".to_string(),
            });
        }
        if Value::from_str("i64:9000000000")? != Value::I64(9_000_000_000) {
            return Err(SandboxError::InvalidPolicy {
                reason: "expected i64(9000000000)".to_string(),
            });
        }
        if Value::from_str("5000000000")? != Value::I64(5_000_000_000) {
            return Err(SandboxError::InvalidPolicy {
                reason: "expected inferred i64".to_string(),
            });
        }
        if Value::from_str("not_a_num").is_ok() {
            return Err(SandboxError::InvalidPolicy {
                reason: "expected parse error".to_string(),
            });
        }
        Ok(())
    }
}
