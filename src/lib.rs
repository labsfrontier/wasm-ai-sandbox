#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Secure WebAssembly 1.0 sandbox for executing untrusted AI-agent code under strict
//! CPU fuel, wall-clock epoch timeout, linear memory, stack depth, and host-capability limits.
//!
//! # Architecture
//! - [`WasmRuntime`] defines the pluggable runtime contract (`BuiltinVmRuntime` by default;
//!   external JIT runtimes such as `wasmtime` can plug into the same trait).
//! - [`ExecutionPolicy`] configures deterministic fuel, wall-clock timeout, memory ceiling,
//!   call/value stack caps, table ceiling, and `env::host_log` capability gating.
//! - [`Sandbox`] executes `.wasm` binaries or `.wat` text programs inside fresh isolated
//!   instances with zero shared mutable state between runs.

/// Bundled security demonstration payloads and ASCII audit table formatter.
pub mod demo;
/// Typed sandbox error, trap, and stack overflow definitions.
pub mod error;
/// Execution policy ceilings, ABI value types, and telemetry reports.
pub mod policy;
/// Pluggable [`WasmRuntime`] trait, default VM backend, and [`Sandbox`] facade.
pub mod runtime;
/// Pure-Rust WebAssembly 1.0 binary/WAT codec, validator, and metered stack VM.
pub mod wasm;

pub use demo::{format_demo_table, run_demo_suite, run_demo_suite_with, DemoOutcome};
pub use error::{SandboxError, StackKind, TrapKind};
pub use policy::{ExecutionPolicy, ExecutionReport, ValType, Value};
pub use runtime::{BuiltinVmRuntime, Sandbox, WasmRuntime};
pub use wasm::{decode_wasm, encode_wasm, parse_wat, validate_module, Module, ValidatedModule};
