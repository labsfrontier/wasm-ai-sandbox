use std::fs;
use std::path::Path;

use crate::error::SandboxError;
use crate::policy::{ExecutionPolicy, ExecutionReport, Value};
use crate::wasm::binary::decode_wasm;
use crate::wasm::ir::{Module, WASM_MAGIC};
use crate::wasm::validate::validate_module;
use crate::wasm::vm::execute_validated;
use crate::wasm::wat::parse_wat;

/// Pluggable WebAssembly execution backend contract.
///
/// The default [`BuiltinVmRuntime`] runs a zero-unsafe, pure-Rust WebAssembly 1.0
/// interpreter with deterministic fuel metering and epoch timeouts. External JIT
/// runtimes (such as `wasmtime`) can implement this exact trait to plug into
/// [`Sandbox`] without altering callers, policies, or telemetry reports.
pub trait WasmRuntime: Send + Sync {
    /// Human-readable runtime backend identifier (e.g., `"builtin-wasm1-vm"`).
    fn name(&self) -> &'static str;

    /// Executes a `.wasm` binary or `.wat` text payload under `policy`.
    fn execute_bytes(
        &self,
        input: &[u8],
        func_name: &str,
        args: &[Value],
        policy: &ExecutionPolicy,
    ) -> Result<ExecutionReport, SandboxError>;
}

/// Zero-unsafe, pure-Rust WebAssembly 1.0 stack-VM backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuiltinVmRuntime;

impl BuiltinVmRuntime {
    /// Creates a new `BuiltinVmRuntime` instance.
    pub fn new() -> Self {
        Self
    }

    /// Decodes either binary `.wasm` or text `.wat` bytes into a `Module`.
    pub fn parse_module(input: &[u8]) -> Result<Module, SandboxError> {
        if input.starts_with(&WASM_MAGIC) {
            decode_wasm(input)
        } else {
            let source = std::str::from_utf8(input).map_err(|_| SandboxError::InvalidModule {
                reason: "input is neither valid `.wasm` binary nor UTF-8 `.wat` text".to_string(),
            })?;
            parse_wat(source)
        }
    }

    /// Validates and executes a pre-decoded `Module` under `policy`.
    pub fn execute_module(
        &self,
        module: Module,
        func_name: &str,
        args: &[Value],
        policy: &ExecutionPolicy,
    ) -> Result<ExecutionReport, SandboxError> {
        let validated = validate_module(module, policy)?;
        execute_validated(&validated, func_name, args, policy)
    }
}

impl WasmRuntime for BuiltinVmRuntime {
    fn name(&self) -> &'static str {
        "builtin-wasm1-vm"
    }

    fn execute_bytes(
        &self,
        input: &[u8],
        func_name: &str,
        args: &[Value],
        policy: &ExecutionPolicy,
    ) -> Result<ExecutionReport, SandboxError> {
        let module = Self::parse_module(input)?;
        self.execute_module(module, func_name, args, policy)
    }
}

/// High-level sandbox facade combining a [`WasmRuntime`] backend with an [`ExecutionPolicy`].
///
/// `Sandbox` holds no mutable guest state across calls; every invocation runs in a fresh,
/// isolated linear memory, stack, output buffer, and epoch guard.
#[derive(Debug, Clone)]
pub struct Sandbox<R: WasmRuntime = BuiltinVmRuntime> {
    runtime: R,
    policy: ExecutionPolicy,
}

impl Sandbox<BuiltinVmRuntime> {
    /// Creates a sandbox backed by [`BuiltinVmRuntime`] with the given policy.
    pub fn new(policy: ExecutionPolicy) -> Self {
        Self {
            runtime: BuiltinVmRuntime,
            policy,
        }
    }
}

impl Default for Sandbox<BuiltinVmRuntime> {
    fn default() -> Self {
        Self::new(ExecutionPolicy::default())
    }
}

impl<R: WasmRuntime> Sandbox<R> {
    /// Creates a sandbox backed by a custom [`WasmRuntime`] implementation.
    pub fn with_runtime(runtime: R, policy: ExecutionPolicy) -> Self {
        Self { runtime, policy }
    }

    /// Returns the active [`ExecutionPolicy`].
    pub fn policy(&self) -> &ExecutionPolicy {
        &self.policy
    }

    /// Returns the active runtime backend identifier.
    pub fn runtime_name(&self) -> &'static str {
        self.runtime.name()
    }

    /// Executes raw `.wasm` binary or `.wat` UTF-8 bytes inside an isolated instance.
    pub fn run_bytes(
        &self,
        input: &[u8],
        func_name: &str,
        args: &[Value],
    ) -> Result<ExecutionReport, SandboxError> {
        self.runtime
            .execute_bytes(input, func_name, args, &self.policy)
    }

    /// Executes WebAssembly Text Format (`.wat`) source inside an isolated instance.
    pub fn run_wat(
        &self,
        wat_source: &str,
        func_name: &str,
        args: &[Value],
    ) -> Result<ExecutionReport, SandboxError> {
        self.run_bytes(wat_source.as_bytes(), func_name, args)
    }

    /// Reads a `.wasm` or `.wat` file from disk and executes it inside an isolated instance.
    pub fn run_file(
        &self,
        path: &Path,
        func_name: &str,
        args: &[Value],
    ) -> Result<ExecutionReport, SandboxError> {
        let bytes = fs::read(path).map_err(|err| SandboxError::Io {
            reason: format!("failed to read `{}`: {err}", path.display()),
        })?;
        self.run_bytes(&bytes, func_name, args)
    }
}
