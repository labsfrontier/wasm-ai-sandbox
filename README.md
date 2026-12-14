<p align="center">
  <img src="assets/emblem.jpg" alt="WASM-AI-SANDBOX — by LIMITLESS (Barbu Mario-Mihael)" width="100%" />
</p>

# `wasm-ai-sandbox`

**Author:** LIMITLESS (Barbu Mario-Mihael)

A `#![forbid(unsafe_code)]`, zero-ambient-authority **WebAssembly 1.0 sandbox** written in pure Rust for executing untrusted AI-agent-generated code under strict CPU fuel, wall-clock epoch timeout, linear memory, call/value stack, and capability-scoped host-import limits.

Ships with:
- A self-contained **WebAssembly 1.0 binary codec** (`\0asm\x01\0\0\0`, LEB128, sections 0–11) + **`.wat` S-expression parser & assembler**
- A pre-execution **structural, ceiling, and capability-allowlist validator**
- A **fuel-metered, epoch-interrupted, stack- and memory-bounded stack VM** (`BuiltinVmRuntime`) behind a pluggable **`WasmRuntime` trait**
- A production CLI (`run`, `compile`, `demo` with `--json`) and 26 unit + integration tests with **zero `.unwrap()`, `.expect()`, `panic!()`, or `unsafe` code**

---

## Threat Model & Isolation Boundary

```text
  Untrusted AI-Agent Payload (.wasm binary or .wat text)
                          |
                          v
  +-------------------------------------------------------------------+
  | 1. PARSE & DECODE BOUNDARY                                        |
  |    - Spec header check (\0asm v1), strict LEB128 overflow checks  |
  |    - Section count / local count / S-expr depth DoS caps          |
  +-------------------------------------------------------------------+
                          |
                          v
  +-------------------------------------------------------------------+
  | 2. STATIC VALIDATION & CAPABILITY LINKER (Zero Ambient Authority) |
  |    - Import Allowlist : ONLY `env::host_log(i32, i32) -> ()`      |
  |    - Ambient Denied   : NO WASI, NO FS, NO network, NO env vars   |
  |    - Resource Preflight: initial memory <= cap, table <= cap      |
  |    - Control-Flow Graph: balanced blocks + O(1) jump tables       |
  +-------------------------------------------------------------------+
                          |
                          v
  +-------------------------------------------------------------------+
  | 3. ISOLATED VM INSTANCE (Fresh per invocation, zero shared state) |
  |    +------------------------+    +-----------------------------+  |
  |    | CPU Fuel Meter         |    | Background Epoch Ticker     |  |
  |    | -> FuelExhausted       |    | -> Timeout (wall-clock cap) |  |
  |    +------------------------+    +-----------------------------+  |
  |    +------------------------+    +-----------------------------+  |
  |    | Bounded Linear Memory  |    | Call & Value Stack Caps     |  |
  |    | -> MemoryLimitExceeded |    | -> StackOverflow (Call/Val) |  |
  |    | -> MemoryOutOfBounds   |    +-----------------------------+  |
  |    +------------------------+                                     |
  |    +-----------------------------------------------------------+  |
  |    | Capability Bridge: `env::host_log(ptr, len)`              |  |
  |    | - Bounds-checked guest read + UTF-8 check                 |  |
  |    | - Bounded in-memory log buffer -> OutputLimitExceeded     |  |
  |    +-----------------------------------------------------------+  |
  +-------------------------------------------------------------------+
                          |
                          v
    Typed `ExecutionReport` (results, fuel, duration, logs, peaks)
    or Typed `SandboxError` (never panics or crashes the host)
```

---

## Security Controls

| Threat Vector | Enforced Control | Policy Knob (Default) | Typed `SandboxError` / Code |
| :--- | :--- | :--- | :--- |
| Infinite loops / CPU DoS | Deterministic per-instruction fuel metering | `max_fuel` (`100_000`) | `FuelExhausted` (`FUEL_EXHAUSTED`) |
| Wall-clock hangs / slow loops | Background epoch ticker + monotonic deadline | `timeout_ms` (`500` ms) | `Timeout` (`TIMEOUT`) |
| `memory.grow` / initial OOM bombs | Linear memory byte ceiling (checked math) | `max_memory_bytes` (`1 MiB`) | `MemoryLimitExceeded` (`MEMORY_LIMIT_EXCEEDED`) |
| Out-of-bounds reads / wrap attacks | Checked `base + offset + len` bounds checks | Enforced unconditionally | `MemoryOutOfBounds` (`MEMORY_OUT_OF_BOUNDS`) |
| Host stdout / log OOM spam | Bounded in-memory UTF-8 `host_log` buffer | `max_output_bytes` (`4 KiB`) | `OutputLimitExceeded` (`OUTPUT_LIMIT_EXCEEDED`) |
| Unbounded recursion / stack bombs | Hard call-frame and operand stack depth caps | `max_call_depth` (`64`), `max_value_stack` (`1_024`) | `StackOverflow` (`STACK_OVERFLOW`) |
| Table allocation bombs | Module table element cap | `max_table_elements` (`1_024`) | `TableLimitExceeded` (`TABLE_LIMIT_EXCEEDED`) |
| FS / network / WASI escape | Strict import allowlist (`env::host_log` only, opt-out via `--no-host-log`) | `allow_host_log` (`true`) | `UnauthorizedImport` (`UNAUTHORIZED_IMPORT`) |
| Div-by-zero / overflow / `unreachable` | Contained runtime traps (zero host panics) | Enforced unconditionally | `Trap` (`TRAP`) |

---

## Pluggable `WasmRuntime` Architecture

All sandbox callers, policies (`ExecutionPolicy`), telemetry reports (`ExecutionReport`), and errors (`SandboxError`) talk exclusively to the `WasmRuntime` trait:

```rust
pub trait WasmRuntime: Send + Sync {
    fn name(&self) -> &'static str;

    fn execute_bytes(
        &self,
        input: &[u8],
        func_name: &str,
        args: &[Value],
        policy: &ExecutionPolicy,
    ) -> Result<ExecutionReport, SandboxError>;
}
```

- **Default backend (`BuiltinVmRuntime`)**: 100% pure Rust, `#![forbid(unsafe_code)]`, zero native/C dependencies, deterministic instruction-exact fuel metering, and sub-millisecond cold start. Ideal for untrusted short-lived AI tool snippets, strict auditability, and air-gapped environments.
- **External JIT backends (e.g., `wasmtime`)**: When workloads require near-native Cranelift JIT throughput, implement `WasmRuntime` using `wasmtime::Config` (`consume_fuel(true)`, `epoch_interruption(true)`) + `StoreLimitsBuilder` and pass it into `Sandbox::with_runtime(WasmtimeRuntime::new()?, policy)` — zero changes required in caller code, policy definitions, or CLI/JSON consumers.

---

## Quick Start

### 1. Run the Built-in 8-Scenario Security Audit Demo

```bash
cargo run -- demo
```

Real captured output:

```text
wasm-ai-sandbox security audit (runtime: builtin-wasm1-vm)
+----------------------+--------------------+-----------+--------+----------------------------------------------+
| Scenario             | Security Control   | Verdict   | Status | Detail                                       |
+----------------------+--------------------+-----------+--------+----------------------------------------------+
| safe_fibonacci.wasm  | Binary + host_log  | ALLOWED   | PASS   | res=610 fuel=272 log="agent: fib computed"   |
| infinite_loop.wat    | CPU Fuel Metering  | BLOCKED   | PASS   | FUEL_EXHAUSTED (10000/10000 units)           |
| timeout_spin.wat     | Epoch Timeout      | BLOCKED   | PASS   | TIMEOUT (25ms >= 25ms limit)                 |
| memory_bomb.wat      | Memory Ceiling     | BLOCKED   | PASS   | MEMORY_LIMIT (16448 KiB > 128 KiB)           |
| output_spam.wat      | Log Buffer Cap     | BLOCKED   | PASS   | OUTPUT_LIMIT (160B > 128B cap)               |
| stack_bomb.wat       | Call-Stack Cap     | BLOCKED   | PASS   | STACK_OVERFLOW (call depth > 32)             |
| fs_escape.wat        | Import Allowlist   | BLOCKED   | PASS   | DENIED `wasi_snapshot_preview1::path_open`   |
| div_by_zero.wat      | Trap Containment   | CONTAINED | PASS   | TRAP (integer divide by zero)                |
+----------------------+--------------------+-----------+--------+----------------------------------------------+
Summary: 8/8 security controls verified.
```

### 2. Compile `.wat` to Standard `.wasm` Binary and Execute Under Custom Policy

```bash
# Assemble a .wat program into a standard WebAssembly 1.0 binary (\0asm v1)
cargo run -- compile program.wat --output program.wasm

# Execute the binary under tight CPU, memory, and timeout caps with JSON output
cargo run -- run program.wasm \
  --func fib \
  --args 15 \
  --max-fuel 100000 \
  --max-memory-bytes 131072 \
  --timeout-ms 250 \
  --json
```

Real captured JSON output:

```json
{
  "ok": true,
  "runtime": "builtin-wasm1-vm",
  "report": {
    "results": [
      {
        "type": "i32",
        "value": 610
      }
    ],
    "fuel_consumed": 272,
    "fuel_remaining": 99728,
    "duration_ms": 0,
    "duration_us": 91,
    "captured_output": "agent: fib computed",
    "output_bytes": 19,
    "memory_bytes_used": 65536,
    "memory_pages": 1,
    "peak_call_depth": 1,
    "peak_value_stack": 2
  }
}
```

### 3. Library Usage

```rust
use wasm_ai_sandbox::{ExecutionPolicy, Sandbox, Value};

let policy = ExecutionPolicy::default()
    .with_max_fuel(50_000)
    .with_max_memory_bytes(262_144)
    .with_timeout_ms(100)
    .with_max_output_bytes(2_048);

let sandbox = Sandbox::new(policy);
let report = sandbox.run_wat(
    r#"(module (func (export "add") (param i32 i32) (result i32)
        (i32.add (local.get 0) (local.get 1))))"#,
    "add",
    &[Value::I32(19), Value::I32(23)],
)?;

assert_eq!(report.results, vec![Value::I32(42)]);
```

---

## Project Structure

```text
wasm-ai-sandbox/
├── Cargo.toml                  # Strict [lints.clippy] deny rules
├── .github/workflows/ci.yml    # fmt, clippy -D warnings, test, live demo
├── src/
│   ├── lib.rs                  # Public crate facade (#![forbid(unsafe_code)])
│   ├── main.rs                 # clap CLI (run, compile, demo)
│   ├── error.rs                # Typed SandboxError, TrapKind, StackKind
│   ├── policy.rs               # ExecutionPolicy, ExecutionReport, Value/ValType
│   ├── runtime.rs              # Pluggable WasmRuntime trait + Sandbox<R>
│   ├── demo.rs                 # 8 bundled attack payloads & audit table formatter
│   └── wasm/
│       ├── mod.rs              # WebAssembly 1.0 subsystem exports
│       ├── ir.rs               # Module IR & core WebAssembly 1.0 instructions
│       ├── binary.rs           # Spec-compliant .wasm binary decoder & encoder
│       ├── wat.rs              # Flat & folded S-expression .wat parser
│       ├── validate.rs         # Import allowlist, ceiling & CFG jump validator
│       └── vm.rs               # Fuel-metered, epoch-interrupted stack VM
└── tests/
    └── sandbox_tests.rs        # 23 end-to-end security, binary, concurrency & CLI tests
```

## Engineering & Verification Standards

- `#![forbid(unsafe_code)]` across library and binary crates
- Zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` across `src/` and `tests/` (enforced via `[lints.clippy]`)
- `RUSTFLAGS="-D warnings" cargo test` passes all 26 unit + integration tests cleanly

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).