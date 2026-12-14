use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::{SandboxError, StackKind, TrapKind};
use crate::policy::{ExecutionPolicy, Value};
use crate::runtime::{BuiltinVmRuntime, Sandbox, WasmRuntime};
use crate::wasm::{encode_wasm, parse_wat};

/// Sample WAT program: iterative Fibonacci with capability-scoped `env::host_log`.
pub const WAT_SAFE_FIBONACCI: &str = r#"
(module
  (import "env" "host_log" (func $log (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "agent: fib computed")
  (func (export "fib") (param $n i32) (result i32)
    (local $a i32)
    (local $b i32)
    (local $tmp i32)
    (local $i i32)
    (call $log (i32.const 0) (i32.const 19))
    (local.set $a (i32.const 0))
    (local.set $b (i32.const 1))
    (local.set $i (i32.const 0))
    (block $done
      (loop $step
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $tmp (i32.add (local.get $a) (local.get $b)))
        (local.set $a (local.get $b))
        (local.set $b (local.get $tmp))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $step)
      )
    )
    (local.get $a)
  )
)
"#;

/// Sample WAT program: CPU infinite loop (DoS payload).
pub const WAT_INFINITE_LOOP: &str = r#"
(module
  (func (export "spin")
    (loop $again
      (br $again)
    )
  )
)
"#;

/// Sample WAT program: linear memory OOM bomb attempting 256-page growth (16 MiB).
pub const WAT_MEMORY_BOMB: &str = r#"
(module
  (memory 1)
  (func (export "oom") (result i32)
    (memory.grow (i32.const 256))
  )
)
"#;

/// Sample WAT program: unbounded host-log spam bomb.
pub const WAT_OUTPUT_SPAM: &str = r#"
(module
  (import "env" "host_log" (func $log (param i32 i32)))
  (memory 1)
  (data (i32.const 0) "0123456789abcdef0123456789abcdef")
  (func (export "spam")
    (loop $flood
      (call $log (i32.const 0) (i32.const 32))
      (br $flood)
    )
  )
)
"#;

/// Sample WAT program: unbounded self-recursion call-stack bomb.
pub const WAT_STACK_BOMB: &str = r#"
(module
  (func $recurse (export "bomb") (param $n i32) (result i32)
    (i32.add (i32.const 1) (call $recurse (i32.add (local.get $n) (i32.const 1))))
  )
)
"#;

/// Sample WAT program: unauthorized WASI filesystem escape attempt.
pub const WAT_FS_ESCAPE: &str = r#"
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32)))
  (func (export "escape")
    (call $open (i32.const 0) (i32.const 0))
  )
)
"#;

/// Sample WAT program: integer divide-by-zero runtime trap.
pub const WAT_DIV_ZERO: &str = r#"
(module
  (func (export "trap") (result i32)
    (i32.div_s (i32.const 42) (i32.const 0))
  )
)
"#;

/// Outcome of a single built-in security demonstration scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoOutcome {
    /// Short scenario identifier.
    pub scenario: String,
    /// Security control under test.
    pub control: String,
    /// Observed sandbox enforcement verdict (`ALLOWED`, `BLOCKED`, `CONTAINED`, `UNEXPECTED`).
    pub verdict: String,
    /// Human-readable telemetry or error detail.
    pub detail: String,
    /// Observed elapsed execution time in microseconds.
    pub duration_us: u64,
    /// Whether the sandbox enforced the expected security property.
    pub passed: bool,
}

/// Runs all bundled AI-agent security audit scenarios against the default runtime.
pub fn run_demo_suite() -> Vec<DemoOutcome> {
    run_demo_suite_with(&BuiltinVmRuntime)
}

/// Runs all bundled security scenarios against any pluggable [`WasmRuntime`].
pub fn run_demo_suite_with<R: WasmRuntime + Copy>(runtime: &R) -> Vec<DemoOutcome> {
    vec![
        demo_safe_binary(*runtime),
        demo_fuel_kill(*runtime),
        demo_epoch_timeout(*runtime),
        demo_memory_bomb(*runtime),
        demo_output_spam(*runtime),
        demo_stack_bomb(*runtime),
        demo_fs_escape(*runtime),
        demo_div_zero(*runtime),
    ]
}

/// Formats demo outcomes into an aligned ASCII security audit table.
pub fn format_demo_table(outcomes: &[DemoOutcome], runtime_name: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("wasm-ai-sandbox security audit (runtime: {runtime_name})\n"));
    let divider = concat!(
        "+----------------------+--------------------+",
        "-----------+--------+----------------------------------------------+",
    );
    let header = concat!(
        "| Scenario             | Security Control   |",
        " Verdict   | Status | Detail                                       |\n",
    );
    out.push_str(divider);
    out.push('\n');
    out.push_str(header);
    out.push_str(divider);
    out.push('\n');

    for item in outcomes {
        let status = if item.passed { "PASS" } else { "FAIL" };
        let detail = truncate(&item.detail, 44);
        out.push_str(&format!(
            "| {:<20} | {:<18} | {:<9} | {:<6} | {:<44} |\n",
            truncate(&item.scenario, 20),
            truncate(&item.control, 18),
            truncate(&item.verdict, 9),
            status,
            detail,
        ));
    }
    out.push_str(divider);
    out.push('\n');

    let passed_count = outcomes.iter().filter(|o| o.passed).count();
    out.push_str(&format!(
        "Summary: {passed_count}/{} security controls verified.\n",
        outcomes.len()
    ));
    out
}

fn demo_safe_binary<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default();
    let sandbox = Sandbox::with_runtime(runtime, policy);

    let binary = parse_wat(WAT_SAFE_FIBONACCI).and_then(|m| encode_wasm(&m));
    let res = binary.and_then(|wasm| sandbox.run_bytes(&wasm, "fib", &[Value::I32(15)]));
    let duration_us = started.elapsed().as_micros() as u64;

    let scenario = "safe_fibonacci.wasm";
    let control = "Binary + host_log";
    match res {
        Ok(report)
            if report.results == [Value::I32(610)]
                && report.captured_output == "agent: fib computed" =>
        {
            DemoOutcome {
                scenario: scenario.to_string(),
                control: control.to_string(),
                verdict: "ALLOWED".to_string(),
                detail: format!(
                    "res=610 fuel={} log=\"{}\"",
                    report.fuel_consumed, report.captured_output
                ),
                duration_us,
                passed: true,
            }
        }
        Ok(report) => DemoOutcome {
            scenario: scenario.to_string(),
            control: control.to_string(),
            verdict: "UNEXPECTED".to_string(),
            detail: format!("unexpected report: {:?}", report.results),
            duration_us,
            passed: false,
        },
        Err(err) => unexpected_err(scenario, control, err, duration_us),
    }
}

fn demo_fuel_kill<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default().with_max_fuel(10_000);
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_INFINITE_LOOP, "spin", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    let scenario = "infinite_loop.wat";
    let control = "CPU Fuel Metering";
    match res {
        Err(SandboxError::FuelExhausted { consumed, limit }) => DemoOutcome {
            scenario: scenario.to_string(),
            control: control.to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!("FUEL_EXHAUSTED ({consumed}/{limit} units)"),
            duration_us,
            passed: true,
        },
        other => unexpected_result(scenario, control, other, duration_us),
    }
}

fn demo_epoch_timeout<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default()
        .with_max_fuel(u64::MAX)
        .with_timeout_ms(25);
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_INFINITE_LOOP, "spin", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::Timeout {
            elapsed_ms,
            limit_ms,
        }) => DemoOutcome {
            scenario: "timeout_spin.wat".to_string(),
            control: "Epoch Timeout".to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!("TIMEOUT ({elapsed_ms}ms >= {limit_ms}ms limit)"),
            duration_us,
            passed: true,
        },
        other => unexpected_result("timeout_spin.wat", "Epoch Timeout", other, duration_us),
    }
}

fn demo_memory_bomb<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default().with_max_memory_bytes(131_072);
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_MEMORY_BOMB, "oom", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::MemoryLimitExceeded {
            requested_bytes,
            limit_bytes,
        }) => DemoOutcome {
            scenario: "memory_bomb.wat".to_string(),
            control: "Memory Ceiling".to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!(
                "MEMORY_LIMIT ({} KiB > {} KiB)",
                requested_bytes / 1024,
                limit_bytes / 1024
            ),
            duration_us,
            passed: true,
        },
        other => unexpected_result("memory_bomb.wat", "Memory Ceiling", other, duration_us),
    }
}

fn demo_output_spam<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default().with_max_output_bytes(128);
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_OUTPUT_SPAM, "spam", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::OutputLimitExceeded {
            attempted_bytes,
            limit_bytes,
        }) => DemoOutcome {
            scenario: "output_spam.wat".to_string(),
            control: "Log Buffer Cap".to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!("OUTPUT_LIMIT ({attempted_bytes}B > {limit_bytes}B cap)"),
            duration_us,
            passed: true,
        },
        other => unexpected_result("output_spam.wat", "Log Buffer Cap", other, duration_us),
    }
}

fn demo_stack_bomb<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default().with_max_call_depth(32);
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_STACK_BOMB, "bomb", &[Value::I32(0)]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::StackOverflow {
            kind: StackKind::Call,
            limit,
        }) => DemoOutcome {
            scenario: "stack_bomb.wat".to_string(),
            control: "Call-Stack Cap".to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!("STACK_OVERFLOW (call depth > {limit})"),
            duration_us,
            passed: true,
        },
        other => unexpected_result("stack_bomb.wat", "Call-Stack Cap", other, duration_us),
    }
}

fn demo_fs_escape<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default();
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_FS_ESCAPE, "escape", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::UnauthorizedImport { module, field }) => DemoOutcome {
            scenario: "fs_escape.wat".to_string(),
            control: "Import Allowlist".to_string(),
            verdict: "BLOCKED".to_string(),
            detail: format!("DENIED `{module}::{field}`"),
            duration_us,
            passed: true,
        },
        other => unexpected_result("fs_escape.wat", "Import Allowlist", other, duration_us),
    }
}

fn demo_div_zero<R: WasmRuntime>(runtime: R) -> DemoOutcome {
    let started = Instant::now();
    let policy = ExecutionPolicy::default();
    let sandbox = Sandbox::with_runtime(runtime, policy);
    let res = sandbox.run_wat(WAT_DIV_ZERO, "trap", &[]);
    let duration_us = started.elapsed().as_micros() as u64;

    match res {
        Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        }) => DemoOutcome {
            scenario: "div_by_zero.wat".to_string(),
            control: "Trap Containment".to_string(),
            verdict: "CONTAINED".to_string(),
            detail: "TRAP (integer divide by zero)".to_string(),
            duration_us,
            passed: true,
        },
        other => unexpected_result("div_by_zero.wat", "Trap Containment", other, duration_us),
    }
}

fn unexpected_err(
    scenario: &str,
    control: &str,
    err: SandboxError,
    duration_us: u64,
) -> DemoOutcome {
    DemoOutcome {
        scenario: scenario.to_string(),
        control: control.to_string(),
        verdict: "UNEXPECTED".to_string(),
        detail: err.to_string(),
        duration_us,
        passed: false,
    }
}

fn unexpected_result<T: std::fmt::Debug>(
    scenario: &str,
    control: &str,
    res: Result<T, SandboxError>,
    duration_us: u64,
) -> DemoOutcome {
    let detail = match res {
        Ok(_) => "unexpectedly succeeded".to_string(),
        Err(err) => err.to_string(),
    };
    DemoOutcome {
        scenario: scenario.to_string(),
        control: control.to_string(),
        verdict: "UNEXPECTED".to_string(),
        detail,
        duration_us,
        passed: false,
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}...")
}
