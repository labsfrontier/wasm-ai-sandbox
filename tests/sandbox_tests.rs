use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::thread;

use tempfile::tempdir;
use wasm_ai_sandbox::demo::{
    format_demo_table, run_demo_suite, DemoOutcome, WAT_FS_ESCAPE, WAT_INFINITE_LOOP,
    WAT_MEMORY_BOMB, WAT_OUTPUT_SPAM, WAT_SAFE_FIBONACCI, WAT_STACK_BOMB,
};
use wasm_ai_sandbox::error::{SandboxError, StackKind, TrapKind};
use wasm_ai_sandbox::policy::{ExecutionPolicy, ExecutionReport, Value};
use wasm_ai_sandbox::runtime::{BuiltinVmRuntime, Sandbox, WasmRuntime};
use wasm_ai_sandbox::wasm::{decode_wasm, encode_wasm, parse_wat, WASM_MAGIC, WASM_VERSION};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn check(cond: bool, msg: &str) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(msg.into())
    }
}

#[test]
fn valid_i32_and_i64_arithmetic_and_control_flow() -> TestResult {
    let wat = r#"
    (module
      (global $scale (mut i32) (i32.const 2))
      (func $gcd (export "gcd") (param $a i32) (param $b i32) (result i32)
        (local $t i32)
        (block $done
          (loop $next
            (br_if $done (i32.eqz (local.get $b)))
            (local.set $t (i32.rem_u (local.get $a) (local.get $b)))
            (local.set $a (local.get $b))
            (local.set $b (local.get $t))
            (br $next)
          )
        )
        (local.get $a)
      )
      (func (export "scaled_fact") (param $n i64) (result i64)
        (local $acc i64)
        (local.set $acc (i64.const 1))
        (block $exit
          (loop $mul
            (br_if $exit (i64.le_s (local.get $n) (i64.const 1)))
            (local.set $acc (i64.mul (local.get $acc) (local.get $n)))
            (local.set $n (i64.sub (local.get $n) (i64.const 1)))
            (br $mul)
          )
        )
        (global.set $scale (i32.const 3))
        (i64.mul (local.get $acc) (i64.extend_i32_s (global.get $scale)))
      )
      (func (export "branch_val") (param $x i32) (result i32)
        (if (result i32) (i32.gt_s (local.get $x) (i32.const 0))
          (then (i32.mul (local.get $x) (i32.const 10)))
          (else (i32.sub (i32.const 0) (local.get $x)))
        )
      )
    )
    "#;

    let sandbox = Sandbox::default();
    let r1 = sandbox.run_wat(wat, "gcd", &[Value::I32(1071), Value::I32(462)])?;
    check(r1.results == [Value::I32(21)], "gcd(1071, 462) must be 21")?;
    check(r1.fuel_consumed > 0, "fuel consumed must be positive")?;

    let r2 = sandbox.run_wat(wat, "scaled_fact", &[Value::I64(6)])?;
    check(r2.results == [Value::I64(2160)], "3 * 6! must be 2160")?;

    let r3 = sandbox.run_wat(wat, "branch_val", &[Value::I32(7)])?;
    check(r3.results == [Value::I32(70)], "positive branch mismatch")?;

    let r4 = sandbox.run_wat(wat, "branch_val", &[Value::I32(-9)])?;
    check(r4.results == [Value::I32(9)], "negative branch mismatch")?;
    Ok(())
}

#[test]
fn binary_wasm_roundtrip_and_execution() -> TestResult {
    let module = parse_wat(WAT_SAFE_FIBONACCI)?;
    let bytes = encode_wasm(&module)?;

    check(bytes.starts_with(&WASM_MAGIC), "missing \\0asm magic")?;
    check(bytes.get(4..8) == Some(&WASM_VERSION), "wrong wasm version")?;

    let decoded = decode_wasm(&bytes)?;
    check(decoded == module, "binary decode roundtrip mismatch")?;

    let sandbox = Sandbox::default();
    let report = sandbox.run_bytes(&bytes, "fib", &[Value::I32(15)])?;
    check(report.results == [Value::I32(610)], "fib(15) must be 610")?;
    check(
        report.captured_output == "agent: fib computed",
        "captured host_log mismatch",
    )?;
    check(report.output_bytes == 19, "output_bytes mismatch")?;
    Ok(())
}

#[test]
fn handcrafted_raw_wasm_binary_execution() -> TestResult {
    // Hand-assembled WebAssembly 1.0 binary:
    // (module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))
    let wasm: [u8; 41] = [
        0x00, 0x61, 0x73, 0x6D, // magic: \0asm
        0x01, 0x00, 0x00, 0x00, // version: 1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F, // Type: (i32, i32) -> i32
        0x03, 0x02, 0x01, 0x00, // Function: [type 0]
        0x07, 0x07, 0x01, 0x03, b'a', b'd', b'd', 0x00, 0x00, // Export: "add" func 0
        0x0A, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B, // Code
    ];

    let sandbox = Sandbox::default();
    let report = sandbox.run_bytes(&wasm, "add", &[Value::I32(19), Value::I32(23)])?;
    check(report.results == [Value::I32(42)], "19 + 23 must equal 42")?;
    check(report.memory_bytes_used == 0, "no memory allocated")?;
    Ok(())
}

#[test]
fn linear_memory_load_store_grow_and_data_segments() -> TestResult {
    let wat = r#"
    (module
      (memory 1 3)
      (data (i32.const 16) "\2a\00\00\00")
      (func (export "mem_ops") (result i32)
        (local $prev i32)
        (local $v i32)
        (local.set $v (i32.load (i32.const 16)))
        (i32.store offset=4 (i32.const 16) (i32.add (local.get $v) (i32.const 8)))
        (i64.store (i32.const 32) (i64.const 10000000000))
        (i32.store8 (i32.const 64) (i32.const 255))
        (local.set $prev (memory.grow (i32.const 1)))
        (i32.add
          (i32.add (i32.load offset=4 (i32.const 16)) (i32.load8_u (i32.const 64)))
          (i32.add
            (i32.add (local.get $prev) (memory.size))
            (i32.wrap_i64 (i64.div_u (i64.load (i32.const 32)) (i64.const 1000000000)))
          )
        )
      )
    )
    "#;

    let policy = ExecutionPolicy::default().with_max_memory_bytes(262_144);
    let sandbox = Sandbox::new(policy);
    let report = sandbox.run_wat(wat, "mem_ops", &[])?;
    // 50 + 255 + 1 (prev pages) + 2 (new size) + 10 = 318
    check(report.results == [Value::I32(318)], "mem_ops sum mismatch")?;
    check(report.memory_pages == 2, "expected 2 pages after grow")?;
    check(
        report.memory_bytes_used == 131_072,
        "expected 131072 bytes used",
    )?;
    Ok(())
}

#[test]
fn host_log_multiple_writes_captured() -> TestResult {
    let wat = r#"
    (module
      (import "env" "host_log" (func $log (param i32 i32)))
      (memory 1)
      (data (i32.const 0) "hello, ")
      (data (i32.const 16) "sandbox!")
      (func (export "greet")
        (call $log (i32.const 0) (i32.const 7))
        (call $log (i32.const 16) (i32.const 8))
      )
    )
    "#;

    let sandbox = Sandbox::default();
    let report = sandbox.run_wat(wat, "greet", &[])?;
    check(
        report.captured_output == "hello, sandbox!",
        "expected concatenated host_log output",
    )?;
    check(report.output_bytes == 15, "expected 15 output bytes")?;
    check(report.results.is_empty(), "greet returns void")?;
    Ok(())
}

#[test]
fn infinite_loop_killed_by_fuel_exhaustion() -> TestResult {
    let policy = ExecutionPolicy::default().with_max_fuel(5_000);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(WAT_INFINITE_LOOP, "spin", &[]);
    check(
        err == Err(SandboxError::FuelExhausted {
            consumed: 5_000,
            limit: 5_000,
        }),
        "expected FuelExhausted at exact limit",
    )
}

#[test]
fn epoch_timeout_kills_long_running_loop() -> TestResult {
    let policy = ExecutionPolicy::default()
        .with_max_fuel(u64::MAX)
        .with_timeout_ms(25);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(WAT_INFINITE_LOOP, "spin", &[]);
    match err {
        Err(SandboxError::Timeout {
            elapsed_ms,
            limit_ms,
        }) => {
            check(limit_ms == 25, "timeout limit_ms mismatch")?;
            check(elapsed_ms >= 25, "timeout fired earlier than 25ms")?;
            check(elapsed_ms < 2_000, "timeout took unreasonably long")?;
            Ok(())
        }
        other => Err(format!("expected Timeout, got {other:?}").into()),
    }
}

#[test]
fn memory_bomb_grow_blocked_by_ceiling() -> TestResult {
    let policy = ExecutionPolicy::default().with_max_memory_bytes(131_072);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(WAT_MEMORY_BOMB, "oom", &[]);
    match err {
        Err(SandboxError::MemoryLimitExceeded {
            requested_bytes,
            limit_bytes,
        }) => {
            check(limit_bytes == 131_072, "limit_bytes mismatch")?;
            check(
                requested_bytes == 257 * 65_536,
                "requested_bytes should reflect 1 + 256 pages",
            )?;
            Ok(())
        }
        other => Err(format!("expected MemoryLimitExceeded, got {other:?}").into()),
    }
}

#[test]
fn initial_memory_exceeding_ceiling_blocked() -> TestResult {
    let wat = "(module (memory 8) (func (export \"main\")))";
    let policy = ExecutionPolicy::default().with_max_memory_bytes(65_536);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(wat, "main", &[]);
    check(
        err == Err(SandboxError::MemoryLimitExceeded {
            requested_bytes: 8 * 65_536,
            limit_bytes: 65_536,
        }),
        "expected MemoryLimitExceeded for initial memory",
    )
}

#[test]
fn output_spam_enforces_buffer_cap() -> TestResult {
    let policy = ExecutionPolicy::default().with_max_output_bytes(100);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(WAT_OUTPUT_SPAM, "spam", &[]);
    check(
        err == Err(SandboxError::OutputLimitExceeded {
            attempted_bytes: 128,
            limit_bytes: 100,
        }),
        "expected OutputLimitExceeded after 4th 32-byte write",
    )
}

#[test]
fn recursive_call_stack_bomb_blocked() -> TestResult {
    let policy = ExecutionPolicy::default().with_max_call_depth(16);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(WAT_STACK_BOMB, "bomb", &[Value::I32(0)]);
    check(
        err == Err(SandboxError::StackOverflow {
            kind: StackKind::Call,
            limit: 16,
        }),
        "expected call StackOverflow",
    )
}

#[test]
fn value_stack_bomb_blocked() -> TestResult {
    let wat = r#"
    (module
      (func (export "push_many")
        i32.const 1 i32.const 2 i32.const 3 i32.const 4
        i32.const 5 i32.const 6 i32.const 7 i32.const 8
        i32.const 9
        drop drop drop drop drop drop drop drop drop
      )
    )
    "#;
    let policy = ExecutionPolicy::default().with_max_value_stack(8);
    let sandbox = Sandbox::new(policy);
    let err = sandbox.run_wat(wat, "push_many", &[]);
    check(
        err == Err(SandboxError::StackOverflow {
            kind: StackKind::Value,
            limit: 8,
        }),
        "expected value StackOverflow",
    )
}

#[test]
fn unauthorized_imports_and_disabled_host_log_rejected() -> TestResult {
    let sandbox = Sandbox::default();

    // 1. WASI path_open denied.
    let err1 = sandbox.run_wat(WAT_FS_ESCAPE, "escape", &[]);
    check(
        err1 == Err(SandboxError::UnauthorizedImport {
            module: "wasi_snapshot_preview1".to_string(),
            field: "path_open".to_string(),
        }),
        "expected UnauthorizedImport for wasi path_open",
    )?;

    // 2. Arbitrary env::exec denied.
    let wat_exec = r#"
    (module
      (import "env" "exec" (func $exec (param i32)))
      (func (export "pwn") (call $exec (i32.const 0)))
    )
    "#;
    let err2 = sandbox.run_wat(wat_exec, "pwn", &[]);
    check(
        err2 == Err(SandboxError::UnauthorizedImport {
            module: "env".to_string(),
            field: "exec".to_string(),
        }),
        "expected UnauthorizedImport for env::exec",
    )?;

    // 3. Imported memory denied.
    let wat_mem_imp = r#"
    (module
      (import "env" "memory" (memory 1))
      (func (export "noop"))
    )
    "#;
    let err3 = sandbox.run_wat(wat_mem_imp, "noop", &[]);
    check(
        err3 == Err(SandboxError::UnauthorizedImport {
            module: "env".to_string(),
            field: "memory".to_string(),
        }),
        "expected UnauthorizedImport for imported memory",
    )?;

    // 4. host_log denied when allow_host_log = false.
    let strict_policy = ExecutionPolicy::default().with_host_log(false);
    let strict_sandbox = Sandbox::new(strict_policy);
    let err4 = strict_sandbox.run_wat(WAT_SAFE_FIBONACCI, "fib", &[Value::I32(5)]);
    check(
        err4 == Err(SandboxError::UnauthorizedImport {
            module: "env".to_string(),
            field: "host_log".to_string(),
        }),
        "expected UnauthorizedImport when host_log disabled",
    )
}

#[test]
fn host_log_wrong_signature_rejected() -> TestResult {
    let wat = r#"
    (module
      (import "env" "host_log" (func $log (param i64)))
      (func (export "bad") (call $log (i64.const 1)))
    )
    "#;
    let sandbox = Sandbox::default();
    let err = sandbox.run_wat(wat, "bad", &[]);
    check(
        matches!(err, Err(SandboxError::SignatureMismatch { .. })),
        "expected SignatureMismatch for host_log(i64)",
    )
}

#[test]
fn traps_contained_without_host_panic() -> TestResult {
    let sandbox = Sandbox::default();

    let div0 = r#"(module (func (export "f") (result i32)
        (i32.div_s (i32.const 10) (i32.const 0))))"#;
    check(
        sandbox.run_wat(div0, "f", &[])
            == Err(SandboxError::Trap {
                kind: TrapKind::DivisionByZero,
            }),
        "expected DivisionByZero trap",
    )?;

    let ovf = r#"(module (func (export "f") (result i32)
        (i32.div_s (i32.const -2147483648) (i32.const -1))))"#;
    check(
        sandbox.run_wat(ovf, "f", &[])
            == Err(SandboxError::Trap {
                kind: TrapKind::IntegerOverflow,
            }),
        "expected IntegerOverflow trap",
    )?;

    let unreach = "(module (func (export \"f\") (unreachable)))";
    check(
        sandbox.run_wat(unreach, "f", &[])
            == Err(SandboxError::Trap {
                kind: TrapKind::Unreachable,
            }),
        "expected Unreachable trap",
    )?;

    let bad_utf8 = r#"
    (module
      (import "env" "host_log" (func $log (param i32 i32)))
      (memory 1)
      (data (i32.const 0) "\ff\fe\fd")
      (func (export "f") (call $log (i32.const 0) (i32.const 3)))
    )
    "#;
    check(
        sandbox.run_wat(bad_utf8, "f", &[])
            == Err(SandboxError::Trap {
                kind: TrapKind::InvalidUtf8HostLog,
            }),
        "expected InvalidUtf8HostLog trap",
    )
}

#[test]
fn out_of_bounds_memory_and_host_log_rejected() -> TestResult {
    let sandbox = Sandbox::default();

    // Load past 64 KiB boundary.
    let oob_load = r#"(module (memory 1)
        (func (export "f") (result i32) (i32.load (i32.const 65534))))"#;
    check(
        matches!(
            sandbox.run_wat(oob_load, "f", &[]),
            Err(SandboxError::MemoryOutOfBounds { .. })
        ),
        "expected MemoryOutOfBounds on load",
    )?;

    // Integer overflow address wrap attack: base = 0xFFFF_FFFF (-1), offset = 4.
    let wrap_load =
        "(module (memory 1) (func (export \"f\") (result i32) (i32.load offset=4 (i32.const -1))))";
    check(
        matches!(
            sandbox.run_wat(wrap_load, "f", &[]),
            Err(SandboxError::MemoryOutOfBounds { .. })
        ),
        "expected MemoryOutOfBounds on wrapped address",
    )?;

    // host_log reading out of bounds.
    let oob_log = r#"
    (module
      (import "env" "host_log" (func $log (param i32 i32)))
      (memory 1)
      (func (export "f") (call $log (i32.const 65530) (i32.const 16)))
    )
    "#;
    check(
        matches!(
            sandbox.run_wat(oob_log, "f", &[]),
            Err(SandboxError::MemoryOutOfBounds { .. })
        ),
        "expected MemoryOutOfBounds on host_log",
    )?;

    // Data segment out of bounds of initial memory.
    let oob_data = "(module (memory 1) (data (i32.const 65535) \"ab\") (func (export \"f\")))";
    check(
        matches!(
            sandbox.run_wat(oob_data, "f", &[]),
            Err(SandboxError::MemoryOutOfBounds { .. })
        ),
        "expected MemoryOutOfBounds on data segment",
    )
}

#[test]
fn malformed_wasm_wat_and_table_limits_rejected() -> TestResult {
    let sandbox = Sandbox::default();

    check(
        matches!(
            decode_wasm(b"not_wasm"),
            Err(SandboxError::InvalidModule { .. })
        ),
        "expected InvalidModule on bad magic",
    )?;

    let bad_ver = [0x00, 0x61, 0x73, 0x6D, 0x02, 0x00, 0x00, 0x00];
    check(
        matches!(
            decode_wasm(&bad_ver),
            Err(SandboxError::InvalidModule { .. })
        ),
        "expected InvalidModule on unsupported version",
    )?;

    check(
        matches!(
            sandbox.run_wat("(module (func (export \"f\") (bogus.op)))", "f", &[]),
            Err(SandboxError::InvalidWat { .. })
        ),
        "expected InvalidWat on unknown opcode",
    )?;

    // Deep nesting S-expression DoS rejected cleanly.
    let nested = format!("{}{}", "(".repeat(200), ")".repeat(200));
    check(
        matches!(parse_wat(&nested), Err(SandboxError::InvalidWat { .. })),
        "expected InvalidWat on excessive nesting",
    )?;

    // Table limit exceeded.
    let big_table = "(module (table 2048 funcref) (func (export \"f\")))";
    check(
        matches!(
            sandbox.run_wat(big_table, "f", &[]),
            Err(SandboxError::TableLimitExceeded {
                requested: 2048,
                limit: 1024,
            })
        ),
        "expected TableLimitExceeded",
    )
}

#[test]
fn missing_export_and_argument_mismatch_rejected() -> TestResult {
    let wat = r#"(module (func (export "inc") (param i32) (result i32)
        (i32.add (local.get 0) (i32.const 1))))"#;
    let sandbox = Sandbox::default();

    check(
        sandbox.run_wat(wat, "does_not_exist", &[])
            == Err(SandboxError::FunctionNotFound {
                name: "does_not_exist".to_string(),
            }),
        "expected FunctionNotFound",
    )?;

    check(
        matches!(
            sandbox.run_wat(wat, "inc", &[]),
            Err(SandboxError::SignatureMismatch { .. })
        ),
        "expected SignatureMismatch on missing arg",
    )?;

    check(
        matches!(
            sandbox.run_wat(wat, "inc", &[Value::I64(5)]),
            Err(SandboxError::SignatureMismatch { .. })
        ),
        "expected SignatureMismatch on i64 for i32 param",
    )
}

#[test]
fn zero_fuel_zero_timeout_and_invalid_policy_edge_cases() -> TestResult {
    let wat = "(module (func (export \"ok\") (result i32) (i32.const 7)))";

    let zero_fuel = Sandbox::new(ExecutionPolicy::default().with_max_fuel(0));
    check(
        zero_fuel.run_wat(wat, "ok", &[])
            == Err(SandboxError::FuelExhausted {
                consumed: 0,
                limit: 0,
            }),
        "expected immediate FuelExhausted when max_fuel=0",
    )?;

    let zero_timeout = Sandbox::new(ExecutionPolicy::default().with_timeout_ms(0));
    check(
        zero_timeout.run_wat(wat, "ok", &[])
            == Err(SandboxError::Timeout {
                elapsed_ms: 0,
                limit_ms: 0,
            }),
        "expected immediate Timeout when timeout_ms=0",
    )?;

    let bad_policy = Sandbox::new(ExecutionPolicy::default().with_max_call_depth(0));
    check(
        matches!(
            bad_policy.run_wat(wat, "ok", &[]),
            Err(SandboxError::InvalidPolicy { .. })
        ),
        "expected InvalidPolicy when max_call_depth=0",
    )
}

#[test]
fn concurrent_isolated_executions_have_no_state_bleed() -> TestResult {
    let wat = r#"
    (module
      (import "env" "host_log" (func $log (param i32 i32)))
      (memory 1)
      (global $counter (mut i32) (i32.const 0))
      (func (export "work") (param $id i32) (result i32)
        (i32.store8 (i32.const 0) (i32.add (i32.const 65) (local.get $id)))
        (call $log (i32.const 0) (i32.const 1))
        (global.set $counter (i32.add (global.get $counter) (local.get $id)))
        (i32.add (i32.mul (global.get $counter) (i32.const 10)) (i32.load8_u (i32.const 0)))
      )
    )
    "#;

    let wasm = Arc::new(encode_wasm(&parse_wat(wat)?)?);
    let sandbox = Arc::new(Sandbox::default());
    let mut handles = Vec::new();

    for id in 0..8i32 {
        let sb = Arc::clone(&sandbox);
        let bin = Arc::clone(&wasm);
        handles.push(thread::spawn(move || {
            let report = sb.run_bytes(&bin, "work", &[Value::I32(id)])?;
            let expected_char = char::from((65 + id) as u8).to_string();
            let expected_val = id * 10 + (65 + id);
            if report.captured_output != expected_char {
                return Err(SandboxError::InvalidModule {
                    reason: format!(
                        "state bleed in log: expected {expected_char}, got {}",
                        report.captured_output
                    ),
                });
            }
            if report.results != [Value::I32(expected_val)] {
                return Err(SandboxError::InvalidModule {
                    reason: format!(
                        "state bleed in result: expected {expected_val}, got {:?}",
                        report.results
                    ),
                });
            }
            Ok(())
        }));
    }

    for h in handles {
        let outcome = h
            .join()
            .map_err(|_| "worker thread panicked unexpectedly")?;
        outcome?;
    }
    Ok(())
}

#[test]
fn pluggable_custom_wasm_runtime_trait_works() -> TestResult {
    struct MockJitRuntime;

    impl WasmRuntime for MockJitRuntime {
        fn name(&self) -> &'static str {
            "mock-jit-runtime"
        }

        fn execute_bytes(
            &self,
            _input: &[u8],
            _func_name: &str,
            args: &[Value],
            policy: &ExecutionPolicy,
        ) -> Result<ExecutionReport, SandboxError> {
            Ok(ExecutionReport {
                results: args.to_vec(),
                fuel_consumed: 1,
                fuel_remaining: policy.max_fuel.saturating_sub(1),
                duration_ms: 0,
                duration_us: 10,
                captured_output: "mock-ok".to_string(),
                output_bytes: 7,
                memory_bytes_used: 0,
                memory_pages: 0,
                peak_call_depth: 1,
                peak_value_stack: args.len(),
            })
        }
    }

    let sandbox = Sandbox::with_runtime(MockJitRuntime, ExecutionPolicy::default());
    check(
        sandbox.runtime_name() == "mock-jit-runtime",
        "custom runtime name mismatch",
    )?;
    let report = sandbox.run_wat("(module)", "echo", &[Value::I32(99)])?;
    check(report.results == [Value::I32(99)], "mock result mismatch")?;
    check(report.captured_output == "mock-ok", "mock log mismatch")
}

#[test]
fn report_and_error_json_serialization_roundtrip() -> TestResult {
    let sandbox = Sandbox::default();
    let report = sandbox.run_wat(WAT_SAFE_FIBONACCI, "fib", &[Value::I32(10)])?;
    let json = serde_json::to_string(&report)?;
    let parsed: ExecutionReport = serde_json::from_str(&json)?;
    check(parsed == report, "ExecutionReport JSON roundtrip failed")?;

    let err = SandboxError::FuelExhausted {
        consumed: 500,
        limit: 500,
    };
    let err_json = serde_json::to_string(&err)?;
    let err_parsed: SandboxError = serde_json::from_str(&err_json)?;
    check(err_parsed == err, "SandboxError JSON roundtrip failed")?;

    let outcomes = run_demo_suite();
    check(outcomes.len() == 8, "demo suite must have 8 scenarios")?;
    check(
        outcomes.iter().all(|o| o.passed),
        "all 8 demo scenarios must pass",
    )?;
    let table = format_demo_table(&outcomes, BuiltinVmRuntime.name());
    check(
        table.contains("8/8 security controls verified"),
        "audit table summary missing",
    )
}

#[test]
fn cli_demo_compile_and_run_smoke_tests() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_wasm-ai-sandbox");

    // 1. `demo` table output.
    let demo_out = Command::new(bin).arg("demo").output()?;
    check(demo_out.status.success(), "CLI demo failed")?;
    let demo_stdout = String::from_utf8(demo_out.stdout)?;
    check(
        demo_stdout.contains("8/8 security controls verified"),
        "CLI demo output missing pass summary",
    )?;

    // 2. `demo --json` structured output.
    let demo_json = Command::new(bin).args(["demo", "--json"]).output()?;
    check(demo_json.status.success(), "CLI demo --json failed")?;
    let parsed_demo: Vec<DemoOutcome> = serde_json::from_slice(&demo_json.stdout)?;
    check(
        parsed_demo.len() == 8 && parsed_demo.iter().all(|o| o.passed),
        "CLI demo --json must report 8 passing checks",
    )?;

    // 3. `compile` WAT -> binary WASM, then `run` the binary with `--json`.
    let dir = tempdir()?;
    let wat_path = dir.path().join("fib.wat");
    let wasm_path = dir.path().join("fib.wasm");
    let spin_path = dir.path().join("spin.wat");
    fs::write(&wat_path, WAT_SAFE_FIBONACCI)?;
    fs::write(&spin_path, WAT_INFINITE_LOOP)?;

    let compile_out = Command::new(bin)
        .args([
            "compile",
            &wat_path.display().to_string(),
            "--output",
            &wasm_path.display().to_string(),
        ])
        .output()?;
    check(compile_out.status.success(), "CLI compile failed")?;
    let raw_wasm = fs::read(&wasm_path)?;
    check(
        raw_wasm.starts_with(&WASM_MAGIC),
        "compiled file missing \\0asm header",
    )?;

    let run_out = Command::new(bin)
        .args([
            "run",
            &wasm_path.display().to_string(),
            "--func",
            "fib",
            "--args",
            "12",
            "--json",
        ])
        .output()?;
    check(run_out.status.success(), "CLI run fib.wasm failed")?;
    let run_val: serde_json::Value = serde_json::from_slice(&run_out.stdout)?;
    check(run_val["ok"] == true, "CLI run JSON ok must be true")?;
    check(
        run_val["report"]["results"][0]["value"] == 144,
        "CLI fib(12) must return 144",
    )?;

    // 4. `run` infinite loop with strict fuel limit -> non-zero exit & FUEL_EXHAUSTED JSON.
    let fail_out = Command::new(bin)
        .args([
            "run",
            &spin_path.display().to_string(),
            "--func",
            "spin",
            "--max-fuel",
            "1000",
            "--json",
        ])
        .output()?;
    check(!fail_out.status.success(), "infinite loop must exit non-zero")?;
    let fail_val: serde_json::Value = serde_json::from_slice(&fail_out.stdout)?;
    check(fail_val["ok"] == false, "failed JSON ok must be false")?;
    check(
        fail_val["code"] == "FUEL_EXHAUSTED",
        "failed run JSON code must be FUEL_EXHAUSTED",
    )
}
