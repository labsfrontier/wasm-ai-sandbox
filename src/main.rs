#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use wasm_ai_sandbox::demo::{format_demo_table, run_demo_suite};
use wasm_ai_sandbox::error::SandboxError;
use wasm_ai_sandbox::policy::{
    ExecutionPolicy, Value, DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_TABLE_ELEMENTS, DEFAULT_MAX_VALUE_STACK,
    DEFAULT_TIMEOUT_MS,
};
use wasm_ai_sandbox::runtime::{BuiltinVmRuntime, Sandbox, WasmRuntime};
use wasm_ai_sandbox::wasm::{encode_wasm, parse_wat};

#[derive(Debug, Parser)]
#[command(
    name = "wasm-ai-sandbox",
    version,
    about = "Secure WebAssembly 1.0 sandbox for running untrusted AI-agent code."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Execute a `.wasm` binary or `.wat` module inside an isolated sandbox.
    Run(RunArgs),
    /// Compile a `.wat` source file into a standard WebAssembly 1.0 `.wasm` binary.
    Compile(CompileArgs),
    /// Run the bundled 8-scenario AI security audit demonstration suite.
    Demo(DemoArgs),
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Path to a `.wasm` binary or `.wat` text file.
    file: PathBuf,

    /// Exported WebAssembly function to invoke.
    #[arg(long, default_value = "main")]
    func: String,

    /// Arguments passed to the exported function (e.g. `10 20`, `10,20`, or `i64:100`).
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    args: Vec<String>,

    /// Maximum VM instruction fuel units allowed.
    #[arg(long, default_value_t = DEFAULT_MAX_FUEL)]
    max_fuel: u64,

    /// Maximum linear memory bytes allowed (initial and via `memory.grow`).
    #[arg(long, default_value_t = DEFAULT_MAX_MEMORY_BYTES)]
    max_memory_bytes: usize,

    /// Maximum wall-clock execution time in milliseconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    timeout_ms: u64,

    /// Maximum UTF-8 bytes captured from `env::host_log`.
    #[arg(long, default_value_t = DEFAULT_MAX_OUTPUT_BYTES)]
    max_output_bytes: usize,

    /// Maximum nested function call frames.
    #[arg(long, default_value_t = DEFAULT_MAX_CALL_DEPTH)]
    max_call_depth: usize,

    /// Maximum operand value stack entries.
    #[arg(long, default_value_t = DEFAULT_MAX_VALUE_STACK)]
    max_value_stack: usize,

    /// Maximum table elements permitted.
    #[arg(long, default_value_t = DEFAULT_MAX_TABLE_ELEMENTS)]
    max_table_elements: usize,

    /// Disable even the capability-scoped `env::host_log` host import.
    #[arg(long)]
    no_host_log: bool,

    /// Emit structured JSON output instead of human-readable text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CompileArgs {
    /// Path to input `.wat` file.
    input: PathBuf,

    /// Path to write compiled `.wasm` binary.
    #[arg(short, long)]
    output: PathBuf,

    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DemoArgs {
    /// Emit structured JSON audit report.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct JsonErrorEnvelope<'a> {
    ok: bool,
    code: &'a str,
    message: String,
    error: &'a SandboxError,
}

#[derive(Debug, Serialize)]
struct JsonRunEnvelope<T> {
    ok: bool,
    runtime: &'static str,
    report: T,
}

#[derive(Debug, Serialize)]
struct JsonCompileEnvelope {
    ok: bool,
    input: String,
    output: String,
    wasm_bytes: usize,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => handle_run(args),
        Command::Compile(args) => handle_compile(args),
        Command::Demo(args) => handle_demo(args),
    }
}

fn handle_run(args: RunArgs) -> ExitCode {
    let mut parsed_args = Vec::with_capacity(args.args.len());
    for raw in &args.args {
        match Value::from_str(raw) {
            Ok(v) => parsed_args.push(v),
            Err(err) => return emit_error(&err, args.json),
        }
    }

    let policy = ExecutionPolicy {
        max_memory_bytes: args.max_memory_bytes,
        max_fuel: args.max_fuel,
        timeout_ms: args.timeout_ms,
        max_output_bytes: args.max_output_bytes,
        max_call_depth: args.max_call_depth,
        max_value_stack: args.max_value_stack,
        max_table_elements: args.max_table_elements,
        allow_host_log: !args.no_host_log,
    };

    let sandbox = Sandbox::new(policy);
    match sandbox.run_file(&args.file, &args.func, &parsed_args) {
        Ok(report) => {
            if args.json {
                let env = JsonRunEnvelope {
                    ok: true,
                    runtime: sandbox.runtime_name(),
                    report,
                };
                print_json(&env)
            } else {
                println!("Runtime        : {}", sandbox.runtime_name());
                println!("Status         : OK");
                let res_str = if report.results.is_empty() {
                    "()".to_string()
                } else {
                    report
                        .results
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                println!("Result         : {res_str}");
                println!(
                    "Fuel           : {} consumed ({} remaining)",
                    report.fuel_consumed, report.fuel_remaining
                );
                println!(
                    "Duration       : {}ms ({}us)",
                    report.duration_ms, report.duration_us
                );
                println!(
                    "Memory         : {} bytes ({} pages)",
                    report.memory_bytes_used, report.memory_pages
                );
                println!(
                    "Peak Stacks    : call={}, value={}",
                    report.peak_call_depth, report.peak_value_stack
                );
                if !report.captured_output.is_empty() {
                    println!("Captured Output: {}", report.captured_output);
                }
                ExitCode::SUCCESS
            }
        }
        Err(err) => emit_error(&err, args.json),
    }
}

fn handle_compile(args: CompileArgs) -> ExitCode {
    let source = match fs::read_to_string(&args.input) {
        Ok(s) => s,
        Err(err) => {
            let serr = SandboxError::Io {
                reason: format!("failed to read `{}`: {err}", args.input.display()),
            };
            return emit_error(&serr, args.json);
        }
    };

    let wasm_bytes = match parse_wat(&source).and_then(|m| encode_wasm(&m)) {
        Ok(b) => b,
        Err(err) => return emit_error(&err, args.json),
    };

    if let Err(err) = fs::write(&args.output, &wasm_bytes) {
        let serr = SandboxError::Io {
            reason: format!("failed to write `{}`: {err}", args.output.display()),
        };
        return emit_error(&serr, args.json);
    }

    if args.json {
        let env = JsonCompileEnvelope {
            ok: true,
            input: args.input.display().to_string(),
            output: args.output.display().to_string(),
            wasm_bytes: wasm_bytes.len(),
        };
        print_json(&env)
    } else {
        println!(
            "Compiled `{}` -> `{}` ({} bytes)",
            args.input.display(),
            args.output.display(),
            wasm_bytes.len()
        );
        ExitCode::SUCCESS
    }
}

fn handle_demo(args: DemoArgs) -> ExitCode {
    let outcomes = run_demo_suite();
    let all_passed = outcomes.iter().all(|o| o.passed);

    if args.json {
        let code = print_json(&outcomes);
        if code != ExitCode::SUCCESS || !all_passed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    } else {
        let table = format_demo_table(&outcomes, BuiltinVmRuntime.name());
        print!("{table}");
        if all_passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

fn emit_error(err: &SandboxError, as_json: bool) -> ExitCode {
    if as_json {
        let env = JsonErrorEnvelope {
            ok: false,
            code: err.code(),
            message: err.to_string(),
            error: err,
        };
        let _ = print_json(&env);
    } else {
        eprintln!("Sandbox Error [{}]: {err}", err.code());
    }
    ExitCode::FAILURE
}

fn print_json<T: Serialize>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("JSON serialization error: {err}");
            ExitCode::FAILURE
        }
    }
}
