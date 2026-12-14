use std::collections::{HashMap, HashSet};

use crate::error::SandboxError;
use crate::policy::{ExecutionPolicy, ValType};
use crate::wasm::ir::{ExportKind, FuncType, ImportKind, Instruction, Module, WASM_PAGE_SIZE};

/// Capability-bound host function recognized by the sandbox linker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBinding {
    /// Capability-scoped UTF-8 log sink: `env::host_log(ptr: i32, len: i32)`.
    HostLog,
}

/// Precomputed branch jump targets for a structured control block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockTarget {
    /// Instruction index of the matching `end`.
    pub end_pc: usize,
    /// Optional instruction index of the matching `else` (for `if` blocks).
    pub else_pc: Option<usize>,
}

/// Precomputed jump metadata for a single validated function body.
#[derive(Debug, Clone, Default)]
pub struct FuncJumpTable {
    /// Maps the PC of `block`/`loop`/`if` to its matching `end` and optional `else`.
    pub blocks: HashMap<usize, BlockTarget>,
    /// Maps the PC of `else` to its matching `end`.
    pub else_ends: HashMap<usize, usize>,
}

/// A structurally and policy-validated WebAssembly module ready for execution.
#[derive(Debug, Clone)]
pub struct ValidatedModule {
    /// Original decoded module IR.
    pub module: Module,
    /// Host function bindings indexed by imported function index.
    pub host_imports: Vec<HostBinding>,
    /// Precomputed jump tables matching `module.bodies` one-to-one.
    pub jump_tables: Vec<FuncJumpTable>,
    /// Map from exported function name to function index.
    pub exported_funcs: HashMap<String, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenKind {
    Block,
    Loop,
    If,
}

struct OpenBlock {
    kind: OpenKind,
    start_pc: usize,
    else_pc: Option<usize>,
}

/// Validates module structure, types, jump targets, memory/table caps, and host imports.
pub fn validate_module(
    module: Module,
    policy: &ExecutionPolicy,
) -> Result<ValidatedModule, SandboxError> {
    policy.validate()?;

    let host_imports = validate_imports(&module, policy)?;
    validate_tables(&module, policy)?;
    let initial_memory_bytes = validate_memories(&module, policy)?;
    validate_globals(&module)?;
    let jump_tables = validate_functions(&module, host_imports.len())?;
    let exported_funcs = validate_exports(&module, host_imports.len())?;
    validate_data_segments(&module, initial_memory_bytes)?;

    Ok(ValidatedModule {
        module,
        host_imports,
        jump_tables,
        exported_funcs,
    })
}

fn validate_imports(
    module: &Module,
    policy: &ExecutionPolicy,
) -> Result<Vec<HostBinding>, SandboxError> {
    let mut bindings = Vec::new();
    let expected_log_sig = FuncType {
        params: vec![ValType::I32, ValType::I32],
        results: Vec::new(),
    };

    for imp in &module.imports {
        let ImportKind::Func(type_idx) = imp.kind else {
            return Err(SandboxError::UnauthorizedImport {
                module: imp.module.clone(),
                field: imp.field.clone(),
            });
        };

        if imp.module != "env" || imp.field != "host_log" || !policy.allow_host_log {
            return Err(SandboxError::UnauthorizedImport {
                module: imp.module.clone(),
                field: imp.field.clone(),
            });
        }

        let Some(ft) = module.types.get(type_idx as usize) else {
            return Err(invalid(&format!(
                "import `env::host_log` references out-of-bounds type index {type_idx}"
            )));
        };
        if ft != &expected_log_sig {
            return Err(SandboxError::SignatureMismatch {
                expected: expected_log_sig.to_string(),
                actual: ft.to_string(),
            });
        }
        bindings.push(HostBinding::HostLog);
    }

    Ok(bindings)
}

fn validate_tables(module: &Module, policy: &ExecutionPolicy) -> Result<(), SandboxError> {
    if module.tables.len() > 1 {
        return Err(invalid("WebAssembly 1.0 MVP allows at most one table"));
    }
    for table in &module.tables {
        if let Some(max) = table.max_elements {
            if table.min_elements > max {
                return Err(invalid("table minimum exceeds declared maximum"));
            }
        }
        let requested = table.min_elements as usize;
        if requested > policy.max_table_elements {
            return Err(SandboxError::TableLimitExceeded {
                requested,
                limit: policy.max_table_elements,
            });
        }
    }
    Ok(())
}

fn validate_memories(module: &Module, policy: &ExecutionPolicy) -> Result<usize, SandboxError> {
    if module.memories.len() > 1 {
        return Err(invalid("WebAssembly 1.0 MVP allows at most one linear memory"));
    }
    let Some(mem) = module.memories.first() else {
        return Ok(0);
    };
    if let Some(max) = mem.max_pages {
        if mem.min_pages > max {
            return Err(invalid("memory minimum pages exceed declared maximum"));
        }
    }
    let requested_bytes = (mem.min_pages as usize)
        .checked_mul(WASM_PAGE_SIZE)
        .unwrap_or(usize::MAX);
    if requested_bytes > policy.max_memory_bytes {
        return Err(SandboxError::MemoryLimitExceeded {
            requested_bytes,
            limit_bytes: policy.max_memory_bytes,
        });
    }
    Ok(requested_bytes)
}

fn validate_globals(module: &Module) -> Result<(), SandboxError> {
    for g in &module.globals {
        if g.init.val_type() != g.val_type {
            return Err(invalid("global initializer type mismatch"));
        }
    }
    Ok(())
}

fn validate_functions(
    module: &Module,
    imported_funcs: usize,
) -> Result<Vec<FuncJumpTable>, SandboxError> {
    if module.functions.len() != module.bodies.len() {
        return Err(invalid("function declaration count does not match code bodies"));
    }

    let total_funcs = imported_funcs + module.functions.len();
    let has_memory = !module.memories.is_empty();
    let mut jump_tables = Vec::with_capacity(module.bodies.len());

    for (idx, (&type_idx, body)) in module.functions.iter().zip(&module.bodies).enumerate() {
        let Some(ft) = module.types.get(type_idx as usize) else {
            return Err(invalid(&format!(
                "function {idx} references invalid type index {type_idx}"
            )));
        };
        let total_locals = ft.params.len() + body.locals.len();
        let mut open: Vec<OpenBlock> = Vec::new();
        let mut jt = FuncJumpTable::default();

        for (pc, &instr) in body.instructions.iter().enumerate() {
            match instr {
                Instruction::Block(_) => open.push(OpenBlock {
                    kind: OpenKind::Block,
                    start_pc: pc,
                    else_pc: None,
                }),
                Instruction::Loop(_) => open.push(OpenBlock {
                    kind: OpenKind::Loop,
                    start_pc: pc,
                    else_pc: None,
                }),
                Instruction::If(_) => open.push(OpenBlock {
                    kind: OpenKind::If,
                    start_pc: pc,
                    else_pc: None,
                }),
                Instruction::Else => {
                    let Some(top) = open.last_mut() else {
                        return Err(invalid("unexpected `else` without enclosing `if`"));
                    };
                    if top.kind != OpenKind::If || top.else_pc.is_some() {
                        return Err(invalid("misplaced or duplicate `else` branch"));
                    }
                    top.else_pc = Some(pc);
                }
                Instruction::End => {
                    let Some(block) = open.pop() else {
                        return Err(invalid("unexpected `end` without matching block"));
                    };
                    if let Some(epc) = block.else_pc {
                        jt.else_ends.insert(epc, pc);
                    }
                    jt.blocks.insert(
                        block.start_pc,
                        BlockTarget {
                            end_pc: pc,
                            else_pc: block.else_pc,
                        },
                    );
                }
                Instruction::Br(depth) | Instruction::BrIf(depth) => {
                    if (depth as usize) > open.len() {
                        return Err(invalid(&format!(
                            "branch depth {depth} exceeds enclosing block depth {}",
                            open.len()
                        )));
                    }
                }
                Instruction::Call(fidx) => {
                    if (fidx as usize) >= total_funcs {
                        return Err(invalid(&format!(
                            "call target function index {fidx} out of bounds"
                        )));
                    }
                }
                Instruction::LocalGet(lidx)
                | Instruction::LocalSet(lidx)
                | Instruction::LocalTee(lidx) => {
                    if (lidx as usize) >= total_locals {
                        return Err(invalid(&format!(
                            "local index {lidx} out of bounds (total locals: {total_locals})"
                        )));
                    }
                }
                Instruction::GlobalGet(gidx) => {
                    if (gidx as usize) >= module.globals.len() {
                        return Err(invalid(&format!("global index {gidx} out of bounds")));
                    }
                }
                Instruction::GlobalSet(gidx) => {
                    let Some(global) = module.globals.get(gidx as usize) else {
                        return Err(invalid(&format!("global index {gidx} out of bounds")));
                    };
                    if !global.mutable {
                        return Err(invalid(&format!(
                            "cannot mutate immutable global index {gidx}"
                        )));
                    }
                }
                Instruction::I32Load { .. }
                | Instruction::I64Load { .. }
                | Instruction::I32Load8S { .. }
                | Instruction::I32Load8U { .. }
                | Instruction::I32Store { .. }
                | Instruction::I64Store { .. }
                | Instruction::I32Store8 { .. }
                | Instruction::MemorySize
                | Instruction::MemoryGrow => {
                    if !has_memory {
                        return Err(invalid("memory instruction used in module without memory"));
                    }
                }
                _ => {}
            }
        }

        if !open.is_empty() {
            return Err(invalid("unclosed structured control block in function body"));
        }
        jump_tables.push(jt);
    }

    Ok(jump_tables)
}

fn validate_exports(
    module: &Module,
    imported_funcs: usize,
) -> Result<HashMap<String, u32>, SandboxError> {
    let total_funcs = imported_funcs + module.functions.len();
    let mut seen = HashSet::new();
    let mut exported_funcs = HashMap::new();

    for exp in &module.exports {
        if !seen.insert(exp.name.as_str()) {
            return Err(invalid(&format!("duplicate export name `{}`", exp.name)));
        }
        match exp.kind {
            ExportKind::Func => {
                if (exp.index as usize) >= total_funcs {
                    return Err(invalid(&format!(
                        "exported function `{}` index {} out of bounds",
                        exp.name, exp.index
                    )));
                }
                exported_funcs.insert(exp.name.clone(), exp.index);
            }
            ExportKind::Table => {
                if (exp.index as usize) >= module.tables.len() {
                    return Err(invalid(&format!(
                        "exported table `{}` index {} out of bounds",
                        exp.name, exp.index
                    )));
                }
            }
            ExportKind::Memory => {
                if (exp.index as usize) >= module.memories.len() {
                    return Err(invalid(&format!(
                        "exported memory `{}` index {} out of bounds",
                        exp.name, exp.index
                    )));
                }
            }
            ExportKind::Global => {
                if (exp.index as usize) >= module.globals.len() {
                    return Err(invalid(&format!(
                        "exported global `{}` index {} out of bounds",
                        exp.name, exp.index
                    )));
                }
            }
        }
    }
    Ok(exported_funcs)
}

fn validate_data_segments(
    module: &Module,
    initial_memory_bytes: usize,
) -> Result<(), SandboxError> {
    for seg in &module.data_segments {
        if seg.memory_index != 0 || module.memories.is_empty() {
            return Err(invalid("data segment targets missing memory 0"));
        }
        let start = seg.offset as usize;
        let end = start.checked_add(seg.bytes.len());
        let in_bounds = end.is_some_and(|e| e <= initial_memory_bytes);
        if !in_bounds {
            return Err(SandboxError::MemoryOutOfBounds {
                address: start,
                len: seg.bytes.len(),
                memory_size: initial_memory_bytes,
            });
        }
    }
    Ok(())
}

fn invalid(reason: &str) -> SandboxError {
    SandboxError::InvalidModule {
        reason: reason.to_string(),
    }
}
