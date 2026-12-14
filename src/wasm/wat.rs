use std::collections::HashMap;

use crate::error::SandboxError;
use crate::policy::{ValType, Value};
use crate::wasm::ir::{
    BlockType, DataSegment, Export, ExportKind, FuncBody, FuncType, GlobalDef, Import, ImportKind,
    Instruction, MemoryLimits, Module, TableLimits,
};

const MAX_SEXPR_DEPTH: usize = 128;

#[derive(Debug, Clone)]
enum Token {
    LParen,
    RParen,
    Atom(String),
    Str(Vec<u8>),
}

#[derive(Debug, Clone)]
enum SExpr {
    List(Vec<SExpr>),
    Atom(String),
    Str(Vec<u8>),
}

struct PendingFunc<'a> {
    type_idx: u32,
    param_names: HashMap<String, u32>,
    param_count: u32,
    body_items: &'a [SExpr],
}

/// Parses WebAssembly Text Format (`.wat`) source into a WebAssembly 1.0 `Module`.
pub fn parse_wat(source: &str) -> Result<Module, SandboxError> {
    let tokens = tokenize(source)?;
    if tokens.is_empty() {
        return Err(wat_err("empty WAT input"));
    }

    let mut pos = 0;
    let root = parse_sexpr(&tokens, &mut pos, 0)?;
    if pos != tokens.len() {
        return Err(wat_err("unexpected trailing tokens after module"));
    }

    let items = match root {
        SExpr::List(items) => items,
        _ => return Err(wat_err("expected top-level `(module ...)` form")),
    };

    let Some(SExpr::Atom(head)) = items.first() else {
        return Err(wat_err("expected `module` keyword at top level"));
    };
    if head != "module" {
        return Err(wat_err(&format!("expected top-level `module`, found `{head}`")));
    }

    let mut fields = items.get(1..).unwrap_or_default();
    if let Some(SExpr::Atom(maybe_name)) = fields.first() {
        if maybe_name.starts_with('$') {
            fields = fields.get(1..).unwrap_or_default();
        }
    }

    lower_module(fields)
}

fn lower_module(fields: &[SExpr]) -> Result<Module, SandboxError> {
    let mut module = Module::default();
    let mut type_names: HashMap<String, u32> = HashMap::new();
    let mut func_names: HashMap<String, u32> = HashMap::new();
    let mut global_names: HashMap<String, u32> = HashMap::new();
    let mut pending_funcs: Vec<PendingFunc<'_>> = Vec::new();
    let mut pending_exports: Vec<(String, ExportKind, &SExpr)> = Vec::new();

    // Pass 1: types.
    for field in fields {
        let Some(list) = as_list(field) else {
            return Err(wat_err("expected module field S-expression"));
        };
        if list_head(list) == Some("type") {
            parse_type_field(list, &mut module, &mut type_names)?;
        }
    }

    // Pass 2: imports (top-level and inline func imports must precede defined funcs).
    let mut next_func_idx: u32 = 0;
    for field in fields {
        let Some(list) = as_list(field) else {
            return Err(wat_err("expected module field S-expression"));
        };
        match list_head(list) {
            Some("import") => {
                parse_import_field(
                    list,
                    &mut module,
                    &type_names,
                    &mut func_names,
                    &mut next_func_idx,
                )?;
            }
            Some("func") if has_inline_import(list) => {
                parse_inline_import_func(
                    list,
                    &mut module,
                    &type_names,
                    &mut func_names,
                    &mut next_func_idx,
                )?;
            }
            _ => {}
        }
    }

    // Pass 3: defined funcs, tables, memories, globals, exports, data.
    for field in fields {
        let Some(list) = as_list(field) else {
            return Err(wat_err("expected module field S-expression"));
        };
        match list_head(list) {
            Some("type" | "import") => {}
            Some("func") if has_inline_import(list) => {}
            Some("func") => {
                let pending = parse_func_header(
                    list,
                    &mut module,
                    &type_names,
                    &mut func_names,
                    &mut next_func_idx,
                )?;
                pending_funcs.push(pending);
            }
            Some("table") => parse_table_field(list, &mut module)?,
            Some("memory") => parse_memory_field(list, &mut module)?,
            Some("global") => parse_global_field(list, &mut module, &mut global_names)?,
            Some("export") => collect_export_field(list, &mut pending_exports)?,
            Some("data") => parse_data_field(list, &mut module)?,
            Some(other) => {
                return Err(wat_err(&format!("unsupported module field `{other}`")));
            }
            None => return Err(wat_err("empty module field `()`")),
        }
    }

    for (name, kind, target) in pending_exports {
        let index = match kind {
            ExportKind::Func => resolve_index(target, &func_names, "function")?,
            ExportKind::Global => resolve_index(target, &global_names, "global")?,
            ExportKind::Memory | ExportKind::Table => parse_u32_expr(target)?,
        };
        module.exports.push(Export { name, kind, index });
    }

    // Pass 4: lower function bodies with complete symbol tables.
    for pf in pending_funcs {
        let body = lower_func_body(
            pf.body_items,
            pf.param_names,
            pf.param_count,
            &func_names,
            &global_names,
        )?;
        module.functions.push(pf.type_idx);
        module.bodies.push(body);
    }

    Ok(module)
}

fn parse_type_field(
    list: &[SExpr],
    module: &mut Module,
    type_names: &mut HashMap<String, u32>,
) -> Result<(), SandboxError> {
    let mut idx = 1;
    let mut name: Option<String> = None;
    if let Some(SExpr::Atom(atom)) = list.get(idx) {
        if atom.starts_with('$') {
            name = Some(atom.clone());
            idx += 1;
        }
    }
    let Some(func_expr) = list.get(idx) else {
        return Err(wat_err("expected `(func ...)` inside `(type ...)`"));
    };
    let Some(func_list) = as_list(func_expr) else {
        return Err(wat_err("expected `(func ...)` inside `(type ...)`"));
    };
    if list_head(func_list) != Some("func") {
        return Err(wat_err("expected `func` in type definition"));
    }
    let (ft, _) = parse_func_type_clauses(func_list.get(1..).unwrap_or_default())?;
    let type_idx = module.types.len() as u32;
    module.types.push(ft);
    if let Some(n) = name {
        type_names.insert(n, type_idx);
    }
    Ok(())
}

fn parse_import_field(
    list: &[SExpr],
    module: &mut Module,
    type_names: &HashMap<String, u32>,
    func_names: &mut HashMap<String, u32>,
    next_func_idx: &mut u32,
) -> Result<(), SandboxError> {
    let mod_name = expect_utf8_str(list.get(1), "import module name")?;
    let field_name = expect_utf8_str(list.get(2), "import field name")?;
    let Some(desc) = list.get(3).and_then(as_list) else {
        return Err(wat_err("expected import descriptor `(func|memory|table|global ...)`"));
    };

    let kind = match list_head(desc) {
        Some("func") => {
            let mut idx = 1;
            let mut name: Option<String> = None;
            if let Some(SExpr::Atom(atom)) = desc.get(idx) {
                if atom.starts_with('$') {
                    name = Some(atom.clone());
                    idx += 1;
                }
            }
            let type_idx = resolve_func_sig_clauses(
                desc.get(idx..).unwrap_or_default(),
                module,
                type_names,
            )?;
            let func_idx = *next_func_idx;
            *next_func_idx += 1;
            if let Some(n) = name {
                func_names.insert(n, func_idx);
            }
            ImportKind::Func(type_idx)
        }
        Some("memory") => {
            let (min_pages, max_pages) = parse_limits_slice(skip_opt_name(desc, 1))?;
            ImportKind::Memory(MemoryLimits {
                min_pages,
                max_pages,
            })
        }
        Some("table") => {
            let (min_elements, max_elements) = parse_table_limits_slice(skip_opt_name(desc, 1))?;
            ImportKind::Table(TableLimits {
                min_elements,
                max_elements,
            })
        }
        Some("global") => {
            let slice = skip_opt_name(desc, 1);
            let (val_type, mutable) = parse_global_type(slice.first())?;
            ImportKind::Global { val_type, mutable }
        }
        _ => return Err(wat_err("unsupported import descriptor")),
    };

    module.imports.push(Import {
        module: mod_name,
        field: field_name,
        kind,
    });
    Ok(())
}

fn has_inline_import(list: &[SExpr]) -> bool {
    list.iter()
        .skip(1)
        .take(4)
        .any(|item| as_list(item).and_then(list_head) == Some("import"))
}

fn parse_inline_import_func(
    list: &[SExpr],
    module: &mut Module,
    type_names: &HashMap<String, u32>,
    func_names: &mut HashMap<String, u32>,
    next_func_idx: &mut u32,
) -> Result<(), SandboxError> {
    let mut idx = 1;
    let mut name: Option<String> = None;
    if let Some(SExpr::Atom(atom)) = list.get(idx) {
        if atom.starts_with('$') {
            name = Some(atom.clone());
            idx += 1;
        }
    }

    let mut import_pair: Option<(String, String)> = None;
    let mut inline_exports = Vec::new();
    let mut sig_start = idx;

    while let Some(item) = list.get(sig_start) {
        match as_list(item).and_then(list_head) {
            Some("export") => {
                let Some(exp_list) = as_list(item) else {
                    break;
                };
                inline_exports.push(expect_utf8_str(exp_list.get(1), "export name")?);
                sig_start += 1;
            }
            Some("import") => {
                let Some(imp_list) = as_list(item) else {
                    break;
                };
                let m = expect_utf8_str(imp_list.get(1), "import module name")?;
                let f = expect_utf8_str(imp_list.get(2), "import field name")?;
                import_pair = Some((m, f));
                sig_start += 1;
            }
            _ => break,
        }
    }

    let Some((mod_name, field_name)) = import_pair else {
        return Err(wat_err("missing inline import names"));
    };

    let type_idx = resolve_func_sig_clauses(
        list.get(sig_start..).unwrap_or_default(),
        module,
        type_names,
    )?;

    let func_idx = *next_func_idx;
    *next_func_idx += 1;
    if let Some(n) = name {
        func_names.insert(n, func_idx);
    }
    for exp_name in inline_exports {
        module.exports.push(Export {
            name: exp_name,
            kind: ExportKind::Func,
            index: func_idx,
        });
    }
    module.imports.push(Import {
        module: mod_name,
        field: field_name,
        kind: ImportKind::Func(type_idx),
    });
    Ok(())
}

fn parse_func_header<'a>(
    list: &'a [SExpr],
    module: &mut Module,
    type_names: &HashMap<String, u32>,
    func_names: &mut HashMap<String, u32>,
    next_func_idx: &mut u32,
) -> Result<PendingFunc<'a>, SandboxError> {
    let func_idx = *next_func_idx;
    *next_func_idx += 1;

    let mut idx = 1;
    if let Some(SExpr::Atom(atom)) = list.get(idx) {
        if atom.starts_with('$') {
            func_names.insert(atom.clone(), func_idx);
            idx += 1;
        }
    }

    while let Some(item) = list.get(idx) {
        if as_list(item).and_then(list_head) == Some("export") {
            let Some(exp_list) = as_list(item) else {
                break;
            };
            let exp_name = expect_utf8_str(exp_list.get(1), "func export name")?;
            module.exports.push(Export {
                name: exp_name,
                kind: ExportKind::Func,
                index: func_idx,
            });
            idx += 1;
        } else {
            break;
        }
    }

    let mut explicit_type: Option<u32> = None;
    if let Some(item) = list.get(idx) {
        if as_list(item).and_then(list_head) == Some("type") {
            let Some(type_list) = as_list(item) else {
                return Err(wat_err("malformed `(type ...)` clause"));
            };
            let Some(target) = type_list.get(1) else {
                return Err(wat_err("missing index in `(type ...)` clause"));
            };
            explicit_type = Some(resolve_index(target, type_names, "type")?);
            idx += 1;
        }
    }

    let mut params = Vec::new();
    let mut results = Vec::new();
    let mut param_names = HashMap::new();

    while let Some(item) = list.get(idx) {
        match as_list(item).and_then(list_head) {
            Some("param") => {
                let Some(plist) = as_list(item) else {
                    break;
                };
                parse_typed_binders(plist, &mut params, Some(&mut param_names))?;
                idx += 1;
            }
            Some("result") => {
                let Some(rlist) = as_list(item) else {
                    break;
                };
                for r in rlist.get(1..).unwrap_or_default() {
                    results.push(parse_val_type_expr(r)?);
                }
                idx += 1;
            }
            _ => break,
        }
    }

    let type_idx = match explicit_type {
        Some(ti) => ti,
        None => intern_type(module, FuncType { params, results }),
    };

    let param_count = module
        .types
        .get(type_idx as usize)
        .map_or(0, |ft| ft.params.len() as u32);

    Ok(PendingFunc {
        type_idx,
        param_names,
        param_count,
        body_items: list.get(idx..).unwrap_or_default(),
    })
}

fn parse_table_field(list: &[SExpr], module: &mut Module) -> Result<(), SandboxError> {
    let mut slice = skip_opt_name(list, 1);
    let table_idx = module.tables.len() as u32;
    while let Some(item) = slice.first() {
        if as_list(item).and_then(list_head) == Some("export") {
            let Some(exp_list) = as_list(item) else {
                break;
            };
            let name = expect_utf8_str(exp_list.get(1), "table export name")?;
            module.exports.push(Export {
                name,
                kind: ExportKind::Table,
                index: table_idx,
            });
            slice = slice.get(1..).unwrap_or_default();
        } else {
            break;
        }
    }
    let (min_elements, max_elements) = parse_table_limits_slice(slice)?;
    module.tables.push(TableLimits {
        min_elements,
        max_elements,
    });
    Ok(())
}

fn parse_memory_field(list: &[SExpr], module: &mut Module) -> Result<(), SandboxError> {
    let mut slice = skip_opt_name(list, 1);
    let mem_idx = module.memories.len() as u32;
    while let Some(item) = slice.first() {
        if as_list(item).and_then(list_head) == Some("export") {
            let Some(exp_list) = as_list(item) else {
                break;
            };
            let name = expect_utf8_str(exp_list.get(1), "memory export name")?;
            module.exports.push(Export {
                name,
                kind: ExportKind::Memory,
                index: mem_idx,
            });
            slice = slice.get(1..).unwrap_or_default();
        } else {
            break;
        }
    }
    let (min_pages, max_pages) = parse_limits_slice(slice)?;
    module.memories.push(MemoryLimits {
        min_pages,
        max_pages,
    });
    Ok(())
}

fn parse_global_field(
    list: &[SExpr],
    module: &mut Module,
    global_names: &mut HashMap<String, u32>,
) -> Result<(), SandboxError> {
    let global_idx = module.globals.len() as u32;
    let mut idx = 1;
    if let Some(SExpr::Atom(atom)) = list.get(idx) {
        if atom.starts_with('$') {
            global_names.insert(atom.clone(), global_idx);
            idx += 1;
        }
    }
    while let Some(item) = list.get(idx) {
        if as_list(item).and_then(list_head) == Some("export") {
            let Some(exp_list) = as_list(item) else {
                break;
            };
            let name = expect_utf8_str(exp_list.get(1), "global export name")?;
            module.exports.push(Export {
                name,
                kind: ExportKind::Global,
                index: global_idx,
            });
            idx += 1;
        } else {
            break;
        }
    }
    let (val_type, mutable) = parse_global_type(list.get(idx))?;
    let init = parse_const_init_sexpr(list.get(idx + 1), val_type)?;
    module.globals.push(GlobalDef {
        val_type,
        mutable,
        init,
    });
    Ok(())
}

fn collect_export_field<'a>(
    list: &'a [SExpr],
    pending: &mut Vec<(String, ExportKind, &'a SExpr)>,
) -> Result<(), SandboxError> {
    let name = expect_utf8_str(list.get(1), "export name")?;
    let Some(desc) = list.get(2).and_then(as_list) else {
        return Err(wat_err("expected export descriptor `(func|memory|table|global idx)`"));
    };
    let kind = match list_head(desc) {
        Some("func") => ExportKind::Func,
        Some("table") => ExportKind::Table,
        Some("memory") => ExportKind::Memory,
        Some("global") => ExportKind::Global,
        _ => return Err(wat_err("unsupported export kind")),
    };
    let Some(target) = desc.get(1) else {
        return Err(wat_err("missing index in export descriptor"));
    };
    pending.push((name, kind, target));
    Ok(())
}

fn parse_data_field(list: &[SExpr], module: &mut Module) -> Result<(), SandboxError> {
    let mut idx = 1;
    // Skip optional memory index `0` if present before offset expression.
    if let Some(SExpr::Atom(atom)) = list.get(idx) {
        if atom == "0" {
            idx += 1;
        }
    }
    let Some(off_expr) = list.get(idx) else {
        return Err(wat_err("missing offset expression in `(data ...)`"));
    };
    let offset = parse_data_offset(off_expr)?;
    idx += 1;

    let mut bytes = Vec::new();
    for part in list.get(idx..).unwrap_or_default() {
        match part {
            SExpr::Str(raw) => bytes.extend_from_slice(raw),
            _ => return Err(wat_err("expected string literal in `(data ...)`")),
        }
    }

    module.data_segments.push(DataSegment {
        memory_index: 0,
        offset,
        bytes,
    });
    Ok(())
}

fn parse_data_offset(expr: &SExpr) -> Result<u32, SandboxError> {
    let Some(list) = as_list(expr) else {
        return Err(wat_err("expected `(i32.const N)` or `(offset (i32.const N))`"));
    };
    let inner = if list_head(list) == Some("offset") {
        list.get(1)
    } else {
        Some(expr)
    };
    match parse_const_init_sexpr(inner, ValType::I32)? {
        Value::I32(v) => Ok(v as u32),
        Value::I64(_) => Err(wat_err("data offset must be i32")),
    }
}

fn parse_const_init_sexpr(expr: Option<&SExpr>, expected: ValType) -> Result<Value, SandboxError> {
    let Some(list) = expr.and_then(as_list) else {
        return Err(wat_err("expected constant initializer expression"));
    };
    match (list_head(list), expected) {
        (Some("i32.const"), ValType::I32) => {
            let v = parse_i32_expr(list.get(1))?;
            Ok(Value::I32(v))
        }
        (Some("i64.const"), ValType::I64) => {
            let v = parse_i64_expr(list.get(1))?;
            Ok(Value::I64(v))
        }
        _ => Err(wat_err("constant initializer does not match expected type")),
    }
}

fn lower_func_body(
    items: &[SExpr],
    mut local_names: HashMap<String, u32>,
    param_count: u32,
    func_names: &HashMap<String, u32>,
    global_names: &HashMap<String, u32>,
) -> Result<FuncBody, SandboxError> {
    let mut locals = Vec::new();
    let mut idx = 0;

    while let Some(item) = items.get(idx) {
        if as_list(item).and_then(list_head) == Some("local") {
            let Some(llist) = as_list(item) else {
                break;
            };
            parse_local_clause(llist, param_count, &mut locals, &mut local_names)?;
            idx += 1;
        } else {
            break;
        }
    }

    let mut ctx = LowerCtx {
        local_names: &local_names,
        func_names,
        global_names,
        labels: Vec::new(),
        out: Vec::new(),
    };
    ctx.lower_slice(items.get(idx..).unwrap_or_default())?;
    if !ctx.labels.is_empty() {
        return Err(wat_err("unclosed block/loop/if in function body"));
    }

    Ok(FuncBody {
        locals,
        instructions: ctx.out,
    })
}

struct LowerCtx<'a> {
    local_names: &'a HashMap<String, u32>,
    func_names: &'a HashMap<String, u32>,
    global_names: &'a HashMap<String, u32>,
    labels: Vec<Option<String>>,
    out: Vec<Instruction>,
}

impl<'a> LowerCtx<'a> {
    fn lower_slice(&mut self, items: &[SExpr]) -> Result<(), SandboxError> {
        let mut i = 0;
        while i < items.len() {
            match items.get(i) {
                Some(SExpr::List(list)) => {
                    self.lower_folded(list)?;
                    i += 1;
                }
                Some(SExpr::Atom(op)) => {
                    i += self.lower_flat(op, items.get(i + 1..).unwrap_or_default())?;
                }
                Some(SExpr::Str(_)) => {
                    return Err(wat_err("unexpected string literal in instruction stream"));
                }
                None => break,
            }
        }
        Ok(())
    }

    fn lower_folded(&mut self, list: &[SExpr]) -> Result<(), SandboxError> {
        let Some(SExpr::Atom(op)) = list.first() else {
            return Err(wat_err("expected instruction name in folded S-expression"));
        };
        let rest = list.get(1..).unwrap_or_default();

        match op.as_str() {
            "block" | "loop" => {
                let (label, bt, consumed) = parse_block_header(rest)?;
                let instr = if op == "block" {
                    Instruction::Block(bt)
                } else {
                    Instruction::Loop(bt)
                };
                self.out.push(instr);
                self.labels.push(label);
                self.lower_slice(rest.get(consumed..).unwrap_or_default())?;
                self.labels.pop();
                self.out.push(Instruction::End);
                Ok(())
            }
            "if" => {
                let (label, bt, mut pos) = parse_block_header(rest)?;
                // Any non-`(then ...)` folded operands before `(then ...)` evaluate the condition.
                while let Some(item) = rest.get(pos) {
                    if as_list(item).and_then(list_head) == Some("then") {
                        break;
                    }
                    match item {
                        SExpr::List(cond_list) => self.lower_folded(cond_list)?,
                        _ => {
                            return Err(wat_err(
                                "expected condition S-expression or `(then ...)` in folded `if`",
                            ));
                        }
                    }
                    pos += 1;
                }

                self.out.push(Instruction::If(bt));
                self.labels.push(label);

                let Some(then_list) = rest.get(pos).and_then(as_list) else {
                    return Err(wat_err("expected `(then ...)` branch in folded `if`"));
                };
                if list_head(then_list) != Some("then") {
                    return Err(wat_err("expected `(then ...)` branch in folded `if`"));
                }
                self.lower_slice(then_list.get(1..).unwrap_or_default())?;
                pos += 1;

                if let Some(else_item) = rest.get(pos) {
                    let Some(else_list) = as_list(else_item) else {
                        return Err(wat_err("expected `(else ...)` branch in folded `if`"));
                    };
                    if list_head(else_list) != Some("else") {
                        return Err(wat_err("expected `(else ...)` branch in folded `if`"));
                    }
                    self.out.push(Instruction::Else);
                    self.lower_slice(else_list.get(1..).unwrap_or_default())?;
                    pos += 1;
                }

                if pos != rest.len() {
                    return Err(wat_err("unexpected trailing expressions in folded `if`"));
                }

                self.labels.pop();
                self.out.push(Instruction::End);
                Ok(())
            }
            _ => {
                let (instr, imm_count) = self.parse_simple_instr(op, rest)?;
                for arg in rest.get(imm_count..).unwrap_or_default() {
                    match arg {
                        SExpr::List(arg_list) => self.lower_folded(arg_list)?,
                        _ => {
                            return Err(wat_err(&format!(
                                "unexpected extra immediate in folded `{op}`"
                            )));
                        }
                    }
                }
                self.out.push(instr);
                Ok(())
            }
        }
    }

    fn lower_flat(&mut self, op: &str, rest: &[SExpr]) -> Result<usize, SandboxError> {
        match op {
            "block" => {
                let (label, bt, consumed) = parse_block_header(rest)?;
                self.out.push(Instruction::Block(bt));
                self.labels.push(label);
                Ok(1 + consumed)
            }
            "loop" => {
                let (label, bt, consumed) = parse_block_header(rest)?;
                self.out.push(Instruction::Loop(bt));
                self.labels.push(label);
                Ok(1 + consumed)
            }
            "if" => {
                let (label, bt, consumed) = parse_block_header(rest)?;
                self.out.push(Instruction::If(bt));
                self.labels.push(label);
                Ok(1 + consumed)
            }
            "else" => {
                if self.labels.is_empty() {
                    return Err(wat_err("`else` without matching `if`"));
                }
                self.out.push(Instruction::Else);
                Ok(1)
            }
            "end" => {
                if self.labels.pop().is_none() {
                    return Err(wat_err("`end` without matching block/loop/if"));
                }
                let mut consumed = 1;
                if let Some(SExpr::Atom(atom)) = rest.first() {
                    if atom.starts_with('$') {
                        consumed += 1;
                    }
                }
                self.out.push(Instruction::End);
                Ok(consumed)
            }
            _ => {
                let (instr, imm_count) = self.parse_simple_instr(op, rest)?;
                self.out.push(instr);
                Ok(1 + imm_count)
            }
        }
    }

    fn parse_simple_instr(
        &self,
        op: &str,
        rest: &[SExpr],
    ) -> Result<(Instruction, usize), SandboxError> {
        let instr = match op {
            "unreachable" => return Ok((Instruction::Unreachable, 0)),
            "nop" => return Ok((Instruction::Nop, 0)),
            "return" => return Ok((Instruction::Return, 0)),
            "drop" => return Ok((Instruction::Drop, 0)),
            "select" => return Ok((Instruction::Select, 0)),
            "memory.size" => return Ok((Instruction::MemorySize, 0)),
            "memory.grow" => return Ok((Instruction::MemoryGrow, 0)),
            "br" => {
                let label = self.resolve_label(rest.first())?;
                return Ok((Instruction::Br(label), 1));
            }
            "br_if" => {
                let label = self.resolve_label(rest.first())?;
                return Ok((Instruction::BrIf(label), 1));
            }
            "call" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing target function in `call`"));
                };
                let idx = resolve_index(arg, self.func_names, "function")?;
                return Ok((Instruction::Call(idx), 1));
            }
            "local.get" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing local index in `local.get`"));
                };
                let idx = resolve_index(arg, self.local_names, "local")?;
                return Ok((Instruction::LocalGet(idx), 1));
            }
            "local.set" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing local index in `local.set`"));
                };
                let idx = resolve_index(arg, self.local_names, "local")?;
                return Ok((Instruction::LocalSet(idx), 1));
            }
            "local.tee" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing local index in `local.tee`"));
                };
                let idx = resolve_index(arg, self.local_names, "local")?;
                return Ok((Instruction::LocalTee(idx), 1));
            }
            "global.get" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing global index in `global.get`"));
                };
                let idx = resolve_index(arg, self.global_names, "global")?;
                return Ok((Instruction::GlobalGet(idx), 1));
            }
            "global.set" => {
                let Some(arg) = rest.first() else {
                    return Err(wat_err("missing global index in `global.set`"));
                };
                let idx = resolve_index(arg, self.global_names, "global")?;
                return Ok((Instruction::GlobalSet(idx), 1));
            }
            "i32.const" => {
                let val = parse_i32_expr(rest.first())?;
                return Ok((Instruction::I32Const(val), 1));
            }
            "i64.const" => {
                let val = parse_i64_expr(rest.first())?;
                return Ok((Instruction::I64Const(val), 1));
            }
            "i32.load" => {
                let (align, offset, n) = parse_memarg_wat(rest, 2)?;
                return Ok((Instruction::I32Load { align, offset }, n));
            }
            "i64.load" => {
                let (align, offset, n) = parse_memarg_wat(rest, 3)?;
                return Ok((Instruction::I64Load { align, offset }, n));
            }
            "i32.load8_s" => {
                let (align, offset, n) = parse_memarg_wat(rest, 0)?;
                return Ok((Instruction::I32Load8S { align, offset }, n));
            }
            "i32.load8_u" => {
                let (align, offset, n) = parse_memarg_wat(rest, 0)?;
                return Ok((Instruction::I32Load8U { align, offset }, n));
            }
            "i32.store" => {
                let (align, offset, n) = parse_memarg_wat(rest, 2)?;
                return Ok((Instruction::I32Store { align, offset }, n));
            }
            "i64.store" => {
                let (align, offset, n) = parse_memarg_wat(rest, 3)?;
                return Ok((Instruction::I64Store { align, offset }, n));
            }
            "i32.store8" => {
                let (align, offset, n) = parse_memarg_wat(rest, 0)?;
                return Ok((Instruction::I32Store8 { align, offset }, n));
            }
            "i32.eqz" => Instruction::I32Eqz,
            "i32.eq" => Instruction::I32Eq,
            "i32.ne" => Instruction::I32Ne,
            "i32.lt_s" => Instruction::I32LtS,
            "i32.lt_u" => Instruction::I32LtU,
            "i32.gt_s" => Instruction::I32GtS,
            "i32.gt_u" => Instruction::I32GtU,
            "i32.le_s" => Instruction::I32LeS,
            "i32.le_u" => Instruction::I32LeU,
            "i32.ge_s" => Instruction::I32GeS,
            "i32.ge_u" => Instruction::I32GeU,
            "i64.eqz" => Instruction::I64Eqz,
            "i64.eq" => Instruction::I64Eq,
            "i64.ne" => Instruction::I64Ne,
            "i64.lt_s" => Instruction::I64LtS,
            "i64.lt_u" => Instruction::I64LtU,
            "i64.gt_s" => Instruction::I64GtS,
            "i64.gt_u" => Instruction::I64GtU,
            "i64.le_s" => Instruction::I64LeS,
            "i64.le_u" => Instruction::I64LeU,
            "i64.ge_s" => Instruction::I64GeS,
            "i64.ge_u" => Instruction::I64GeU,
            "i32.add" => Instruction::I32Add,
            "i32.sub" => Instruction::I32Sub,
            "i32.mul" => Instruction::I32Mul,
            "i32.div_s" => Instruction::I32DivS,
            "i32.div_u" => Instruction::I32DivU,
            "i32.rem_s" => Instruction::I32RemS,
            "i32.rem_u" => Instruction::I32RemU,
            "i32.and" => Instruction::I32And,
            "i32.or" => Instruction::I32Or,
            "i32.xor" => Instruction::I32Xor,
            "i32.shl" => Instruction::I32Shl,
            "i32.shr_s" => Instruction::I32ShrS,
            "i32.shr_u" => Instruction::I32ShrU,
            "i64.add" => Instruction::I64Add,
            "i64.sub" => Instruction::I64Sub,
            "i64.mul" => Instruction::I64Mul,
            "i64.div_s" => Instruction::I64DivS,
            "i64.div_u" => Instruction::I64DivU,
            "i64.rem_s" => Instruction::I64RemS,
            "i64.rem_u" => Instruction::I64RemU,
            "i64.and" => Instruction::I64And,
            "i64.or" => Instruction::I64Or,
            "i64.xor" => Instruction::I64Xor,
            "i64.shl" => Instruction::I64Shl,
            "i64.shr_s" => Instruction::I64ShrS,
            "i64.shr_u" => Instruction::I64ShrU,
            "i32.wrap_i64" => Instruction::I32WrapI64,
            "i64.extend_i32_s" => Instruction::I64ExtendI32S,
            "i64.extend_i32_u" => Instruction::I64ExtendI32U,
            other => {
                return Err(wat_err(&format!("unsupported WAT instruction `{other}`")));
            }
        };
        Ok((instr, 0))
    }

    fn resolve_label(&self, expr: Option<&SExpr>) -> Result<u32, SandboxError> {
        let Some(SExpr::Atom(atom)) = expr else {
            return Err(wat_err("expected branch label or depth"));
        };
        if atom.starts_with('$') {
            for (depth, slot) in self.labels.iter().rev().enumerate() {
                if slot.as_deref() == Some(atom.as_str()) {
                    return Ok(depth as u32);
                }
            }
            return Err(wat_err(&format!("unknown branch label `{atom}`")));
        }
        parse_u32_str(atom)
    }
}

type BlockHeader = (Option<String>, BlockType, usize);

fn parse_block_header(rest: &[SExpr]) -> Result<BlockHeader, SandboxError> {
    let mut pos = 0;
    let mut label = None;
    if let Some(SExpr::Atom(atom)) = rest.get(pos) {
        if atom.starts_with('$') {
            label = Some(atom.clone());
            pos += 1;
        }
    }
    let mut bt = BlockType::Empty;
    if let Some(item) = rest.get(pos) {
        if as_list(item).and_then(list_head) == Some("result") {
            let Some(rlist) = as_list(item) else {
                return Err(wat_err("malformed `(result ...)` block type"));
            };
            let Some(ty_expr) = rlist.get(1) else {
                return Err(wat_err("missing type in block `(result ...)`"));
            };
            bt = BlockType::Result(parse_val_type_expr(ty_expr)?);
            pos += 1;
        }
    }
    Ok((label, bt, pos))
}

fn parse_memarg_wat(rest: &[SExpr], align_def: u32) -> Result<(u32, u32, usize), SandboxError> {
    let mut align = align_def;
    let mut offset = 0u32;
    let mut consumed = 0usize;

    while let Some(SExpr::Atom(atom)) = rest.get(consumed) {
        if let Some(val) = atom.strip_prefix("offset=") {
            offset = parse_u32_str(val)?;
            consumed += 1;
        } else if let Some(val) = atom.strip_prefix("align=") {
            let bytes = parse_u32_str(val)?;
            if bytes == 0 || !bytes.is_power_of_two() {
                return Err(wat_err("memory alignment must be a power of two"));
            }
            align = bytes.trailing_zeros();
            consumed += 1;
        } else {
            break;
        }
    }
    Ok((align, offset, consumed))
}

fn resolve_func_sig_clauses(
    clauses: &[SExpr],
    module: &mut Module,
    type_names: &HashMap<String, u32>,
) -> Result<u32, SandboxError> {
    if let Some(first) = clauses.first() {
        if as_list(first).and_then(list_head) == Some("type") {
            let Some(tlist) = as_list(first) else {
                return Err(wat_err("malformed `(type ...)` clause"));
            };
            let Some(target) = tlist.get(1) else {
                return Err(wat_err("missing target in `(type ...)`"));
            };
            return resolve_index(target, type_names, "type");
        }
    }
    let (ft, _) = parse_func_type_clauses(clauses)?;
    Ok(intern_type(module, ft))
}

fn parse_func_type_clauses(
    clauses: &[SExpr],
) -> Result<(FuncType, HashMap<String, u32>), SandboxError> {
    let mut params = Vec::new();
    let mut results = Vec::new();
    let mut param_names = HashMap::new();

    for clause in clauses {
        let Some(list) = as_list(clause) else {
            return Err(wat_err("expected `(param ...)` or `(result ...)`"));
        };
        match list_head(list) {
            Some("param") => parse_typed_binders(list, &mut params, Some(&mut param_names))?,
            Some("result") => {
                for r in list.get(1..).unwrap_or_default() {
                    results.push(parse_val_type_expr(r)?);
                }
            }
            other => {
                return Err(wat_err(&format!(
                    "unexpected clause `{}` in function signature",
                    other.unwrap_or("")
                )));
            }
        }
    }

    Ok((FuncType { params, results }, param_names))
}

fn parse_typed_binders(
    list: &[SExpr],
    out: &mut Vec<ValType>,
    mut names: Option<&mut HashMap<String, u32>>,
) -> Result<(), SandboxError> {
    let rest = list.get(1..).unwrap_or_default();
    if let Some(SExpr::Atom(first)) = rest.first() {
        if first.starts_with('$') {
            let Some(ty_expr) = rest.get(1) else {
                return Err(wat_err("named param/local requires a type"));
            };
            if rest.len() != 2 {
                return Err(wat_err("named param/local may declare only one type"));
            }
            let idx = out.len() as u32;
            out.push(parse_val_type_expr(ty_expr)?);
            if let Some(map) = names.as_deref_mut() {
                map.insert(first.clone(), idx);
            }
            return Ok(());
        }
    }
    for expr in rest {
        out.push(parse_val_type_expr(expr)?);
    }
    Ok(())
}

fn parse_local_clause(
    list: &[SExpr],
    param_count: u32,
    locals: &mut Vec<ValType>,
    local_names: &mut HashMap<String, u32>,
) -> Result<(), SandboxError> {
    let rest = list.get(1..).unwrap_or_default();
    if let Some(SExpr::Atom(first)) = rest.first() {
        if first.starts_with('$') {
            let Some(ty_expr) = rest.get(1) else {
                return Err(wat_err("named local requires a type"));
            };
            let idx = param_count + locals.len() as u32;
            locals.push(parse_val_type_expr(ty_expr)?);
            local_names.insert(first.clone(), idx);
            return Ok(());
        }
    }
    for expr in rest {
        locals.push(parse_val_type_expr(expr)?);
    }
    Ok(())
}

fn intern_type(module: &mut Module, ft: FuncType) -> u32 {
    if let Some(pos) = module.types.iter().position(|existing| existing == &ft) {
        return pos as u32;
    }
    let idx = module.types.len() as u32;
    module.types.push(ft);
    idx
}

fn parse_limits_slice(slice: &[SExpr]) -> Result<(u32, Option<u32>), SandboxError> {
    let Some(min_expr) = slice.first() else {
        return Err(wat_err("missing minimum limit in memory declaration"));
    };
    let min = parse_u32_expr(min_expr)?;
    let max = match slice.get(1) {
        Some(max_expr) => Some(parse_u32_expr(max_expr)?),
        None => None,
    };
    Ok((min, max))
}

fn parse_table_limits_slice(slice: &[SExpr]) -> Result<(u32, Option<u32>), SandboxError> {
    let Some(min_expr) = slice.first() else {
        return Err(wat_err("missing minimum limit in table declaration"));
    };
    let min = parse_u32_expr(min_expr)?;
    let max = match slice.get(1) {
        Some(SExpr::Atom(a)) if a == "funcref" || a == "anyfunc" => None,
        Some(expr) => Some(parse_u32_expr(expr)?),
        None => None,
    };
    Ok((min, max))
}

fn parse_global_type(expr: Option<&SExpr>) -> Result<(ValType, bool), SandboxError> {
    let Some(expr) = expr else {
        return Err(wat_err("missing global type"));
    };
    if let Some(list) = as_list(expr) {
        if list_head(list) == Some("mut") {
            let Some(ty_expr) = list.get(1) else {
                return Err(wat_err("missing type inside `(mut ...)`"));
            };
            return Ok((parse_val_type_expr(ty_expr)?, true));
        }
        return Err(wat_err("expected `(mut i32|i64)` for mutable global"));
    }
    Ok((parse_val_type_expr(expr)?, false))
}

fn parse_val_type_expr(expr: &SExpr) -> Result<ValType, SandboxError> {
    match expr {
        SExpr::Atom(s) if s == "i32" => Ok(ValType::I32),
        SExpr::Atom(s) if s == "i64" => Ok(ValType::I64),
        _ => Err(wat_err("expected `i32` or `i64` value type")),
    }
}

fn resolve_index(
    expr: &SExpr,
    names: &HashMap<String, u32>,
    kind: &str,
) -> Result<u32, SandboxError> {
    let SExpr::Atom(atom) = expr else {
        return Err(wat_err(&format!("expected {kind} index or identifier")));
    };
    if atom.starts_with('$') {
        names
            .get(atom)
            .copied()
            .ok_or_else(|| wat_err(&format!("unknown {kind} identifier `{atom}`")))
    } else {
        parse_u32_str(atom)
    }
}

fn skip_opt_name(list: &[SExpr], start: usize) -> &[SExpr] {
    if let Some(SExpr::Atom(atom)) = list.get(start) {
        if atom.starts_with('$') {
            return list.get(start + 1..).unwrap_or_default();
        }
    }
    list.get(start..).unwrap_or_default()
}

fn as_list(expr: &SExpr) -> Option<&[SExpr]> {
    match expr {
        SExpr::List(items) => Some(items.as_slice()),
        _ => None,
    }
}

fn list_head(list: &[SExpr]) -> Option<&str> {
    match list.first() {
        Some(SExpr::Atom(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn expect_utf8_str(expr: Option<&SExpr>, label: &str) -> Result<String, SandboxError> {
    let Some(SExpr::Str(bytes)) = expr else {
        return Err(wat_err(&format!("expected string literal for {label}")));
    };
    std::str::from_utf8(bytes)
        .map(ToOwned::to_owned)
        .map_err(|_| wat_err(&format!("invalid UTF-8 in {label}")))
}

fn parse_u32_expr(expr: &SExpr) -> Result<u32, SandboxError> {
    let SExpr::Atom(atom) = expr else {
        return Err(wat_err("expected unsigned 32-bit integer"));
    };
    parse_u32_str(atom)
}

fn parse_u32_str(raw: &str) -> Result<u32, SandboxError> {
    let clean = raw.replace('_', "");
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| wat_err(&format!("invalid hex u32 literal `{raw}`")))
    } else {
        clean
            .parse::<u32>()
            .map_err(|_| wat_err(&format!("invalid u32 literal `{raw}`")))
    }
}

fn parse_i32_expr(expr: Option<&SExpr>) -> Result<i32, SandboxError> {
    let Some(SExpr::Atom(raw)) = expr else {
        return Err(wat_err("expected i32 constant literal"));
    };
    let clean = raw.replace('_', "");
    if let Some(rest) = clean
        .strip_prefix("-0x")
        .or_else(|| clean.strip_prefix("-0X"))
    {
        let mag = u32::from_str_radix(rest, 16)
            .map_err(|_| wat_err(&format!("invalid i32 hex literal `{raw}`")))?;
        return Ok(mag.wrapping_neg() as i32);
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        let v = u32::from_str_radix(hex, 16)
            .map_err(|_| wat_err(&format!("invalid i32 hex literal `{raw}`")))?;
        return Ok(v as i32);
    }
    if let Ok(v) = clean.parse::<i32>() {
        return Ok(v);
    }
    if let Ok(v) = clean.parse::<u32>() {
        return Ok(v as i32);
    }
    Err(wat_err(&format!("invalid i32 literal `{raw}`")))
}

fn parse_i64_expr(expr: Option<&SExpr>) -> Result<i64, SandboxError> {
    let Some(SExpr::Atom(raw)) = expr else {
        return Err(wat_err("expected i64 constant literal"));
    };
    let clean = raw.replace('_', "");
    if let Some(rest) = clean
        .strip_prefix("-0x")
        .or_else(|| clean.strip_prefix("-0X"))
    {
        let mag = u64::from_str_radix(rest, 16)
            .map_err(|_| wat_err(&format!("invalid i64 hex literal `{raw}`")))?;
        return Ok(mag.wrapping_neg() as i64);
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        let v = u64::from_str_radix(hex, 16)
            .map_err(|_| wat_err(&format!("invalid i64 hex literal `{raw}`")))?;
        return Ok(v as i64);
    }
    if let Ok(v) = clean.parse::<i64>() {
        return Ok(v);
    }
    if let Ok(v) = clean.parse::<u64>() {
        return Ok(v as i64);
    }
    Err(wat_err(&format!("invalid i64 literal `{raw}`")))
}

fn parse_sexpr(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<SExpr, SandboxError> {
    if depth > MAX_SEXPR_DEPTH {
        return Err(wat_err("WAT S-expression nesting exceeds safety limit"));
    }
    let Some(tok) = tokens.get(*pos) else {
        return Err(wat_err("unexpected end of WAT input"));
    };
    match tok {
        Token::LParen => {
            *pos += 1;
            let mut items = Vec::new();
            loop {
                match tokens.get(*pos) {
                    Some(Token::RParen) => {
                        *pos += 1;
                        return Ok(SExpr::List(items));
                    }
                    Some(_) => {
                        items.push(parse_sexpr(tokens, pos, depth + 1)?);
                    }
                    None => return Err(wat_err("unterminated `(` in WAT source")),
                }
            }
        }
        Token::RParen => Err(wat_err("unexpected `)` in WAT source")),
        Token::Atom(a) => {
            *pos += 1;
            Ok(SExpr::Atom(a.clone()))
        }
        Token::Str(s) => {
            *pos += 1;
            Ok(SExpr::Str(s.clone()))
        }
    }
}

fn tokenize(source: &str) -> Result<Vec<Token>, SandboxError> {
    let bytes = source.as_bytes();
    let mut pos = 0;
    let mut tokens = Vec::new();

    while pos < bytes.len() {
        let b = bytes.get(pos).copied().unwrap_or(0);
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        // Line comment: `;; ...`
        if b == b';' && bytes.get(pos + 1) == Some(&b';') {
            pos += 2;
            while pos < bytes.len() && bytes.get(pos) != Some(&b'\n') {
                pos += 1;
            }
            continue;
        }

        // Nested block comment: `(; ... ;)`
        if b == b'(' && bytes.get(pos + 1) == Some(&b';') {
            pos += 2;
            let mut depth = 1usize;
            while pos < bytes.len() && depth > 0 {
                if bytes.get(pos) == Some(&b'(') && bytes.get(pos + 1) == Some(&b';') {
                    depth += 1;
                    pos += 2;
                } else if bytes.get(pos) == Some(&b';') && bytes.get(pos + 1) == Some(&b')') {
                    depth -= 1;
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            if depth != 0 {
                return Err(wat_err("unterminated block comment `(;`"));
            }
            continue;
        }

        match b {
            b'(' => {
                tokens.push(Token::LParen);
                pos += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                pos += 1;
            }
            b'"' => {
                let s = read_string_literal(bytes, &mut pos)?;
                tokens.push(Token::Str(s));
            }
            _ => {
                let start = pos;
                while pos < bytes.len() {
                    let c = bytes.get(pos).copied().unwrap_or(0);
                    if c.is_ascii_whitespace() || c == b'(' || c == b')' || c == b'"' || c == b';'
                    {
                        break;
                    }
                    pos += 1;
                }
                let atom = std::str::from_utf8(bytes.get(start..pos).unwrap_or_default())
                    .map_err(|_| wat_err("invalid UTF-8 token in WAT source"))?;
                tokens.push(Token::Atom(atom.to_string()));
            }
        }
    }

    Ok(tokens)
}

fn read_string_literal(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>, SandboxError> {
    *pos += 1; // skip opening quote
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let b = bytes.get(*pos).copied().unwrap_or(0);
        *pos += 1;
        match b {
            b'"' => return Ok(out),
            b'\\' => {
                let Some(&esc) = bytes.get(*pos) else {
                    return Err(wat_err("unterminated escape sequence in string literal"));
                };
                *pos += 1;
                match esc {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'\'' => out.push(b'\''),
                    h1 if h1.is_ascii_hexdigit() => {
                        let Some(&h2) = bytes.get(*pos) else {
                            return Err(wat_err("truncated hex byte escape in string literal"));
                        };
                        if !h2.is_ascii_hexdigit() {
                            return Err(wat_err("invalid hex byte escape in string literal"));
                        }
                        *pos += 1;
                        let hi = hex_nibble(h1)?;
                        let lo = hex_nibble(h2)?;
                        out.push((hi << 4) | lo);
                    }
                    _ => return Err(wat_err("unsupported escape sequence in string literal")),
                }
            }
            other => out.push(other),
        }
    }
    Err(wat_err("unterminated string literal in WAT source"))
}

fn hex_nibble(b: u8) -> Result<u8, SandboxError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(wat_err("invalid hex digit")),
    }
}

fn wat_err(reason: &str) -> SandboxError {
    SandboxError::InvalidWat {
        reason: reason.to_string(),
    }
}
