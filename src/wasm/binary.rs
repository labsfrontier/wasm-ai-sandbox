use crate::error::SandboxError;
use crate::policy::{ValType, Value};
use crate::wasm::ir::{
    BlockType, DataSegment, Export, ExportKind, FuncBody, FuncType, GlobalDef, Import, ImportKind,
    Instruction, MemoryLimits, Module, TableLimits, WASM_MAGIC, WASM_VERSION,
};

const MAX_SECTION_ITEMS: usize = 65_536;
const MAX_LOCALS_PER_FUNC: usize = 4_096;
const MAX_CONTROL_NESTING: usize = 256;

/// Decodes a standard WebAssembly 1.0 binary (`\0asm\x01\0\0\0`) into a `Module`.
pub fn decode_wasm(bytes: &[u8]) -> Result<Module, SandboxError> {
    if bytes.len() < 8 {
        return Err(invalid("binary too short to contain WebAssembly header"));
    }
    if bytes.get(0..4) != Some(&WASM_MAGIC) {
        return Err(invalid("invalid WebAssembly magic header (expected \\0asm)"));
    }
    if bytes.get(4..8) != Some(&WASM_VERSION) {
        return Err(invalid("unsupported WebAssembly binary version (expected 1)"));
    }

    let mut reader = Reader::new(bytes, 8);
    let mut module = Module::default();
    let mut last_section_id: u8 = 0;

    while !reader.is_eof() {
        let section_id = reader.read_byte()?;
        let section_len = reader.read_u32()? as usize;
        let payload = reader.read_bytes(section_len)?;

        if section_id != 0 {
            if section_id <= last_section_id {
                return Err(invalid(&format!(
                    "out-of-order or duplicate WebAssembly section id {section_id}"
                )));
            }
            last_section_id = section_id;
        }

        let mut sec = Reader::new(payload, 0);
        match section_id {
            0 => {}
            1 => decode_type_section(&mut sec, &mut module)?,
            2 => decode_import_section(&mut sec, &mut module)?,
            3 => decode_function_section(&mut sec, &mut module)?,
            4 => decode_table_section(&mut sec, &mut module)?,
            5 => decode_memory_section(&mut sec, &mut module)?,
            6 => decode_global_section(&mut sec, &mut module)?,
            7 => decode_export_section(&mut sec, &mut module)?,
            8 => {
                return Err(invalid("WebAssembly start section is not supported"));
            }
            9 => {
                return Err(invalid("WebAssembly element section is not supported"));
            }
            10 => decode_code_section(&mut sec, &mut module)?,
            11 => decode_data_section(&mut sec, &mut module)?,
            other => {
                return Err(invalid(&format!("unknown WebAssembly section id {other}")));
            }
        }

        if section_id != 0 && !sec.is_eof() {
            return Err(invalid(&format!("trailing bytes in WebAssembly section {section_id}")));
        }
    }

    if module.functions.len() != module.bodies.len() {
        return Err(invalid("function section count does not match code section count"));
    }

    Ok(module)
}

/// Encodes a `Module` into a standard WebAssembly 1.0 binary (`\0asm\x01\0\0\0`).
pub fn encode_wasm(module: &Module) -> Result<Vec<u8>, SandboxError> {
    if module.functions.len() != module.bodies.len() {
        return Err(invalid("cannot encode module: functions and bodies length mismatch"));
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&WASM_MAGIC);
    out.extend_from_slice(&WASM_VERSION);

    if !module.types.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.types.len(), "type count")?);
        for ft in &module.types {
            sec.push(0x60);
            write_val_types(&mut sec, &ft.params)?;
            write_val_types(&mut sec, &ft.results)?;
        }
        write_section(&mut out, 1, &sec)?;
    }

    if !module.imports.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.imports.len(), "import count")?);
        for imp in &module.imports {
            write_name(&mut sec, &imp.module)?;
            write_name(&mut sec, &imp.field)?;
            match imp.kind {
                ImportKind::Func(idx) => {
                    sec.push(0x00);
                    write_u32(&mut sec, idx);
                }
                ImportKind::Table(limits) => {
                    sec.push(0x01);
                    sec.push(0x70);
                    write_limits(&mut sec, limits.min_elements, limits.max_elements);
                }
                ImportKind::Memory(limits) => {
                    sec.push(0x02);
                    write_limits(&mut sec, limits.min_pages, limits.max_pages);
                }
                ImportKind::Global { val_type, mutable } => {
                    sec.push(0x03);
                    sec.push(encode_val_type(val_type));
                    sec.push(u8::from(mutable));
                }
            }
        }
        write_section(&mut out, 2, &sec)?;
    }

    if !module.functions.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.functions.len(), "function count")?);
        for &type_idx in &module.functions {
            write_u32(&mut sec, type_idx);
        }
        write_section(&mut out, 3, &sec)?;
    }

    if !module.tables.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.tables.len(), "table count")?);
        for table in &module.tables {
            sec.push(0x70);
            write_limits(&mut sec, table.min_elements, table.max_elements);
        }
        write_section(&mut out, 4, &sec)?;
    }

    if !module.memories.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.memories.len(), "memory count")?);
        for mem in &module.memories {
            write_limits(&mut sec, mem.min_pages, mem.max_pages);
        }
        write_section(&mut out, 5, &sec)?;
    }

    if !module.globals.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.globals.len(), "global count")?);
        for g in &module.globals {
            sec.push(encode_val_type(g.val_type));
            sec.push(u8::from(g.mutable));
            match g.init {
                Value::I32(v) => {
                    sec.push(0x41);
                    write_i32(&mut sec, v);
                }
                Value::I64(v) => {
                    sec.push(0x42);
                    write_i64(&mut sec, v);
                }
            }
            sec.push(0x0B);
        }
        write_section(&mut out, 6, &sec)?;
    }

    if !module.exports.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.exports.len(), "export count")?);
        for exp in &module.exports {
            write_name(&mut sec, &exp.name)?;
            let kind_byte = match exp.kind {
                ExportKind::Func => 0x00,
                ExportKind::Table => 0x01,
                ExportKind::Memory => 0x02,
                ExportKind::Global => 0x03,
            };
            sec.push(kind_byte);
            write_u32(&mut sec, exp.index);
        }
        write_section(&mut out, 7, &sec)?;
    }

    if !module.bodies.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.bodies.len(), "code count")?);
        for body in &module.bodies {
            let encoded = encode_body(body)?;
            write_u32(&mut sec, to_u32(encoded.len(), "body size")?);
            sec.extend_from_slice(&encoded);
        }
        write_section(&mut out, 10, &sec)?;
    }

    if !module.data_segments.is_empty() {
        let mut sec = Vec::new();
        write_u32(&mut sec, to_u32(module.data_segments.len(), "data count")?);
        for seg in &module.data_segments {
            if seg.memory_index != 0 {
                return Err(invalid("only memory index 0 is supported in data segments"));
            }
            write_u32(&mut sec, 0);
            sec.push(0x41);
            write_i32(&mut sec, seg.offset as i32);
            sec.push(0x0B);
            write_u32(&mut sec, to_u32(seg.bytes.len(), "data segment length")?);
            sec.extend_from_slice(&seg.bytes);
        }
        write_section(&mut out, 11, &sec)?;
    }

    Ok(out)
}

fn decode_type_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "types")?;
    for _ in 0..count {
        let tag = sec.read_byte()?;
        if tag != 0x60 {
            return Err(invalid(&format!("expected func type 0x60, got 0x{tag:02X}")));
        }
        let params = read_val_type_vec(sec)?;
        let results = read_val_type_vec(sec)?;
        module.types.push(FuncType { params, results });
    }
    Ok(())
}

fn decode_import_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "imports")?;
    for _ in 0..count {
        let mod_name = sec.read_name()?;
        let field_name = sec.read_name()?;
        let kind = match sec.read_byte()? {
            0x00 => ImportKind::Func(sec.read_u32()?),
            0x01 => {
                let elem_ty = sec.read_byte()?;
                if elem_ty != 0x70 {
                    return Err(invalid("unsupported table element type in import"));
                }
                let (min_elements, max_elements) = read_limits(sec)?;
                ImportKind::Table(TableLimits {
                    min_elements,
                    max_elements,
                })
            }
            0x02 => {
                let (min_pages, max_pages) = read_limits(sec)?;
                ImportKind::Memory(MemoryLimits {
                    min_pages,
                    max_pages,
                })
            }
            0x03 => {
                let val_type = read_val_type(sec)?;
                let mutable = read_mutability(sec)?;
                ImportKind::Global { val_type, mutable }
            }
            other => {
                return Err(invalid(&format!("unknown import kind 0x{other:02X}")));
            }
        };
        module.imports.push(Import {
            module: mod_name,
            field: field_name,
            kind,
        });
    }
    Ok(())
}

fn decode_function_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "functions")?;
    for _ in 0..count {
        module.functions.push(sec.read_u32()?);
    }
    Ok(())
}

fn decode_table_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "tables")?;
    for _ in 0..count {
        let elem_ty = sec.read_byte()?;
        if elem_ty != 0x70 {
            return Err(invalid("unsupported table element type (expected funcref)"));
        }
        let (min_elements, max_elements) = read_limits(sec)?;
        module.tables.push(TableLimits {
            min_elements,
            max_elements,
        });
    }
    Ok(())
}

fn decode_memory_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "memories")?;
    for _ in 0..count {
        let (min_pages, max_pages) = read_limits(sec)?;
        module.memories.push(MemoryLimits {
            min_pages,
            max_pages,
        });
    }
    Ok(())
}

fn decode_global_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "globals")?;
    for _ in 0..count {
        let val_type = read_val_type(sec)?;
        let mutable = read_mutability(sec)?;
        let init = decode_const_init_expr(sec, val_type)?;
        module.globals.push(GlobalDef {
            val_type,
            mutable,
            init,
        });
    }
    Ok(())
}

fn decode_export_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "exports")?;
    for _ in 0..count {
        let name = sec.read_name()?;
        let kind = match sec.read_byte()? {
            0x00 => ExportKind::Func,
            0x01 => ExportKind::Table,
            0x02 => ExportKind::Memory,
            0x03 => ExportKind::Global,
            other => {
                return Err(invalid(&format!("unknown export kind 0x{other:02X}")));
            }
        };
        let index = sec.read_u32()?;
        module.exports.push(Export { name, kind, index });
    }
    Ok(())
}

fn decode_code_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "code bodies")?;
    for _ in 0..count {
        let body_len = sec.read_u32()? as usize;
        let body_bytes = sec.read_bytes(body_len)?;
        let mut br = Reader::new(body_bytes, 0);

        let local_groups = read_bounded_count(&mut br, "local groups")?;
        let mut locals = Vec::new();
        for _ in 0..local_groups {
            let group_count = br.read_u32()? as usize;
            let ty = read_val_type(&mut br)?;
            let new_len = locals.len().saturating_add(group_count);
            if new_len > MAX_LOCALS_PER_FUNC {
                return Err(invalid("function local count exceeds safety ceiling"));
            }
            locals.resize(new_len, ty);
        }

        let instructions = decode_instructions(&mut br)?;
        if !br.is_eof() {
            return Err(invalid("trailing bytes after function body end opcode"));
        }
        module.bodies.push(FuncBody {
            locals,
            instructions,
        });
    }
    Ok(())
}

fn decode_data_section(sec: &mut Reader<'_>, module: &mut Module) -> Result<(), SandboxError> {
    let count = read_bounded_count(sec, "data segments")?;
    for _ in 0..count {
        let flags = sec.read_u32()?;
        if flags != 0 {
            return Err(invalid("only active memory-0 data segments are supported"));
        }
        let offset = match decode_const_init_expr(sec, ValType::I32)? {
            Value::I32(v) => v as u32,
            Value::I64(_) => {
                return Err(invalid("data segment offset must be i32"));
            }
        };
        let byte_len = sec.read_u32()? as usize;
        let bytes = sec.read_bytes(byte_len)?.to_vec();
        module.data_segments.push(DataSegment {
            memory_index: 0,
            offset,
            bytes,
        });
    }
    Ok(())
}

fn decode_const_init_expr(sec: &mut Reader<'_>, expected: ValType) -> Result<Value, SandboxError> {
    let opcode = sec.read_byte()?;
    let value = match (opcode, expected) {
        (0x41, ValType::I32) => Value::I32(sec.read_i32()?),
        (0x42, ValType::I64) => Value::I64(sec.read_i64()?),
        _ => {
            return Err(invalid(&format!("unsupported const init opcode 0x{opcode:02X}")));
        }
    };
    let end_op = sec.read_byte()?;
    if end_op != 0x0B {
        return Err(invalid("constant initializer must terminate with end (0x0B)"));
    }
    Ok(value)
}

fn decode_instructions(reader: &mut Reader<'_>) -> Result<Vec<Instruction>, SandboxError> {
    let mut out = Vec::new();
    let mut depth: usize = 0;

    loop {
        let op = reader.read_byte()?;
        let instr = match op {
            0x00 => Instruction::Unreachable,
            0x01 => Instruction::Nop,
            0x02 => {
                depth = checked_inc_depth(depth)?;
                Instruction::Block(read_block_type(reader)?)
            }
            0x03 => {
                depth = checked_inc_depth(depth)?;
                Instruction::Loop(read_block_type(reader)?)
            }
            0x04 => {
                depth = checked_inc_depth(depth)?;
                Instruction::If(read_block_type(reader)?)
            }
            0x05 => {
                if depth == 0 {
                    return Err(invalid("unexpected else opcode outside if block"));
                }
                Instruction::Else
            }
            0x0B => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                Instruction::End
            }
            0x0C => Instruction::Br(reader.read_u32()?),
            0x0D => Instruction::BrIf(reader.read_u32()?),
            0x0F => Instruction::Return,
            0x10 => Instruction::Call(reader.read_u32()?),
            0x1A => Instruction::Drop,
            0x1B => Instruction::Select,
            0x20 => Instruction::LocalGet(reader.read_u32()?),
            0x21 => Instruction::LocalSet(reader.read_u32()?),
            0x22 => Instruction::LocalTee(reader.read_u32()?),
            0x23 => Instruction::GlobalGet(reader.read_u32()?),
            0x24 => Instruction::GlobalSet(reader.read_u32()?),
            0x28 => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I32Load { align, offset }
            }
            0x29 => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I64Load { align, offset }
            }
            0x2C => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I32Load8S { align, offset }
            }
            0x2D => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I32Load8U { align, offset }
            }
            0x36 => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I32Store { align, offset }
            }
            0x37 => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I64Store { align, offset }
            }
            0x3A => {
                let (align, offset) = read_memarg(reader)?;
                Instruction::I32Store8 { align, offset }
            }
            0x3F => {
                let mem_idx = reader.read_byte()?;
                if mem_idx != 0 {
                    return Err(invalid("memory.size reserved byte must be 0x00"));
                }
                Instruction::MemorySize
            }
            0x40 => {
                let mem_idx = reader.read_byte()?;
                if mem_idx != 0 {
                    return Err(invalid("memory.grow reserved byte must be 0x00"));
                }
                Instruction::MemoryGrow
            }
            0x41 => Instruction::I32Const(reader.read_i32()?),
            0x42 => Instruction::I64Const(reader.read_i64()?),
            0x45 => Instruction::I32Eqz,
            0x46 => Instruction::I32Eq,
            0x47 => Instruction::I32Ne,
            0x48 => Instruction::I32LtS,
            0x49 => Instruction::I32LtU,
            0x4A => Instruction::I32GtS,
            0x4B => Instruction::I32GtU,
            0x4C => Instruction::I32LeS,
            0x4D => Instruction::I32LeU,
            0x4E => Instruction::I32GeS,
            0x4F => Instruction::I32GeU,
            0x50 => Instruction::I64Eqz,
            0x51 => Instruction::I64Eq,
            0x52 => Instruction::I64Ne,
            0x53 => Instruction::I64LtS,
            0x54 => Instruction::I64LtU,
            0x55 => Instruction::I64GtS,
            0x56 => Instruction::I64GtU,
            0x57 => Instruction::I64LeS,
            0x58 => Instruction::I64LeU,
            0x59 => Instruction::I64GeS,
            0x5A => Instruction::I64GeU,
            0x6A => Instruction::I32Add,
            0x6B => Instruction::I32Sub,
            0x6C => Instruction::I32Mul,
            0x6D => Instruction::I32DivS,
            0x6E => Instruction::I32DivU,
            0x6F => Instruction::I32RemS,
            0x70 => Instruction::I32RemU,
            0x71 => Instruction::I32And,
            0x72 => Instruction::I32Or,
            0x73 => Instruction::I32Xor,
            0x74 => Instruction::I32Shl,
            0x75 => Instruction::I32ShrS,
            0x76 => Instruction::I32ShrU,
            0x7C => Instruction::I64Add,
            0x7D => Instruction::I64Sub,
            0x7E => Instruction::I64Mul,
            0x7F => Instruction::I64DivS,
            0x80 => Instruction::I64DivU,
            0x81 => Instruction::I64RemS,
            0x82 => Instruction::I64RemU,
            0x83 => Instruction::I64And,
            0x84 => Instruction::I64Or,
            0x85 => Instruction::I64Xor,
            0x86 => Instruction::I64Shl,
            0x87 => Instruction::I64ShrS,
            0x88 => Instruction::I64ShrU,
            0xA7 => Instruction::I32WrapI64,
            0xAC => Instruction::I64ExtendI32S,
            0xAD => Instruction::I64ExtendI32U,
            other => {
                return Err(invalid(&format!("unsupported opcode 0x{other:02X}")));
            }
        };
        out.push(instr);
    }

    Ok(out)
}

fn encode_body(body: &FuncBody) -> Result<Vec<u8>, SandboxError> {
    let mut buf = Vec::new();
    let mut groups: Vec<(u32, ValType)> = Vec::new();
    for &ty in &body.locals {
        if let Some((count, prev_ty)) = groups.last_mut() {
            if *prev_ty == ty {
                *count = count.saturating_add(1);
                continue;
            }
        }
        groups.push((1, ty));
    }

    write_u32(&mut buf, to_u32(groups.len(), "local groups")?);
    for (count, ty) in groups {
        write_u32(&mut buf, count);
        buf.push(encode_val_type(ty));
    }

    for &instr in &body.instructions {
        encode_instruction(&mut buf, instr);
    }
    buf.push(0x0B);
    Ok(buf)
}

fn encode_instruction(buf: &mut Vec<u8>, instr: Instruction) {
    match instr {
        Instruction::Unreachable => buf.push(0x00),
        Instruction::Nop => buf.push(0x01),
        Instruction::Block(bt) => {
            buf.push(0x02);
            buf.push(encode_block_type(bt));
        }
        Instruction::Loop(bt) => {
            buf.push(0x03);
            buf.push(encode_block_type(bt));
        }
        Instruction::If(bt) => {
            buf.push(0x04);
            buf.push(encode_block_type(bt));
        }
        Instruction::Else => buf.push(0x05),
        Instruction::End => buf.push(0x0B),
        Instruction::Br(label) => {
            buf.push(0x0C);
            write_u32(buf, label);
        }
        Instruction::BrIf(label) => {
            buf.push(0x0D);
            write_u32(buf, label);
        }
        Instruction::Return => buf.push(0x0F),
        Instruction::Call(idx) => {
            buf.push(0x10);
            write_u32(buf, idx);
        }
        Instruction::Drop => buf.push(0x1A),
        Instruction::Select => buf.push(0x1B),
        Instruction::LocalGet(idx) => {
            buf.push(0x20);
            write_u32(buf, idx);
        }
        Instruction::LocalSet(idx) => {
            buf.push(0x21);
            write_u32(buf, idx);
        }
        Instruction::LocalTee(idx) => {
            buf.push(0x22);
            write_u32(buf, idx);
        }
        Instruction::GlobalGet(idx) => {
            buf.push(0x23);
            write_u32(buf, idx);
        }
        Instruction::GlobalSet(idx) => {
            buf.push(0x24);
            write_u32(buf, idx);
        }
        Instruction::I32Load { align, offset } => write_memarg(buf, 0x28, align, offset),
        Instruction::I64Load { align, offset } => write_memarg(buf, 0x29, align, offset),
        Instruction::I32Load8S { align, offset } => write_memarg(buf, 0x2C, align, offset),
        Instruction::I32Load8U { align, offset } => write_memarg(buf, 0x2D, align, offset),
        Instruction::I32Store { align, offset } => write_memarg(buf, 0x36, align, offset),
        Instruction::I64Store { align, offset } => write_memarg(buf, 0x37, align, offset),
        Instruction::I32Store8 { align, offset } => write_memarg(buf, 0x3A, align, offset),
        Instruction::MemorySize => {
            buf.push(0x3F);
            buf.push(0x00);
        }
        Instruction::MemoryGrow => {
            buf.push(0x40);
            buf.push(0x00);
        }
        Instruction::I32Const(v) => {
            buf.push(0x41);
            write_i32(buf, v);
        }
        Instruction::I64Const(v) => {
            buf.push(0x42);
            write_i64(buf, v);
        }
        Instruction::I32Eqz => buf.push(0x45),
        Instruction::I32Eq => buf.push(0x46),
        Instruction::I32Ne => buf.push(0x47),
        Instruction::I32LtS => buf.push(0x48),
        Instruction::I32LtU => buf.push(0x49),
        Instruction::I32GtS => buf.push(0x4A),
        Instruction::I32GtU => buf.push(0x4B),
        Instruction::I32LeS => buf.push(0x4C),
        Instruction::I32LeU => buf.push(0x4D),
        Instruction::I32GeS => buf.push(0x4E),
        Instruction::I32GeU => buf.push(0x4F),
        Instruction::I64Eqz => buf.push(0x50),
        Instruction::I64Eq => buf.push(0x51),
        Instruction::I64Ne => buf.push(0x52),
        Instruction::I64LtS => buf.push(0x53),
        Instruction::I64LtU => buf.push(0x54),
        Instruction::I64GtS => buf.push(0x55),
        Instruction::I64GtU => buf.push(0x56),
        Instruction::I64LeS => buf.push(0x57),
        Instruction::I64LeU => buf.push(0x58),
        Instruction::I64GeS => buf.push(0x59),
        Instruction::I64GeU => buf.push(0x5A),
        Instruction::I32Add => buf.push(0x6A),
        Instruction::I32Sub => buf.push(0x6B),
        Instruction::I32Mul => buf.push(0x6C),
        Instruction::I32DivS => buf.push(0x6D),
        Instruction::I32DivU => buf.push(0x6E),
        Instruction::I32RemS => buf.push(0x6F),
        Instruction::I32RemU => buf.push(0x70),
        Instruction::I32And => buf.push(0x71),
        Instruction::I32Or => buf.push(0x72),
        Instruction::I32Xor => buf.push(0x73),
        Instruction::I32Shl => buf.push(0x74),
        Instruction::I32ShrS => buf.push(0x75),
        Instruction::I32ShrU => buf.push(0x76),
        Instruction::I64Add => buf.push(0x7C),
        Instruction::I64Sub => buf.push(0x7D),
        Instruction::I64Mul => buf.push(0x7E),
        Instruction::I64DivS => buf.push(0x7F),
        Instruction::I64DivU => buf.push(0x80),
        Instruction::I64RemS => buf.push(0x81),
        Instruction::I64RemU => buf.push(0x82),
        Instruction::I64And => buf.push(0x83),
        Instruction::I64Or => buf.push(0x84),
        Instruction::I64Xor => buf.push(0x85),
        Instruction::I64Shl => buf.push(0x86),
        Instruction::I64ShrS => buf.push(0x87),
        Instruction::I64ShrU => buf.push(0x88),
        Instruction::I32WrapI64 => buf.push(0xA7),
        Instruction::I64ExtendI32S => buf.push(0xAC),
        Instruction::I64ExtendI32U => buf.push(0xAD),
    }
}

fn checked_inc_depth(depth: usize) -> Result<usize, SandboxError> {
    let next = depth + 1;
    if next > MAX_CONTROL_NESTING {
        return Err(invalid("control block nesting exceeds safety limit"));
    }
    Ok(next)
}

fn read_bounded_count(reader: &mut Reader<'_>, label: &str) -> Result<usize, SandboxError> {
    let count = reader.read_u32()? as usize;
    if count > MAX_SECTION_ITEMS {
        return Err(invalid(&format!(
            "{label} count {count} exceeds safety ceiling {MAX_SECTION_ITEMS}"
        )));
    }
    Ok(count)
}

fn read_val_type(reader: &mut Reader<'_>) -> Result<ValType, SandboxError> {
    match reader.read_byte()? {
        0x7F => Ok(ValType::I32),
        0x7E => Ok(ValType::I64),
        other => Err(invalid(&format!("unsupported value type 0x{other:02X}"))),
    }
}

fn read_val_type_vec(reader: &mut Reader<'_>) -> Result<Vec<ValType>, SandboxError> {
    let count = read_bounded_count(reader, "valtypes")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_val_type(reader)?);
    }
    Ok(out)
}

fn read_block_type(reader: &mut Reader<'_>) -> Result<BlockType, SandboxError> {
    match reader.read_byte()? {
        0x40 => Ok(BlockType::Empty),
        0x7F => Ok(BlockType::Result(ValType::I32)),
        0x7E => Ok(BlockType::Result(ValType::I64)),
        other => Err(invalid(&format!("unsupported block type 0x{other:02X}"))),
    }
}

fn read_mutability(reader: &mut Reader<'_>) -> Result<bool, SandboxError> {
    match reader.read_byte()? {
        0x00 => Ok(false),
        0x01 => Ok(true),
        other => Err(invalid(&format!("invalid global mutability flag 0x{other:02X}"))),
    }
}

fn read_limits(reader: &mut Reader<'_>) -> Result<(u32, Option<u32>), SandboxError> {
    match reader.read_byte()? {
        0x00 => Ok((reader.read_u32()?, None)),
        0x01 => {
            let min = reader.read_u32()?;
            let max = reader.read_u32()?;
            Ok((min, Some(max)))
        }
        other => Err(invalid(&format!("invalid limits flag 0x{other:02X}"))),
    }
}

fn read_memarg(reader: &mut Reader<'_>) -> Result<(u32, u32), SandboxError> {
    let align = reader.read_u32()?;
    let offset = reader.read_u32()?;
    Ok((align, offset))
}

fn encode_val_type(ty: ValType) -> u8 {
    match ty {
        ValType::I32 => 0x7F,
        ValType::I64 => 0x7E,
    }
}

fn encode_block_type(bt: BlockType) -> u8 {
    match bt {
        BlockType::Empty => 0x40,
        BlockType::Result(ty) => encode_val_type(ty),
    }
}

fn write_val_types(buf: &mut Vec<u8>, types: &[ValType]) -> Result<(), SandboxError> {
    write_u32(buf, to_u32(types.len(), "valtype list")?);
    for &ty in types {
        buf.push(encode_val_type(ty));
    }
    Ok(())
}

fn write_name(buf: &mut Vec<u8>, s: &str) -> Result<(), SandboxError> {
    write_u32(buf, to_u32(s.len(), "name length")?);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn write_limits(buf: &mut Vec<u8>, min: u32, max: Option<u32>) {
    match max {
        None => {
            buf.push(0x00);
            write_u32(buf, min);
        }
        Some(max_val) => {
            buf.push(0x01);
            write_u32(buf, min);
            write_u32(buf, max_val);
        }
    }
}

fn write_memarg(buf: &mut Vec<u8>, opcode: u8, align: u32, offset: u32) {
    buf.push(opcode);
    write_u32(buf, align);
    write_u32(buf, offset);
}

fn write_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) -> Result<(), SandboxError> {
    out.push(id);
    write_u32(out, to_u32(payload.len(), "section size")?);
    out.extend_from_slice(payload);
    Ok(())
}

fn to_u32(len: usize, label: &str) -> Result<u32, SandboxError> {
    u32::try_from(len).map_err(|_| invalid(&format!("{label} overflows u32")))
}

fn write_u32(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_i32(buf: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn write_i64(buf: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn invalid(reason: &str) -> SandboxError {
    SandboxError::InvalidModule {
        reason: reason.to_string(),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_byte(&mut self) -> Result<u8, SandboxError> {
        let Some(&b) = self.data.get(self.pos) else {
            return Err(invalid("unexpected EOF while decoding WebAssembly binary"));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], SandboxError> {
        let Some(end) = self.pos.checked_add(len) else {
            return Err(invalid("byte slice length overflow"));
        };
        let Some(slice) = self.data.get(self.pos..end) else {
            return Err(invalid("unexpected EOF while reading WebAssembly payload"));
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_name(&mut self) -> Result<String, SandboxError> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| invalid("invalid UTF-8 identifier in WebAssembly binary"))
    }

    fn read_u32(&mut self) -> Result<u32, SandboxError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_byte()?;
            if shift == 28 && (byte & 0xF0) != 0 {
                return Err(invalid("LEB128 u32 overflow"));
            }
            result |= u32::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_i32(&mut self) -> Result<i32, SandboxError> {
        let mut result: i32 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_byte()?;
            if shift == 28 {
                if (byte & 0x80) != 0 {
                    return Err(invalid("LEB128 i32 representation too long"));
                }
                let sign_bit = (byte & 0x08) != 0;
                let unused = byte & 0x70;
                if (!sign_bit && unused != 0x00) || (sign_bit && unused != 0x70) {
                    return Err(invalid("LEB128 i32 overflow"));
                }
            }
            result |= i32::from(byte & 0x7F).wrapping_shl(shift);
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 32 && (byte & 0x40) != 0 {
                    result |= (!0i32).wrapping_shl(shift);
                }
                return Ok(result);
            }
        }
    }

    fn read_i64(&mut self) -> Result<i64, SandboxError> {
        let mut result: i64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_byte()?;
            if shift == 63 && byte != 0x00 && byte != 0x7F {
                return Err(invalid("LEB128 i64 overflow"));
            }
            result |= i64::from(byte & 0x7F).wrapping_shl(shift);
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= (!0i64).wrapping_shl(shift);
                }
                return Ok(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_roundtrips_extremes_and_rejects_overflow() -> Result<(), SandboxError> {
        for &val in &[0u32, 1, 127, 128, 16_384, u32::MAX] {
            let mut buf = Vec::new();
            write_u32(&mut buf, val);
            let mut reader = Reader::new(&buf, 0);
            if reader.read_u32()? != val || !reader.is_eof() {
                return Err(invalid("u32 LEB128 roundtrip mismatch"));
            }
        }

        for &val in &[0i32, 1, -1, 63, -64, 64, -65, i32::MIN, i32::MAX] {
            let mut buf = Vec::new();
            write_i32(&mut buf, val);
            let mut reader = Reader::new(&buf, 0);
            if reader.read_i32()? != val || !reader.is_eof() {
                return Err(invalid("i32 LEB128 roundtrip mismatch"));
            }
        }

        for &val in &[0i64, 1, -1, i64::MIN, i64::MAX, -1_000_000_000_000] {
            let mut buf = Vec::new();
            write_i64(&mut buf, val);
            let mut reader = Reader::new(&buf, 0);
            if reader.read_i64()? != val || !reader.is_eof() {
                return Err(invalid("i64 LEB128 roundtrip mismatch"));
            }
        }

        // Overlong u32 LEB128 (5th byte has overflow bits set) must fail.
        let bad_u32 = [0x80u8, 0x80, 0x80, 0x80, 0x10];
        let mut r = Reader::new(&bad_u32, 0);
        if r.read_u32().is_ok() {
            return Err(invalid("expected u32 LEB128 overflow error"));
        }
        Ok(())
    }

    #[test]
    fn decoder_rejects_out_of_order_sections_and_huge_counts() -> Result<(), SandboxError> {
        // Duplicate Type section (id 1 twice).
        let dup_sec = [
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00,
        ];
        if decode_wasm(&dup_sec).is_ok() {
            return Err(invalid("expected duplicate section error"));
        }

        // Crafted Type section claiming 0x0FFF_FFFF items (allocation bomb).
        let huge_count = [
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0xFF, 0xFF, 0xFF, 0x7F,
            0x00,
        ];
        if decode_wasm(&huge_count).is_ok() {
            return Err(invalid("expected section count ceiling error"));
        }
        Ok(())
    }
}
