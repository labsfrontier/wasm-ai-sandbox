use std::fmt;

use crate::policy::{ValType, Value};

/// Standard WebAssembly 1.0 binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

/// Standard WebAssembly 1.0 binary format version (`1`).
pub const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

/// Standard WebAssembly linear memory page size (64 KiB).
pub const WASM_PAGE_SIZE: usize = 65_536;

/// Result type signature of a structured control block (`block`, `loop`, `if`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    /// Block yields no value (`0x40`).
    Empty,
    /// Block yields a single value of the given `ValType`.
    Result(ValType),
}

/// WebAssembly function type signature (`params -> results`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncType {
    /// Parameter types in declaration order.
    pub params: Vec<ValType>,
    /// Return types in declaration order.
    pub results: Vec<ValType>,
}

impl fmt::Display for FuncType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        for (idx, ty) in self.params.iter().enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ty}")?;
        }
        f.write_str(") -> (")?;
        for (idx, ty) in self.results.iter().enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ty}")?;
        }
        f.write_str(")")
    }
}

/// Linear memory size bounds in 64 KiB WebAssembly pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimits {
    /// Initial (minimum) memory size in pages.
    pub min_pages: u32,
    /// Optional declared maximum memory size in pages.
    pub max_pages: Option<u32>,
}

/// Table element bounds in a WebAssembly module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableLimits {
    /// Initial (minimum) table elements.
    pub min_elements: u32,
    /// Optional maximum table elements.
    pub max_elements: Option<u32>,
}

/// Module-scoped global variable definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalDef {
    /// Global value type.
    pub val_type: ValType,
    /// Whether `global.set` is permitted.
    pub mutable: bool,
    /// Constant initial value.
    pub init: Value,
}

/// Descriptor for an imported external entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportKind {
    /// Imported function referencing a type index in `Module::types`.
    Func(u32),
    /// Imported table.
    Table(TableLimits),
    /// Imported linear memory.
    Memory(MemoryLimits),
    /// Imported global variable.
    Global {
        /// Global value type.
        val_type: ValType,
        /// Whether the global is mutable.
        mutable: bool,
    },
}

/// Single entry from the WebAssembly Import section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// External module namespace (e.g., `"env"`).
    pub module: String,
    /// External field name (e.g., `"host_log"`).
    pub field: String,
    /// Imported entity kind and signature/limits.
    pub kind: ImportKind,
}

/// Kind of exported module item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// Exported function (`0x00`).
    Func,
    /// Exported table (`0x01`).
    Table,
    /// Exported linear memory (`0x02`).
    Memory,
    /// Exported global (`0x03`).
    Global,
}

/// Single entry from the WebAssembly Export section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Exported symbol name.
    pub name: String,
    /// Exported entity kind.
    pub kind: ExportKind,
    /// Index in the corresponding index space.
    pub index: u32,
}

/// Active data segment copied into linear memory at instantiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSegment {
    /// Target memory index (always `0` in WebAssembly 1.0 MVP).
    pub memory_index: u32,
    /// Constant byte offset into linear memory.
    pub offset: u32,
    /// Raw bytes copied into linear memory.
    pub bytes: Vec<u8>,
}

/// Defined function body with non-parameter local declarations and instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncBody {
    /// Additional local variable types (zero-initialized on call).
    pub locals: Vec<ValType>,
    /// Flat WebAssembly instruction stream (excluding the trailing function `end`).
    pub instructions: Vec<Instruction>,
}

/// Core WebAssembly 1.0 instructions supported by the sandbox VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    /// `unreachable` (`0x00`)
    Unreachable,
    /// `nop` (`0x01`)
    Nop,
    /// `block` (`0x02`)
    Block(BlockType),
    /// `loop` (`0x03`)
    Loop(BlockType),
    /// `if` (`0x04`)
    If(BlockType),
    /// `else` (`0x05`)
    Else,
    /// `end` (`0x0B`)
    End,
    /// `br <label>` (`0x0C`)
    Br(u32),
    /// `br_if <label>` (`0x0D`)
    BrIf(u32),
    /// `return` (`0x0F`)
    Return,
    /// `call <func_idx>` (`0x10`)
    Call(u32),
    /// `drop` (`0x1A`)
    Drop,
    /// `select` (`0x1B`)
    Select,
    /// `local.get <idx>` (`0x20`)
    LocalGet(u32),
    /// `local.set <idx>` (`0x21`)
    LocalSet(u32),
    /// `local.tee <idx>` (`0x22`)
    LocalTee(u32),
    /// `global.get <idx>` (`0x23`)
    GlobalGet(u32),
    /// `global.set <idx>` (`0x24`)
    GlobalSet(u32),
    /// `i32.load` (`0x28`)
    I32Load {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i64.load` (`0x29`)
    I64Load {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i32.load8_s` (`0x2C`)
    I32Load8S {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i32.load8_u` (`0x2D`)
    I32Load8U {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i32.store` (`0x36`)
    I32Store {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i64.store` (`0x37`)
    I64Store {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `i32.store8` (`0x3A`)
    I32Store8 {
        /// Log2 alignment hint.
        align: u32,
        /// Constant byte offset added to base address.
        offset: u32,
    },
    /// `memory.size` (`0x3F 0x00`)
    MemorySize,
    /// `memory.grow` (`0x40 0x00`)
    MemoryGrow,
    /// `i32.const <val>` (`0x41`)
    I32Const(i32),
    /// `i64.const <val>` (`0x42`)
    I64Const(i64),
    /// `i32.eqz` (`0x45`)
    I32Eqz,
    /// `i32.eq` (`0x46`)
    I32Eq,
    /// `i32.ne` (`0x47`)
    I32Ne,
    /// `i32.lt_s` (`0x48`)
    I32LtS,
    /// `i32.lt_u` (`0x49`)
    I32LtU,
    /// `i32.gt_s` (`0x4A`)
    I32GtS,
    /// `i32.gt_u` (`0x4B`)
    I32GtU,
    /// `i32.le_s` (`0x4C`)
    I32LeS,
    /// `i32.le_u` (`0x4D`)
    I32LeU,
    /// `i32.ge_s` (`0x4E`)
    I32GeS,
    /// `i32.ge_u` (`0x4F`)
    I32GeU,
    /// `i64.eqz` (`0x50`)
    I64Eqz,
    /// `i64.eq` (`0x51`)
    I64Eq,
    /// `i64.ne` (`0x52`)
    I64Ne,
    /// `i64.lt_s` (`0x53`)
    I64LtS,
    /// `i64.lt_u` (`0x54`)
    I64LtU,
    /// `i64.gt_s` (`0x55`)
    I64GtS,
    /// `i64.gt_u` (`0x56`)
    I64GtU,
    /// `i64.le_s` (`0x57`)
    I64LeS,
    /// `i64.le_u` (`0x58`)
    I64LeU,
    /// `i64.ge_s` (`0x59`)
    I64GeS,
    /// `i64.ge_u` (`0x5A`)
    I64GeU,
    /// `i32.add` (`0x6A`)
    I32Add,
    /// `i32.sub` (`0x6B`)
    I32Sub,
    /// `i32.mul` (`0x6C`)
    I32Mul,
    /// `i32.div_s` (`0x6D`)
    I32DivS,
    /// `i32.div_u` (`0x6E`)
    I32DivU,
    /// `i32.rem_s` (`0x6F`)
    I32RemS,
    /// `i32.rem_u` (`0x70`)
    I32RemU,
    /// `i32.and` (`0x71`)
    I32And,
    /// `i32.or` (`0x72`)
    I32Or,
    /// `i32.xor` (`0x73`)
    I32Xor,
    /// `i32.shl` (`0x74`)
    I32Shl,
    /// `i32.shr_s` (`0x75`)
    I32ShrS,
    /// `i32.shr_u` (`0x76`)
    I32ShrU,
    /// `i64.add` (`0x7C`)
    I64Add,
    /// `i64.sub` (`0x7D`)
    I64Sub,
    /// `i64.mul` (`0x7E`)
    I64Mul,
    /// `i64.div_s` (`0x7F`)
    I64DivS,
    /// `i64.div_u` (`0x80`)
    I64DivU,
    /// `i64.rem_s` (`0x81`)
    I64RemS,
    /// `i64.rem_u` (`0x82`)
    I64RemU,
    /// `i64.and` (`0x83`)
    I64And,
    /// `i64.or` (`0x84`)
    I64Or,
    /// `i64.xor` (`0x85`)
    I64Xor,
    /// `i64.shl` (`0x86`)
    I64Shl,
    /// `i64.shr_s` (`0x87`)
    I64ShrS,
    /// `i64.shr_u` (`0x88`)
    I64ShrU,
    /// `i32.wrap_i64` (`0xA7`)
    I32WrapI64,
    /// `i64.extend_i32_s` (`0xAC`)
    I64ExtendI32S,
    /// `i64.extend_i32_u` (`0xAD`)
    I64ExtendI32U,
}

/// Decoded WebAssembly 1.0 module representation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    /// Function type table (Section 1).
    pub types: Vec<FuncType>,
    /// Imported external declarations (Section 2).
    pub imports: Vec<Import>,
    /// Type indices of module-defined functions (Section 3).
    pub functions: Vec<u32>,
    /// Table definitions (Section 4).
    pub tables: Vec<TableLimits>,
    /// Linear memory definitions (Section 5).
    pub memories: Vec<MemoryLimits>,
    /// Global variable definitions (Section 6).
    pub globals: Vec<GlobalDef>,
    /// Exported symbol table (Section 7).
    pub exports: Vec<Export>,
    /// Function bodies matching `functions` one-to-one (Section 10).
    pub bodies: Vec<FuncBody>,
    /// Active data segments (Section 11).
    pub data_segments: Vec<DataSegment>,
}

impl Module {
    /// Counts imported functions that occupy the low indices of the function space.
    pub fn imported_func_count(&self) -> usize {
        self.imports
            .iter()
            .filter(|imp| matches!(imp.kind, ImportKind::Func(_)))
            .count()
    }
}
