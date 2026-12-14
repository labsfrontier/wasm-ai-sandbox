//! Pure-Rust WebAssembly 1.0 binary/WAT codec, validator, and metered stack VM.

/// Standard WebAssembly 1.0 binary decoder and encoder (`\0asm\x01\0\0\0`).
pub mod binary;
/// Intermediate representation for WebAssembly 1.0 modules and instructions.
pub mod ir;
/// Structural, resource-ceiling, and host-import allowlist validator.
pub mod validate;
/// Fuel-metered, epoch-interrupted, memory- and stack-bounded WebAssembly 1.0 VM.
pub mod vm;
/// S-expression WebAssembly Text Format (`.wat`) lexer and parser.
pub mod wat;

pub use binary::{decode_wasm, encode_wasm};
pub use ir::{
    BlockType, DataSegment, Export, ExportKind, FuncBody, FuncType, GlobalDef, Import, ImportKind,
    Instruction, MemoryLimits, Module, TableLimits, WASM_MAGIC, WASM_PAGE_SIZE, WASM_VERSION,
};
pub use validate::{validate_module, ValidatedModule};
pub use wat::parse_wat;
