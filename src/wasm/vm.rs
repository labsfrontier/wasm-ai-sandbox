use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{SandboxError, StackKind, TrapKind};
use crate::policy::{ExecutionPolicy, ExecutionReport, ValType, Value};
use crate::wasm::ir::{BlockType, FuncType, ImportKind, Instruction, WASM_PAGE_SIZE};
use crate::wasm::validate::{HostBinding, ValidatedModule};

const EPOCH_CHECK_STRIDE: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelKind {
    Block,
    Loop,
    If,
}

#[derive(Debug, Clone, Copy)]
struct LabelFrame {
    kind: LabelKind,
    branch_arity: usize,
    stack_height: usize,
    start_pc: usize,
    end_pc: usize,
}

struct CallFrame {
    body_idx: usize,
    type_idx: u32,
    pc: usize,
    locals: Vec<Value>,
    value_base: usize,
    labels: Vec<LabelFrame>,
}

struct EpochGuard {
    epoch: Arc<AtomicU64>,
    epoch_deadline: u64,
    stop_state: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EpochGuard {
    fn start(timeout_ms: u64) -> Self {
        let tick_ms = (timeout_ms / 4).clamp(1, 10);
        let epoch_deadline = timeout_ms.div_ceil(tick_ms).max(1);
        let epoch = Arc::new(AtomicU64::new(0));
        let stop_state = Arc::new((Mutex::new(false), Condvar::new()));

        let thread_epoch = Arc::clone(&epoch);
        let thread_stop = Arc::clone(&stop_state);
        let handle = thread::Builder::new()
            .name("wasm-epoch-ticker".to_string())
            .spawn(move || {
                let (lock, cvar) = &*thread_stop;
                let interval = Duration::from_millis(tick_ms);
                let Ok(mut stopped) = lock.lock() else {
                    return;
                };
                while !*stopped {
                    match cvar.wait_timeout(stopped, interval) {
                        Ok((guard, _)) => {
                            stopped = guard;
                            if !*stopped {
                                thread_epoch.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .ok();

        Self {
            epoch,
            epoch_deadline,
            stop_state,
            handle,
        }
    }

    fn is_expired(&self) -> bool {
        self.epoch.load(Ordering::Relaxed) >= self.epoch_deadline
    }
}

impl Drop for EpochGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop_state;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Executes an exported function on a validated module inside an isolated VM instance.
pub fn execute_validated(
    validated: &ValidatedModule,
    func_name: &str,
    args: &[Value],
    policy: &ExecutionPolicy,
) -> Result<ExecutionReport, SandboxError> {
    let Some(&func_idx) = validated.exported_funcs.get(func_name) else {
        return Err(SandboxError::FunctionNotFound {
            name: func_name.to_string(),
        });
    };

    let func_type = lookup_func_type(validated, func_idx)?;
    check_args(args, func_type)?;

    if policy.timeout_ms == 0 {
        return Err(SandboxError::Timeout {
            elapsed_ms: 0,
            limit_ms: 0,
        });
    }
    if policy.max_fuel == 0 {
        return Err(SandboxError::FuelExhausted {
            consumed: 0,
            limit: 0,
        });
    }

    let started = Instant::now();
    let deadline = started + Duration::from_millis(policy.timeout_ms);
    let epoch_guard = EpochGuard::start(policy.timeout_ms);

    let mut vm = Vm::new(validated, policy, started, deadline, epoch_guard)?;
    vm.invoke_entry(func_idx, args)?;
    vm.run_loop()?;

    let elapsed = started.elapsed();
    let results = vm.value_stack;
    let output_bytes = vm.output_buf.len();
    let memory_bytes_used = vm.memory.len();
    let memory_pages = (memory_bytes_used / WASM_PAGE_SIZE) as u32;

    Ok(ExecutionReport {
        results,
        fuel_consumed: vm.fuel_consumed,
        fuel_remaining: policy.max_fuel.saturating_sub(vm.fuel_consumed),
        duration_ms: elapsed.as_millis() as u64,
        duration_us: elapsed.as_micros() as u64,
        captured_output: vm.output_buf,
        output_bytes,
        memory_bytes_used,
        memory_pages,
        peak_call_depth: vm.peak_call_depth,
        peak_value_stack: vm.peak_value_stack,
    })
}

struct Vm<'a> {
    validated: &'a ValidatedModule,
    policy: &'a ExecutionPolicy,
    memory: Vec<u8>,
    declared_max_pages: Option<u32>,
    globals: Vec<Value>,
    value_stack: Vec<Value>,
    call_stack: Vec<CallFrame>,
    output_buf: String,
    fuel_consumed: u64,
    peak_call_depth: usize,
    peak_value_stack: usize,
    started: Instant,
    deadline: Instant,
    epoch_guard: EpochGuard,
}

impl<'a> Vm<'a> {
    fn new(
        validated: &'a ValidatedModule,
        policy: &'a ExecutionPolicy,
        started: Instant,
        deadline: Instant,
        epoch_guard: EpochGuard,
    ) -> Result<Self, SandboxError> {
        let (initial_pages, declared_max_pages) = match validated.module.memories.first() {
            Some(m) => (m.min_pages, m.max_pages),
            None => (0, None),
        };
        let initial_bytes = (initial_pages as usize)
            .checked_mul(WASM_PAGE_SIZE)
            .unwrap_or(usize::MAX);
        if initial_bytes > policy.max_memory_bytes {
            return Err(SandboxError::MemoryLimitExceeded {
                requested_bytes: initial_bytes,
                limit_bytes: policy.max_memory_bytes,
            });
        }

        let mut memory = vec![0u8; initial_bytes];
        for seg in &validated.module.data_segments {
            let start = seg.offset as usize;
            let end = start.saturating_add(seg.bytes.len());
            if let Some(dst) = memory.get_mut(start..end) {
                dst.copy_from_slice(&seg.bytes);
            } else {
                return Err(SandboxError::MemoryOutOfBounds {
                    address: start,
                    len: seg.bytes.len(),
                    memory_size: memory.len(),
                });
            }
        }

        let globals = validated.module.globals.iter().map(|g| g.init).collect();

        Ok(Self {
            validated,
            policy,
            memory,
            declared_max_pages,
            globals,
            value_stack: Vec::with_capacity(64),
            call_stack: Vec::with_capacity(16),
            output_buf: String::new(),
            fuel_consumed: 0,
            peak_call_depth: 0,
            peak_value_stack: 0,
            started,
            deadline,
            epoch_guard,
        })
    }

    fn invoke_entry(&mut self, func_idx: u32, args: &[Value]) -> Result<(), SandboxError> {
        for &arg in args {
            self.push_value(arg)?;
        }
        self.call_function(func_idx)
    }

    fn run_loop(&mut self) -> Result<(), SandboxError> {
        while !self.call_stack.is_empty() {
            let (body_idx, pc) = match self.call_stack.last() {
                Some(frame) => (frame.body_idx, frame.pc),
                None => break,
            };

            let Some(body) = self.validated.module.bodies.get(body_idx) else {
                return Err(invalid("internal VM error: missing function body"));
            };

            if pc >= body.instructions.len() {
                self.return_from_frame()?;
                continue;
            }

            self.consume_fuel()?;
            if self.fuel_consumed.is_multiple_of(EPOCH_CHECK_STRIDE) {
                self.check_deadline()?;
            }

            let Some(&instr) = body.instructions.get(pc) else {
                return Err(invalid("internal VM error: invalid program counter"));
            };
            self.step(instr, body_idx, pc)?;
        }
        Ok(())
    }

    fn consume_fuel(&mut self) -> Result<(), SandboxError> {
        if self.fuel_consumed >= self.policy.max_fuel {
            return Err(SandboxError::FuelExhausted {
                consumed: self.fuel_consumed,
                limit: self.policy.max_fuel,
            });
        }
        self.fuel_consumed += 1;
        Ok(())
    }

    fn check_deadline(&self) -> Result<(), SandboxError> {
        let should_check_clock =
            self.epoch_guard.is_expired() || self.fuel_consumed.is_multiple_of(1024);
        if should_check_clock && Instant::now() >= self.deadline {
            return Err(SandboxError::Timeout {
                elapsed_ms: self.started.elapsed().as_millis() as u64,
                limit_ms: self.policy.timeout_ms,
            });
        }
        Ok(())
    }

    fn step(&mut self, instr: Instruction, body: usize, pc: usize) -> Result<(), SandboxError> {
        match instr {
            Instruction::Unreachable => {
                return Err(SandboxError::Trap {
                    kind: TrapKind::Unreachable,
                });
            }
            Instruction::Nop => self.advance_pc(pc + 1),
            Instruction::Block(bt) => self.enter_block(LabelKind::Block, bt, body, pc)?,
            Instruction::Loop(bt) => self.enter_block(LabelKind::Loop, bt, body, pc)?,
            Instruction::If(bt) => self.enter_if(bt, body, pc)?,
            Instruction::Else => self.handle_else(body, pc)?,
            Instruction::End => {
                if let Some(frame) = self.call_stack.last_mut() {
                    frame.labels.pop();
                    frame.pc = pc + 1;
                }
            }
            Instruction::Br(depth) => self.branch(depth)?,
            Instruction::BrIf(depth) => {
                let cond = self.pop_i32()?;
                if cond != 0 {
                    self.branch(depth)?;
                } else {
                    self.advance_pc(pc + 1);
                }
            }
            Instruction::Return => self.return_from_frame()?,
            Instruction::Call(target_idx) => {
                self.advance_pc(pc + 1);
                self.call_function(target_idx)?;
            }
            Instruction::Drop => {
                self.pop_value()?;
                self.advance_pc(pc + 1);
            }
            Instruction::Select => {
                let cond = self.pop_i32()?;
                let val2 = self.pop_value()?;
                let val1 = self.pop_value()?;
                if val1.val_type() != val2.val_type() {
                    return Err(invalid("select operands have mismatched types"));
                }
                self.push_value(if cond != 0 { val1 } else { val2 })?;
                self.advance_pc(pc + 1);
            }
            Instruction::LocalGet(idx) => {
                let val = self.get_local(idx)?;
                self.push_value(val)?;
                self.advance_pc(pc + 1);
            }
            Instruction::LocalSet(idx) => {
                let val = self.pop_value()?;
                self.set_local(idx, val)?;
                self.advance_pc(pc + 1);
            }
            Instruction::LocalTee(idx) => {
                let val = self.peek_value()?;
                self.set_local(idx, val)?;
                self.advance_pc(pc + 1);
            }
            Instruction::GlobalGet(idx) => {
                let Some(&val) = self.globals.get(idx as usize) else {
                    return Err(invalid("global index out of bounds"));
                };
                self.push_value(val)?;
                self.advance_pc(pc + 1);
            }
            Instruction::GlobalSet(idx) => {
                let val = self.pop_value()?;
                let Some(slot) = self.globals.get_mut(idx as usize) else {
                    return Err(invalid("global index out of bounds"));
                };
                if slot.val_type() != val.val_type() {
                    return Err(invalid("global.set value type mismatch"));
                }
                *slot = val;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Load { offset, .. } => {
                let base = self.pop_i32()?;
                let val = self.load_i32(base, offset)?;
                self.push_value(Value::I32(val))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I64Load { offset, .. } => {
                let base = self.pop_i32()?;
                let val = self.load_i64(base, offset)?;
                self.push_value(Value::I64(val))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Load8S { offset, .. } => {
                let base = self.pop_i32()?;
                let byte = self.load_u8(base, offset)?;
                self.push_value(Value::I32(i32::from(byte as i8)))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Load8U { offset, .. } => {
                let base = self.pop_i32()?;
                let byte = self.load_u8(base, offset)?;
                self.push_value(Value::I32(i32::from(byte)))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Store { offset, .. } => {
                let val = self.pop_i32()?;
                let base = self.pop_i32()?;
                self.store_bytes(base, offset, &val.to_le_bytes())?;
                self.advance_pc(pc + 1);
            }
            Instruction::I64Store { offset, .. } => {
                let val = self.pop_i64()?;
                let base = self.pop_i32()?;
                self.store_bytes(base, offset, &val.to_le_bytes())?;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Store8 { offset, .. } => {
                let val = self.pop_i32()?;
                let base = self.pop_i32()?;
                self.store_bytes(base, offset, &[val as u8])?;
                self.advance_pc(pc + 1);
            }
            Instruction::MemorySize => {
                let pages = (self.memory.len() / WASM_PAGE_SIZE) as i32;
                self.push_value(Value::I32(pages))?;
                self.advance_pc(pc + 1);
            }
            Instruction::MemoryGrow => {
                let delta = self.pop_i32()? as u32;
                let prev = self.grow_memory(delta)?;
                self.push_value(Value::I32(prev))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I32Const(v) => {
                self.push_value(Value::I32(v))?;
                self.advance_pc(pc + 1);
            }
            Instruction::I64Const(v) => {
                self.push_value(Value::I64(v))?;
                self.advance_pc(pc + 1);
            }
            _ => {
                self.step_numeric(instr)?;
                self.advance_pc(pc + 1);
            }
        }
        Ok(())
    }

    fn step_numeric(&mut self, instr: Instruction) -> Result<(), SandboxError> {
        match instr {
            Instruction::I32Eqz => {
                let a = self.pop_i32()?;
                self.push_value(Value::I32(i32::from(a == 0)))?;
            }
            Instruction::I32Eq => self.binop_i32(|a, b| Ok(i32::from(a == b)))?,
            Instruction::I32Ne => self.binop_i32(|a, b| Ok(i32::from(a != b)))?,
            Instruction::I32LtS => self.binop_i32(|a, b| Ok(i32::from(a < b)))?,
            Instruction::I32LtU => {
                self.binop_i32(|a, b| Ok(i32::from((a as u32) < (b as u32))))?;
            }
            Instruction::I32GtS => self.binop_i32(|a, b| Ok(i32::from(a > b)))?,
            Instruction::I32GtU => {
                self.binop_i32(|a, b| Ok(i32::from((a as u32) > (b as u32))))?;
            }
            Instruction::I32LeS => self.binop_i32(|a, b| Ok(i32::from(a <= b)))?,
            Instruction::I32LeU => {
                self.binop_i32(|a, b| Ok(i32::from((a as u32) <= (b as u32))))?;
            }
            Instruction::I32GeS => self.binop_i32(|a, b| Ok(i32::from(a >= b)))?,
            Instruction::I32GeU => {
                self.binop_i32(|a, b| Ok(i32::from((a as u32) >= (b as u32))))?;
            }
            Instruction::I64Eqz => {
                let a = self.pop_i64()?;
                self.push_value(Value::I32(i32::from(a == 0)))?;
            }
            Instruction::I64Eq => self.cmp_i64(|a, b| a == b)?,
            Instruction::I64Ne => self.cmp_i64(|a, b| a != b)?,
            Instruction::I64LtS => self.cmp_i64(|a, b| a < b)?,
            Instruction::I64LtU => self.cmp_i64(|a, b| (a as u64) < (b as u64))?,
            Instruction::I64GtS => self.cmp_i64(|a, b| a > b)?,
            Instruction::I64GtU => self.cmp_i64(|a, b| (a as u64) > (b as u64))?,
            Instruction::I64LeS => self.cmp_i64(|a, b| a <= b)?,
            Instruction::I64LeU => self.cmp_i64(|a, b| (a as u64) <= (b as u64))?,
            Instruction::I64GeS => self.cmp_i64(|a, b| a >= b)?,
            Instruction::I64GeU => self.cmp_i64(|a, b| (a as u64) >= (b as u64))?,
            Instruction::I32Add => self.binop_i32(|a, b| Ok(a.wrapping_add(b)))?,
            Instruction::I32Sub => self.binop_i32(|a, b| Ok(a.wrapping_sub(b)))?,
            Instruction::I32Mul => self.binop_i32(|a, b| Ok(a.wrapping_mul(b)))?,
            Instruction::I32DivS => self.binop_i32(checked_i32_div_s)?,
            Instruction::I32DivU => self.binop_i32(checked_i32_div_u)?,
            Instruction::I32RemS => self.binop_i32(checked_i32_rem_s)?,
            Instruction::I32RemU => self.binop_i32(checked_i32_rem_u)?,
            Instruction::I32And => self.binop_i32(|a, b| Ok(a & b))?,
            Instruction::I32Or => self.binop_i32(|a, b| Ok(a | b))?,
            Instruction::I32Xor => self.binop_i32(|a, b| Ok(a ^ b))?,
            Instruction::I32Shl => self.binop_i32(|a, b| Ok(a.wrapping_shl(b as u32)))?,
            Instruction::I32ShrS => self.binop_i32(|a, b| Ok(a.wrapping_shr(b as u32)))?,
            Instruction::I32ShrU => {
                self.binop_i32(|a, b| Ok(((a as u32).wrapping_shr(b as u32)) as i32))?;
            }
            Instruction::I64Add => self.binop_i64(|a, b| Ok(a.wrapping_add(b)))?,
            Instruction::I64Sub => self.binop_i64(|a, b| Ok(a.wrapping_sub(b)))?,
            Instruction::I64Mul => self.binop_i64(|a, b| Ok(a.wrapping_mul(b)))?,
            Instruction::I64DivS => self.binop_i64(checked_i64_div_s)?,
            Instruction::I64DivU => self.binop_i64(checked_i64_div_u)?,
            Instruction::I64RemS => self.binop_i64(checked_i64_rem_s)?,
            Instruction::I64RemU => self.binop_i64(checked_i64_rem_u)?,
            Instruction::I64And => self.binop_i64(|a, b| Ok(a & b))?,
            Instruction::I64Or => self.binop_i64(|a, b| Ok(a | b))?,
            Instruction::I64Xor => self.binop_i64(|a, b| Ok(a ^ b))?,
            Instruction::I64Shl => self.binop_i64(|a, b| Ok(a.wrapping_shl(b as u32)))?,
            Instruction::I64ShrS => self.binop_i64(|a, b| Ok(a.wrapping_shr(b as u32)))?,
            Instruction::I64ShrU => {
                self.binop_i64(|a, b| Ok(((a as u64).wrapping_shr(b as u32)) as i64))?;
            }
            Instruction::I32WrapI64 => {
                let v = self.pop_i64()?;
                self.push_value(Value::I32(v as i32))?;
            }
            Instruction::I64ExtendI32S => {
                let v = self.pop_i32()?;
                self.push_value(Value::I64(i64::from(v)))?;
            }
            Instruction::I64ExtendI32U => {
                let v = self.pop_i32()?;
                self.push_value(Value::I64(i64::from(v as u32)))?;
            }
            _ => return Err(invalid("unexpected instruction in numeric dispatcher")),
        }
        Ok(())
    }

    fn enter_block(
        &mut self,
        kind: LabelKind,
        bt: BlockType,
        body_idx: usize,
        pc: usize,
    ) -> Result<(), SandboxError> {
        let target = self
            .validated
            .jump_tables
            .get(body_idx)
            .and_then(|jt| jt.blocks.get(&pc))
            .copied()
            .ok_or_else(|| invalid("missing jump table target for block"))?;

        let branch_arity = match (kind, bt) {
            (LabelKind::Loop, _) => 0,
            (_, BlockType::Empty) => 0,
            (_, BlockType::Result(_)) => 1,
        };
        let stack_height = self.value_stack.len();
        if let Some(frame) = self.call_stack.last_mut() {
            frame.labels.push(LabelFrame {
                kind,
                branch_arity,
                stack_height,
                start_pc: pc,
                end_pc: target.end_pc,
            });
            frame.pc = pc + 1;
        }
        Ok(())
    }

    fn enter_if(&mut self, bt: BlockType, body: usize, pc: usize) -> Result<(), SandboxError> {
        let cond = self.pop_i32()?;
        let target = self
            .validated
            .jump_tables
            .get(body)
            .and_then(|jt| jt.blocks.get(&pc))
            .copied()
            .ok_or_else(|| invalid("missing jump table target for if"))?;

        let branch_arity = match bt {
            BlockType::Empty => 0,
            BlockType::Result(_) => 1,
        };
        let stack_height = self.value_stack.len();

        if let Some(frame) = self.call_stack.last_mut() {
            if cond != 0 {
                frame.labels.push(LabelFrame {
                    kind: LabelKind::If,
                    branch_arity,
                    stack_height,
                    start_pc: pc,
                    end_pc: target.end_pc,
                });
                frame.pc = pc + 1;
            } else if let Some(else_pc) = target.else_pc {
                frame.labels.push(LabelFrame {
                    kind: LabelKind::If,
                    branch_arity,
                    stack_height,
                    start_pc: pc,
                    end_pc: target.end_pc,
                });
                frame.pc = else_pc + 1;
            } else {
                frame.pc = target.end_pc + 1;
            }
        }
        Ok(())
    }

    fn handle_else(&mut self, body_idx: usize, pc: usize) -> Result<(), SandboxError> {
        let end_pc = self
            .validated
            .jump_tables
            .get(body_idx)
            .and_then(|jt| jt.else_ends.get(&pc))
            .copied()
            .ok_or_else(|| invalid("missing jump table target for else"))?;
        if let Some(frame) = self.call_stack.last_mut() {
            frame.labels.pop();
            frame.pc = end_pc + 1;
        }
        Ok(())
    }

    fn branch(&mut self, depth: u32) -> Result<(), SandboxError> {
        let label_len = self.call_stack.last().map_or(0, |f| f.labels.len());
        let depth_usize = depth as usize;
        if depth_usize == label_len {
            return self.return_from_frame();
        }
        if depth_usize > label_len {
            return Err(invalid("branch target exceeds label stack"));
        }

        let target_idx = label_len - 1 - depth_usize;
        let target = self
            .call_stack
            .last()
            .and_then(|f| f.labels.get(target_idx))
            .copied()
            .ok_or_else(|| invalid("missing branch label frame"))?;

        let mut carried = Vec::with_capacity(target.branch_arity);
        for _ in 0..target.branch_arity {
            carried.push(self.pop_value()?);
        }
        carried.reverse();

        if self.value_stack.len() < target.stack_height {
            return Err(invalid("value stack underflow on branch"));
        }
        self.value_stack.truncate(target.stack_height);
        for val in carried {
            self.push_value(val)?;
        }

        if let Some(frame) = self.call_stack.last_mut() {
            if target.kind == LabelKind::Loop {
                frame.labels.truncate(target_idx + 1);
                frame.pc = target.start_pc + 1;
            } else {
                frame.labels.truncate(target_idx);
                frame.pc = target.end_pc + 1;
            }
        }
        Ok(())
    }

    fn call_function(&mut self, func_idx: u32) -> Result<(), SandboxError> {
        let imported_count = self.validated.host_imports.len();
        if (func_idx as usize) < imported_count {
            let Some(&binding) = self.validated.host_imports.get(func_idx as usize) else {
                return Err(invalid("missing host binding"));
            };
            return self.invoke_host(binding);
        }

        if self.call_stack.len() >= self.policy.max_call_depth {
            return Err(SandboxError::StackOverflow {
                kind: StackKind::Call,
                limit: self.policy.max_call_depth,
            });
        }

        let body_idx = (func_idx as usize) - imported_count;
        let Some(&type_idx) = self.validated.module.functions.get(body_idx) else {
            return Err(invalid("call target function index out of bounds"));
        };
        let Some(ft) = self.validated.module.types.get(type_idx as usize) else {
            return Err(invalid("call target type index out of bounds"));
        };
        let Some(body) = self.validated.module.bodies.get(body_idx) else {
            return Err(invalid("call target body missing"));
        };

        let mut params = Vec::with_capacity(ft.params.len());
        for &expected_ty in ft.params.iter().rev() {
            let v = self.pop_value()?;
            if v.val_type() != expected_ty {
                return Err(SandboxError::SignatureMismatch {
                    expected: expected_ty.to_string(),
                    actual: v.val_type().to_string(),
                });
            }
            params.push(v);
        }
        params.reverse();

        let mut locals = Vec::with_capacity(params.len() + body.locals.len());
        locals.extend(params);
        for &ty in &body.locals {
            locals.push(zero_value(ty));
        }

        let value_base = self.value_stack.len();
        self.call_stack.push(CallFrame {
            body_idx,
            type_idx,
            pc: 0,
            locals,
            value_base,
            labels: Vec::new(),
        });
        if self.call_stack.len() > self.peak_call_depth {
            self.peak_call_depth = self.call_stack.len();
        }
        Ok(())
    }

    fn return_from_frame(&mut self) -> Result<(), SandboxError> {
        let Some(frame) = self.call_stack.pop() else {
            return Ok(());
        };
        let Some(ft) = self.validated.module.types.get(frame.type_idx as usize) else {
            return Err(invalid("missing function signature on return"));
        };

        let mut results = Vec::with_capacity(ft.results.len());
        for &expected_ty in ft.results.iter().rev() {
            let v = self.pop_value()?;
            if v.val_type() != expected_ty {
                return Err(SandboxError::SignatureMismatch {
                    expected: expected_ty.to_string(),
                    actual: v.val_type().to_string(),
                });
            }
            results.push(v);
        }
        results.reverse();

        if self.value_stack.len() < frame.value_base {
            return Err(invalid("value stack underflow on return"));
        }
        self.value_stack.truncate(frame.value_base);
        for val in results {
            self.push_value(val)?;
        }
        Ok(())
    }

    fn invoke_host(&mut self, binding: HostBinding) -> Result<(), SandboxError> {
        self.consume_fuel()?;
        self.check_deadline()?;
        match binding {
            HostBinding::HostLog => {
                let len = self.pop_i32()? as u32 as usize;
                let ptr = self.pop_i32()?;
                let range = effective_range(ptr, 0, len, self.memory.len())?;
                let Some(slice) = self.memory.get(range) else {
                    return Err(SandboxError::MemoryOutOfBounds {
                        address: ptr as u32 as usize,
                        len,
                        memory_size: self.memory.len(),
                    });
                };

                let attempted_bytes = self
                    .output_buf
                    .len()
                    .checked_add(slice.len())
                    .unwrap_or(usize::MAX);
                if attempted_bytes > self.policy.max_output_bytes {
                    return Err(SandboxError::OutputLimitExceeded {
                        attempted_bytes,
                        limit_bytes: self.policy.max_output_bytes,
                    });
                }

                let text = std::str::from_utf8(slice).map_err(|_| SandboxError::Trap {
                    kind: TrapKind::InvalidUtf8HostLog,
                })?;
                self.output_buf.push_str(text);
                Ok(())
            }
        }
    }

    fn grow_memory(&mut self, delta: u32) -> Result<i32, SandboxError> {
        let current_pages = (self.memory.len() / WASM_PAGE_SIZE) as u32;
        let new_pages = current_pages.checked_add(delta);
        let requested_bytes = new_pages
            .and_then(|p| (p as usize).checked_mul(WASM_PAGE_SIZE));

        let Some(new_bytes) = requested_bytes else {
            return Err(SandboxError::MemoryLimitExceeded {
                requested_bytes: usize::MAX,
                limit_bytes: self.policy.max_memory_bytes,
            });
        };
        if new_bytes > self.policy.max_memory_bytes {
            return Err(SandboxError::MemoryLimitExceeded {
                requested_bytes: new_bytes,
                limit_bytes: self.policy.max_memory_bytes,
            });
        }
        if let (Some(max_p), Some(np)) = (self.declared_max_pages, new_pages) {
            if np > max_p {
                return Ok(-1);
            }
        }
        self.memory.resize(new_bytes, 0);
        Ok(current_pages as i32)
    }

    fn load_u8(&self, base: i32, offset: u32) -> Result<u8, SandboxError> {
        let range = effective_range(base, offset, 1, self.memory.len())?;
        self.memory
            .get(range.start)
            .copied()
            .ok_or(SandboxError::MemoryOutOfBounds {
                address: range.start,
                len: 1,
                memory_size: self.memory.len(),
            })
    }

    fn load_i32(&self, base: i32, offset: u32) -> Result<i32, SandboxError> {
        let range = effective_range(base, offset, 4, self.memory.len())?;
        let Some(slice) = self.memory.get(range.clone()) else {
            return Err(SandboxError::MemoryOutOfBounds {
                address: range.start,
                len: 4,
                memory_size: self.memory.len(),
            });
        };
        let bytes: [u8; 4] = slice.try_into().map_err(|_| invalid("i32 load slice error"))?;
        Ok(i32::from_le_bytes(bytes))
    }

    fn load_i64(&self, base: i32, offset: u32) -> Result<i64, SandboxError> {
        let range = effective_range(base, offset, 8, self.memory.len())?;
        let Some(slice) = self.memory.get(range.clone()) else {
            return Err(SandboxError::MemoryOutOfBounds {
                address: range.start,
                len: 8,
                memory_size: self.memory.len(),
            });
        };
        let bytes: [u8; 8] = slice.try_into().map_err(|_| invalid("i64 load slice error"))?;
        Ok(i64::from_le_bytes(bytes))
    }

    fn store_bytes(&mut self, base: i32, offset: u32, data: &[u8]) -> Result<(), SandboxError> {
        let mem_len = self.memory.len();
        let range = effective_range(base, offset, data.len(), mem_len)?;
        let Some(dst) = self.memory.get_mut(range.clone()) else {
            return Err(SandboxError::MemoryOutOfBounds {
                address: range.start,
                len: data.len(),
                memory_size: mem_len,
            });
        };
        dst.copy_from_slice(data);
        Ok(())
    }

    fn advance_pc(&mut self, next_pc: usize) {
        if let Some(frame) = self.call_stack.last_mut() {
            frame.pc = next_pc;
        }
    }

    fn get_local(&self, idx: u32) -> Result<Value, SandboxError> {
        self.call_stack
            .last()
            .and_then(|f| f.locals.get(idx as usize))
            .copied()
            .ok_or_else(|| invalid("local index out of bounds"))
    }

    fn set_local(&mut self, idx: u32, val: Value) -> Result<(), SandboxError> {
        let Some(slot) = self
            .call_stack
            .last_mut()
            .and_then(|f| f.locals.get_mut(idx as usize))
        else {
            return Err(invalid("local index out of bounds"));
        };
        if slot.val_type() != val.val_type() {
            return Err(invalid("local.set type mismatch"));
        }
        *slot = val;
        Ok(())
    }

    fn push_value(&mut self, val: Value) -> Result<(), SandboxError> {
        if self.value_stack.len() >= self.policy.max_value_stack {
            return Err(SandboxError::StackOverflow {
                kind: StackKind::Value,
                limit: self.policy.max_value_stack,
            });
        }
        self.value_stack.push(val);
        if self.value_stack.len() > self.peak_value_stack {
            self.peak_value_stack = self.value_stack.len();
        }
        Ok(())
    }

    fn pop_value(&mut self) -> Result<Value, SandboxError> {
        self.value_stack
            .pop()
            .ok_or_else(|| invalid("operand value stack underflow"))
    }

    fn peek_value(&self) -> Result<Value, SandboxError> {
        self.value_stack
            .last()
            .copied()
            .ok_or_else(|| invalid("operand value stack underflow"))
    }

    fn pop_i32(&mut self) -> Result<i32, SandboxError> {
        match self.pop_value()? {
            Value::I32(v) => Ok(v),
            other => Err(SandboxError::SignatureMismatch {
                expected: "i32".to_string(),
                actual: other.val_type().to_string(),
            }),
        }
    }

    fn pop_i64(&mut self) -> Result<i64, SandboxError> {
        match self.pop_value()? {
            Value::I64(v) => Ok(v),
            other => Err(SandboxError::SignatureMismatch {
                expected: "i64".to_string(),
                actual: other.val_type().to_string(),
            }),
        }
    }

    fn binop_i32<F>(&mut self, op: F) -> Result<(), SandboxError>
    where
        F: FnOnce(i32, i32) -> Result<i32, SandboxError>,
    {
        let rhs = self.pop_i32()?;
        let lhs = self.pop_i32()?;
        let out = op(lhs, rhs)?;
        self.push_value(Value::I32(out))
    }

    fn binop_i64<F>(&mut self, op: F) -> Result<(), SandboxError>
    where
        F: FnOnce(i64, i64) -> Result<i64, SandboxError>,
    {
        let rhs = self.pop_i64()?;
        let lhs = self.pop_i64()?;
        let out = op(lhs, rhs)?;
        self.push_value(Value::I64(out))
    }

    fn cmp_i64<F>(&mut self, op: F) -> Result<(), SandboxError>
    where
        F: FnOnce(i64, i64) -> bool,
    {
        let rhs = self.pop_i64()?;
        let lhs = self.pop_i64()?;
        self.push_value(Value::I32(i32::from(op(lhs, rhs))))
    }
}

fn lookup_func_type(validated: &ValidatedModule, idx: u32) -> Result<&FuncType, SandboxError> {
    let imported_count = validated.host_imports.len();
    let type_idx = if (idx as usize) < imported_count {
        let mut seen = 0usize;
        let mut found = None;
        for imp in &validated.module.imports {
            if let ImportKind::Func(ti) = imp.kind {
                if seen == idx as usize {
                    found = Some(ti);
                    break;
                }
                seen += 1;
            }
        }
        found.ok_or_else(|| invalid("imported function type missing"))?
    } else {
        let body_idx = (idx as usize) - imported_count;
        validated
            .module
            .functions
            .get(body_idx)
            .copied()
            .ok_or_else(|| invalid("function index out of bounds"))?
    };

    validated
        .module
        .types
        .get(type_idx as usize)
        .ok_or_else(|| invalid("function type index out of bounds"))
}

fn check_args(args: &[Value], ft: &FuncType) -> Result<(), SandboxError> {
    if args.len() != ft.params.len() {
        return Err(SandboxError::SignatureMismatch {
            expected: ft.to_string(),
            actual: format_arg_types(args),
        });
    }
    for (arg, &expected) in args.iter().zip(&ft.params) {
        if arg.val_type() != expected {
            return Err(SandboxError::SignatureMismatch {
                expected: ft.to_string(),
                actual: format_arg_types(args),
            });
        }
    }
    Ok(())
}

fn format_arg_types(args: &[Value]) -> String {
    let mut s = String::from("(");
    for (idx, v) in args.iter().enumerate() {
        if idx > 0 {
            s.push_str(", ");
        }
        s.push_str(&v.val_type().to_string());
    }
    s.push(')');
    s
}

fn effective_range(
    base: i32,
    offset: u32,
    len: usize,
    memory_size: usize,
) -> Result<Range<usize>, SandboxError> {
    let addr = (base as u32 as usize)
        .checked_add(offset as usize)
        .ok_or(SandboxError::MemoryOutOfBounds {
            address: usize::MAX,
            len,
            memory_size,
        })?;
    let end = addr.checked_add(len).ok_or(SandboxError::MemoryOutOfBounds {
        address: addr,
        len,
        memory_size,
    })?;
    if end > memory_size {
        return Err(SandboxError::MemoryOutOfBounds {
            address: addr,
            len,
            memory_size,
        });
    }
    Ok(addr..end)
}

fn zero_value(ty: ValType) -> Value {
    match ty {
        ValType::I32 => Value::I32(0),
        ValType::I64 => Value::I64(0),
    }
}

fn checked_i32_div_s(a: i32, b: i32) -> Result<i32, SandboxError> {
    if b == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    if a == i32::MIN && b == -1 {
        return Err(SandboxError::Trap {
            kind: TrapKind::IntegerOverflow,
        });
    }
    Ok(a.wrapping_div(b))
}

fn checked_i32_div_u(a: i32, b: i32) -> Result<i32, SandboxError> {
    let divisor = b as u32;
    if divisor == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    Ok(((a as u32) / divisor) as i32)
}

fn checked_i32_rem_s(a: i32, b: i32) -> Result<i32, SandboxError> {
    if b == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    if a == i32::MIN && b == -1 {
        return Ok(0);
    }
    Ok(a.wrapping_rem(b))
}

fn checked_i32_rem_u(a: i32, b: i32) -> Result<i32, SandboxError> {
    let divisor = b as u32;
    if divisor == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    Ok(((a as u32) % divisor) as i32)
}

fn checked_i64_div_s(a: i64, b: i64) -> Result<i64, SandboxError> {
    if b == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    if a == i64::MIN && b == -1 {
        return Err(SandboxError::Trap {
            kind: TrapKind::IntegerOverflow,
        });
    }
    Ok(a.wrapping_div(b))
}

fn checked_i64_div_u(a: i64, b: i64) -> Result<i64, SandboxError> {
    let divisor = b as u64;
    if divisor == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    Ok(((a as u64) / divisor) as i64)
}

fn checked_i64_rem_s(a: i64, b: i64) -> Result<i64, SandboxError> {
    if b == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    if a == i64::MIN && b == -1 {
        return Ok(0);
    }
    Ok(a.wrapping_rem(b))
}

fn checked_i64_rem_u(a: i64, b: i64) -> Result<i64, SandboxError> {
    let divisor = b as u64;
    if divisor == 0 {
        return Err(SandboxError::Trap {
            kind: TrapKind::DivisionByZero,
        });
    }
    Ok(((a as u64) % divisor) as i64)
}

fn invalid(reason: &str) -> SandboxError {
    SandboxError::InvalidModule {
        reason: reason.to_string(),
    }
}
