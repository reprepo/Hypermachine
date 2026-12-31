//! Level-3 Cranelift JIT hot-block compiler for RV64I/M/C basic blocks.
//!
//! Compiles hot physical basic blocks (after [`HOT_THRESHOLD`] hits) into native host
//! machine code via Cranelift with a single-pointer C ABI (`*mut JitCtx`) that works
//! identically on both System V AMD64 (Linux) and Win64 (Windows).
//!
//! Complex instructions (CSRs, traps, floating-point, atomics, division/remainder,
//! MMU-translated memory ops, or out-of-DRAM / MMIO accesses) seamlessly fall back
//! to the interpreter / block cache with 100% exact architectural semantics.

/// Number of executions of a physical basic block before Cranelift compiles it.
pub const HOT_THRESHOLD: u32 = 16;

/// Maximum number of consecutive RV64 instructions compiled into a single JIT block.
pub const MAX_JIT_BLOCK_INSNS: usize = 64;

/// Maximum compiled blocks retained before reclaiming executable memory via invalidation.
pub const MAX_COMPILED_BLOCKS: usize = 4096;

/// Execution context passed by pointer (`*mut JitCtx`) to every JIT-compiled block.
///
/// Using a single pointer argument gives an identical 1-register C ABI on both
/// System V AMD64 (Linux) and Win64 (Windows).
#[repr(C)]
pub struct JitCtx {
    /// Guest general-purpose registers `x0..x31` (`x[0]` is always kept 0).
    pub x: [u64; 32],
    /// On entry: starting virtual PC; on exit: next virtual PC (or bailout instruction PC).
    pub pc: u64,
    /// Number of guest instructions retired by the JIT block before returning.
    pub retired: u64,
    /// Host pointer to guest DRAM (`SystemBus::dram.as_mut_ptr()`).
    pub dram_ptr: *mut u8,
    /// Guest DRAM size in bytes (`SystemBus::dram.len() as u64`).
    pub dram_len: u64,
    /// Physical base address of guest DRAM (`memmap::DRAM_BASE`).
    pub dram_base: u64,
}

/// Entry-point signature of a JIT-compiled RV64 basic block.
///
/// Return value:
/// - `0`: block completed cleanly; `ctx.pc` is the next virtual PC and `ctx.retired` is the
///   exact number of instructions retired.
/// - `1`: early bailout (e.g., an out-of-DRAM / MMIO load or store); `ctx.retired` instructions
///   prior to `ctx.pc` have committed and the caller should execute the instruction at `ctx.pc`
///   through the interpreter.
pub type JitBlockFn = unsafe extern "C" fn(*mut JitCtx) -> u64;

/// Handle to a compiled native basic block.
#[derive(Debug, Clone, Copy)]
pub struct CompiledBlock {
    pub func: JitBlockFn,
    pub insn_count: u32,
}

// ============================================================================
// Cranelift-backed JIT Engine (`feature = "jit"`)
// ============================================================================

#[cfg(feature = "jit")]
mod backend {
    use std::collections::HashMap;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use cranelift_codegen::ir::condcodes::IntCC;
    use cranelift_codegen::ir::{types, AbiParam, InstBuilder, MemFlags, Value};
    use cranelift_codegen::settings::{self, Configurable};
    use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
    use cranelift_jit::{JITBuilder, JITModule};
    use cranelift_module::{default_libcall_names, Module};

    use super::{
        CompiledBlock, JitBlockFn, JitCtx, HOT_THRESHOLD, MAX_COMPILED_BLOCKS, MAX_JIT_BLOCK_INSNS,
    };
    use crate::bus::SystemBus;
    use crate::decode::{decode_16, decode_32, DecodedInsn, Insn};

    const OFF_X: i32 = core::mem::offset_of!(JitCtx, x) as i32;
    const OFF_PC: i32 = core::mem::offset_of!(JitCtx, pc) as i32;
    const OFF_RETIRED: i32 = core::mem::offset_of!(JitCtx, retired) as i32;
    const OFF_DRAM_PTR: i32 = core::mem::offset_of!(JitCtx, dram_ptr) as i32;
    const OFF_DRAM_LEN: i32 = core::mem::offset_of!(JitCtx, dram_len) as i32;
    const OFF_DRAM_BASE: i32 = core::mem::offset_of!(JitCtx, dram_base) as i32;

    const DUMMY_INSN: DecodedInsn = DecodedInsn {
        op: Insn::Illegal,
        raw: 0,
        len: 4,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct JitKey {
        paddr: u64,
        allow_mem: bool,
    }

    enum CompileOutcome {
        Compiled(CompiledBlock),
        Uncompilable,
        FatalAllocError,
    }

    /// Cranelift JIT hot-block compiler with graceful fallback on allocation/policy failure.
    pub struct JitEngine {
        module: Option<JITModule>,
        fb_ctx: FunctionBuilderContext,
        hot_counts: HashMap<JitKey, u32>,
        compiled: HashMap<JitKey, Option<CompiledBlock>>,
        compiled_count: usize,
        disabled: bool,
    }

    impl Default for JitEngine {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for JitEngine {
        fn drop(&mut self) {
            self.compiled.clear();
            self.compiled_count = 0;
            if let Some(module) = self.module.take() {
                // SAFETY: All function pointers were stored exclusively in `self.compiled`,
                // which has been cleared, and no compiled function can be executing during Drop.
                unsafe {
                    module.free_memory();
                }
            }
        }
    }

    impl JitEngine {
        /// Creates a new Cranelift JIT engine.
        ///
        /// Never panics: if the host ISA is unsupported or JIT initialization fails, the engine
        /// gracefully disables itself and callers fall back to `BlockCache` / `Interpreter`.
        pub fn new() -> Self {
            let module = create_jit_module();
            let disabled = module.is_none();
            Self {
                module,
                fb_ctx: FunctionBuilderContext::new(),
                hot_counts: HashMap::new(),
                compiled: HashMap::new(),
                compiled_count: 0,
                disabled,
            }
        }

        /// Returns `true` if Cranelift JIT compilation is active and available at runtime.
        #[inline]
        pub fn is_available(&self) -> bool {
            !self.disabled
        }

        /// Returns the number of currently compiled native basic blocks.
        #[inline]
        pub fn compiled_blocks(&self) -> usize {
            self.compiled_count
        }

        /// Invalidates all compiled blocks and frees JIT code memory.
        ///
        /// Invoked on `FENCE.I`, `SFENCE.VMA`, `Cpu::reset()`, and `Cpu::restore()`.
        pub fn invalidate_all(&mut self) {
            self.hot_counts.clear();
            self.compiled.clear();
            self.compiled_count = 0;
            if let Some(module) = self.module.take() {
                // SAFETY: All function pointers from `module` have been cleared above and
                // no JIT block is currently executing while `&mut self` is held.
                unsafe {
                    module.free_memory();
                }
            }
            if !self.disabled {
                self.module = create_jit_module();
                if self.module.is_none() {
                    self.disabled = true;
                }
            }
        }

        fn disable_and_free(&mut self) {
            self.disabled = true;
            self.hot_counts.clear();
            self.compiled.clear();
            self.compiled_count = 0;
            if let Some(module) = self.module.take() {
                // SAFETY: All function pointers cleared and `&mut self` guarantees exclusivity.
                unsafe {
                    module.free_memory();
                }
            }
        }

        /// Looks up a compiled native block at physical DRAM address `paddr`, or compiles it
        /// once its execution count reaches [`HOT_THRESHOLD`].
        ///
        /// `allow_mem` may be `true` only when data memory accesses bypass Sv39 MMU translation
        /// (`satp.mode == Bare` or Machine mode with `mstatus.MPRV == 0`) on a little-endian host.
        #[inline]
        pub fn lookup_or_compile(
            &mut self,
            paddr: u64,
            allow_mem: bool,
            bus: &SystemBus,
        ) -> Option<CompiledBlock> {
            if self.disabled {
                return None;
            }

            let allow_mem = allow_mem && cfg!(target_endian = "little");
            let key = JitKey { paddr, allow_mem };

            if let Some(&entry) = self.compiled.get(&key) {
                return entry;
            }

            let hits = self.hot_counts.entry(key).or_insert(0);
            *hits = hits.saturating_add(1);
            if *hits < HOT_THRESHOLD {
                return None;
            }

            if self.compiled_count >= MAX_COMPILED_BLOCKS {
                self.invalidate_all();
                if self.disabled {
                    return None;
                }
            }

            if self.module.is_none() {
                self.module = create_jit_module();
                if self.module.is_none() {
                    self.disabled = true;
                    return None;
                }
            }

            let mut insn_buf = [DUMMY_INSN; MAX_JIT_BLOCK_INSNS];
            let count = scan_jit_block(paddr, allow_mem, bus, &mut insn_buf);
            if count == 0 {
                self.compiled.insert(key, None);
                return None;
            }

            let outcome = {
                let module = self.module.as_mut().expect("module initialized above");
                compile_ir_block(module, &mut self.fb_ctx, &insn_buf[..count])
            };

            match outcome {
                CompileOutcome::Compiled(block) => {
                    self.compiled.insert(key, Some(block));
                    self.compiled_count += 1;
                    Some(block)
                }
                CompileOutcome::Uncompilable => {
                    self.compiled.insert(key, None);
                    None
                }
                CompileOutcome::FatalAllocError => {
                    self.disable_and_free();
                    None
                }
            }
        }
    }

    fn create_jit_module() -> Option<JITModule> {
        if !cfg!(target_pointer_width = "64") {
            return None;
        }

        let mut flag_builder = settings::builder();
        flag_builder.set("opt_level", "speed").ok()?;
        flag_builder.set("use_colocated_libcalls", "false").ok()?;
        flag_builder.set("is_pic", "false").ok()?;

        let isa_builder = cranelift_native::builder().ok()?;
        let isa = isa_builder.finish(settings::Flags::new(flag_builder)).ok()?;

        let builder = JITBuilder::with_isa(isa, default_libcall_names());
        let module = catch_unwind(AssertUnwindSafe(|| JITModule::new(builder))).ok()?;

        if module.target_config().pointer_type() != types::I64 {
            // SAFETY: No functions have been declared or finalized in this fresh module.
            unsafe {
                module.free_memory();
            }
            return None;
        }

        Some(module)
    }

    /// Returns `true` if `op` can be translated directly into native Cranelift IR.
    #[inline]
    fn is_jit_supported(op: Insn, allow_mem: bool) -> bool {
        match op {
            // RV64I upper / control-flow
            Insn::Lui { .. }
            | Insn::Auipc { .. }
            | Insn::Jal { .. }
            | Insn::Jalr { .. }
            | Insn::Beq { .. }
            | Insn::Bne { .. }
            | Insn::Blt { .. }
            | Insn::Bge { .. }
            | Insn::Bltu { .. }
            | Insn::Bgeu { .. }
            // RV64I ALU immediate
            | Insn::Addi { .. }
            | Insn::Slti { .. }
            | Insn::Sltiu { .. }
            | Insn::Xori { .. }
            | Insn::Ori { .. }
            | Insn::Andi { .. }
            | Insn::Slli { .. }
            | Insn::Srli { .. }
            | Insn::Srai { .. }
            | Insn::Addiw { .. }
            | Insn::Slliw { .. }
            | Insn::Srliw { .. }
            | Insn::Sraiw { .. }
            // RV64I ALU register
            | Insn::Add { .. }
            | Insn::Sub { .. }
            | Insn::Sll { .. }
            | Insn::Slt { .. }
            | Insn::Sltu { .. }
            | Insn::Xor { .. }
            | Insn::Srl { .. }
            | Insn::Sra { .. }
            | Insn::Or { .. }
            | Insn::And { .. }
            | Insn::Addw { .. }
            | Insn::Subw { .. }
            | Insn::Sllw { .. }
            | Insn::Srlw { .. }
            | Insn::Sraw { .. }
            // RV64M multiply
            | Insn::Mul { .. }
            | Insn::Mulh { .. }
            | Insn::Mulhsu { .. }
            | Insn::Mulhu { .. }
            | Insn::Mulw { .. }
            // Single-hart ordering fence is a no-op
            | Insn::Fence => true,

            // Bare-mode direct DRAM loads/stores with runtime bounds checks
            Insn::Lb { .. }
            | Insn::Lh { .. }
            | Insn::Lw { .. }
            | Insn::Ld { .. }
            | Insn::Lbu { .. }
            | Insn::Lhu { .. }
            | Insn::Lwu { .. }
            | Insn::Sb { .. }
            | Insn::Sh { .. }
            | Insn::Sw { .. }
            | Insn::Sd { .. } => allow_mem,

            _ => false,
        }
    }

    #[inline]
    fn is_jit_terminator(op: Insn) -> bool {
        matches!(
            op,
            Insn::Jal { .. }
                | Insn::Jalr { .. }
                | Insn::Beq { .. }
                | Insn::Bne { .. }
                | Insn::Blt { .. }
                | Insn::Bge { .. }
                | Insn::Bltu { .. }
                | Insn::Bgeu { .. }
        )
    }

    /// Scans up to [`MAX_JIT_BLOCK_INSNS`] supported instructions within a single 4 KiB DRAM page.
    fn scan_jit_block(
        paddr: u64,
        allow_mem: bool,
        bus: &SystemBus,
        out: &mut [DecodedInsn; MAX_JIT_BLOCK_INSNS],
    ) -> usize {
        if bus.dram_offset(paddr, 2).is_none() {
            return 0;
        }

        let page_end = (paddr & !0xFFF) + 0x1000;
        let mut cur_paddr = paddr;
        let mut count = 0usize;

        while count < MAX_JIT_BLOCK_INSNS && cur_paddr < page_end {
            let off = match bus.dram_offset(cur_paddr, 2) {
                Some(o) => o,
                None => break,
            };
            let lo = u16::from_le_bytes([bus.dram[off], bus.dram[off + 1]]);
            let (decoded, next_paddr) = if (lo & 0x3) != 0x3 {
                (decode_16(lo), cur_paddr + 2)
            } else {
                if cur_paddr + 4 > page_end {
                    break;
                }
                let off4 = match bus.dram_offset(cur_paddr, 4) {
                    Some(o) => o,
                    None => break,
                };
                let insn32 = u32::from_le_bytes([
                    bus.dram[off4],
                    bus.dram[off4 + 1],
                    bus.dram[off4 + 2],
                    bus.dram[off4 + 3],
                ]);
                (decode_32(insn32, insn32, 4), cur_paddr + 4)
            };

            if !is_jit_supported(decoded.op, allow_mem) {
                break;
            }

            out[count] = decoded;
            count += 1;
            cur_paddr = next_paddr;

            if is_jit_terminator(decoded.op) {
                break;
            }
        }

        count
    }

    fn compile_ir_block(
        module: &mut JITModule,
        fb_ctx: &mut FunctionBuilderContext,
        insns: &[DecodedInsn],
    ) -> CompileOutcome {
        let mut sig = module.make_signature();
        sig.params.push(AbiParam::new(types::I64)); // *mut JitCtx
        sig.returns.push(AbiParam::new(types::I64)); // 0 = ok, 1 = bailout

        let func_id = match module.declare_anonymous_function(&sig) {
            Ok(id) => id,
            Err(_) => return CompileOutcome::Uncompilable,
        };

        let mut ctx = module.make_context();
        ctx.func.signature = sig;

        {
            let mut fb = FunctionBuilder::new(&mut ctx.func, fb_ctx);
            let entry_block = fb.create_block();
            fb.append_block_params_for_function_params(entry_block);
            fb.switch_to_block(entry_block);
            fb.seal_block(entry_block);

            let ctx_ptr = fb.block_params(entry_block)[0];
            let entry_pc = fb
                .ins()
                .load(types::I64, MemFlags::trusted(), ctx_ptr, OFF_PC);
            let zero = fb.ins().iconst(types::I64, 0);

            let mut tr = BlockTranslator {
                fb,
                ctx_ptr,
                entry_pc,
                zero,
                dram_ptr: None,
                dram_len: None,
                dram_base: None,
                reg_vals: [None; 32],
                reg_dirty: [false; 32],
            };

            tr.translate_block(insns);
            tr.fb.seal_all_blocks();
            tr.fb.finalize();
        }

        if module.define_function(func_id, &mut ctx).is_err() {
            module.clear_context(&mut ctx);
            return CompileOutcome::Uncompilable;
        }
        module.clear_context(&mut ctx);

        let finalize_res = catch_unwind(AssertUnwindSafe(|| module.finalize_definitions()));
        match finalize_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return CompileOutcome::FatalAllocError,
        }

        let code_ptr = module.get_finalized_function(func_id);
        // SAFETY: `func_id` was just defined and finalized with C signature `fn(*mut JitCtx) -> u64`.
        let func = unsafe { std::mem::transmute::<*const u8, JitBlockFn>(code_ptr) };

        CompileOutcome::Compiled(CompiledBlock {
            func,
            insn_count: insns.len() as u32,
        })
    }

    struct BlockTranslator<'a> {
        fb: FunctionBuilder<'a>,
        ctx_ptr: Value,
        entry_pc: Value,
        zero: Value,
        dram_ptr: Option<Value>,
        dram_len: Option<Value>,
        dram_base: Option<Value>,
        reg_vals: [Option<Value>; 32],
        reg_dirty: [bool; 32],
    }

    impl<'a> BlockTranslator<'a> {
        #[inline]
        fn read_reg(&mut self, r: u8) -> Value {
            if r == 0 {
                return self.zero;
            }
            let idx = r as usize;
            if let Some(v) = self.reg_vals[idx] {
                return v;
            }
            let off = OFF_X + (idx as i32) * 8;
            let v = self
                .fb
                .ins()
                .load(types::I64, MemFlags::trusted(), self.ctx_ptr, off);
            self.reg_vals[idx] = Some(v);
            v
        }

        #[inline]
        fn write_reg(&mut self, r: u8, val: Value) {
            if r != 0 {
                let idx = r as usize;
                self.reg_vals[idx] = Some(val);
                self.reg_dirty[idx] = true;
            }
        }

        #[inline]
        fn pc_plus(&mut self, delta: i64) -> Value {
            if delta == 0 {
                self.entry_pc
            } else {
                let c = self.fb.ins().iconst(types::I64, delta);
                self.fb.ins().iadd(self.entry_pc, c)
            }
        }

        fn flush_dirty_regs(&mut self) {
            for idx in 1..32 {
                if self.reg_dirty[idx] {
                    if let Some(val) = self.reg_vals[idx] {
                        let off = OFF_X + (idx as i32) * 8;
                        self.fb
                            .ins()
                            .store(MemFlags::trusted(), val, self.ctx_ptr, off);
                    }
                }
            }
        }

        #[inline]
        fn get_dram_ptr(&mut self) -> Value {
            if let Some(v) = self.dram_ptr {
                v
            } else {
                let v = self.fb.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    self.ctx_ptr,
                    OFF_DRAM_PTR,
                );
                self.dram_ptr = Some(v);
                v
            }
        }

        #[inline]
        fn get_dram_len(&mut self) -> Value {
            if let Some(v) = self.dram_len {
                v
            } else {
                let v = self.fb.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    self.ctx_ptr,
                    OFF_DRAM_LEN,
                );
                self.dram_len = Some(v);
                v
            }
        }

        #[inline]
        fn get_dram_base(&mut self) -> Value {
            if let Some(v) = self.dram_base {
                v
            } else {
                let v = self.fb.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    self.ctx_ptr,
                    OFF_DRAM_BASE,
                );
                self.dram_base = Some(v);
                v
            }
        }

        /// Emits overflow-safe bounds check verifying `[addr, addr + size) <= [dram_base, dram_base + dram_len)`.
        ///
        /// On out-of-bounds (e.g. MMIO or invalid address), flushes dirty registers committed by
        /// prior instructions, stores the faulting instruction PC and `retired_before`, and returns `1`.
        fn emit_dram_bounds_check(
            &mut self,
            addr: Value,
            access_size: u64,
            insn_byte_off: u64,
            retired_before: u64,
        ) -> Value {
            let dram_base = self.get_dram_base();
            let dram_len = self.get_dram_len();
            let dram_ptr = self.get_dram_ptr();

            let ge_base = self
                .fb
                .ins()
                .icmp(IntCC::UnsignedGreaterThanOrEqual, addr, dram_base);
            let off = self.fb.ins().isub(addr, dram_base);
            let size_val = self.fb.ins().iconst(types::I64, access_size as i64);
            let end = self.fb.ins().iadd(off, size_val);
            let no_wrap = self
                .fb
                .ins()
                .icmp(IntCC::UnsignedGreaterThanOrEqual, end, off);
            let in_len = self
                .fb
                .ins()
                .icmp(IntCC::UnsignedLessThanOrEqual, end, dram_len);
            let ok1 = self.fb.ins().band(ge_base, no_wrap);
            let ok = self.fb.ins().band(ok1, in_len);

            let ok_block = self.fb.create_block();
            let bail_block = self.fb.create_block();
            self.fb.ins().brif(ok, ok_block, &[], bail_block, &[]);

            // Bailout path: commit prior instructions and return 1 for interpreter fallback.
            self.fb.switch_to_block(bail_block);
            self.fb.seal_block(bail_block);
            self.flush_dirty_regs();
            let bail_pc = self.pc_plus(insn_byte_off as i64);
            self.fb
                .ins()
                .store(MemFlags::trusted(), bail_pc, self.ctx_ptr, OFF_PC);
            let ret_cnt = self.fb.ins().iconst(types::I64, retired_before as i64);
            self.fb
                .ins()
                .store(MemFlags::trusted(), ret_cnt, self.ctx_ptr, OFF_RETIRED);
            let bail_code = self.fb.ins().iconst(types::I64, 1);
            self.fb.ins().return_(&[bail_code]);

            // Fast path: address is guaranteed inside guest DRAM.
            self.fb.switch_to_block(ok_block);
            self.fb.seal_block(ok_block);
            self.fb.ins().iadd(dram_ptr, off)
        }

        fn translate_block(&mut self, insns: &[DecodedInsn]) {
            let mut byte_off = 0u64;
            let mut term_next_pc: Option<Value> = None;

            for (idx, decoded) in insns.iter().enumerate() {
                let len = decoded.len as u64;
                let retired_before = idx as u64;

                match decoded.op {
                    // --- RV64I Upper / Jumps / Branches ---
                    Insn::Lui { rd, imm } => {
                        let v = self.fb.ins().iconst(types::I64, imm);
                        self.write_reg(rd, v);
                    }
                    Insn::Auipc { rd, imm } => {
                        let v = self.pc_plus((byte_off as i64).wrapping_add(imm));
                        self.write_reg(rd, v);
                    }
                    Insn::Jal { rd, imm } => {
                        let link = self.pc_plus((byte_off + len) as i64);
                        self.write_reg(rd, link);
                        let target = self.pc_plus((byte_off as i64).wrapping_add(imm));
                        term_next_pc = Some(target);
                    }
                    Insn::Jalr { rd, rs1, imm } => {
                        let base = self.read_reg(rs1);
                        let imm_v = self.fb.ins().iconst(types::I64, imm);
                        let sum = self.fb.ins().iadd(base, imm_v);
                        let mask = self.fb.ins().iconst(types::I64, !1i64);
                        let target = self.fb.ins().band(sum, mask);
                        let link = self.pc_plus((byte_off + len) as i64);
                        self.write_reg(rd, link);
                        term_next_pc = Some(target);
                    }
                    Insn::Beq { rs1, rs2, imm } => {
                        term_next_pc =
                            Some(self.emit_branch(IntCC::Equal, rs1, rs2, imm, byte_off, len));
                    }
                    Insn::Bne { rs1, rs2, imm } => {
                        term_next_pc =
                            Some(self.emit_branch(IntCC::NotEqual, rs1, rs2, imm, byte_off, len));
                    }
                    Insn::Blt { rs1, rs2, imm } => {
                        term_next_pc = Some(self.emit_branch(
                            IntCC::SignedLessThan,
                            rs1,
                            rs2,
                            imm,
                            byte_off,
                            len,
                        ));
                    }
                    Insn::Bge { rs1, rs2, imm } => {
                        term_next_pc = Some(self.emit_branch(
                            IntCC::SignedGreaterThanOrEqual,
                            rs1,
                            rs2,
                            imm,
                            byte_off,
                            len,
                        ));
                    }
                    Insn::Bltu { rs1, rs2, imm } => {
                        term_next_pc = Some(self.emit_branch(
                            IntCC::UnsignedLessThan,
                            rs1,
                            rs2,
                            imm,
                            byte_off,
                            len,
                        ));
                    }
                    Insn::Bgeu { rs1, rs2, imm } => {
                        term_next_pc = Some(self.emit_branch(
                            IntCC::UnsignedGreaterThanOrEqual,
                            rs1,
                            rs2,
                            imm,
                            byte_off,
                            len,
                        ));
                    }

                    // --- RV64I Direct Bare-Mode DRAM Loads ---
                    Insn::Lb { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 1, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I8, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().sextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Lbu { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 1, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I8, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().uextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Lh { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 2, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I16, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().sextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Lhu { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 2, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I16, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().uextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Lw { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 4, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I32, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().sextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Lwu { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 4, byte_off, retired_before);
                        let raw = self.fb.ins().load(types::I32, MemFlags::new(), host_ptr, 0);
                        let v = self.fb.ins().uextend(types::I64, raw);
                        self.write_reg(rd, v);
                    }
                    Insn::Ld { rd, rs1, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 8, byte_off, retired_before);
                        let v = self.fb.ins().load(types::I64, MemFlags::new(), host_ptr, 0);
                        self.write_reg(rd, v);
                    }

                    // --- RV64I Direct Bare-Mode DRAM Stores ---
                    Insn::Sb { rs1, rs2, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 1, byte_off, retired_before);
                        let v = self.read_reg(rs2);
                        let narrow = self.fb.ins().ireduce(types::I8, v);
                        self.fb.ins().store(MemFlags::new(), narrow, host_ptr, 0);
                    }
                    Insn::Sh { rs1, rs2, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 2, byte_off, retired_before);
                        let v = self.read_reg(rs2);
                        let narrow = self.fb.ins().ireduce(types::I16, v);
                        self.fb.ins().store(MemFlags::new(), narrow, host_ptr, 0);
                    }
                    Insn::Sw { rs1, rs2, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 4, byte_off, retired_before);
                        let v = self.read_reg(rs2);
                        let narrow = self.fb.ins().ireduce(types::I32, v);
                        self.fb.ins().store(MemFlags::new(), narrow, host_ptr, 0);
                    }
                    Insn::Sd { rs1, rs2, imm } => {
                        let host_ptr = self.emit_addr_and_check(rs1, imm, 8, byte_off, retired_before);
                        let v = self.read_reg(rs2);
                        self.fb.ins().store(MemFlags::new(), v, host_ptr, 0);
                    }

                    // --- RV64I ALU Immediate ---
                    Insn::Addi { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let v = self.fb.ins().iadd(a, c);
                        self.write_reg(rd, v);
                    }
                    Insn::Slti { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let cmp = self.fb.ins().icmp(IntCC::SignedLessThan, a, c);
                        let v = self.fb.ins().uextend(types::I64, cmp);
                        self.write_reg(rd, v);
                    }
                    Insn::Sltiu { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let cmp = self.fb.ins().icmp(IntCC::UnsignedLessThan, a, c);
                        let v = self.fb.ins().uextend(types::I64, cmp);
                        self.write_reg(rd, v);
                    }
                    Insn::Xori { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let v = self.fb.ins().bxor(a, c);
                        self.write_reg(rd, v);
                    }
                    Insn::Ori { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let v = self.fb.ins().bor(a, c);
                        self.write_reg(rd, v);
                    }
                    Insn::Andi { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let c = self.fb.ins().iconst(types::I64, imm);
                        let v = self.fb.ins().band(a, c);
                        self.write_reg(rd, v);
                    }
                    Insn::Slli { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let s = self.fb.ins().iconst(types::I64, (shamt & 0x3F) as i64);
                        let v = self.fb.ins().ishl(a, s);
                        self.write_reg(rd, v);
                    }
                    Insn::Srli { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let s = self.fb.ins().iconst(types::I64, (shamt & 0x3F) as i64);
                        let v = self.fb.ins().ushr(a, s);
                        self.write_reg(rd, v);
                    }
                    Insn::Srai { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let s = self.fb.ins().iconst(types::I64, (shamt & 0x3F) as i64);
                        let v = self.fb.ins().sshr(a, s);
                        self.write_reg(rd, v);
                    }
                    Insn::Addiw { rd, rs1, imm } => {
                        let a = self.read_reg(rs1);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let c32 = self.fb.ins().iconst(types::I32, (imm as i32) as i64);
                        let r32 = self.fb.ins().iadd(a32, c32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Slliw { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let s32 = self.fb.ins().iconst(types::I32, (shamt & 0x1F) as i64);
                        let r32 = self.fb.ins().ishl(a32, s32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Srliw { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let s32 = self.fb.ins().iconst(types::I32, (shamt & 0x1F) as i64);
                        let r32 = self.fb.ins().ushr(a32, s32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Sraiw { rd, rs1, shamt } => {
                        let a = self.read_reg(rs1);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let s32 = self.fb.ins().iconst(types::I32, (shamt & 0x1F) as i64);
                        let r32 = self.fb.ins().sshr(a32, s32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }

                    // --- RV64I ALU Register ---
                    Insn::Add { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().iadd(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Sub { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().isub(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Sll { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().ishl(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Slt { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let cmp = self.fb.ins().icmp(IntCC::SignedLessThan, a, b);
                        let v = self.fb.ins().uextend(types::I64, cmp);
                        self.write_reg(rd, v);
                    }
                    Insn::Sltu { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let cmp = self.fb.ins().icmp(IntCC::UnsignedLessThan, a, b);
                        let v = self.fb.ins().uextend(types::I64, cmp);
                        self.write_reg(rd, v);
                    }
                    Insn::Xor { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().bxor(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Srl { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().ushr(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Sra { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().sshr(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Or { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().bor(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::And { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().band(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Addw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().iadd(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Subw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().isub(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Sllw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().ishl(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Srlw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().ushr(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }
                    Insn::Sraw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().sshr(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }

                    // --- RV64M Multiply ---
                    Insn::Mul { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().imul(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Mulh { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().smulhi(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Mulhu { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let v = self.fb.ins().umulhi(a, b);
                        self.write_reg(rd, v);
                    }
                    Insn::Mulhsu { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let hi = self.fb.ins().umulhi(a, b);
                        let sh63 = self.fb.ins().iconst(types::I64, 63);
                        let sign_mask = self.fb.ins().sshr(a, sh63);
                        let adj = self.fb.ins().band(b, sign_mask);
                        let v = self.fb.ins().isub(hi, adj);
                        self.write_reg(rd, v);
                    }
                    Insn::Mulw { rd, rs1, rs2 } => {
                        let a = self.read_reg(rs1);
                        let b = self.read_reg(rs2);
                        let a32 = self.fb.ins().ireduce(types::I32, a);
                        let b32 = self.fb.ins().ireduce(types::I32, b);
                        let r32 = self.fb.ins().imul(a32, b32);
                        let v = self.fb.ins().sextend(types::I64, r32);
                        self.write_reg(rd, v);
                    }

                    // --- Ordering Fence (single-hart no-op) ---
                    Insn::Fence => {}

                    _ => unreachable!("scan_jit_block only emits supported instructions"),
                }

                byte_off += len;
            }

            let next_pc = term_next_pc.unwrap_or_else(|| self.pc_plus(byte_off as i64));
            self.flush_dirty_regs();
            self.fb
                .ins()
                .store(MemFlags::trusted(), next_pc, self.ctx_ptr, OFF_PC);
            let total_retired = self.fb.ins().iconst(types::I64, insns.len() as i64);
            self.fb
                .ins()
                .store(MemFlags::trusted(), total_retired, self.ctx_ptr, OFF_RETIRED);
            let ok_code = self.fb.ins().iconst(types::I64, 0);
            self.fb.ins().return_(&[ok_code]);
        }

        #[inline]
        fn emit_branch(
            &mut self,
            cc: IntCC,
            rs1: u8,
            rs2: u8,
            imm: i64,
            byte_off: u64,
            len: u64,
        ) -> Value {
            let a = self.read_reg(rs1);
            let b = self.read_reg(rs2);
            let cond = self.fb.ins().icmp(cc, a, b);
            let taken = self.pc_plus((byte_off as i64).wrapping_add(imm));
            let fall = self.pc_plus((byte_off + len) as i64);
            self.fb.ins().select(cond, taken, fall)
        }

        #[inline]
        fn emit_addr_and_check(
            &mut self,
            rs1: u8,
            imm: i64,
            access_size: u64,
            byte_off: u64,
            retired_before: u64,
        ) -> Value {
            let base = self.read_reg(rs1);
            let addr = if imm == 0 {
                base
            } else {
                let off = self.fb.ins().iconst(types::I64, imm);
                self.fb.ins().iadd(base, off)
            };
            self.emit_dram_bounds_check(addr, access_size, byte_off, retired_before)
        }
    }
}

// ============================================================================
// Stub JIT Engine (`not(feature = "jit")`)
// ============================================================================

#[cfg(not(feature = "jit"))]
mod backend {
    use super::CompiledBlock;
    use crate::bus::SystemBus;

    /// No-op JIT stub compiled when the `jit` Cargo feature is disabled.
    #[derive(Debug, Default)]
    pub struct JitEngine;

    impl JitEngine {
        pub fn new() -> Self {
            Self
        }

        #[inline]
        pub fn is_available(&self) -> bool {
            false
        }

        #[inline]
        pub fn compiled_blocks(&self) -> usize {
            0
        }

        #[inline]
        pub fn invalidate_all(&mut self) {}

        #[inline]
        pub fn lookup_or_compile(
            &mut self,
            _paddr: u64,
            _allow_mem: bool,
            _bus: &SystemBus,
        ) -> Option<CompiledBlock> {
            None
        }
    }
}

pub use backend::JitEngine;

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::SystemBus;
    use crate::clint::CLINT_MTIMECMP0;
    use crate::cpu::Cpu;
    use crate::memmap;
    use crate::CpuMode;

    fn r_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
        opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (rs2 << 20) | (funct7 << 25)
    }

    fn i_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: i32) -> u32 {
        opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
    }

    fn s_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
        let u = imm as u32;
        opcode
            | ((u & 0x1F) << 7)
            | (funct3 << 12)
            | (rs1 << 15)
            | (rs2 << 20)
            | (((u >> 5) & 0x7F) << 25)
    }

    fn b_type(funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
        let u = imm as u32;
        0x63 | (((u >> 11) & 1) << 7)
            | (((u >> 1) & 0xF) << 8)
            | (funct3 << 12)
            | (rs1 << 15)
            | (rs2 << 20)
            | (((u >> 5) & 0x3F) << 25)
            | (((u >> 12) & 1) << 31)
    }

    fn u_type(opcode: u32, rd: u32, imm_hi: u32) -> u32 {
        opcode | (rd << 7) | (imm_hi & 0xFFFF_F000)
    }

    fn j_type(rd: u32, imm: i32) -> u32 {
        let u = imm as u32;
        0x6F | (rd << 7)
            | (((u >> 12) & 0xFF) << 12)
            | (((u >> 11) & 1) << 20)
            | (((u >> 1) & 0x3FF) << 21)
            | (((u >> 20) & 1) << 31)
    }

    fn write_program(bus: &mut SystemBus, offset: u64, insns: &[u32]) {
        let mut bytes = Vec::with_capacity(insns.len() * 4);
        for &w in insns {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bus.load_dram_bytes(offset, &bytes).unwrap();
    }

    #[test]
    fn test_jit_and_cpu_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<JitEngine>();
        assert_send::<Cpu>();
    }

    #[test]
    fn test_jit_hot_loop_matches_interpreter_and_block_cache() {
        let base = memmap::DRAM_BASE;
        // Tight RV64I/M compute loop summing 1..=10_000 with XOR, shifts, 32-bit *W ops,
        // MUL/MULW/MULH/MULHU/MULHSU, AUIPC, LUI, x0-write guard, and backward branch.
        // Setup:
        //   x1 = counter (0)
        //   x2 = limit (10_000)
        //   x3 = sum (0)
        //   x4 = xor/shift accumulator (0x1234_5678)
        //   x5 = -7 (signed test operand for MULH/MULHSU/SRA)
        let prog = [
            // 0x00: AUIPC x15, 0x1000
            u_type(0x17, 15, 0x1000),
            // 0x04: LUI x16, 0x12345000
            u_type(0x37, 16, 0x1234_5000),
            // loop (0x08):
            // 0x08: ADDI x1, x1, 1
            i_type(0x13, 1, 0, 1, 1),
            // 0x0C: ADD x3, x3, x1            (sum += i)
            r_type(0x33, 3, 0, 3, 1, 0x00),
            // 0x10: SLLI x6, x1, 3
            i_type(0x13, 6, 1, 1, 3),
            // 0x14: XOR x4, x4, x6
            r_type(0x33, 4, 4, 4, 6, 0x00),
            // 0x18: SRLI x7, x4, 1
            i_type(0x13, 7, 5, 4, 1),
            // 0x1C: ADD x4, x4, x7
            r_type(0x33, 4, 0, 4, 7, 0x00),
            // 0x20: MUL x8, x1, x5
            r_type(0x33, 8, 0, 1, 5, 0x01),
            // 0x24: MULW x9, x8, x1
            r_type(0x3B, 9, 0, 8, 1, 0x01),
            // 0x28: MULH x10, x8, x5
            r_type(0x33, 10, 1, 8, 5, 0x01),
            // 0x2C: MULHSU x11, x5, x8
            r_type(0x33, 11, 2, 5, 8, 0x01),
            // 0x30: MULHU x12, x8, x4
            r_type(0x33, 12, 3, 8, 4, 0x01),
            // 0x34: ADDIW x13, x9, -3
            i_type(0x1B, 13, 0, 9, -3),
            // 0x38: SRAIW x14, x13, 2
            i_type(0x1B, 14, 5, 13, 0x400 | 2),
            // 0x3C: XOR x4, x4, x10
            r_type(0x33, 4, 4, 4, 10, 0x00),
            // 0x40: XOR x4, x4, x11
            r_type(0x33, 4, 4, 4, 11, 0x00),
            // 0x44: XOR x4, x4, x12
            r_type(0x33, 4, 4, 4, 12, 0x00),
            // 0x48: XOR x4, x4, x14
            r_type(0x33, 4, 4, 4, 14, 0x00),
            // 0x4C: ADDI x0, x1, 99           (must keep x0 == 0!)
            i_type(0x13, 0, 0, 1, 99),
            // 0x50: BLT x1, x2, -72           (0x50 - 72 = 0x08)
            b_type(4, 1, 2, -72),
            // 0x54: ADDI x17, x3, 0           (done marker)
            i_type(0x13, 17, 0, 3, 0),
        ];

        // 2 setup insns + 10_000 iterations * 19 insns + 1 final insn = 190_003 insns
        let total_insns = 2 + 10_000 * 19 + 1;

        let run_mode = |mode: CpuMode| {
            let mut bus = SystemBus::new(64 * 1024);
            write_program(&mut bus, 0, &prog);
            let mut cpu = Cpu::with_mode(base, mode);
            cpu.x[2] = 10_000;
            cpu.x[4] = 0x1234_5678;
            cpu.x[5] = (-7i64) as u64;

            let executed = cpu.run_batch(&mut bus, total_insns);
            assert_eq!(executed, total_insns);
            (cpu, bus)
        };

        let (interp_cpu, interp_bus) = run_mode(CpuMode::Interpreter);
        let (bc_cpu, bc_bus) = run_mode(CpuMode::BlockCache);
        let (jit_cpu, jit_bus) = run_mode(CpuMode::Jit);

        // Expected sum(1..=10_000) = 50_005_000
        assert_eq!(interp_cpu.x[3], 50_005_000);
        assert_eq!(interp_cpu.x[17], 50_005_000);
        assert_eq!(interp_cpu.x[0], 0);
        assert_eq!(interp_cpu.x[15], base + 0x1000);

        // Bit-for-bit identical architectural state across all 3 engines
        assert_eq!(bc_cpu.x, interp_cpu.x);
        assert_eq!(bc_cpu.pc, interp_cpu.pc);
        assert_eq!(bc_cpu.csr.minstret, interp_cpu.csr.minstret);
        assert_eq!(bc_bus.clint.mtime(), interp_bus.clint.mtime());

        assert_eq!(jit_cpu.x, interp_cpu.x);
        assert_eq!(jit_cpu.pc, interp_cpu.pc);
        assert_eq!(jit_cpu.csr.minstret, interp_cpu.csr.minstret);
        assert_eq!(jit_cpu.csr.mcycle, interp_cpu.csr.mcycle);
        assert_eq!(jit_bus.clint.mtime(), interp_bus.clint.mtime());

        #[cfg(feature = "jit")]
        {
            let jit = jit_cpu.jit.as_ref().expect("JitEngine initialized");
            assert!(jit.is_available());
            assert!(
                jit.compiled_blocks() > 0,
                "expected hot loop to compile at least one native block"
            );
        }
    }

    #[test]
    fn test_jit_bare_dram_loads_stores_and_mmio_bailout() {
        let base = memmap::DRAM_BASE;
        let scratch = base + 0x4000;
        let clint_mtimecmp_addr = memmap::CLINT_BASE + CLINT_MTIMECMP0;

        // Loop runs 64 times:
        // - stores/loads 64/32/16/8-bit values (including misaligned offset +3) in DRAM
        // - reads CLINT mtimecmp (MMIO outside DRAM -> triggers clean JIT bailout to interpreter!)
        let prog = [
            // loop (0x00):
            // 0x00: ADDI x1, x1, 1
            i_type(0x13, 1, 0, 1, 1),
            // 0x04: SD x1, 3(x2)            (misaligned 64-bit DRAM store)
            s_type(0x23, 3, 2, 1, 3),
            // 0x08: LD x4, 3(x2)            (misaligned 64-bit DRAM load)
            i_type(0x03, 4, 3, 2, 3),
            // 0x0C: SW x4, 16(x2)
            s_type(0x23, 2, 2, 4, 16),
            // 0x10: LW x5, 16(x2)
            i_type(0x03, 5, 2, 2, 16),
            // 0x14: SB x5, 24(x2)
            s_type(0x23, 0, 2, 5, 24),
            // 0x18: LB x6, 24(x2)
            i_type(0x03, 6, 0, 2, 24),
            // 0x1C: LBU x7, 24(x2)
            i_type(0x03, 7, 4, 2, 24),
            // 0x20: LD x8, 0(x10)           (MMIO CLINT mtimecmp -> MUST bail out cleanly!)
            i_type(0x03, 8, 3, 10, 0),
            // 0x24: ADD x9, x9, x4
            r_type(0x33, 9, 0, 9, 4, 0x00),
            // 0x28: XOR x9, x9, x8
            r_type(0x33, 9, 4, 9, 8, 0x00),
            // 0x2C: BLT x1, x3, -44         (back to 0x00)
            b_type(4, 1, 3, -44),
        ];

        let total_insns = 64 * 12;

        let run_mode = |mode: CpuMode| {
            let mut bus = SystemBus::new(64 * 1024);
            write_program(&mut bus, 0, &prog);
            bus.write64(clint_mtimecmp_addr, 0x0000_DEAD_BEEF_CAFE)
                .unwrap();
            let mut cpu = Cpu::with_mode(base, mode);
            cpu.x[2] = scratch;
            cpu.x[3] = 64;
            cpu.x[10] = clint_mtimecmp_addr;

            let executed = cpu.run_batch(&mut bus, total_insns);
            assert_eq!(executed, total_insns);
            (cpu, bus)
        };

        let (interp_cpu, interp_bus) = run_mode(CpuMode::Interpreter);
        let (bc_cpu, bc_bus) = run_mode(CpuMode::BlockCache);
        let (jit_cpu, jit_bus) = run_mode(CpuMode::Jit);

        assert_eq!(interp_cpu.x[8], 0x0000_DEAD_BEEF_CAFE);
        assert_eq!(bc_cpu.x, interp_cpu.x);
        assert_eq!(bc_bus.dram, interp_bus.dram);

        assert_eq!(jit_cpu.x, interp_cpu.x);
        assert_eq!(jit_cpu.pc, interp_cpu.pc);
        assert_eq!(jit_cpu.csr.minstret, interp_cpu.csr.minstret);
        assert_eq!(jit_bus.dram, interp_bus.dram);
        assert_eq!(jit_bus.clint.mtime(), interp_bus.clint.mtime());

        #[cfg(feature = "jit")]
        assert!(jit_cpu.jit.as_ref().unwrap().compiled_blocks() > 0);
    }

    #[test]
    fn test_jit_fence_i_self_modifying_code() {
        let base = memmap::DRAM_BASE;
        // Phase 1: call helper at +0x40 32 times (exceeds HOT_THRESHOLD -> JIT compiles helper).
        //   helper initially does: ADDI x10, x10, 1; JALR x0, 0(x1)
        // Phase 2: patch helper's first instruction in DRAM to `ADDI x10, x10, 10`, execute FENCE.I,
        //   then call helper 32 more times.
        // Expected x10 = 32 * 1 + 32 * 10 = 352.
        let new_addi_10 = i_type(0x13, 10, 0, 10, 10);

        let main_prog = [
            // 0x00: loop1 (call helper 32 times)
            // 0x00: JAL x1, +0x40           -> 0x40
            j_type(1, 0x40),
            // 0x04: ADDI x2, x2, 1
            i_type(0x13, 2, 0, 2, 1),
            // 0x08: BLT x2, x3, -8          -> 0x00
            b_type(4, 2, 3, -8),
            // 0x0C: SW x4, 0(x5)            (patch helper at base + 0x40)
            s_type(0x23, 2, 5, 4, 0),
            // 0x10: FENCE.I
            0x0000_100F,
            // 0x14: ADDI x2, x0, 0
            i_type(0x13, 2, 0, 0, 0),
            // 0x18: loop2 (call patched helper 32 times)
            // 0x18: JAL x1, +0x28           -> 0x40
            j_type(1, 0x28),
            // 0x1C: ADDI x2, x2, 1
            i_type(0x13, 2, 0, 2, 1),
            // 0x20: BLT x2, x3, -8          -> 0x18
            b_type(4, 2, 3, -8),
            // 0x24: ADDI x11, x10, 0        (done)
            i_type(0x13, 11, 0, 10, 0),
        ];

        let helper_prog = [
            // 0x40: ADDI x10, x10, 1
            i_type(0x13, 10, 0, 10, 1),
            // 0x44: JALR x0, 0(x1)
            i_type(0x67, 0, 0, 1, 0),
        ];

        // 32 * (3 + 2) + 3 + 32 * (3 + 2) + 1 = 160 + 3 + 160 + 1 = 324 insns
        let total_insns = 324;

        let run_mode = |mode: CpuMode| {
            let mut bus = SystemBus::new(64 * 1024);
            write_program(&mut bus, 0x00, &main_prog);
            write_program(&mut bus, 0x40, &helper_prog);
            let mut cpu = Cpu::with_mode(base, mode);
            cpu.x[3] = 32;
            cpu.x[4] = new_addi_10 as u64;
            cpu.x[5] = base + 0x40;

            let executed = cpu.run_batch(&mut bus, total_insns);
            assert_eq!(executed, total_insns);
            cpu
        };

        let interp_cpu = run_mode(CpuMode::Interpreter);
        let jit_cpu = run_mode(CpuMode::Jit);

        assert_eq!(interp_cpu.x[10], 352);
        assert_eq!(jit_cpu.x[10], 352);
        assert_eq!(jit_cpu.x, interp_cpu.x);
        assert_eq!(jit_cpu.pc, interp_cpu.pc);
        assert_eq!(jit_cpu.csr.minstret, interp_cpu.csr.minstret);
    }

    #[test]
    fn test_jit_snapshot_restore_and_exact_budget() {
        let base = memmap::DRAM_BASE;
        let prog = [
            // 0x00: ADDI x1, x1, 1
            i_type(0x13, 1, 0, 1, 1),
            // 0x04: ADD x2, x2, x1
            r_type(0x33, 2, 0, 2, 1, 0x00),
            // 0x08: SLLI x4, x1, 2
            i_type(0x13, 4, 1, 1, 2),
            // 0x0C: XOR x5, x5, x4
            r_type(0x33, 5, 4, 5, 4, 0x00),
            // 0x10: BLT x1, x3, -16
            b_type(4, 1, 3, -16),
        ];

        let total_insns = 500 * 5; // 2500 instructions

        // Reference run in Interpreter
        let mut ref_bus = SystemBus::new(64 * 1024);
        write_program(&mut ref_bus, 0, &prog);
        let mut ref_cpu = Cpu::with_mode(base, CpuMode::Interpreter);
        ref_cpu.x[3] = 500;
        assert_eq!(ref_cpu.run_batch(&mut ref_bus, total_insns), total_insns);

        // Run first 777 instructions in JIT (odd non-multiple of block length 5!)
        let mut bus1 = SystemBus::new(64 * 1024);
        write_program(&mut bus1, 0, &prog);
        let mut jit_cpu = Cpu::with_mode(base, CpuMode::Jit);
        jit_cpu.x[3] = 500;
        assert_eq!(jit_cpu.run_batch(&mut bus1, 777), 777);

        #[cfg(feature = "jit")]
        assert!(jit_cpu.jit.as_ref().unwrap().compiled_blocks() > 0);

        // Snapshot CPU + DRAM
        let snap = jit_cpu.snapshot();
        let dram_snap = bus1.dram.clone();

        // Restore onto a brand-new JIT CPU and finish remaining 1723 instructions in irregular chunks
        let mut bus2 = SystemBus::new(64 * 1024);
        bus2.dram = dram_snap;
        let mut restored = Cpu::with_mode(base, CpuMode::Jit);
        restored.restore(&snap);

        #[cfg(feature = "jit")]
        assert_eq!(restored.jit.as_ref().unwrap().compiled_blocks(), 0);

        let mut left = total_insns - 777;
        for &chunk in &[1u64, 3, 7, 13, 29, 100, 300] {
            let step = chunk.min(left);
            assert_eq!(restored.run_batch(&mut bus2, step), step);
            left -= step;
        }
        assert_eq!(restored.run_batch(&mut bus2, left), left);

        assert_eq!(restored.x, ref_cpu.x);
        assert_eq!(restored.pc, ref_cpu.pc);
        assert_eq!(restored.csr.minstret, ref_cpu.csr.minstret);
    }
}
