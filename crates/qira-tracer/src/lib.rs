//! Execution tracer for qira-rs.
//!
//! Takes a [`qira_core::LoadedBinary`] (currently x86-64 only), maps its
//! segments into a Unicorn Engine instance, runs the code starting at the
//! binary's entry point, and records one [`qira_core::TraceEvent`] per
//! executed instruction — capturing register state, raw instruction bytes,
//! a disassembled mnemonic+operands, and any memory reads/writes performed
//! by that instruction.
//!
//! This is intentionally minimal (MVP): no syscall emulation, no OS
//! environment. Binaries that hit an unmapped fetch (e.g. `ret` off the
//! bottom of the stack into address 0) or an invalid instruction (`hlt`,
//! `ud2`) are treated as having terminated normally; the collected trace
//! up to that point is returned.

use std::cell::RefCell;
use std::rc::Rc;

use capstone::arch::{x86, BuildsCapstone};
use capstone::prelude::*;
use qira_core::{
    Architecture, LoadedBinary, MemoryOp, MemoryOpKind, QiraError, RegisterState, Result, Trace,
    TraceEvent,
};
use unicorn_engine::{
    unicorn_const::{Arch, HookType, MemType, Mode, Prot},
    RegisterX86, Unicorn,
};

/// Page size Unicorn requires for `mem_map` regions.
const PAGE_SIZE: u64 = 0x1000;

/// Configuration for a trace run.
#[derive(Debug, Clone)]
pub struct TraceConfig {
    /// Hard upper bound on executed instructions. Once this count is reached
    /// the code hook calls `emu_stop` and the trace is returned.
    pub max_instructions: usize,
    /// Base virtual address where the emulator stack is mapped.
    pub stack_base: u64,
    /// Size in bytes of the emulator stack region.
    pub stack_size: u64,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_instructions: 100_000,
            stack_base: 0x7fff_0000_0000,
            stack_size: 64 * 1024,
        }
    }
}

/// Emulate `bin` with Unicorn and return a full execution trace.
///
/// Only [`Architecture::X86_64`] is supported for MVP; other architectures
/// return [`QiraError::UnsupportedArch`].
pub fn trace_binary(bin: &LoadedBinary, cfg: &TraceConfig) -> Result<Trace> {
    if bin.arch != Architecture::X86_64 {
        return Err(QiraError::UnsupportedArch(format!(
            "qira-tracer only supports x86-64 (got {:?})",
            bin.arch
        )));
    }

    let mut uc = Unicorn::new(Arch::X86, Mode::MODE_64)
        .map_err(|e| QiraError::Tracer(format!("unicorn init failed: {e:?}")))?;

    // Map all loadable segments.
    for seg in &bin.segments {
        map_segment(&mut uc, seg)?;
    }

    // Map the stack and initialize RSP near the top of the region (leaving
    // some headroom for early pushes).
    let stack_size_aligned = align_up(cfg.stack_size.max(PAGE_SIZE), PAGE_SIZE);
    uc.mem_map(cfg.stack_base, stack_size_aligned, Prot::READ | Prot::WRITE)
        .map_err(|e| {
            QiraError::Tracer(format!(
                "stack mem_map failed @ 0x{:x} size 0x{:x}: {:?}",
                cfg.stack_base, stack_size_aligned, e
            ))
        })?;
    let rsp = cfg
        .stack_base
        .saturating_add(stack_size_aligned)
        .saturating_sub(0x100);
    uc.reg_write(RegisterX86::RSP, rsp)
        .map_err(|e| QiraError::Tracer(format!("reg_write RSP failed: {e:?}")))?;

    // Shared buffer for events captured across hook invocations. Unicorn's
    // hook callbacks are `FnMut + 'a`, so we use `Rc<RefCell<...>>` to share
    // the Vec between the code hook and the memory hook.
    let events: Rc<RefCell<Vec<TraceEvent>>> = Rc::new(RefCell::new(Vec::new()));
    let max = cfg.max_instructions;

    // --- Code hook ---------------------------------------------------------
    //
    // Fires before every instruction executes. We:
    //   1. snapshot the register file,
    //   2. read the raw instruction bytes from emulated memory,
    //   3. disassemble them with capstone for the `disasm` field,
    //   4. push a TraceEvent with an empty memory list (the mem hook will
    //      append to `events.last_mut()` as loads/stores fire).
    //
    // We also bump a counter and call `uc.emu_stop()` once we've captured
    // `max` events, as a safety belt on top of `emu_start`'s own count arg.
    let cs = Capstone::new()
        .x86()
        .mode(x86::ArchMode::Mode64)
        .syntax(x86::ArchSyntax::Intel)
        .detail(false)
        .build()
        .map_err(|e| QiraError::Tracer(format!("capstone init failed: {e}")))?;

    let events_code = Rc::clone(&events);
    uc.add_code_hook(1, 0, move |uc, addr, size| {
        // Length check first — stop BEFORE recording the (max+1)-th event.
        if events_code.borrow().len() >= max {
            let _ = uc.emu_stop();
            return;
        }

        // Read instruction bytes from emulated memory.
        let size = size as usize;
        let bytes = uc.mem_read_as_vec(addr, size).unwrap_or_default();

        // Disassemble for a human-readable `disasm` string.
        let (mnemonic, operands) = match cs.disasm_count(&bytes, addr, 1) {
            Ok(insns) => match insns.iter().next() {
                Some(i) => (
                    i.mnemonic().unwrap_or("").to_string(),
                    i.op_str().unwrap_or("").to_string(),
                ),
                None => (String::new(), String::new()),
            },
            Err(_) => (String::new(), String::new()),
        };
        let disasm = if operands.is_empty() {
            mnemonic.clone()
        } else {
            format!("{mnemonic} {operands}")
        };

        let registers = snapshot_registers(uc);

        let mut buf = events_code.borrow_mut();
        let clnum = buf.len() as u64;
        buf.push(TraceEvent {
            clnum,
            pc: addr,
            bytes,
            disasm,
            registers,
            memory: Vec::new(),
        });
    })
    .map_err(|e| QiraError::Tracer(format!("add_code_hook failed: {e:?}")))?;

    // --- Memory hook -------------------------------------------------------
    //
    // Fires on every emulated load or store. We attach the MemoryOp to the
    // most recently pushed TraceEvent — the one the code hook created for
    // the currently-executing instruction.
    //
    // Unicorn quirk: for MEM_READ the callback fires *before* the read has
    // happened, so `value` is 0 / not meaningful. We still record
    // address/size/kind; if you need post-load values, a future pass can
    // switch to MEM_READ_AFTER.
    let events_mem = Rc::clone(&events);
    uc.add_mem_hook(
        HookType::MEM_READ | HookType::MEM_WRITE,
        1,
        0,
        move |_uc, mem_type, address, size, value| {
            let kind = match mem_type {
                MemType::READ => MemoryOpKind::Read,
                MemType::WRITE => MemoryOpKind::Write,
                _ => return true,
            };
            let op = MemoryOp {
                kind,
                address,
                size: size.min(u8::MAX as usize) as u8,
                value: value as u64,
            };
            if let Some(ev) = events_mem.borrow_mut().last_mut() {
                ev.memory.push(op);
            }
            // `true` means "handled / continue". For valid MEM_READ /
            // MEM_WRITE this is effectively a no-op; Unicorn still performs
            // the access.
            true
        },
    )
    .map_err(|e| QiraError::Tracer(format!("add_mem_hook failed: {e:?}")))?;

    // --- Run ---------------------------------------------------------------
    //
    // `until=0` means no end-address; we rely on our code hook's counter or
    // on the emulator hitting an unmapped fetch / invalid insn to stop.
    // The `count` arg on emu_start is a second safety belt on top of our
    // hook-side check.
    match uc.emu_start(bin.entry, 0, 0, cfg.max_instructions) {
        Ok(()) => {}
        Err(e) => {
            // Fetch/read from unmapped memory, invalid insn, etc. are all
            // treated as "program terminated". We keep whatever we traced
            // up to that point.
            tracing::debug!(
                "emu_start stopped with {:?} after {} events",
                e,
                events.borrow().len()
            );
        }
    }

    // Pull the Vec out of the Rc if we're the last owner (we should be,
    // since the hooks are dropped with `uc`). Fall back to a clone if not.
    let events = Rc::try_unwrap(events)
        .map(RefCell::into_inner)
        .unwrap_or_else(|rc| rc.borrow().clone());

    Ok(Trace {
        arch: Architecture::X86_64,
        entry: bin.entry,
        events,
    })
}

/// Map a single segment into Unicorn, aligning the base address down and
/// the size up to a 4 KiB page as Unicorn requires.
fn map_segment<D>(uc: &mut Unicorn<D>, seg: &qira_core::Segment) -> Result<()> {
    let vaddr_aligned = align_down(seg.vaddr, PAGE_SIZE);
    let end = seg.vaddr.saturating_add(seg.size);
    let end_aligned = align_up(end, PAGE_SIZE);
    let size_aligned = end_aligned.saturating_sub(vaddr_aligned).max(PAGE_SIZE);

    let mut perms = Prot::NONE;
    if seg.readable {
        perms |= Prot::READ;
    }
    if seg.writable {
        perms |= Prot::WRITE;
    }
    if seg.executable {
        perms |= Prot::EXEC;
    }
    if perms == Prot::NONE {
        // Unicorn won't let us fetch/read from NONE-mapped pages; give it
        // at least READ so we can inspect bytes from hooks.
        perms = Prot::READ;
    }

    uc.mem_map(vaddr_aligned, size_aligned, perms).map_err(|e| {
        QiraError::Tracer(format!(
            "mem_map failed @ 0x{:x} size 0x{:x} perms {:?}: {:?}",
            vaddr_aligned, size_aligned, perms, e
        ))
    })?;

    if !seg.data.is_empty() {
        uc.mem_write(seg.vaddr, &seg.data).map_err(|e| {
            QiraError::Tracer(format!(
                "mem_write failed @ 0x{:x} len {}: {:?}",
                seg.vaddr,
                seg.data.len(),
                e
            ))
        })?;
    }
    Ok(())
}

/// The canonical x86-64 GPR / flag set we capture per instruction.
const X86_64_REGS: &[(&str, RegisterX86)] = &[
    ("rax", RegisterX86::RAX),
    ("rbx", RegisterX86::RBX),
    ("rcx", RegisterX86::RCX),
    ("rdx", RegisterX86::RDX),
    ("rsi", RegisterX86::RSI),
    ("rdi", RegisterX86::RDI),
    ("rbp", RegisterX86::RBP),
    ("rsp", RegisterX86::RSP),
    ("r8", RegisterX86::R8),
    ("r9", RegisterX86::R9),
    ("r10", RegisterX86::R10),
    ("r11", RegisterX86::R11),
    ("r12", RegisterX86::R12),
    ("r13", RegisterX86::R13),
    ("r14", RegisterX86::R14),
    ("r15", RegisterX86::R15),
    ("rip", RegisterX86::RIP),
    ("rflags", RegisterX86::RFLAGS),
];

fn snapshot_registers<D>(uc: &Unicorn<D>) -> RegisterState {
    let mut rs = RegisterState::new();
    for (name, reg) in X86_64_REGS {
        if let Ok(val) = uc.reg_read(*reg) {
            rs.set(*name, val);
        }
    }
    rs
}

#[inline]
fn align_down(x: u64, align: u64) -> u64 {
    x & !(align - 1)
}

#[inline]
fn align_up(x: u64, align: u64) -> u64 {
    (x + (align - 1)) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qira_core::{LoadedBinary, Segment};

    /// Build a tiny fake x86-64 "binary" in memory and verify we can trace
    /// it. Program (at 0x1000):
    ///
    ///   48 c7 c0 2a 00 00 00   mov rax, 42
    ///   48 c7 c3 07 00 00 00   mov rbx, 7
    ///   f4                     hlt        ; triggers INSN_INVALID -> stops
    #[test]
    fn traces_two_movs_and_stops_on_hlt() {
        let code: Vec<u8> = vec![
            0x48, 0xc7, 0xc0, 0x2a, 0x00, 0x00, 0x00, // mov rax, 42
            0x48, 0xc7, 0xc3, 0x07, 0x00, 0x00, 0x00, // mov rbx, 7
            0xf4, // hlt
        ];

        let bin = LoadedBinary {
            arch: Architecture::X86_64,
            entry: 0x1000,
            segments: vec![Segment {
                vaddr: 0x1000,
                size: code.len() as u64,
                data: code,
                readable: true,
                writable: false,
                executable: true,
            }],
            instructions: Vec::new(),
        };

        let cfg = TraceConfig {
            max_instructions: 16,
            ..TraceConfig::default()
        };

        let trace = trace_binary(&bin, &cfg).expect("trace_binary should succeed");

        assert!(
            trace.events.len() >= 2,
            "expected at least 2 traced instructions, got {}",
            trace.events.len()
        );

        assert_eq!(trace.arch, Architecture::X86_64);
        assert_eq!(trace.entry, 0x1000);

        // Disassembly of the first event should mention `mov`.
        assert!(
            trace.events[0].disasm.contains("mov"),
            "expected first event's disasm to contain 'mov', got {:?}",
            trace.events[0].disasm
        );

        // Some event along the way should observe rax == 42. Unicorn's
        // code hook fires *before* the instruction executes, so we expect
        // the 2nd event (mov rbx, 7) to witness rax=42.
        let saw_rax_42 = trace.events.iter().any(|ev| ev.registers.get("rax") == Some(42));
        assert!(
            saw_rax_42,
            "expected some event to observe rax=42; events: {:#?}",
            trace.events
        );
    }

    #[test]
    fn unsupported_arch_is_rejected() {
        let bin = LoadedBinary {
            arch: Architecture::Arm64,
            entry: 0,
            segments: Vec::new(),
            instructions: Vec::new(),
        };
        let err = trace_binary(&bin, &TraceConfig::default())
            .expect_err("Arm64 should be rejected in MVP");
        assert!(matches!(err, QiraError::UnsupportedArch(_)));
    }
}
