//! ELF loading and disassembly for qira-rs.
//!
//! This crate is responsible for taking an ELF binary on disk (or in memory)
//! and producing a [`qira_core::LoadedBinary`]: the set of LOAD segments with
//! their raw bytes and permissions, plus a linear disassembly of every
//! executable segment.
//!
//! MVP scope: x86-64 ELF only.

use capstone::arch::{x86, BuildsCapstone};
use capstone::prelude::*;
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_LOAD};
use goblin::elf::Elf;
use goblin::elf::header::EM_X86_64;
use qira_core::{
    Architecture, DisasmInstruction, LoadedBinary, QiraError, Result, Segment,
};
use std::fs;
use std::path::Path;

/// Load an ELF binary from a path on disk.
pub fn load_elf(path: &Path) -> Result<LoadedBinary> {
    let bytes = fs::read(path)?;
    load_elf_bytes(&bytes)
}

/// Load an ELF binary from an in-memory buffer.
pub fn load_elf_bytes(bytes: &[u8]) -> Result<LoadedBinary> {
    let elf = Elf::parse(bytes)
        .map_err(|e| QiraError::Binary(format!("failed to parse ELF: {e}")))?;

    if elf.header.e_machine != EM_X86_64 {
        return Err(QiraError::UnsupportedArch(format!(
            "e_machine = 0x{:x} (only x86-64 / EM_X86_64=0x{:x} is supported)",
            elf.header.e_machine, EM_X86_64
        )));
    }

    let arch = Architecture::X86_64;
    let entry = elf.entry;

    let mut segments: Vec<Segment> = Vec::new();
    let mut instructions: Vec<DisasmInstruction> = Vec::new();

    for ph in elf.program_headers.iter() {
        if ph.p_type != PT_LOAD {
            continue;
        }

        let file_off = ph.p_offset as usize;
        let file_sz = ph.p_filesz as usize;
        let mem_sz = ph.p_memsz as usize;

        // Defensive bounds check: truncate file_sz to what's actually in `bytes`.
        let file_end = file_off.saturating_add(file_sz).min(bytes.len());
        let real_file_sz = file_end.saturating_sub(file_off);

        let mut data = Vec::with_capacity(mem_sz.max(real_file_sz));
        if real_file_sz > 0 {
            data.extend_from_slice(&bytes[file_off..file_end]);
        }
        // Zero-pad up to p_memsz (BSS).
        if mem_sz > data.len() {
            data.resize(mem_sz, 0);
        }

        let readable = (ph.p_flags & PF_R) != 0;
        let writable = (ph.p_flags & PF_W) != 0;
        let executable = (ph.p_flags & PF_X) != 0;

        let vaddr = ph.p_vaddr;
        let size = ph.p_memsz;

        if executable && !data.is_empty() {
            // Disassemble only the file-backed portion; BSS tail is zeroes and
            // normally not part of an executable segment anyway.
            let exec_bytes = &data[..real_file_sz.min(data.len())];
            let mut insns = disassemble(arch, exec_bytes, vaddr)?;
            instructions.append(&mut insns);
        }

        segments.push(Segment {
            vaddr,
            size,
            data,
            readable,
            writable,
            executable,
        });
    }

    Ok(LoadedBinary {
        arch,
        entry,
        segments,
        instructions,
    })
}

/// Disassemble a blob of bytes at `base_addr` for the given architecture.
pub fn disassemble(
    arch: Architecture,
    bytes: &[u8],
    base_addr: u64,
) -> Result<Vec<DisasmInstruction>> {
    let cs = match arch {
        Architecture::X86_64 => Capstone::new()
            .x86()
            .mode(x86::ArchMode::Mode64)
            .syntax(x86::ArchSyntax::Intel)
            .detail(false)
            .build()
            .map_err(|e| QiraError::Binary(format!("capstone init failed: {e}")))?,
        other => {
            return Err(QiraError::UnsupportedArch(format!(
                "disassembly not implemented for {other:?}"
            )));
        }
    };

    let insns = cs
        .disasm_all(bytes, base_addr)
        .map_err(|e| QiraError::Binary(format!("capstone disasm failed: {e}")))?;

    let mut out = Vec::with_capacity(insns.len());
    for insn in insns.iter() {
        out.push(DisasmInstruction {
            address: insn.address(),
            bytes: insn.bytes().to_vec(),
            mnemonic: insn.mnemonic().unwrap_or("").to_string(),
            operands: insn.op_str().unwrap_or("").to_string(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassemble_mov_rax_rbx() {
        // 48 89 d8  ->  mov rax, rbx
        let bytes = [0x48u8, 0x89, 0xd8];
        let insns = disassemble(Architecture::X86_64, &bytes, 0x1000)
            .expect("disassembly should succeed");
        assert_eq!(insns.len(), 1, "expected exactly one instruction");
        let i = &insns[0];
        assert_eq!(i.address, 0x1000);
        assert_eq!(i.bytes, bytes.to_vec());
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "rax, rbx");
    }
}
