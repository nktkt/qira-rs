#!/usr/bin/env python3
"""Generate a minimal static x86-64 ELF for testing qira.

Program:
    mov rax, 42
    mov rbx, 7
    add rax, rbx       ; rax = 49
    mov rcx, 0x1111
    mov rdx, 0x2222
    hlt                ; triggers INSN_INVALID in unicorn -> clean stop
"""
import struct
import sys

VADDR = 0x400000
EHSIZE = 64
PHENTSIZE = 56

code = bytes([
    0x48, 0xc7, 0xc0, 0x2a, 0x00, 0x00, 0x00,   # mov rax, 42
    0x48, 0xc7, 0xc3, 0x07, 0x00, 0x00, 0x00,   # mov rbx, 7
    0x48, 0x01, 0xd8,                            # add rax, rbx
    0x48, 0xc7, 0xc1, 0x11, 0x11, 0x00, 0x00,   # mov rcx, 0x1111
    0x48, 0xc7, 0xc2, 0x22, 0x22, 0x00, 0x00,   # mov rdx, 0x2222
    0xf4,                                         # hlt
])

entry = VADDR + EHSIZE + PHENTSIZE
filesz = EHSIZE + PHENTSIZE + len(code)

# ELF64 header
eh = b""
eh += b"\x7fELF"           # magic
eh += bytes([2, 1, 1, 0])  # 64-bit, little-endian, v1, SYSV
eh += b"\x00" * 8          # padding
eh += struct.pack("<H", 2)              # e_type ET_EXEC
eh += struct.pack("<H", 0x3e)           # e_machine EM_X86_64
eh += struct.pack("<I", 1)              # e_version
eh += struct.pack("<Q", entry)          # e_entry
eh += struct.pack("<Q", EHSIZE)         # e_phoff
eh += struct.pack("<Q", 0)              # e_shoff
eh += struct.pack("<I", 0)              # e_flags
eh += struct.pack("<H", EHSIZE)         # e_ehsize
eh += struct.pack("<H", PHENTSIZE)      # e_phentsize
eh += struct.pack("<H", 1)              # e_phnum
eh += struct.pack("<H", 0)              # e_shentsize
eh += struct.pack("<H", 0)              # e_shnum
eh += struct.pack("<H", 0)              # e_shstrndx
assert len(eh) == EHSIZE

# Program header (PT_LOAD, R+X)
ph = b""
ph += struct.pack("<I", 1)              # p_type PT_LOAD
ph += struct.pack("<I", 5)              # p_flags R+X
ph += struct.pack("<Q", 0)              # p_offset
ph += struct.pack("<Q", VADDR)          # p_vaddr
ph += struct.pack("<Q", VADDR)          # p_paddr
ph += struct.pack("<Q", filesz)         # p_filesz
ph += struct.pack("<Q", filesz)         # p_memsz
ph += struct.pack("<Q", 0x1000)         # p_align
assert len(ph) == PHENTSIZE

out = eh + ph + code
path = sys.argv[1] if len(sys.argv) > 1 else "hello.elf"
with open(path, "wb") as f:
    f.write(out)
print(f"wrote {path}: {len(out)} bytes, entry=0x{entry:x}")
