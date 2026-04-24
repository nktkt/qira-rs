//! Shared types for qira-rs: a time-travel debugger inspired by QIRA.
//!
//! The data model is intentionally simple: a `Trace` is an ordered list of
//! `TraceEvent`s, one per executed instruction. Each event captures the
//! register state after the instruction and any memory operations it performed.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    X86_64,
    X86,
    Arm,
    Arm64,
}

impl Architecture {
    pub fn pointer_size(&self) -> usize {
        match self {
            Architecture::X86_64 | Architecture::Arm64 => 8,
            Architecture::X86 | Architecture::Arm => 4,
        }
    }
}

/// One instruction's worth of execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    /// Monotonic clock starting at 0.
    pub clnum: u64,
    /// Program counter at the time of execution.
    pub pc: u64,
    /// Raw instruction bytes.
    pub bytes: Vec<u8>,
    /// Disassembled mnemonic + operands ("mov rax, rbx").
    pub disasm: String,
    /// Register file snapshot.
    pub registers: RegisterState,
    /// Memory reads/writes performed by this instruction.
    pub memory: Vec<MemoryOp>,
}

/// Register snapshot. Keyed by canonical register name (e.g. "rax").
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterState {
    #[serde(flatten)]
    pub regs: BTreeMap<String, u64>,
}

impl RegisterState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: impl Into<String>, value: u64) {
        self.regs.insert(name.into(), value);
    }

    pub fn get(&self, name: &str) -> Option<u64> {
        self.regs.get(name).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryOpKind {
    Read,
    Write,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryOp {
    pub kind: MemoryOpKind,
    pub address: u64,
    pub size: u8,
    pub value: u64,
}

/// A full recording of a program's execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trace {
    pub arch: Architecture,
    pub entry: u64,
    pub events: Vec<TraceEvent>,
}

impl Trace {
    pub fn new(arch: Architecture, entry: u64) -> Self {
        Self {
            arch,
            entry,
            events: Vec::new(),
        }
    }

    pub fn push(&mut self, ev: TraceEvent) {
        self.events.push(ev);
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// A loaded binary: entry point, sections, and disassembled instructions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedBinary {
    pub arch: Architecture,
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub instructions: Vec<DisasmInstruction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    pub vaddr: u64,
    pub size: u64,
    pub data: Vec<u8>,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmInstruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Debug, thiserror::Error)]
pub enum QiraError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported architecture: {0}")]
    UnsupportedArch(String),
    #[error("binary parse error: {0}")]
    Binary(String),
    #[error("tracer error: {0}")]
    Tracer(String),
}

pub type Result<T> = std::result::Result<T, QiraError>;
