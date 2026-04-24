# qira-rs

A minimal time-travel debugger for x86-64 ELF binaries, written in Rust.
Inspired by [geohot/qira](https://github.com/geohot/qira).

`qira-rs` loads a static x86-64 ELF, emulates it instruction-by-instruction
with [Unicorn Engine](https://www.unicorn-engine.org/), records every
register/memory state transition, and serves the trace through a web UI so
you can scrub through program execution forwards and backwards.

## Features

- **ELF loading** — parses x86-64 static ELF binaries via `goblin`.
- **Linear disassembly** — executable segments disassembled with `capstone`.
- **Full execution trace** — one `TraceEvent` per instruction, capturing GP
  registers (`rax`..`r15`, `rip`, `rsp`, `rflags`) and memory reads/writes.
- **HTTP API** — trace exposed as JSON over axum.
- **Web UI** — vanilla-JS time-travel viewer: disassembly pane, register
  grid, memory-op list, and a timeline slider. Arrow keys step forward /
  back, Shift+arrow steps by 100, Home/End jump to trace boundaries.

## Architecture

```
qira-rs/
├── crates/
│   ├── qira-core/    # shared types: Trace, TraceEvent, Segment, Architecture
│   ├── qira-binary/  # ELF loader + capstone disassembler
│   ├── qira-tracer/  # Unicorn-based emulation + trace recorder
│   └── qira-server/  # axum HTTP server + static HTML/JS UI
└── fixtures/         # test ELF + generator
```

Data flow:

```
ELF file
  → qira_binary::load_elf  → LoadedBinary { segments, instructions }
  → qira_tracer::trace_binary  → Trace { events: Vec<TraceEvent> }
  → qira_server  → HTTP / Web UI
```

## Build

Requires Rust 1.75+.

```sh
cargo build --workspace --release
```

## Run

```sh
cargo run -p qira-server --release -- /path/to/static-x86_64-elf
# then open http://127.0.0.1:3100
```

A tiny test fixture is included:

```sh
python3 fixtures/make_hello_elf.py fixtures/hello.elf
cargo run -p qira-server -- fixtures/hello.elf
```

The fixture executes:

```asm
mov rax, 42
mov rbx, 7
add rax, rbx        ; rax becomes 49
mov rcx, 0x1111
mov rdx, 0x2222
hlt
```

Open http://127.0.0.1:3100 and use the slider or arrow keys to watch `rax`
change from `0x2a` to `0x31` as the `add` instruction executes.

## HTTP API

| Method | Path                              | Returns                                                  |
|--------|-----------------------------------|----------------------------------------------------------|
| GET    | `/`                               | Web UI (`static/index.html`)                             |
| GET    | `/api/binary`                     | Loaded binary metadata + full disassembly (segment bytes stripped) |
| GET    | `/api/trace`                      | `{ arch, entry, total_events }`                          |
| GET    | `/api/trace/event/:clnum`         | One `TraceEvent` (404 if out of range)                   |
| GET    | `/api/trace/events?from=&to=`     | Range of events (max 1000 per request)                   |

### TraceEvent schema

```json
{
  "clnum": 2,
  "pc": 4194438,
  "bytes": [72, 1, 216],
  "disasm": "add rax, rbx",
  "registers": {
    "rax": 42, "rbx": 7, "rcx": 0, "rdx": 0,
    "rsi": 0, "rdi": 0, "rbp": 0, "rsp": 140733193453312,
    "r8": 0, "r9": 0, "r10": 0, "r11": 0,
    "r12": 0, "r13": 0, "r14": 0, "r15": 0,
    "rip": 4194438, "rflags": 2
  },
  "memory": []
}
```

Note: register snapshots are taken **before** the instruction at `pc`
executes, matching how Unicorn's code hook fires.

## Testing

```sh
cargo test --workspace
```

Highlights:

- `qira-binary`: disassembles `mov rax, rbx` from raw bytes and verifies
  mnemonic / operands / address.
- `qira-tracer`: emulates `mov rax, 42; mov rbx, 7; hlt` and asserts the
  trace observes `rax = 42`.

## MVP limitations

This is a minimal-viable-product time-travel debugger. Known gaps:

- **x86-64 ELF only.** Other architectures and other binary formats are
  rejected with `QiraError::UnsupportedArch`.
- **No dynamic loader.** PIE binaries and anything that calls into
  `ld-linux.so` / libc startup will fault before reaching useful code.
  Use `gcc -static -nostdlib` or the bundled fixture.
- **No syscall emulation.** `syscall` instructions are not intercepted; any
  `write`, `exit`, etc. will stop the trace on an unmapped-fetch error.
- **Memory-read values are recorded as 0.** Unicorn's `MEM_READ` hook fires
  before the load completes; add `MEM_READ_AFTER` if you need post-load
  values.
- **No fork tracking.** The original QIRA tracks process forks and multiple
  execution timelines; here there's only one linear trace.

## Dependencies

Core runtime crates:

- [`unicorn-engine`](https://crates.io/crates/unicorn-engine) — CPU emulation
- [`capstone`](https://crates.io/crates/capstone) — disassembly
- [`goblin`](https://crates.io/crates/goblin) — ELF parsing
- [`axum`](https://crates.io/crates/axum) + [`tokio`](https://crates.io/crates/tokio) — HTTP server

## License

MIT.
