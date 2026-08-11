# SentinelRE — IDA-class roadmap

The long-term target is not a hex viewer with a disassembler attached. SentinelRE is structured as a program-analysis platform.

## Layer 1 — Binary database and loaders
- PE32/PE32+ complete loader
- RVA/VA/file-offset mapping
- imports, exports, relocations, TLS, resources, exception/unwind data, debug directory
- section/segment permissions and memory image reconstruction
- future loaders: ELF, Mach-O, raw firmware

## Layer 2 — Instruction and code model
- x86/x64 decoder backend (Zydis)
- instruction token model instead of permanently storing presentation strings
- direct/indirect branch metadata
- operand/register/memory reference model
- architecture-neutral instruction facade for future ARM64

## Layer 3 — Auto analysis
- recursive traversal disassembly
- function boundary recognition
- prologue/epilogue heuristics
- .pdata / unwind-assisted function discovery on x64
- thunk recognition
- tail calls
- jump tables/switches
- code vs data classification
- alignment/padding recognition
- string/data/code XREFs
- import-call recognition

## Layer 4 — Persistent analysis database
- names: auto, user, import, export, debug symbol
- comments: regular/repeatable/anterior/posterior
- bookmarks and navigation history
- user-defined code/data boundaries
- function prototypes and calling conventions
- structs/enums/unions/typedefs
- save/load project database without redoing user work
- undo/redo for analysis edits

## Layer 5 — CFG and graph view
- basic block construction
- directed control-flow graph
- true/false/fallthrough/switch edges
- loop detection
- graph layout, minimap, zoom and navigation
- synchronized text/graph views
- call graph and callers/callees graphs

## Layer 6 — Data-flow engine
- register use/def chains
- stack pointer tracking
- stack-frame recovery
- local variable/argument discovery
- reaching definitions
- liveness
- constant propagation/folding
- value-set analysis where practical
- SSA conversion and phi nodes

## Layer 7 — Type analysis
- calling-convention recovery
- parameter/return inference
- propagation from imported API prototypes
- pointer and array inference
- structure-offset clustering
- vtable/RTTI recognition for C++
- class hierarchy reconstruction where evidence exists

## Layer 8 — IR + decompiler
- architecture-independent micro/medium-level IR
- lifting x86/x64 instructions to IR
- flag semantics
- expression simplification
- dead-code elimination
- SSA-based propagation
- control-flow structuring: if/else, loops, switch
- AST generation
- readable pseudo-C
- variable naming and type rendering
- synchronized pseudocode/disassembly highlighting

## Layer 9 — Debugger
- launch and attach on Windows
- process/thread list
- memory map/modules
- software and hardware breakpoints
- step into/over/out
- registers/flags/FPU/SIMD state
- memory and stack views
- breakpoint conditions and hit counts
- disassembly follows RIP/EIP
- debugger events integrated into the analysis database

## Layer 10 — Symbols and ecosystem
- PDB/DIA integration
- signature library / FLIRT-like matching
- demangling
- plugin SDK
- scripting API
- loader/processor/analysis plugins
- headless analysis mode
- export analysis reports

## Engineering rules
1. UI never owns analysis truth; it renders the database.
2. VA/RVA/file-offset are distinct types in later revisions to prevent address-space bugs.
3. Analysis passes are modular and repeatable.
4. Every automatically created object records its provenance/confidence.
5. User edits override auto-analysis without being destroyed by reanalysis.
6. Decompiler work begins only after CFG/data-flow/type foundations are stable.
7. Large binaries must be analyzable asynchronously within the application with cancellable jobs; UI rendering must not block on analysis passes.
8. File parsing must bounds-check all untrusted input.
