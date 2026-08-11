# SentinelRE v0.2 - Auto Analysis Engine

This release moves SentinelRE from a linear disassembly viewer toward a program-analysis database.

## Added

- Function seed collection from:
  - PE entry point
  - exports
  - x64 `.pdata` runtime functions
  - direct CALL targets
  - conservative stack-frame prologue heuristics
  - manual user-created function starts
- Recursive control-flow traversal from every accepted function seed.
- Basic block splitting with predecessor/successor edges.
- Function metadata:
  - confidence
  - origin
  - instruction count
  - basic block count
  - callers/callees
  - simple thunk detection
- XREF classification:
  - CALL
  - JMP
  - JCC
  - DATA
  - IMPORT / IMPORT_CALL
  - STRING
- IDA-style automatic names:
  - `sub_<VA>`
  - `loc_<VA>`
  - `off_<VA>`
  - `a<String>`
  - import/export names
- Names window.
- Basic Blocks window for the selected function.
- Context-menu rename.
- Manual Create Function command.
- Functional Reanalyze command.

## Deliberate limitations in v0.2

- The disassembler still performs a linear decode of executable sections first. The new recursive pass decides which instructions belong to discovered functions.
- Jump-table recovery is not implemented yet, so indirect-switch CFG edges may be incomplete.
- User names/functions are in-memory only. A persistent IDB-like project database is planned next.
- The Basic Blocks window exposes the graph model as a table. A visual node/edge graph is the next UI milestone.

## Next architecture milestone

v0.3 will focus on a persistent analysis database and interactive graph view: switch/jump-table recovery, graph nodes, comments/bookmarks, persisted names/types, and stronger function-boundary heuristics.
