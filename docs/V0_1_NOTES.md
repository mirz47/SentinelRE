# v0.1 implementation notes

Implemented now:
- BinaryFile bounds-aware byte storage
- PE32/PE32+ validation and core headers
- section table with R/W/X properties
- RVA <-> file offset and VA conversions
- imports including ordinal imports and IAT addresses
- exports
- ASCII and common UTF-16LE string scanning
- Zydis x86/x64 decoding for executable sections
- direct CALL/JMP/Jcc target calculation
- x64 Exception Directory / `.pdata` runtime-function range parsing
- resolvable memory operand targets including RIP-relative data references
- XREF list from direct branches and resolvable data references
- initial function candidates from entrypoint, executable exports, `.pdata` and direct CALL targets
- dockable Dear ImGui/DirectX 11 Windows UI
- first-run IDA-like panel arrangement
- function/string filters
- double-click address navigation
- PE overview, segments, imports, exports, strings, functions, xrefs, disassembly, hex and output panels

Known intentional limitations for v0.1:
- linear sweep inside executable sections (recursive traversal comes next)
- no indirect call/jump resolution yet
- unwind metadata itself is not decoded yet; v0.1 uses `.pdata` Begin/End ranges only
- no project database/rename/comments yet
- no CFG graph yet
- no debugger/decompiler yet
