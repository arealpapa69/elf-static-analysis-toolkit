# Analysis Coverage Report

| Metric | Value | Confidence |
|---|---|---|
| Total Sections | 28 | Confirmed |
| Total Segments | 9 | Confirmed |
| Total Relocations | 1,327 | Confirmed |
| Total Extracted Strings | 11,125 (ASCII 5,354, UTF-8 5,771, UTF-16 0) | Confirmed (raw bytes) |
| Dynamic Symbols | 195 | Confirmed |
| Exported Symbols | 47 | Confirmed |
| Imported / Undefined Symbols | 147 | Confirmed |
| Static Symbols (`.symtab`) | 0 | Confirmed (stripped if 0) |
| Demangled C++ Symbols | 4 | Confirmed |
| Identifiable Functions | 2,611 (symbols: 44, `.eh_frame`: 2469, `.plt`: 142) | Confirmed boundaries |
| Disassembled Instructions | 352,847 | Confirmed (Capstone linear sweep) |
| Executable Bytes Covered | 1,411,388 / 1,411,388 (100.00%) | Confirmed |
| Basic Blocks Identified | 77,610 | Inferred |
| Decompiled / Lifted Functions | 2,018 (Ghidra 12.2 Headless Decompiler) | Confirmed/Inferred |
| Incomplete / Failed Functions | 0 | Unknown |
| Function Call References | 9,283 | Confirmed (`bl`/`b`) / Inferred (`blr`) |
| String Cross-References | 185 | Inferred (ADRP+ADD/LDR) |
| Global / GOT References | 1,445 | Inferred (ADRP+ADD/LDR) |
| DWARF Debug Info | Absent (stripped) | Confirmed |
| Unwind Info (`.eh_frame`) | Present (2,469 FDEs) | Confirmed |
