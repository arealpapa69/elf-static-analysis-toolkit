# Complete Technical Report: `original_library.so`

## 1. Binary Profile
- **Filename**: `original_library.so`
- **Size**: 1,883,272 bytes
- **MD5**: `0e784f3c437f7f8ed43d512569e59612`
- **SHA-1**: `9fa2f7752d0f7af5433205361987c7671790229b`
- **SHA-256**: `e6d0cb3a3bf138e50bdaba02b6d4140118c527f3448fa8eaaad4dd32087b672e`
- **Format / Class**: ELF64 — ET_DYN — LSB (little endian)
- **Architecture**: `EM_AARCH64`
- **OS/ABI**: `ELFOSABI_SYSV` (version 0)
- **SONAME**: `libanort.so`
- **Stripped**: Yes

## Key Counts

## 2. Dynamic Dependencies (`DT_NEEDED`)
- `liblog.so`
- `libc.so`
- `libm.so`
- `libstdc++.so`
- `libdl.so`

## 3. Section Layout
| # | Name | Type | VAddr | Offset | Size | Flags |
|---:|---|---|---:|---:|---:|---|
| 0 | `` | `SHT_NULL` | `0x00000000` | `0x00000000` | 0 | `-` |
| 1 | `.note.android.ident` | `SHT_NOTE` | `0x00000238` | `0x00000238` | 152 | `A` |
| 2 | `.note.gnu.build-id` | `SHT_NOTE` | `0x000002d0` | `0x000002d0` | 36 | `A` |
| 3 | `.dynsym` | `SHT_DYNSYM` | `0x000002f8` | `0x000002f8` | 4,680 | `A` |
| 4 | `.gnu.version` | `SHT_GNU_versym` | `0x00001540` | `0x00001540` | 390 | `A` |
| 5 | `.gnu.version_d` | `SHT_GNU_verdef` | `0x000016c8` | `0x000016c8` | 56 | `A` |
| 6 | `.gnu.version_r` | `SHT_GNU_verneed` | `0x00001700` | `0x00001700` | 128 | `A` |
| 7 | `.gnu.hash` | `SHT_GNU_HASH` | `0x00001780` | `0x00001780` | 376 | `A` |
| 8 | `.hash` | `SHT_HASH` | `0x000018f8` | `0x000018f8` | 1,568 | `A` |
| 9 | `.dynstr` | `SHT_STRTAB` | `0x00001f18` | `0x00001f18` | 2,071 | `A` |
| 10 | `.rela.dyn` | `SHT_RELA` | `0x00002730` | `0x00002730` | 28,416 | `A` |
| 11 | `.rela.plt` | `SHT_RELA` | `0x00009630` | `0x00009630` | 3,432 | `AI` |
| 12 | `.eh_frame_hdr` | `SHT_PROGBITS` | `0x0000a398` | `0x0000a398` | 19,764 | `A` |
| 13 | `.eh_frame` | `SHT_PROGBITS` | `0x0000f0d0` | `0x0000f0d0` | 116,936 | `A` |
| 14 | `.text` | `SHT_PROGBITS` | `0x0002b9a0` | `0x0002b9a0` | 1,409,068 | `AX` |
| 15 | `.plt` | `SHT_PROGBITS` | `0x001839d0` | `0x001839d0` | 2,320 | `AX` |
| 16 | `.data.rel.ro` | `SHT_PROGBITS` | `0x001882e0` | `0x001842e0` | 10,360 | `WA` |
| 17 | `.fini_array` | `SHT_FINI_ARRAY` | `0x0018ab58` | `0x00186b58` | 16 | `WA` |
| 18 | `.init_array` | `SHT_INIT_ARRAY` | `0x0018ab68` | `0x00186b68` | 32 | `WA` |
| 19 | `.dynamic` | `SHT_DYNAMIC` | `0x0018ab88` | `0x00186b88` | 512 | `WA` |
| 20 | `.got` | `SHT_PROGBITS` | `0x0018ad88` | `0x00186d88` | 448 | `WA` |
| 21 | `.got.plt` | `SHT_PROGBITS` | `0x0018af48` | `0x00186f48` | 1,168 | `WA` |
| 22 | `.relro_padding` | `SHT_NOBITS` | `0x0018b3d8` | `0x001873d8` | 3,112 | `WA` |
| 23 | `.rodata` | `SHT_PROGBITS` | `0x0018f3e0` | `0x001873e0` | 245,100 | `WAMS` |
| 24 | `.data` | `SHT_PROGBITS` | `0x001cb200` | `0x001c3200` | 33,092 | `WA` |
| 25 | `.bss` | `SHT_NOBITS` | `0x001d3348` | `0x001cb344` | 16,384 | `WA` |
| 26 | `.comment` | `SHT_PROGBITS` | `0x00000000` | `0x001cb344` | 301 | `MS` |
| 27 | `.shstrtab` | `SHT_STRTAB` | `0x00000000` | `0x001cb471` | 272 | `-` |

## 4. Program Headers / Segments
| # | Type | Flags | VAddr | Offset | FileSz | MemSz |
|---:|---|---|---:|---:|---:|---:|
| 0 | `PT_PHDR` | `R--` | `0x00000040` | `0x00000040` | 0x1f8 | 0x1f8 |
| 1 | `PT_LOAD` | `R-X` | `0x00000000` | `0x00000000` | 0x1842e0 | 0x1842e0 |
| 2 | `PT_LOAD` | `RW-` | `0x001882e0` | `0x001842e0` | 0x30f8 | 0x3d20 |
| 3 | `PT_LOAD` | `RW-` | `0x0018f3e0` | `0x001873e0` | 0x43f64 | 0x47f68 |
| 4 | `PT_DYNAMIC` | `RW-` | `0x0018ab88` | `0x00186b88` | 0x200 | 0x200 |
| 5 | `PT_GNU_RELRO` | `R--` | `0x001882e0` | `0x001842e0` | 0x30f8 | 0x3d20 |
| 6 | `PT_GNU_EH_FRAME` | `R--` | `0x0000a398` | `0x0000a398` | 0x4d34 | 0x4d34 |
| 7 | `PT_GNU_STACK` | `RW-` | `0x00000000` | `0x00000000` | 0x0 | 0x0 |
| 8 | `PT_NOTE` | `R--` | `0x00000238` | `0x00000238` | 0xbc | 0xbc |

## 5. String Categories
| Category | Count |
|---|---:|
| Other Strings | 10,974 |
| Configuration Values | 44 |
| API / Symbol Names | 37 |
| Version Information | 25 |
| Error Messages | 23 |
| Library Names | 8 |
| Class / Function Strings | 6 |
| Domain Names | 3 |
| File Paths | 2 |
| Source References | 2 |
| URLs | 1 |

## 6. Coverage & Confidence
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

## 7. Limitations
## Unavailable External Tools

The following tools were not installed in this environment:
- `retdec-decompiler`
- `rizin`

## Binary-Level Limitations

- **Stripped symbol table**: `.symtab` is absent. Internal/local function and variable names cannot be recovered.
- **DWARF debugging info**: absent. Exact source file mappings, line numbers, local variable names, and original C/C++ struct/enum definitions are unavailable.
- **Decompilation engine**: `Ghidra 12.2 Headless Decompiler` was used for SSA/type-recovery C pseudocode reconstruction. Original stripped variable/function names and DWARF types are still unavailable.
- **Indirect control flow**: Register-indirect branches (`blr`, `br`) and dynamically computed pointers cannot be statically resolved without runtime execution or full symbolic emulation.
- **Static-only analysis**: The shared library was never executed or loaded (`dlopen`). Any runtime-decrypted strings, lazy-resolved symbols, or constructor side effects in `.init_array` are not dynamically observed.

