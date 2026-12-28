# Static Analysis Summary: `original_library.so`

## Binary Identification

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

- Sections: **28** | Segments: **9**
- DT_NEEDED Libraries: **5** (`liblog.so, libc.so, libm.so, libstdc++.so, libdl.so`)
- Exported Symbols: **47** | Imported Symbols: **147**
- Strings Extracted: **11,125**
- Functions Identified: **2,611**
- Instructions Disassembled: **352,847** (100.00% of executable bytes)
- Functions Decompiled / Lifted: **2,018** (`Ghidra 12.2 Headless Decompiler`)
- Cross-References: **9,283** calls, **185** string refs, **1,445** global/GOT refs

## Notable Static Observations

- **Writable `.rodata` section**: Section `.rodata` carries flags `WAMS` (`W` = writable), which is unusual for standard read-only data.
- **`.init_array` constructors**: 4 initializer pointer(s) present (not executed).
- **Compiler `.comment`**: `Android (dev, based on r522817c) clang version 18.0.3 (d8003a456d14a3deb8054cdaa529ffbf02d9b262)`
