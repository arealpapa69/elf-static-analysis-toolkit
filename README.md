# ELF Static Analysis & Ghidra 12.2 Headless Decompilation Toolkit

Automated, static-only analysis and decompilation pipeline for Linux/Android ELF shared libraries (`.so`), packaged together with the complete analysis archive (`ELF_Analysis_Report.zip`) for `libanort.so` (`ELF64` `EM_AARCH64`, stripped).

## Contents

- `ELF_Analysis_Report.zip` — Full analysis archive (`4,697` entries, ~16 MB, CRC verified) containing original binary copy, metadata, strings, symbols, function inventory, Capstone disassembly (`100.00%` executable byte coverage), Ghidra 12.2 decompiled C pseudocode (`2,018 / 2,018` functions, `0` failed), cross-references, dependencies, data/debug info, reports, scripts, and logs.
- `scripts/` — Reusable modular pipeline:
  - `main.py` — End-to-end orchestrator, hash verification, logging, and ZIP packager
  - `elf_parser.py` — Headers, sections, segments, dynamic tags, relocations, `.eh_frame` FDEs, dependencies, data/debug metadata
  - `strings_extractor.py` — ASCII, UTF-8, UTF-16 LE/BE extraction, `PT_LOAD` virtual-address mapping, categorization
  - `symbol_analyzer.py` — `.dynsym`/`.symtab`, GNU symbol versioning, export/import classification, `c++filt` demangling
  - `disassembler.py` — Capstone disassembly (`md.skipdata = True`), `.plt` resolution, basic blocks, cross-references
  - `ExportDecompilation.java` — Ghidra 12.2 headless Java post-script exporting per-function and combined C pseudocode, index TSV, and call xrefs
  - `decompiler.py` — Ghidra 12.2 headless runner (OpenJDK 25) with Capstone structural lifter fallback
  - `report_generator.py` — Markdown summary, technical report, coverage table, limitations, and tool versions
- `reports/` — Browsable Markdown/text copies of `11_Reports/` (`analysis_summary.md`, `complete_technical_report.md`, `coverage_report.md`, `limitations.md`, `tool_versions.txt`)
- `setup_tools.sh` — Reproducible Ubuntu 24.04 installer for `radare2`, `binutils-aarch64-linux-gnu`, `llvm`, OpenJDK 25, Python libs (`pyelftools`, `capstone`, `lief`), and Ghidra 12.2

## Usage

```bash
chmod +x setup_tools.sh
./setup_tools.sh

python3 scripts/main.py /path/to/library.so \
  -o ./ELF_Analysis \
  --zip-path ./ELF_Analysis_Report.zip
```

## Notes

- Static analysis only — the target `.so` is never executed or loaded (`dlopen`).
- Ghidra loads position-independent ELF shared objects at default base `0x00100000` (e.g., ELF vaddr `0x0002b9a0` appears as `0x0012b9a0` in Ghidra pseudocode).
- The unpacked Ghidra installation itself (~1 GB) is not committed to Git; run `setup_tools.sh` to install it locally.
