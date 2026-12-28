# Analysis Limitations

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
