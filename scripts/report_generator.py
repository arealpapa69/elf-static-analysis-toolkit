"""Final Markdown and coverage report generator."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger("elf_analysis.report_generator")


def generate_reports(
    dirs: Dict[str, Path],
    tools: Dict[str, Dict[str, Any]],
    metadata: Dict[str, Any],
    strings_info: Dict[str, Any],
    sym_info: Dict[str, Any],
    disasm_info: Dict[str, Any],
    decomp_info: Dict[str, Any],
) -> None:
    """Write all reports in 11_Reports/."""
    rdir = dirs["11_Reports"]
    h = metadata["hashes"]
    hdr = metadata["header"]

    # 1. tool_versions.txt
    tv_lines = [
        "=== RUNTIME ENVIRONMENT ===",
        f"Python   : {tools['runtime']['python_version']}",
        f"Platform : {tools['runtime']['platform']}",
        "",
        "=== EXTERNAL TOOLS ===",
    ]
    for name, info in sorted(tools["external"].items()):
        status = f"AVAILABLE ({info['path']}) - {info['version']}" if info["available"] else "UNAVAILABLE"
        tv_lines.append(f"  {name:26s}: {status}")
    tv_lines.extend(["", "=== PYTHON PACKAGES ==="])
    for name, info in sorted(tools["python"].items()):
        status = f"AVAILABLE (v{info['version']})" if info["available"] else "UNAVAILABLE"
        tv_lines.append(f"  {name:26s}: {status}")
    (rdir / "tool_versions.txt").write_text("\n".join(tv_lines) + "\n", encoding="utf-8")

    # 2. coverage_report.md
    exec_cov = (
        100.0 * disasm_info["total_bytes_disasm"] / disasm_info["total_bytes_exec"]
        if disasm_info.get("total_bytes_exec")
        else 0.0
    )
    cov_lines = [
        "# Analysis Coverage Report",
        "",
        "| Metric | Value | Confidence |",
        "|---|---|---|",
        f"| Total Sections | {len(metadata['sections'])} | Confirmed |",
        f"| Total Segments | {len(metadata['segments'])} | Confirmed |",
        f"| Total Relocations | {metadata['relocations_count']:,} | Confirmed |",
        f"| Total Extracted Strings | {strings_info['total']:,} (ASCII {strings_info['ascii']:,}, UTF-8 {strings_info['utf8']:,}, UTF-16 {strings_info['unicode']:,}) | Confirmed (raw bytes) |",
        f"| Dynamic Symbols | {sym_info['dynamic_count']:,} | Confirmed |",
        f"| Exported Symbols | {sym_info['exported_count']:,} | Confirmed |",
        f"| Imported / Undefined Symbols | {sym_info['imported_count']:,} | Confirmed |",
        f"| Static Symbols (`.symtab`) | {sym_info['static_count']:,} | Confirmed (stripped if 0) |",
        f"| Demangled C++ Symbols | {sym_info['demangled_count']:,} | Confirmed |",
        f"| Identifiable Functions | {len(disasm_info.get('functions', [])):,} (symbols: {disasm_info.get('confirmed_sym', 0)}, `.eh_frame`: {disasm_info.get('confirmed_fde', 0)}, `.plt`: {disasm_info.get('plt_count', 0)}) | Confirmed boundaries |",
        f"| Disassembled Instructions | {disasm_info.get('total_insns', 0):,} | Confirmed (Capstone linear sweep) |",
        f"| Executable Bytes Covered | {disasm_info.get('total_bytes_disasm', 0):,} / {disasm_info.get('total_bytes_exec', 0):,} ({exec_cov:.2f}%) | Confirmed |",
        f"| Basic Blocks Identified | {disasm_info.get('total_bbs', 0):,} | Inferred |",
        f"| Decompiled / Lifted Functions | {decomp_info.get('lifted_count', 0):,} ({decomp_info.get('engine', 'unknown')}) | Confirmed/Inferred |",
        f"| Incomplete / Failed Functions | {decomp_info.get('incomplete_count', 0):,} | Unknown |",
        f"| Function Call References | {disasm_info.get('func_refs_count', 0):,} | Confirmed (`bl`/`b`) / Inferred (`blr`) |",
        f"| String Cross-References | {disasm_info.get('str_refs_count', 0):,} | Inferred (ADRP+ADD/LDR) |",
        f"| Global / GOT References | {disasm_info.get('glob_refs_count', 0):,} | Inferred (ADRP+ADD/LDR) |",
        f"| DWARF Debug Info | {'Present' if metadata['has_dwarf'] else 'Absent (stripped)'} | Confirmed |",
        f"| Unwind Info (`.eh_frame`) | {'Present' if metadata['has_eh_frame'] else 'Absent'} ({len(metadata['eh_frame_entries']):,} FDEs) | Confirmed |",
    ]
    (rdir / "coverage_report.md").write_text("\n".join(cov_lines) + "\n", encoding="utf-8")

    # 3. limitations.md
    unavail_ext = [k for k, v in sorted(tools["external"].items()) if not v["available"]]
    decomp_note = (
        f"- **Decompilation engine**: `{decomp_info.get('engine', 'Ghidra')}` was used for SSA/type-recovery C pseudocode reconstruction. Original stripped variable/function names and DWARF types are still unavailable."
        if decomp_info.get("has_ghidra")
        else "- **High-level decompilation**: Ghidra and RetDec are not installed. Stage 9 (`06_Decompilation/`) uses a deterministic Capstone ARM64-to-C-like structural lifter instead of SSA-based type-recovery decompilation."
    )
    lim_lines = [
        "# Analysis Limitations",
        "",
        "## Unavailable External Tools",
        "",
        "The following tools were not installed in this environment:",
        *([f"- `{t}`" for t in unavail_ext] if unavail_ext else ["- (none)"]),
        "",
        "## Binary-Level Limitations",
        "",
        f"- **Stripped symbol table**: `.symtab` is {'present' if metadata['has_symtab'] else 'absent'}. Internal/local function and variable names cannot be recovered.",
        f"- **DWARF debugging info**: {'present' if metadata['has_dwarf'] else 'absent'}. Exact source file mappings, line numbers, local variable names, and original C/C++ struct/enum definitions are unavailable.",
        decomp_note,
        "- **Indirect control flow**: Register-indirect branches (`blr`, `br`) and dynamically computed pointers cannot be statically resolved without runtime execution or full symbolic emulation.",
        "- **Static-only analysis**: The shared library was never executed or loaded (`dlopen`). Any runtime-decrypted strings, lazy-resolved symbols, or constructor side effects in `.init_array` are not dynamically observed.",
    ]
    (rdir / "limitations.md").write_text("\n".join(lim_lines) + "\n", encoding="utf-8")

    # 4. analysis_summary.md
    sum_lines = [
        f"# Static Analysis Summary: `{h['filename']}`",
        "",
        "## Binary Identification",
        "",
        f"- **Filename**: `{h['filename']}`",
        f"- **Size**: {int(h['size_bytes']):,} bytes",
        f"- **MD5**: `{h['md5']}`",
        f"- **SHA-1**: `{h['sha1']}`",
        f"- **SHA-256**: `{h['sha256']}`",
        f"- **Format / Class**: {hdr['elf_class']} — {hdr['elf_type']} — {hdr['data_encoding']}",
        f"- **Architecture**: `{hdr['machine']}`",
        f"- **OS/ABI**: `{hdr['os_abi']}` (version {hdr['abi_version']})",
        f"- **SONAME**: `{metadata['soname'] or 'None'}`",
        f"- **Stripped**: {'Yes' if metadata['stripped'] else 'No'}",
        "",
        "## Key Counts",
        "",
        f"- Sections: **{len(metadata['sections'])}** | Segments: **{len(metadata['segments'])}**",
        f"- DT_NEEDED Libraries: **{len(metadata['needed_libs'])}** (`{', '.join(metadata['needed_libs']) or 'none'}`)",
        f"- Exported Symbols: **{sym_info['exported_count']:,}** | Imported Symbols: **{sym_info['imported_count']:,}**",
        f"- Strings Extracted: **{strings_info['total']:,}**",
        f"- Functions Identified: **{len(disasm_info.get('functions', [])):,}**",
        f"- Instructions Disassembled: **{disasm_info.get('total_insns', 0):,}** ({exec_cov:.2f}% of executable bytes)",
        f"- Functions Decompiled / Lifted: **{decomp_info.get('lifted_count', 0):,}** (`{decomp_info.get('engine', 'unknown')}`)",
        f"- Cross-References: **{disasm_info.get('func_refs_count', 0):,}** calls, **{disasm_info.get('str_refs_count', 0):,}** string refs, **{disasm_info.get('glob_refs_count', 0):,}** global/GOT refs",
        "",
        "## Notable Static Observations",
        "",
    ]
    for s in metadata["sections"]:
        if s["name"] == ".rodata" and "W" in s["flags_str"]:
            sum_lines.append(
                f"- **Writable `.rodata` section**: Section `.rodata` carries flags `{s['flags_str']}` (`W` = writable), which is unusual for standard read-only data."
            )
    if metadata["init_array"]:
        sum_lines.append(
            f"- **`.init_array` constructors**: {len(metadata['init_array'])} initializer pointer(s) present (not executed)."
        )
    if metadata["comment"]:
        sum_lines.append(f"- **Compiler `.comment`**: `{metadata['comment'].splitlines()[0]}`")
    (rdir / "analysis_summary.md").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    # 5. complete_technical_report.md
    tech_lines = [
        f"# Complete Technical Report: `{h['filename']}`",
        "",
        "## 1. Binary Profile",
        "\n".join(sum_lines[4:16]),
        "",
        "## 2. Dynamic Dependencies (`DT_NEEDED`)",
        *(f"- `{lib}`" for lib in (metadata["needed_libs"] or ["(none)"])),
        "",
        "## 3. Section Layout",
        "| # | Name | Type | VAddr | Offset | Size | Flags |",
        "|---:|---|---|---:|---:|---:|---|",
        *[
            f"| {s['index']} | `{s['name']}` | `{s['type']}` | `0x{s['vaddr']:08x}` | `0x{s['offset']:08x}` | {s['size']:,} | `{s['flags_str']}` |"
            for s in metadata["sections"]
        ],
        "",
        "## 4. Program Headers / Segments",
        "| # | Type | Flags | VAddr | Offset | FileSz | MemSz |",
        "|---:|---|---|---:|---:|---:|---:|",
        *[
            f"| {seg['index']} | `{seg['type']}` | `{seg['flags_str']}` | `0x{seg['vaddr']:08x}` | `0x{seg['offset']:08x}` | 0x{seg['filesz']:x} | 0x{seg['memsz']:x} |"
            for seg in metadata["segments"]
        ],
        "",
        "## 5. String Categories",
        "| Category | Count |",
        "|---|---:|",
        *[
            f"| {cat} | {cnt:,} |"
            for cat, cnt in sorted(strings_info["category_counts"].items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "",
        "## 6. Coverage & Confidence",
        "\n".join(cov_lines[2:]),
        "",
        "## 7. Limitations",
        "\n".join(lim_lines[2:]),
        "",
    ]
    (rdir / "complete_technical_report.md").write_text("\n".join(tech_lines) + "\n", encoding="utf-8")
    logger.info("Reports generated in %s", rdir)
