"""Capstone-based disassembly, function discovery, basic blocks, and cross-references."""

from __future__ import annotations

import csv
import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import capstone

logger = logging.getLogger("elf_analysis.disassembler")

# Regex helpers for ARM64 operand parsing (fast, avoids Capstone detail object overhead)
HEX_IMM_RE = re.compile(r"#(0x[0-9a-fA-F]+|[0-9]+)")
ADRP_RE = re.compile(r"^([wx]\d+|sp),\s*#(0x[0-9a-fA-F]+)$")
ADD_IMM_RE = re.compile(r"^([wx]\d+),\s*([wx]\d+),\s*#(0x[0-9a-fA-F]+)$")
LDR_OFF_RE = re.compile(r"^([wx]\d+|q\d+|d\d+|s\d+),\s*\[([wx]\d+|sp)(?:,\s*#(0x[0-9a-fA-F]+))?\]$")
BRANCH_IMM_RE = re.compile(r"^#(0x[0-9a-fA-F]+)$")
CBZ_RE = re.compile(r"^[wx]\d+,\s*#(0x[0-9a-fA-F]+)$")
TBZ_RE = re.compile(r"^[wx]\d+,\s*#(?:0x[0-9a-fA-F]+|[0-9]+),\s*#(0x[0-9a-fA-F]+)$")


def get_capstone_engine(metadata: Dict[str, Any]) -> Optional[capstone.Cs]:
    """Instantiate Capstone for the detected ELF machine architecture."""
    mach = metadata["machine"]
    le = metadata["little_endian"]
    endian = capstone.CS_MODE_LITTLE_ENDIAN if le else capstone.CS_MODE_BIG_ENDIAN
    md: Optional[capstone.Cs] = None
    if mach == "EM_AARCH64":
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian)
    elif mach == "EM_ARM":
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | endian)
    elif mach == "EM_X86_64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif mach == "EM_386":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    else:
        logger.warning("Unsupported architecture for Capstone: %s", mach)
        return None
    md.skipdata = True
    return md


def resolve_plt_symbols(
    md: capstone.Cs,
    raw: bytes,
    metadata: Dict[str, Any],
) -> Dict[int, str]:
    """Resolve ARM64 .plt stub addresses to imported symbol names using ADRP+LDR against .got.plt."""
    plt_map: Dict[int, str] = {}
    got_map: Dict[int, str] = metadata.get("got_map", {})
    if not got_map:
        return plt_map
    plt_sec = next((s for s in metadata["sections"] if s["name"] == ".plt"), None)
    if not plt_sec or plt_sec["size"] == 0:
        return plt_map
    code = raw[plt_sec["offset"] : plt_sec["offset"] + plt_sec["size"]]
    insns = list(md.disasm_lite(code, plt_sec["vaddr"]))
    reg_page: Dict[str, int] = {}
    stub_start: Optional[int] = None
    for addr, size, mnem, op_str in insns:
        if mnem == "adrp":
            m = ADRP_RE.match(op_str)
            if m:
                stub_start = addr
                reg_page[m.group(1)] = int(m.group(2), 16)
        elif mnem == "ldr":
            m = LDR_OFF_RE.match(op_str)
            if m and m.group(2) in reg_page:
                off = int(m.group(3), 16) if m.group(3) else 0
                target = reg_page[m.group(2)] + off
                if target in got_map and stub_start is not None:
                    plt_map[stub_start] = got_map[target] + "@plt"
                reg_page.clear()
                stub_start = None
    return plt_map


def build_function_list(
    metadata: Dict[str, Any],
    sym_info: Dict[str, Any],
    plt_map: Dict[int, str],
) -> List[Dict[str, Any]]:
    """Combine confirmed symbols, .eh_frame FDEs, and .plt stubs into a sorted function inventory."""
    func_sym_map: Dict[int, Dict[str, Any]] = sym_info.get("func_sym_map", {})
    by_start: Dict[int, Dict[str, Any]] = {}

    # 1. Confirmed .eh_frame FDE boundaries
    for fde in metadata.get("eh_frame_entries", []):
        s, e = fde["start"], fde["end"]
        sym = func_sym_map.get(s)
        if sym:
            name = sym["demangled"] or sym["name"]
            orig_name = sym["name"]
            status = "Confirmed (symbol + .eh_frame)"
            vis = sym["visibility"]
        else:
            name = f"sub_{s:x}"
            orig_name = name
            status = "Confirmed boundary (.eh_frame FDE; unnamed)"
            vis = "LOCAL/STRIPPED"
        by_start[s] = {
            "name": name,
            "mangled_name": orig_name,
            "start": s,
            "end": e,
            "size": e - s,
            "arch": metadata["machine"],
            "section": ".text",
            "symbol_status": status,
            "visibility": vis,
        }

    # 2. Confirmed exported/static STT_FUNC symbols not in .eh_frame
    for addr, sym in func_sym_map.items():
        if addr not in by_start:
            sz = sym["size"] if sym["size"] > 0 else 0
            by_start[addr] = {
                "name": sym["demangled"] or sym["name"],
                "mangled_name": sym["name"],
                "start": addr,
                "end": addr + sz if sz > 0 else addr,
                "size": sz,
                "arch": metadata["machine"],
                "section": ".text",
                "symbol_status": "Confirmed (symbol)",
                "visibility": sym["visibility"],
            }

    # 3. PLT stubs
    for addr, pname in plt_map.items():
        if addr not in by_start:
            by_start[addr] = {
                "name": pname,
                "mangled_name": pname,
                "start": addr,
                "end": addr + 16,
                "size": 16,
                "arch": metadata["machine"],
                "section": ".plt",
                "symbol_status": "Confirmed (.plt stub)",
                "visibility": "EXTERNAL",
            }

    # 4. Fallback if .eh_frame was empty and .text exists
    if not by_start:
        text_sec = next((s for s in metadata["sections"] if s["name"] == ".text"), None)
        if text_sec and text_sec["size"] > 0:
            s = text_sec["vaddr"]
            by_start[s] = {
                "name": f"text_region_{s:x}",
                "mangled_name": f"text_region_{s:x}",
                "start": s,
                "end": s + text_sec["size"],
                "size": text_sec["size"],
                "arch": metadata["machine"],
                "section": ".text",
                "symbol_status": "Heuristic (entire .text region)",
                "visibility": "UNKNOWN",
            }

    funcs = sorted(by_start.values(), key=lambda f: f["start"])
    return funcs


def sanitize_filename(name: str, addr: int) -> str:
    """Create a safe short filename for a function."""
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", name).strip("_")
    if not cleaned:
        cleaned = f"sub_{addr:x}"
    if len(cleaned) > 64:
        cleaned = cleaned[:64]
    return f"0x{addr:08x}_{cleaned}.asm"


def disassemble_and_analyze(
    binary_path: Path,
    dirs: Dict[str, Path],
    metadata: Dict[str, Any],
    sym_info: Dict[str, Any],
    strings_info: Dict[str, Any],
) -> Dict[str, Any]:
    """Disassemble all executable sections, identify basic blocks & xrefs, and write artifacts."""
    md = get_capstone_engine(metadata)
    if md is None:
        return {"error": f"Unsupported architecture {metadata['machine']}", "functions": []}

    raw = binary_path.read_bytes()
    plt_map = resolve_plt_symbols(md, raw, metadata)
    metadata["plt_map"] = plt_map

    functions = build_function_list(metadata, sym_info, plt_map)
    func_by_start = {f["start"]: f for f in functions}

    # Build fast lookup structures for xref attribution
    ro_data_ranges: List[Tuple[int, int, str]] = []
    for s in metadata["sections"]:
        if s["name"] in (".rodata", ".data", ".data.rel.ro", ".bss", ".got", ".got.plt") and s["size"] > 0:
            ro_data_ranges.append((s["vaddr"], s["vaddr"] + s["size"], s["name"]))

    def addr_to_data_sec(va: int) -> Optional[str]:
        for start, end, sname in ro_data_ranges:
            if start <= va < end:
                return sname
        return None

    str_vaddr_map: Dict[int, str] = strings_info.get("vaddr_map", {})
    got_map: Dict[int, str] = metadata.get("got_map", {})

    exec_secs = [
        s for s in metadata["sections"] if (s["flags"] & 0x4) and s["type"] != "SHT_NOBITS" and s["size"] > 0
    ]

    asm_path = dirs["05_Disassembly"] / "complete_disassembly.asm"
    idx_csv_path = dirs["05_Disassembly"] / "instruction_index.csv"
    bb_path = dirs["05_Disassembly"] / "basic_blocks.txt"
    func_asm_dir = dirs["05_Disassembly"] / "function_disassembly"
    func_asm_dir.mkdir(parents=True, exist_ok=True)

    total_insns = 0
    total_bytes_disasm = 0
    total_bytes_exec = sum(s["size"] for s in exec_secs)
    total_bbs = 0

    func_refs: List[Tuple[int, str, int, str, str]] = []  # caller_va, caller_name, target_va, target_name, kind
    str_refs: List[Tuple[int, str, int, int, str]] = []  # insn_va, func_name, str_va, func_va, text
    glob_refs: List[Tuple[int, str, int, str, str]] = []  # insn_va, func_name, target_va, sec_name, detail

    # Per-function metadata maps
    func_calls: Dict[int, Set[int]] = {}
    func_callers: Dict[int, Set[int]] = {}
    func_strings: Dict[int, List[Tuple[int, str]]] = {}
    func_insns_cache: Dict[int, List[Tuple[int, str, str, str]]] = {}

    # Maintain sorted list of function starts for binary search / pointer sweep
    func_starts = [f["start"] for f in functions]
    f_idx = 0
    n_funcs = len(functions)

    is_arm64 = metadata["machine"] == "EM_AARCH64"
    # Track simple per-function ADRP page bases
    reg_page: Dict[str, int] = {}

    with asm_path.open("w", encoding="utf-8") as asm_fh, \
         idx_csv_path.open("w", newline="", encoding="utf-8") as csv_fh, \
         bb_path.open("w", encoding="utf-8") as bb_fh:

        writer = csv.writer(csv_fh)
        writer.writerow(["address", "size", "bytes", "mnemonic", "operands", "section", "function"])
        asm_fh.write(f"; Complete Disassembly - {metadata['hashes']['filename']} ({metadata['machine']})\n")
        asm_fh.write(f"; Engine: Capstone {capstone.__version__}\n\n")
        bb_fh.write(f"=== BASIC BLOCKS SUMMARY - {metadata['hashes']['filename']} ===\n\n")

        cur_func: Optional[Dict[str, Any]] = None
        cur_bb_start: Optional[int] = None
        cur_bb_count = 0

        for sec in exec_secs:
            sec_name = sec["name"]
            sec_va = sec["vaddr"]
            sec_off = sec["offset"]
            sec_size = sec["size"]
            code = raw[sec_off : sec_off + sec_size]
            asm_fh.write(f"\n; ==================== SECTION {sec_name} (0x{sec_va:08x}, {sec_size} bytes) ====================\n")

            f_idx = 0
            while f_idx < n_funcs and functions[f_idx]["end"] <= sec_va:
                f_idx += 1

            for addr, size, mnem, op_str in md.disasm_lite(code, sec_va):
                total_insns += 1
                total_bytes_disasm += size

                # Advance current function pointer
                while f_idx < n_funcs and functions[f_idx]["end"] <= addr and functions[f_idx]["end"] > functions[f_idx]["start"]:
                    f_idx += 1
                new_func = None
                if f_idx < n_funcs:
                    cand = functions[f_idx]
                    if cand["start"] <= addr < max(cand["end"], cand["start"] + 1):
                        new_func = cand

                if new_func is not cur_func:
                    if cur_func is not None and cur_bb_start is not None:
                        bb_fh.write(f"  BB 0x{cur_bb_start:08x} ({cur_bb_count} insns)\n")
                        total_bbs += 1
                    cur_func = new_func
                    cur_bb_start = addr
                    cur_bb_count = 0
                    reg_page.clear()
                    if cur_func is not None:
                        asm_fh.write(f"\n; --- function {cur_func['name']} @ 0x{cur_func['start']:08x} (size={cur_func['size']}) ---\n")
                        bb_fh.write(f"\n[{cur_func['name']} @ 0x{cur_func['start']:08x}]\n")

                fname = cur_func["name"] if cur_func else ""
                fstart = cur_func["start"] if cur_func else 0

                # Extract raw bytes from code slice
                rel = addr - sec_va
                raw_hex = code[rel : rel + size].hex()

                asm_fh.write(f"0x{addr:08x}:  {raw_hex:<16s}  {mnem:<10s} {op_str}\n")
                writer.writerow([f"0x{addr:08x}", size, raw_hex, mnem, op_str, sec_name, fname])

                cur_bb_count += 1

                # Store compact instruction tuple for per-function asm & lifter
                if cur_func is not None:
                    func_insns_cache.setdefault(fstart, []).append((addr, raw_hex, mnem, op_str))

                # Basic block terminators & xrefs for ARM64
                is_bb_end = False
                if is_arm64:
                    if mnem == "adrp":
                        m = ADRP_RE.match(op_str)
                        if m:
                            reg_page[m.group(1)] = int(m.group(2), 16)
                    elif mnem == "add":
                        m = ADD_IMM_RE.match(op_str)
                        if m and m.group(2) in reg_page:
                            target = reg_page[m.group(2)] + int(m.group(3), 16)
                            if target in str_vaddr_map:
                                s_val = str_vaddr_map[target]
                                str_refs.append((addr, fname, target, fstart, s_val))
                                if cur_func is not None:
                                    func_strings.setdefault(fstart, []).append((target, s_val))
                            else:
                                dsec = addr_to_data_sec(target)
                                if dsec:
                                    glob_refs.append((addr, fname, target, dsec, "ADRP+ADD"))
                            if m.group(1) != m.group(2):
                                reg_page.pop(m.group(1), None)
                    elif mnem == "ldr":
                        m = LDR_OFF_RE.match(op_str)
                        if m and m.group(2) in reg_page:
                            off = int(m.group(3), 16) if m.group(3) else 0
                            target = reg_page[m.group(2)] + off
                            if target in got_map:
                                glob_refs.append((addr, fname, target, ".got.plt", f"GOT:{got_map[target]}"))
                            elif target in str_vaddr_map:
                                s_val = str_vaddr_map[target]
                                str_refs.append((addr, fname, target, fstart, s_val))
                                if cur_func is not None:
                                    func_strings.setdefault(fstart, []).append((target, s_val))
                            else:
                                dsec = addr_to_data_sec(target)
                                if dsec:
                                    glob_refs.append((addr, fname, target, dsec, "ADRP+LDR"))
                    elif mnem == "bl":
                        m = BRANCH_IMM_RE.match(op_str)
                        if m:
                            target = int(m.group(1), 16)
                            tfunc = func_by_start.get(target)
                            tname = tfunc["name"] if tfunc else plt_map.get(target, f"sub_{target:x}")
                            func_refs.append((fstart, fname, target, tname, "CALL(bl)"))
                            if cur_func is not None:
                                func_calls.setdefault(fstart, set()).add(target)
                                func_callers.setdefault(target, set()).add(fstart)
                        reg_page.clear()
                    elif mnem == "blr":
                        func_refs.append((fstart, fname, 0, op_str, "INDIRECT_CALL(blr)"))
                        reg_page.clear()
                    elif mnem in ("b", "b.eq", "b.ne", "b.lt", "b.le", "b.gt", "b.ge", "b.hi", "b.hs", "b.lo", "b.ls", "b.mi", "b.pl", "b.vs", "b.vc", "b.al"):
                        m = BRANCH_IMM_RE.match(op_str)
                        if m:
                            target = int(m.group(1), 16)
                            if cur_func is not None and mnem == "b" and not (cur_func["start"] <= target < cur_func["end"]):
                                tfunc = func_by_start.get(target)
                                tname = tfunc["name"] if tfunc else plt_map.get(target, f"sub_{target:x}")
                                func_refs.append((fstart, fname, target, tname, "TAIL_CALL(b)"))
                                func_calls.setdefault(fstart, set()).add(target)
                                func_callers.setdefault(target, set()).add(fstart)
                        is_bb_end = True
                    elif mnem in ("cbz", "cbnz", "tbz", "tbnz", "ret", "br", "brk", "hlt"):
                        is_bb_end = True
                else:
                    if mnem in ("ret", "jmp", "je", "jne", "jg", "jl", "jge", "jle", "ja", "jb", "jz", "jnz"):
                        is_bb_end = True

                if is_bb_end and cur_bb_start is not None:
                    bb_fh.write(f"  BB 0x{cur_bb_start:08x}..0x{addr:08x} ({cur_bb_count} insns, end={mnem})\n")
                    total_bbs += 1
                    cur_bb_start = addr + size
                    cur_bb_count = 0

        if cur_bb_start is not None and cur_bb_count > 0:
            bb_fh.write(f"  BB 0x{cur_bb_start:08x} ({cur_bb_count} insns)\n")
            total_bbs += 1

    # Write per-function disassembly files
    for f in functions:
        fstart = f["start"]
        insns = func_insns_cache.get(fstart, [])
        fpath = func_asm_dir / sanitize_filename(f["name"], fstart)
        lines = [
            f"; Function: {f['name']}",
            f"; Address : 0x{fstart:08x} - 0x{f['end']:08x} (size={f['size']} bytes)",
            f"; Status  : {f['symbol_status']}",
            f"; Section : {f['section']}",
            f"; Insns   : {len(insns)}",
            "",
        ]
        for a, rh, mn, op in insns:
            lines.append(f"0x{a:08x}:  {rh:<16s}  {mn:<10s} {op}")
        fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # Enrich function record
        calls = sorted(func_calls.get(fstart, set()))
        callers = sorted(func_callers.get(fstart, set()))
        slist = func_strings.get(fstart, [])
        # Deduplicate strings preserving order
        seen_s = set()
        uniq_s = []
        for sva, stxt in slist:
            if sva not in seen_s:
                seen_s.add(sva)
                uniq_s.append({"vaddr": hex(sva), "value": stxt[:120]})
        f["instruction_count"] = len(insns)
        f["called_functions"] = [
            func_by_start[c]["name"] if c in func_by_start else plt_map.get(c, f"sub_{c:x}") for c in calls
        ]
        f["called_by"] = [
            func_by_start[c]["name"] if c in func_by_start else f"sub_{c:x}" for c in callers
        ]
        f["referenced_strings"] = uniq_s
        f["asm_file"] = fpath.name
        f["decompilation_status"] = "pending"

    # Write 04_Functions outputs
    fdir = dirs["04_Functions"]
    with (fdir / "function_inventory.csv").open("w", newline="", encoding="utf-8") as cfh:
        w = csv.writer(cfh)
        w.writerow([
            "name", "mangled_name", "start_address", "end_address", "size_bytes",
            "instruction_count", "architecture", "section", "symbol_status", "visibility",
            "called_count", "caller_count", "string_ref_count",
        ])
        for f in functions:
            w.writerow([
                f["name"], f["mangled_name"], f"0x{f['start']:08x}", f"0x{f['end']:08x}", f["size"],
                f["instruction_count"], f["arch"], f["section"], f["symbol_status"], f["visibility"],
                len(f["called_functions"]), len(f["called_by"]), len(f["referenced_strings"]),
            ])

    (fdir / "function_inventory.json").write_text(
        json.dumps(
            [
                {
                    **f,
                    "start": f"0x{f['start']:08x}",
                    "end": f"0x{f['end']:08x}",
                }
                for f in functions
            ],
            indent=2,
        ),
        encoding="utf-8",
    )

    confirmed_sym = sum(1 for f in functions if "symbol" in f["symbol_status"])
    confirmed_fde = sum(1 for f in functions if ".eh_frame" in f["symbol_status"])
    plt_cnt = sum(1 for f in functions if ".plt" in f["symbol_status"])
    fs_lines = [
        "# Function Inventory Summary",
        "",
        f"- **Total functions identified**: {len(functions)}",
        f"- **With symbol names (Confirmed)**: {confirmed_sym}",
        f"- **With .eh_frame FDE boundaries (Confirmed)**: {confirmed_fde}",
        f"- **PLT import stubs (Confirmed)**: {plt_cnt}",
        f"- **Total instructions disassembled**: {total_insns:,}",
        f"- **Total basic blocks identified**: {total_bbs:,}",
        f"- **Executable bytes covered**: {total_bytes_disasm:,} / {total_bytes_exec:,} "
        f"({(100.0 * total_bytes_disasm / total_bytes_exec) if total_bytes_exec else 0:.2f}%)",
        "",
        "## Exported / Named Functions",
        "",
        "| Address | Name | Size | Insns | Status |",
        "|---|---|---|---|---|",
    ]
    named = [f for f in functions if "symbol" in f["symbol_status"] or ".plt" in f["symbol_status"]]
    for f in named[:200]:
        fs_lines.append(
            f"| `0x{f['start']:08x}` | `{f['name']}` | {f['size']} | {f['instruction_count']} | {f['symbol_status']} |"
        )
    if len(named) > 200:
        fs_lines.append(f"\n*({len(named) - 200} additional named/PLT functions omitted; see `function_inventory.csv`.)*")
    (fdir / "function_summary.md").write_text("\n".join(fs_lines) + "\n", encoding="utf-8")

    # Write 07_Cross_References outputs
    xdir = dirs["07_Cross_References"]
    with (xdir / "function_references.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["caller_address", "caller_name", "target_address", "target_name", "reference_type"])
        for cva, cn, tva, tn, kind in func_refs:
            w.writerow([f"0x{cva:08x}", cn, f"0x{tva:08x}" if tva else "register", tn, kind])

    with (xdir / "string_references.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["instruction_address", "function_name", "function_address", "string_address", "string_value"])
        for iva, fn, sva, fva, txt in str_refs:
            w.writerow([f"0x{iva:08x}", fn, f"0x{fva:08x}", f"0x{sva:08x}", txt[:300]])

    with (xdir / "global_references.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["instruction_address", "function_name", "target_address", "section", "detail"])
        for iva, fn, tva, dsec, det in glob_refs:
            w.writerow([f"0x{iva:08x}", fn, f"0x{tva:08x}", dsec, det])

    xref_md = [
        "# Cross-Reference Report",
        "",
        f"- **Function call / tail-call references**: {len(func_refs):,}",
        f"- **String references (ADRP+ADD / ADRP+LDR)**: {len(str_refs):,}",
        f"- **Global / GOT data references**: {len(glob_refs):,}",
        "",
        "## Methodology & Confidence",
        "- Direct `bl`/`b` call targets are **Confirmed** from instruction encoding.",
        "- `ADRP+ADD` / `ADRP+LDR` string and GOT references are **Inferred** from intra-function register tracking.",
        "- Indirect `blr` calls are recorded with their source register; targets cannot be statically resolved without dataflow emulation.",
        "",
        "## Top Called Targets",
        "",
        "| Target | Count |",
        "|---|---|",
    ]
    from collections import Counter

    top_targets = Counter(tn for _, _, _, tn, k in func_refs if k.startswith("CALL") or k.startswith("TAIL")).most_common(25)
    for tname, cnt in top_targets:
        xref_md.append(f"| `{tname}` | {cnt} |")
    (xdir / "cross_reference_report.md").write_text("\n".join(xref_md) + "\n", encoding="utf-8")

    logger.info(
        "Disassembly done: %d functions, %d insns, %d BBs, %d func_refs, %d str_refs, %d glob_refs",
        len(functions),
        total_insns,
        total_bbs,
        len(func_refs),
        len(str_refs),
        len(glob_refs),
    )
    return {
        "functions": functions,
        "func_insns_cache": func_insns_cache,
        "plt_map": plt_map,
        "total_insns": total_insns,
        "total_bbs": total_bbs,
        "total_bytes_disasm": total_bytes_disasm,
        "total_bytes_exec": total_bytes_exec,
        "func_refs_count": len(func_refs),
        "str_refs_count": len(str_refs),
        "glob_refs_count": len(glob_refs),
        "confirmed_sym": confirmed_sym,
        "confirmed_fde": confirmed_fde,
        "plt_count": plt_cnt,
    }
