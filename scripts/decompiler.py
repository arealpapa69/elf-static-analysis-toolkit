"""Automated C-like pseudocode generation via Ghidra Headless Decompiler (preferred) or Capstone ARM64 lifter."""

from __future__ import annotations

import csv
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from disassembler import sanitize_filename

logger = logging.getLogger("elf_analysis.decompiler")

ADRP_RE = re.compile(r"^([wx]\d+|sp),\s*#(0x[0-9a-fA-F]+)$")
ADD_IMM_RE = re.compile(r"^([wx]\d+|sp),\s*([wx]\d+|sp),\s*#(0x[0-9a-fA-F]+)$")
BRANCH_RE = re.compile(r"^#(0x[0-9a-fA-F]+)$")
CBZ_RE = re.compile(r"^([wx]\d+),\s*#(0x[0-9a-fA-F]+)$")
TBZ_RE = re.compile(r"^([wx]\d+),\s*#(0x[0-9a-fA-F]+|[0-9]+),\s*#(0x[0-9a-fA-F]+)$")

COND_MAP = {
    "eq": "==",
    "ne": "!=",
    "lt": "< (signed)",
    "le": "<= (signed)",
    "gt": "> (signed)",
    "ge": ">= (signed)",
    "lo": "< (unsigned)",
    "ls": "<= (unsigned)",
    "hi": "> (unsigned)",
    "hs": ">= (unsigned)",
    "mi": "< 0",
    "pl": ">= 0",
    "vs": "overflow",
    "vc": "no overflow",
}


def c_escape(s: str) -> str:
    """Escape a string literal for C comments/output."""
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")[:120]


def lift_arm64_function(
    func: Dict[str, Any],
    insns: List[Tuple[int, str, str, str]],
    func_by_start: Dict[int, Dict[str, Any]],
    plt_map: Dict[int, str],
    str_vaddr_map: Dict[int, str],
    got_map: Dict[int, str],
) -> Tuple[str, str]:
    """Fallback Capstone ARM64-to-C-like structural lifter."""
    if not insns:
        return (
            f"/* Function: {func['name']} @ 0x{func['start']:08x}\n"
            f" * Status: No decoded instructions available in this region.\n"
            f" */\n"
            f"void {re.sub(r'[^a-zA-Z0-9_]', '_', func['name'])}(void) {{ /* empty */ }}\n",
            "empty",
        )

    c_name = re.sub(r"[^a-zA-Z0-9_]", "_", func["name"]).strip("_") or f"sub_{func['start']:x}"
    fstart, fend = func["start"], func["end"]

    labels: set[int] = set()
    for _, _, mnem, op_str in insns:
        target = None
        if mnem.startswith("b.") or mnem == "b":
            m = BRANCH_RE.match(op_str)
            if m:
                target = int(m.group(1), 16)
        elif mnem in ("cbz", "cbnz"):
            m = CBZ_RE.match(op_str)
            if m:
                target = int(m.group(2), 16)
        elif mnem in ("tbz", "tbnz"):
            m = TBZ_RE.match(op_str)
            if m:
                target = int(m.group(3), 16)
        if target is not None and fstart <= target < fend:
            labels.add(target)

    lines: List[str] = [
        "/*",
        f" * Function       : {func['name']}",
        f" * Mangled Name   : {func['mangled_name']}",
        f" * Address Range  : 0x{fstart:08x} - 0x{fend:08x} ({func['size']} bytes, {len(insns)} insns)",
        f" * Symbol Status  : {func['symbol_status']}",
        " * Lifter Engine  : Capstone-based ARM64 static structural lifter",
        " */",
        f"int64_t {c_name}(int64_t x0, int64_t x1, int64_t x2, int64_t x3)",
        "{",
    ]

    reg_page: Dict[str, int] = {}
    last_cmp = "flags"

    for addr, raw_hex, mnem, op_str in insns:
        if addr in labels:
            lines.append(f"loc_{addr:08x}:")
        parts = [p.strip() for p in op_str.split(",")] if op_str else []
        comment = ""
        if mnem == "adrp":
            m = ADRP_RE.match(op_str)
            if m:
                page = int(m.group(2), 16)
                reg_page[m.group(1)] = page
                lines.append(f"    {m.group(1)} = 0x{page:x};  /* adrp @ 0x{addr:08x} */")
                continue
        if mnem == "add" and len(parts) >= 3:
            m = ADD_IMM_RE.match(op_str)
            if m and m.group(2) in reg_page:
                va = reg_page[m.group(2)] + int(m.group(3), 16)
                if va in str_vaddr_map:
                    comment = f'  /* str: "{c_escape(str_vaddr_map[va])}" */'
                lines.append(f"    {m.group(1)} = 0x{va:x};{comment}")
                if m.group(1) != m.group(2):
                    reg_page.pop(m.group(1), None)
                continue
            lines.append(f"    {parts[0]} = {parts[1]} + {parts[2]};")
            continue
        if mnem == "sub" and len(parts) >= 3:
            lines.append(f"    {parts[0]} = {parts[1]} - {parts[2]};")
            continue
        if mnem in ("mov", "movz") and len(parts) >= 2:
            lines.append(f"    {parts[0]} = {parts[1]};")
            reg_page.pop(parts[0], None)
            continue
        if mnem == "bl":
            m = BRANCH_RE.match(op_str)
            if m:
                target = int(m.group(1), 16)
                tfunc = func_by_start.get(target)
                tname = tfunc["name"] if tfunc else plt_map.get(target, f"sub_{target:x}")
                ct = re.sub(r"[^a-zA-Z0-9_]", "_", tname).strip("_") or f"sub_{target:x}"
                lines.append(f"    x0 = {ct}(x0, x1, x2, x3);  /* bl 0x{target:08x} */")
                reg_page.clear()
                continue
        if mnem == "ret":
            lines.append("    return x0;")
            continue
        if mnem == "nop":
            continue
        lines.append(f"    __asm(\"{mnem} {op_str}\");  /* 0x{addr:08x} */")

    lines.append("}")
    lines.append("")
    return "\n".join(lines), "lifted"


def run_ghidra_decompilation(
    analyze_headless: Path,
    binary_path: Path,
    dirs: Dict[str, Path],
    metadata: Dict[str, Any],
    timeout_sec: int = 480,
) -> Optional[Dict[str, Any]]:
    """Run Ghidra headless analysis + ExportDecompilation.java post-script."""
    script_dir = Path(__file__).resolve().parent
    java_script = script_dir / "ExportDecompilation.java"
    if not java_script.is_file():
        logger.warning("ExportDecompilation.java not found at %s", java_script)
        return None

    ddir = dirs["06_Decompilation"]
    pseudo_dir = ddir / "pseudocode"
    if pseudo_dir.exists():
        shutil.rmtree(pseudo_dir)
    pseudo_dir.mkdir(parents=True, exist_ok=True)

    proj_dir = binary_path.parent.parent / "ghidra_proj_tmp"
    if proj_dir.exists():
        shutil.rmtree(proj_dir)
    proj_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(analyze_headless.resolve()),
        str(proj_dir),
        "ELFAnalysisProj",
        "-import",
        str(binary_path),
        "-scriptPath",
        str(script_dir),
        "-postScript",
        "ExportDecompilation.java",
        str(ddir),
        "-deleteProject",
        "-max-cpu",
        "4",
    ]
    import os
    env = os.environ.copy()
    jdk25 = Path("/usr/lib/jvm/java-25-openjdk-amd64")
    if jdk25.is_dir():
        env["JAVA_HOME"] = str(jdk25)
        env["PATH"] = f"{jdk25 / 'bin'}:{env.get('PATH', '')}"

    logger.info("Running Ghidra headless decompiler (timeout=%ds): %s", timeout_sec, " ".join(cmd))
    ghidra_log = ddir / "ghidra_headless.log"
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        ghidra_log.write_text(
            "=== STDOUT ===\n" + proc.stdout + "\n=== STDERR ===\n" + proc.stderr + f"\n=== EXIT CODE: {proc.returncode} ===\n",
            encoding="utf-8",
        )
        if proc.returncode != 0:
            logger.warning("Ghidra exited with non-zero code %d (see %s)", proc.returncode, ghidra_log)
    except subprocess.TimeoutExpired as exc:
        ghidra_log.write_text(
            f"Ghidra headless timed out after {timeout_sec}s.\nPartial output:\n{exc.stdout or ''}\n{exc.stderr or ''}\n",
            encoding="utf-8",
        )
        logger.warning("Ghidra headless timed out after %ds", timeout_sec)
    except Exception as exc:
        logger.exception("Failed running Ghidra headless: %s", exc)
        return None
    finally:
        if proj_dir.exists():
            shutil.rmtree(proj_dir, ignore_errors=True)

    index_tsv = ddir / "ghidra_index.tsv"
    if not index_tsv.is_file():
        logger.warning("Ghidra did not produce ghidra_index.tsv")
        return None

    # Copy ghidra_xrefs.tsv to 07_Cross_References if generated
    xref_tsv = ddir / "ghidra_xrefs.tsv"
    if xref_tsv.is_file():
        shutil.copy2(xref_tsv, dirs["07_Cross_References"] / "ghidra_call_xrefs.tsv")

    index_rows: List[Dict[str, Any]] = []
    successful: List[str] = []
    incomplete: List[str] = []

    with index_tsv.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for row in reader:
            status = row.get("status", "FAILED")
            entry = {
                "address": row.get("address", ""),
                "end_address": row.get("end_address", ""),
                "name": row.get("name", ""),
                "signature": row.get("signature", ""),
                "size_bytes": int(row.get("size_bytes") or 0),
                "status": "decompiled (Ghidra)" if status == "SUCCESS" else f"failed ({row.get('error', '')})",
                "pseudocode_file": row.get("pseudocode_file", ""),
            }
            index_rows.append(entry)
            if status == "SUCCESS":
                successful.append(f"{entry['address']}  {entry['name']}  ({entry['size_bytes']} B) -> {entry['pseudocode_file']}")
            else:
                incomplete.append(f"{entry['address']}  {entry['name']}  ({row.get('error', '')})")

    with (ddir / "function_index.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["address", "end_address", "name", "signature", "size_bytes", "status", "pseudocode_file"])
        w.writeheader()
        w.writerows(index_rows)

    (ddir / "function_index.json").write_text(json.dumps(index_rows, indent=2), encoding="utf-8")
    (ddir / "successful_decompilations.txt").write_text(
        f"=== GHIDRA DECOMPILED FUNCTIONS ({len(successful)}) ===\n"
        + "\n".join(successful)
        + "\n",
        encoding="utf-8",
    )
    (ddir / "incomplete_decompilations.txt").write_text(
        f"=== FAILED / INCOMPLETE DECOMPILATIONS ({len(incomplete)}) ===\n"
        + ("\n".join(incomplete) if incomplete else "(none)")
        + "\n",
        encoding="utf-8",
    )

    cov_md = [
        "# Decompilation Coverage Report",
        "",
        "- **Engine Used**: Ghidra 12.2 Headless Decompiler (`analyzeHeadless` + `ExportDecompilation.java`)",
        "- **Ghidra Available**: Yes",
        "- **RetDec Available**: No",
        f"- **Total functions processed by Ghidra**: {len(index_rows):,}",
        f"- **Successfully decompiled functions**: {len(successful):,}",
        f"- **Failed / incomplete decompilations**: {len(incomplete):,}",
        f"- **Success rate**: {(100.0 * len(successful) / len(index_rows)) if index_rows else 0:.2f}%",
        "",
        "## Notes",
        "- Full SSA/dataflow type-recovery decompilation was performed by Ghidra's native C decompiler.",
        "- Individual function pseudocode files are stored under `06_Decompilation/pseudocode/`.",
        "- Combined pseudocode is stored in `06_Decompilation/complete_pseudocode.c`.",
        "- Reconstructed pseudocode is NOT original C/C++ source code; original stripped symbol names and DWARF types are unavailable.",
    ]
    (ddir / "decompilation_coverage.md").write_text("\n".join(cov_md) + "\n", encoding="utf-8")

    logger.info("Ghidra decompilation done: total=%d, ok=%d, fail=%d", len(index_rows), len(successful), len(incomplete))
    return {
        "engine": "Ghidra 12.2 Headless Decompiler",
        "has_ghidra": True,
        "has_retdec": False,
        "lifted_count": len(successful),
        "incomplete_count": len(incomplete),
    }


def run_decompilation(
    dirs: Dict[str, Path],
    tools: Dict[str, Dict[str, Any]],
    metadata: Dict[str, Any],
    disasm_info: Dict[str, Any],
    strings_info: Dict[str, Any],
) -> Dict[str, Any]:
    """Run Ghidra Headless Decompiler when available; otherwise fall back to Capstone ARM64 lifter."""
    ah_info = tools["external"].get("analyzeHeadless", {})
    if ah_info.get("available") and ah_info.get("path"):
        binary_path = dirs["00_Original"] / "original_library.so"
        gh_res = run_ghidra_decompilation(Path(ah_info["path"]), binary_path, dirs, metadata)
        if gh_res is not None and gh_res.get("lifted_count", 0) > 0:
            return gh_res
        logger.warning("Ghidra returned no functions; falling back to Capstone lifter.")

    engine_name = "Capstone ARM64 Static Structural Lifter (Ghidra/RetDec unavailable)"
    ddir = dirs["06_Decompilation"]
    pseudo_dir = ddir / "pseudocode"
    pseudo_dir.mkdir(parents=True, exist_ok=True)

    functions: List[Dict[str, Any]] = disasm_info.get("functions", [])
    func_insns_cache: Dict[int, List[Tuple[int, str, str, str]]] = disasm_info.get("func_insns_cache", {})
    func_by_start = {f["start"]: f for f in functions}
    plt_map = disasm_info.get("plt_map", {})
    str_vaddr_map = strings_info.get("vaddr_map", {})
    got_map = metadata.get("got_map", {})

    successful: List[str] = []
    incomplete: List[str] = []
    index_rows: List[Dict[str, Any]] = []

    with (ddir / "complete_pseudocode.c").open("w", encoding="utf-8") as cfh:
        cfh.write("#include <stdint.h>\n\n")
        for f in functions:
            fstart = f["start"]
            insns = func_insns_cache.get(fstart, [])
            code_txt, status = lift_arm64_function(f, insns, func_by_start, plt_map, str_vaddr_map, got_map)
            p_fname = sanitize_filename(f["name"], fstart).replace(".asm", ".c")
            (pseudo_dir / p_fname).write_text(code_txt, encoding="utf-8")
            cfh.write(code_txt + "\n")
            if status == "lifted":
                successful.append(f"0x{fstart:08x}  {f['name']}  ({len(insns)} insns) -> {p_fname}")
            else:
                incomplete.append(f"0x{fstart:08x}  {f['name']}  (0 insns) -> {p_fname}")
            index_rows.append(
                {
                    "address": f"0x{fstart:08x}",
                    "end_address": f"0x{f['end']:08x}",
                    "name": f["name"],
                    "signature": "",
                    "size_bytes": f["size"],
                    "status": "lifted (Capstone IR)" if status == "lifted" else "empty",
                    "pseudocode_file": p_fname,
                }
            )

    with (ddir / "function_index.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["address", "end_address", "name", "signature", "size_bytes", "status", "pseudocode_file"])
        w.writeheader()
        w.writerows(index_rows)

    (ddir / "function_index.json").write_text(json.dumps(index_rows, indent=2), encoding="utf-8")
    (ddir / "successful_decompilations.txt").write_text("\n".join(successful) + "\n", encoding="utf-8")
    (ddir / "incomplete_decompilations.txt").write_text("\n".join(incomplete) + "\n", encoding="utf-8")
    return {
        "engine": engine_name,
        "has_ghidra": False,
        "has_retdec": False,
        "lifted_count": len(successful),
        "incomplete_count": len(incomplete),
    }
