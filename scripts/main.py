#!/usr/bin/env python3
"""Main orchestration pipeline for comprehensive static ELF shared library analysis."""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
import time
import zipfile
from pathlib import Path
from typing import Dict

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from decompiler import run_decompilation
from disassembler import disassemble_and_analyze
from elf_parser import compute_hashes, detect_tools, parse_elf_metadata
from report_generator import generate_reports
from strings_extractor import extract_strings
from symbol_analyzer import analyze_symbols


SUBDIRS = [
    "00_Original",
    "01_Metadata",
    "02_Strings",
    "03_Symbols",
    "04_Functions",
    "05_Disassembly",
    "06_Decompilation",
    "07_Cross_References",
    "08_Dependencies",
    "09_Data_Analysis",
    "10_Debug_Information",
    "11_Reports",
    "scripts",
]


def setup_directories(out_root: Path) -> Dict[str, Path]:
    """Create the standardized ELF_Analysis directory tree."""
    dirs: Dict[str, Path] = {}
    for name in SUBDIRS:
        p = out_root / name
        p.mkdir(parents=True, exist_ok=True)
        dirs[name] = p
    return dirs


def setup_logging(log_file: Path) -> logging.Logger:
    """Configure file + stdout logging."""
    logger = logging.getLogger("elf_analysis")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    fh = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


def package_zip(out_root: Path, zip_path: Path, logger: logging.Logger) -> bool:
    """Package out_root directory into zip_path and verify CRC integrity."""
    logger.info("Packaging %s -> %s", out_root, zip_path)
    if zip_path.exists():
        zip_path.unlink()
    root_name = out_root.name
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(out_root.rglob("*")):
            if path.is_file():
                arcname = Path(root_name) / path.relative_to(out_root)
                zf.write(path, arcname.as_posix())
    # Verify archive integrity
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            logger.error("ZIP integrity check failed on entry: %s", bad)
            return False
        logger.info("ZIP integrity verified OK (%d entries, %d bytes)", len(zf.namelist()), zip_path.stat().st_size)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive ELF static analysis pipeline.")
    parser.add_argument("input_so", type=Path, help="Path to the target .so shared library.")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path.cwd() / "ELF_Analysis",
        help="Output analysis directory (default: ./ELF_Analysis).",
    )
    parser.add_argument(
        "--zip-path",
        type=Path,
        default=Path.cwd() / "ELF_Analysis_Report.zip",
        help="Output ZIP archive path (default: ./ELF_Analysis_Report.zip).",
    )
    parser.add_argument("--no-zip", action="store_true", help="Skip ZIP packaging.")
    args = parser.parse_args()

    input_path = args.input_so.resolve()
    if not input_path.is_file():
        print(f"ERROR: Input file does not exist: {input_path}", file=sys.stderr)
        return 1

    out_root = args.output_dir.resolve()
    dirs = setup_directories(out_root)
    logger = setup_logging(out_root / "analysis.log")
    t0 = time.time()

    logger.info("=== STARTING STATIC ELF ANALYSIS PIPELINE ===")
    logger.info("Target: %s", input_path)

    # Phase 1: Validate ELF magic & preserve original copy
    with input_path.open("rb") as fh:
        magic = fh.read(4)
    if magic != b"\x7fELF":
        logger.error("Input file is not a valid ELF binary (magic=%r)", magic)
        return 2

    orig_hashes = compute_hashes(input_path)
    orig_copy = dirs["00_Original"] / "original_library.so"
    if orig_copy.resolve() != input_path:
        shutil.copy2(input_path, orig_copy)
    copy_hashes = compute_hashes(orig_copy)
    if orig_hashes["sha256"] != copy_hashes["sha256"]:
        logger.error("Original binary hash mismatch after copy!")
        return 3
    logger.info("Original preserved intact: SHA-256=%s (%s bytes)", orig_hashes["sha256"], orig_hashes["size_bytes"])

    # Phase 2: Tool detection
    tools = detect_tools()
    avail_ext = [k for k, v in tools["external"].items() if v["available"]]
    avail_py = [k for k, v in tools["python"].items() if v["available"]]
    logger.info("Available external tools: %s", ", ".join(avail_ext))
    logger.info("Available Python packages: %s", ", ".join(avail_py))

    # Phase 3: ELF metadata, sections, segments, deps, data, debug/unwind
    metadata = parse_elf_metadata(orig_copy, dirs, tools)

    # Phase 4: Multi-encoding string extraction
    strings_info: Dict = {"total": 0, "ascii": 0, "utf8": 0, "unicode": 0, "category_counts": {}, "vaddr_map": {}}
    try:
        strings_info = extract_strings(orig_copy, dirs, metadata)
    except Exception as exc:
        logger.exception("Strings extraction failed: %s", exc)

    # Phase 5: Symbol analysis
    sym_info: Dict = {"dynamic_count": 0, "exported_count": 0, "imported_count": 0, "static_count": 0, "demangled_count": 0, "func_sym_map": {}}
    try:
        sym_info = analyze_symbols(orig_copy, dirs, tools)
    except Exception as exc:
        logger.exception("Symbol analysis failed: %s", exc)

    # Phase 6 & 7 & 9: Disassembly, function inventory, basic blocks, cross-references
    disasm_info: Dict = {
        "functions": [],
        "func_insns_cache": {},
        "plt_map": {},
        "total_insns": 0,
        "total_bbs": 0,
        "total_bytes_disasm": 0,
        "total_bytes_exec": 0,
        "func_refs_count": 0,
        "str_refs_count": 0,
        "glob_refs_count": 0,
        "confirmed_sym": 0,
        "confirmed_fde": 0,
        "plt_count": 0,
    }
    try:
        disasm_info = disassemble_and_analyze(orig_copy, dirs, metadata, sym_info, strings_info)
    except Exception as exc:
        logger.exception("Disassembly/xref stage failed: %s", exc)

    # Phase 8: Decompilation / Capstone ARM64 lifting
    decomp_info: Dict = {"engine": "none", "has_ghidra": False, "has_retdec": False, "lifted_count": 0, "incomplete_count": 0}
    try:
        decomp_info = run_decompilation(dirs, tools, metadata, disasm_info, strings_info)
    except Exception as exc:
        logger.exception("Decompilation stage failed: %s", exc)

    # Phase 12 & 13: Reports
    try:
        generate_reports(dirs, tools, metadata, strings_info, sym_info, disasm_info, decomp_info)
    except Exception as exc:
        logger.exception("Report generation failed: %s", exc)

    # Re-verify original binary hash unchanged
    final_hashes = compute_hashes(orig_copy)
    if final_hashes["sha256"] != orig_hashes["sha256"]:
        logger.error("CRITICAL: Original copy SHA-256 changed during analysis!")
        return 4
    logger.info("Final integrity check passed: SHA-256 unchanged (%s)", final_hashes["sha256"])

    elapsed = time.time() - t0
    logger.info("=== ANALYSIS COMPLETE in %.2f seconds ===", elapsed)

    # Flush log handlers before zipping so analysis.log is complete inside ZIP
    for handler in logger.handlers:
        handler.flush()

    if not args.no_zip:
        ok = package_zip(out_root, args.zip_path.resolve(), logger)
        if not ok:
            return 5

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
