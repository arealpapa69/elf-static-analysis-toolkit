"""Dynamic/static symbol extraction, export/import classification, and C++ demangling."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Tuple

from elftools.elf.elffile import ELFFile
from elftools.elf.gnuversions import GNUVerDefSection, GNUVerNeedSection, GNUVerSymSection
from elftools.elf.sections import SymbolTableSection

from elf_parser import run_cmd

logger = logging.getLogger("elf_analysis.symbol_analyzer")


def demangle_names(names: List[str], has_cppfilt: bool) -> Dict[str, str]:
    """Batch-demangle C++ symbol names using c++filt if available."""
    mapping: Dict[str, str] = {}
    unique = [n for n in sorted(set(names)) if n and n.startswith("_Z")]
    if not unique or not has_cppfilt:
        return mapping
    # Run in chunks to avoid arg limits
    chunk_size = 200
    for i in range(0, len(unique), chunk_size):
        chunk = unique[i : i + chunk_size]
        rc, out, _ = run_cmd(["c++filt", *chunk], timeout=30)
        if rc == 0:
            lines = out.splitlines()
            if len(lines) == len(chunk):
                for orig, dem in zip(chunk, lines):
                    if dem != orig:
                        mapping[orig] = dem
    return mapping


def analyze_symbols(
    binary_path: Path,
    dirs: Dict[str, Path],
    tools: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Extract dynamic and static symbols, resolve versions, and demangle names."""
    has_cppfilt = tools["external"]["c++filt"]["available"]

    dynsyms: List[Dict[str, Any]] = []
    staticsyms: List[Dict[str, Any]] = []
    ver_map: Dict[int, str] = {}
    ver_lib_map: Dict[int, str] = {}

    with binary_path.open("rb") as fh:
        elf = ELFFile(fh)

        # Build version index -> (version_name, library_name)
        ver_names: Dict[int, Tuple[str, str]] = {}
        for sec in elf.iter_sections():
            if isinstance(sec, GNUVerNeedSection):
                for verneed, vernaux_iter in sec.iter_versions():
                    lib_name = verneed.name
                    for vernaux in vernaux_iter:
                        ver_names[int(vernaux["vna_other"])] = (vernaux.name, lib_name)
            elif isinstance(sec, GNUVerDefSection):
                for verdef, verdaux_iter in sec.iter_versions():
                    idx = int(verdef["vd_ndx"])
                    aux_names = [a.name for a in verdaux_iter]
                    if aux_names:
                        ver_names[idx] = (aux_names[0], "self")

        versym_sec = None
        for sec in elf.iter_sections():
            if isinstance(sec, GNUVerSymSection):
                versym_sec = sec
                break

        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            target = dynsyms if sec.name == ".dynsym" else staticsyms
            for idx, sym in enumerate(sec.iter_symbols()):
                st_info = sym["st_info"]
                st_other = sym["st_other"]
                shndx = sym["st_shndx"]
                ver_str = ""
                ver_lib = ""
                if sec.name == ".dynsym" and versym_sec and idx < versym_sec.num_symbols():
                    vsym = versym_sec.get_symbol(idx)
                    vidx = int(vsym["ndx"]) if isinstance(vsym["ndx"], int) else -1
                    vidx_masked = vidx & 0x7FFF
                    if vidx_masked in ver_names:
                        ver_str, ver_lib = ver_names[vidx_masked]
                target.append(
                    {
                        "index": idx,
                        "name": sym.name,
                        "value": int(sym["st_value"]),
                        "size": int(sym["st_size"]),
                        "type": str(st_info["type"]),
                        "bind": str(st_info["bind"]),
                        "visibility": str(st_other["visibility"]),
                        "shndx": str(shndx),
                        "version": ver_str,
                        "library": ver_lib,
                    }
                )

    all_names = [s["name"] for s in dynsyms + staticsyms if s["name"]]
    dem_map = demangle_names(all_names, has_cppfilt)

    for s in dynsyms + staticsyms:
        s["demangled"] = dem_map.get(s["name"], s["name"])

    exported = [
        s
        for s in dynsyms
        if s["name"] and s["shndx"] != "SHN_UNDEF" and s["bind"] in ("STB_GLOBAL", "STB_WEAK", "STB_GNU_UNIQUE")
    ]
    imported = [s for s in dynsyms if s["name"] and s["shndx"] == "SHN_UNDEF"]

    def fmt_sym(s: Dict[str, Any]) -> str:
        ver = f" @{s['version']}" if s["version"] else ""
        lib = f" [{s['library']}]" if s["library"] and s["library"] != "self" else ""
        dem = f"  // {s['demangled']}" if s["demangled"] != s["name"] else ""
        return (
            f"idx={s['index']:4d} addr=0x{s['value']:08x} size={s['size']:6d} "
            f"{s['type']:12s} {s['bind']:10s} {s['visibility']:12s} ndx={s['shndx']:>9s} "
            f"{s['name']}{ver}{lib}{dem}"
        )

    sdir = dirs["03_Symbols"]
    (sdir / "dynamic_symbols.txt").write_text(
        "\n".join(fmt_sym(s) for s in dynsyms) + "\n", encoding="utf-8"
    )
    (sdir / "exported_symbols.txt").write_text(
        f"=== EXPORTED SYMBOLS ({len(exported)}) ===\n"
        + "\n".join(fmt_sym(s) for s in exported)
        + "\n",
        encoding="utf-8",
    )
    (sdir / "imported_symbols.txt").write_text(
        f"=== IMPORTED / UNDEFINED SYMBOLS ({len(imported)}) ===\n"
        + "\n".join(fmt_sym(s) for s in imported)
        + "\n",
        encoding="utf-8",
    )
    if staticsyms:
        (sdir / "static_symbols.txt").write_text(
            f"=== STATIC SYMBOLS (.symtab) ({len(staticsyms)}) ===\n"
            + "\n".join(fmt_sym(s) for s in staticsyms)
            + "\n",
            encoding="utf-8",
        )
    else:
        (sdir / "static_symbols.txt").write_text(
            "=== STATIC SYMBOLS (.symtab) ===\n"
            "No .symtab section present. The binary is stripped of static/local symbols.\n",
            encoding="utf-8",
        )

    dem_lines = [
        f"=== DEMANGLED C++ SYMBOLS ({len(dem_map)}) ===",
        *(f"{orig}  =>  {dem}" for orig, dem in sorted(dem_map.items())),
    ]
    if not dem_map:
        dem_lines.append("No mangled (_Z...) symbols found in available symbol tables.")
    (sdir / "demangled_symbols.txt").write_text("\n".join(dem_lines) + "\n", encoding="utf-8")

    # Build lookup by address for confirmed function symbols
    func_sym_map: Dict[int, Dict[str, Any]] = {}
    for s in exported + [x for x in staticsyms if x["shndx"] != "SHN_UNDEF"]:
        if s["type"] == "STT_FUNC" and s["value"] > 0:
            func_sym_map[s["value"]] = s

    logger.info(
        "Symbols analyzed: dynamic=%d, exported=%d, imported=%d, static=%d, demangled=%d",
        len(dynsyms),
        len(exported),
        len(imported),
        len(staticsyms),
        len(dem_map),
    )
    return {
        "dynamic_count": len(dynsyms),
        "exported_count": len(exported),
        "imported_count": len(imported),
        "static_count": len(staticsyms),
        "demangled_count": len(dem_map),
        "exported": exported,
        "imported": imported,
        "func_sym_map": func_sym_map,
    }
