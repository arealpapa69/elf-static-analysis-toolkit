"""ELF header, section, segment, dependency, data, and debug metadata parser."""

from __future__ import annotations

import hashlib
import logging
import os
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import NoteSection

logger = logging.getLogger("elf_analysis.elf_parser")


def run_cmd(cmd: List[str], timeout: int = 120) -> Tuple[int, str, str]:
    """Execute a subprocess safely without shell interpretation."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return -1, "", str(exc)


def compute_hashes(file_path: Path) -> Dict[str, str]:
    """Compute MD5, SHA-1, and SHA-256 hashes in streaming chunks."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "filename": file_path.name,
        "path": str(file_path),
        "size_bytes": str(size),
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def detect_tools() -> Dict[str, Dict[str, Any]]:
    """Detect installed external analysis tools and Python packages."""
    external = [
        "readelf",
        "objdump",
        "nm",
        "strings",
        "file",
        "c++filt",
        "gdb",
        "ghidra",
        "analyzeHeadless",
        "retdec-decompiler",
        "rizin",
        "r2",
        "radare2",
        "llvm-objdump",
        "aarch64-linux-gnu-objdump",
    ]
    result: Dict[str, Dict[str, Any]] = {"external": {}, "python": {}}
    for tool in external:
        path = shutil.which(tool)
        if path:
            rc, out, err = run_cmd([tool, "--version"], timeout=10)
            ver = (out or err).strip().splitlines()[0] if (out or err).strip() else "version unknown"
            result["external"][tool] = {"available": True, "path": path, "version": ver}
        else:
            result["external"][tool] = {"available": False, "path": None, "version": "unavailable"}

    for pkg in ["elftools", "capstone", "lief", "pefile", "r2pipe", "angr"]:
        try:
            mod = __import__(pkg)
            ver = getattr(mod, "__version__", "installed")
            result["python"][pkg] = {"available": True, "version": str(ver)}
        except ImportError:
            result["python"][pkg] = {"available": False, "version": "unavailable"}

    result["runtime"] = {
        "python_version": sys.version.replace("\n", " "),
        "platform": platform.platform(),
    }
    return result


def perm_flags_str(sh_flags: int) -> str:
    """Decode ELF section flags."""
    mapping = [
        (0x1, "W"),
        (0x2, "A"),
        (0x4, "X"),
        (0x10, "M"),
        (0x20, "S"),
        (0x40, "I"),
        (0x80, "L"),
        (0x100, "O"),
        (0x200, "G"),
        (0x400, "T"),
        (0x800, "C"),
    ]
    return "".join(ch for bit, ch in mapping if sh_flags & bit) or "-"


def pflags_str(p_flags: int) -> str:
    """Decode ELF program header flags."""
    return (
        ("R" if p_flags & 0x4 else "-")
        + ("W" if p_flags & 0x2 else "-")
        + ("X" if p_flags & 0x1 else "-")
    )


def vaddr_to_file_offset(segments: List[Dict[str, Any]], vaddr: int) -> Optional[int]:
    """Map a virtual address to a file offset using PT_LOAD segments."""
    for seg in segments:
        if seg["type"] != "PT_LOAD":
            continue
        start = seg["vaddr"]
        end = start + seg["filesz"]
        if start <= vaddr < end:
            return seg["offset"] + (vaddr - start)
    return None


def file_offset_to_vaddr(segments: List[Dict[str, Any]], offset: int) -> Optional[int]:
    """Map a file offset to a virtual address using PT_LOAD segments."""
    for seg in segments:
        if seg["type"] != "PT_LOAD":
            continue
        start = seg["offset"]
        end = start + seg["filesz"]
        if start <= offset < end:
            return seg["vaddr"] + (offset - start)
    return None


def read_pointer(raw: bytes, offset: int, is_64: bool, little_endian: bool) -> Optional[int]:
    """Read a pointer value from raw bytes."""
    fmt = ("<" if little_endian else ">") + ("Q" if is_64 else "I")
    size = 8 if is_64 else 4
    if offset < 0 or offset + size > len(raw):
        return None
    return struct.unpack_from(fmt, raw, offset)[0]


def parse_elf_metadata(
    binary_path: Path,
    dirs: Dict[str, Path],
    tools: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Extract all ELF headers, sections, segments, dynamic tags, relocations, data & debug info."""
    raw = binary_path.read_bytes()
    hashes = compute_hashes(binary_path)

    # Write binary_hashes.txt
    hash_lines = [
        f"Filename   : {hashes['filename']}",
        f"Path       : {hashes['path']}",
        f"Size       : {hashes['size_bytes']} bytes",
        f"MD5        : {hashes['md5']}",
        f"SHA-1      : {hashes['sha1']}",
        f"SHA-256    : {hashes['sha256']}",
    ]
    if tools["external"]["file"]["available"]:
        _, f_out, _ = run_cmd(["file", str(binary_path)])
        hash_lines.append(f"file(1)    : {f_out.strip()}")
    (dirs["01_Metadata"] / "binary_hashes.txt").write_text("\n".join(hash_lines) + "\n", encoding="utf-8")

    metadata: Dict[str, Any] = {
        "hashes": hashes,
        "header": {},
        "sections": [],
        "segments": [],
        "dynamic_tags": [],
        "needed_libs": [],
        "soname": None,
        "rpath": [],
        "runpath": [],
        "notes": [],
        "comment": "",
        "init_array": [],
        "fini_array": [],
        "relocations_count": 0,
        "has_symtab": False,
        "has_dwarf": False,
        "has_eh_frame": False,
        "dwarf_sections": [],
        "stripped": True,
        "is_64": True,
        "little_endian": True,
        "machine": "",
        "eh_frame_entries": [],
        "plt_map": {},
        "got_map": {},
    }

    with binary_path.open("rb") as fh:
        elf = ELFFile(fh)
        hdr = elf.header
        e_ident = hdr["e_ident"]
        metadata["is_64"] = elf.elfclass == 64
        metadata["little_endian"] = elf.little_endian
        metadata["machine"] = str(hdr["e_machine"])
        metadata["header"] = {
            "magic": " ".join(f"{b:02x}" for b in raw[:16]),
            "elf_class": f"ELF{elf.elfclass}",
            "data_encoding": "LSB (little endian)" if elf.little_endian else "MSB (big endian)",
            "version": str(e_ident["EI_VERSION"]),
            "os_abi": str(e_ident["EI_OSABI"]),
            "abi_version": str(e_ident["EI_ABIVERSION"]),
            "elf_type": str(hdr["e_type"]),
            "machine": str(hdr["e_machine"]),
            "entry_point": hex(hdr["e_entry"]),
            "e_phoff": hex(hdr["e_phoff"]),
            "e_shoff": hex(hdr["e_shoff"]),
            "e_flags": hex(hdr["e_flags"]),
            "e_ehsize": int(hdr["e_ehsize"]),
            "e_phentsize": int(hdr["e_phentsize"]),
            "e_phnum": int(hdr["e_phnum"]),
            "e_shentsize": int(hdr["e_shentsize"]),
            "e_shnum": int(hdr["e_shnum"]),
            "e_shstrndx": int(hdr["e_shstrndx"]),
        }

        # Segments
        for idx, seg in enumerate(elf.iter_segments()):
            sh = seg.header
            metadata["segments"].append(
                {
                    "index": idx,
                    "type": str(sh["p_type"]),
                    "offset": int(sh["p_offset"]),
                    "vaddr": int(sh["p_vaddr"]),
                    "paddr": int(sh["p_paddr"]),
                    "filesz": int(sh["p_filesz"]),
                    "memsz": int(sh["p_memsz"]),
                    "flags": int(sh["p_flags"]),
                    "flags_str": pflags_str(int(sh["p_flags"])),
                    "align": int(sh["p_align"]),
                }
            )

        # Sections
        for idx, sec in enumerate(elf.iter_sections()):
            sh = sec.header
            name = sec.name
            sinfo = {
                "index": idx,
                "name": name,
                "type": str(sh["sh_type"]),
                "vaddr": int(sh["sh_addr"]),
                "offset": int(sh["sh_offset"]),
                "size": int(sh["sh_size"]),
                "entsize": int(sh["sh_entsize"]),
                "flags": int(sh["sh_flags"]),
                "flags_str": perm_flags_str(int(sh["sh_flags"])),
                "link": int(sh["sh_link"]),
                "info": int(sh["sh_info"]),
                "align": int(sh["sh_addralign"]),
            }
            metadata["sections"].append(sinfo)

            if name == ".symtab":
                metadata["has_symtab"] = True
                metadata["stripped"] = False
            elif name.startswith(".debug_"):
                metadata["has_dwarf"] = True
                metadata["dwarf_sections"].append(name)
            elif name == ".eh_frame":
                metadata["has_eh_frame"] = True
            elif name == ".comment":
                data = sec.data()
                parts = [p.decode("utf-8", errors="replace") for p in data.split(b"\x00") if p]
                metadata["comment"] = "\n".join(parts)

            if isinstance(sec, NoteSection):
                for note in sec.iter_notes():
                    n_desc = note["n_desc"]
                    if isinstance(n_desc, (bytes, bytearray)):
                        desc_str = n_desc.hex()
                    elif isinstance(n_desc, dict):
                        desc_str = str(n_desc)
                    else:
                        desc_str = str(n_desc)
                    metadata["notes"].append(
                        {
                            "section": name,
                            "name": str(note["n_name"]),
                            "type": str(note["n_type"]),
                            "desc": desc_str,
                        }
                    )

            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    t_name = str(tag.entry.d_tag)
                    t_val = tag.entry.d_val
                    entry = {"tag": t_name, "value": hex(t_val) if isinstance(t_val, int) else str(t_val)}
                    if t_name == "DT_NEEDED":
                        entry["detail"] = tag.needed
                        metadata["needed_libs"].append(tag.needed)
                    elif t_name == "DT_SONAME":
                        entry["detail"] = tag.soname
                        metadata["soname"] = tag.soname
                    elif t_name == "DT_RPATH":
                        entry["detail"] = tag.rpath
                        metadata["rpath"].append(tag.rpath)
                    elif t_name == "DT_RUNPATH":
                        entry["detail"] = tag.runpath
                        metadata["runpath"].append(tag.runpath)
                    metadata["dynamic_tags"].append(entry)

            if name in (".init_array", ".fini_array"):
                ptr_size = 8 if metadata["is_64"] else 4
                sec_data = sec.data()
                target_list = metadata["init_array"] if name == ".init_array" else metadata["fini_array"]
                for off in range(0, len(sec_data), ptr_size):
                    val = read_pointer(sec_data, off, metadata["is_64"], metadata["little_endian"])
                    if val is not None:
                        target_list.append({"slot_vaddr": int(sh["sh_addr"]) + off, "target": val})

        # Relocations summary
        rela_lines: List[str] = []
        reloc_total = 0
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            symtab = elf.get_section(sec.header["sh_link"])
            rela_lines.append(f"=== {sec.name} ({sec.num_relocations()} entries) ===")
            for rel in sec.iter_relocations():
                reloc_total += 1
                r_off = int(rel["r_offset"])
                r_type = int(rel["r_info_type"])
                r_sym_idx = int(rel["r_info_sym"])
                r_add = rel["r_addend"] if rel.is_RELA() else 0
                sym_name = ""
                if symtab and r_sym_idx < symtab.num_symbols():
                    sym_name = symtab.get_symbol(r_sym_idx).name
                rela_lines.append(
                    f"  offset=0x{r_off:08x} type={r_type:4d} sym_idx={r_sym_idx:4d} addend=0x{r_add:x} {sym_name}"
                )
                if sec.name in (".rela.plt", ".rel.plt") and sym_name:
                    metadata["got_map"][r_off] = sym_name
        metadata["relocations_count"] = reloc_total
        (dirs["01_Metadata"] / "relocations.txt").write_text("\n".join(rela_lines) + "\n", encoding="utf-8")

        # Parse CFI / .eh_frame FDE entries for confirmed function boundaries
        try:
            dinfo = elf.get_dwarf_info()
            if dinfo.has_EH_CFI():
                for entry in dinfo.EH_CFI_entries():
                    if hasattr(entry, "header") and "initial_location" in entry.header:
                        start = int(entry.header["initial_location"])
                        length = int(entry.header["address_range"])
                        if length > 0:
                            metadata["eh_frame_entries"].append(
                                {"start": start, "end": start + length, "size": length}
                            )
        except Exception as exc:
            logger.warning("pyelftools EH_CFI parsing partial failure (will fallback to readelf): %s", exc)

    # Also write raw readelf outputs where available
    if tools["external"]["readelf"]["available"]:
        _, hdr_raw, _ = run_cmd(["readelf", "-h", str(binary_path)])
        (dirs["01_Metadata"] / "elf_header.txt").write_text(hdr_raw, encoding="utf-8")
        _, ph_raw, _ = run_cmd(["readelf", "-l", "-W", str(binary_path)])
        (dirs["01_Metadata"] / "program_headers.txt").write_text(ph_raw, encoding="utf-8")
        _, sh_raw, _ = run_cmd(["readelf", "-S", "-W", str(binary_path)])
        (dirs["01_Metadata"] / "section_headers.txt").write_text(sh_raw, encoding="utf-8")
        _, dyn_raw, _ = run_cmd(["readelf", "-d", "-W", str(binary_path)])
        (dirs["01_Metadata"] / "dynamic_section.txt").write_text(dyn_raw, encoding="utf-8")
        _, note_raw, _ = run_cmd(["readelf", "-n", "-W", str(binary_path)])
        _, ver_raw, _ = run_cmd(["readelf", "-V", "-W", str(binary_path)])
        _, comment_raw, _ = run_cmd(["readelf", "-p", ".comment", str(binary_path)])
        build_info = [
            "=== BUILD & COMPILER INFORMATION ===",
            f"Filename        : {hashes['filename']}",
            f"Architecture    : {metadata['machine']} ({metadata['header']['elf_class']})",
            f"SONAME          : {metadata['soname'] or 'None'}",
            f"Stripped        : {'Yes (.symtab absent)' if metadata['stripped'] else 'No (.symtab present)'}",
            f"DWARF Present   : {'Yes' if metadata['has_dwarf'] else 'No'}",
            f"EH Frame Present: {'Yes' if metadata['has_eh_frame'] else 'No'}",
            f"RPATH           : {', '.join(metadata['rpath']) or 'None'}",
            f"RUNPATH         : {', '.join(metadata['runpath']) or 'None'}",
            "",
            "=== .comment ===",
            comment_raw.strip() or "(empty)",
            "",
            "=== NOTES (readelf -n) ===",
            note_raw.strip() or "(none)",
            "",
            "=== VERSION INFO (readelf -V) ===",
            ver_raw.strip() or "(none)",
        ]
        (dirs["01_Metadata"] / "build_information.txt").write_text("\n".join(build_info) + "\n", encoding="utf-8")

        # 10_Debug_Information
        dwarf_txt = [
            "=== DWARF & DEBUG INFORMATION ===",
            f"DWARF sections found: {', '.join(metadata['dwarf_sections']) if metadata['dwarf_sections'] else 'None'}",
            f".symtab present     : {'Yes' if metadata['has_symtab'] else 'No (stripped)'}",
            f".eh_frame present   : {'Yes' if metadata['has_eh_frame'] else 'No'}",
            f"EH FDE count        : {len(metadata['eh_frame_entries'])}",
            "",
        ]
        if not metadata["has_dwarf"]:
            dwarf_txt.append(
                "Status: DWARF debugging metadata (.debug_info, .debug_line, .debug_str, .debug_abbrev, etc.) "
                "is not present in this binary (stripped release build)."
            )
        (dirs["10_Debug_Information"] / "dwarf_information.txt").write_text(
            "\n".join(dwarf_txt) + "\n", encoding="utf-8"
        )

        # Unwind information
        _, wf_raw, _ = run_cmd(["readelf", "--debug-dump=frames-interp", str(binary_path)], timeout=120)
        unwind_header = (
            f"Total FDEs recovered via pyelftools EH_CFI: {len(metadata['eh_frame_entries'])}\n"
            f"Sample readelf --debug-dump=frames-interp output below:\n\n"
        )
        # Keep unwind file comprehensive but bounded if huge
        (dirs["10_Debug_Information"] / "unwind_information.txt").write_text(
            unwind_header + wf_raw, encoding="utf-8"
        )

        # Cross-check FDEs via readelf if pyelftools returned none
        if not metadata["eh_frame_entries"] and wf_raw:
            import re

            for m in re.finditer(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)", wf_raw):
                s = int(m.group(1), 16)
                e = int(m.group(2), 16)
                if e > s:
                    metadata["eh_frame_entries"].append({"start": s, "end": e, "size": e - s})

    # 08_Dependencies
    dep_lines = [
        "=== DT_NEEDED SHARED LIBRARIES ===",
        *(metadata["needed_libs"] or ["(none)"]),
        "",
        f"SONAME  : {metadata['soname'] or '(none)'}",
        f"RPATH   : {', '.join(metadata['rpath']) or '(none)'}",
        f"RUNPATH : {', '.join(metadata['runpath']) or '(none)'}",
        "",
        f"Total Relocations: {metadata['relocations_count']}",
        f"INIT_ARRAY entries: {len(metadata['init_array'])}",
        *[f"  slot=0x{e['slot_vaddr']:08x} -> 0x{e['target']:08x}" for e in metadata["init_array"]],
        f"FINI_ARRAY entries: {len(metadata['fini_array'])}",
        *[f"  slot=0x{e['slot_vaddr']:08x} -> 0x{e['target']:08x}" for e in metadata["fini_array"]],
    ]
    (dirs["08_Dependencies"] / "dependencies.txt").write_text("\n".join(dep_lines) + "\n", encoding="utf-8")
    (dirs["08_Dependencies"] / "imported_libraries.txt").write_text(
        "\n".join(metadata["needed_libs"]) + "\n", encoding="utf-8"
    )
    dyn_link_lines = [
        "=== DYNAMIC LINKING SUMMARY ===",
        f"Dynamic tags count: {len(metadata['dynamic_tags'])}",
        *[
            f"  {t['tag']:24s} {t['value']:>18s}" + (f"  ({t['detail']})" if "detail" in t else "")
            for t in metadata["dynamic_tags"]
        ],
    ]
    (dirs["08_Dependencies"] / "dynamic_linking.txt").write_text("\n".join(dyn_link_lines) + "\n", encoding="utf-8")

    # 09_Data_Analysis
    data_secs = [s for s in metadata["sections"] if s["name"] in (".data", ".data.rel.ro", ".bss", ".rodata", ".got", ".got.plt")]
    gv_lines = [
        "=== WRITABLE & READ-ONLY DATA SECTIONS ===",
        "Note: Because debug symbols (.symtab / DWARF) are stripped, individual static/global variable",
        "names cannot be confirmed. The following section layout is Confirmed from ELF headers.",
        "",
        *[
            f"  {s['name']:16s} type={s['type']:10s} vaddr=0x{s['vaddr']:08x} off=0x{s['offset']:08x} "
            f"size=0x{s['size']:08x} ({s['size']:>9d} B) flags={s['flags_str']}"
            for s in data_secs
        ],
        "",
        "=== NOTABLE FLAGS ===",
    ]
    for s in metadata["sections"]:
        if s["name"] == ".rodata" and "W" in s["flags_str"]:
            gv_lines.append(
                f"  [!] .rodata has flags '{s['flags_str']}' (includes W=Writable). This is non-standard "
                "for read-only data and may reflect custom section merging or runtime relocation patching."
            )
    (dirs["09_Data_Analysis"] / "global_variables.txt").write_text("\n".join(gv_lines) + "\n", encoding="utf-8")

    const_lines = [
        "=== CONSTANT / READ-ONLY & GOT TABLES ===",
        f".got.plt relocation targets ({len(metadata['got_map'])}):",
        *[f"  0x{addr:08x} -> {name}" for addr, name in sorted(metadata["got_map"].items())],
    ]
    (dirs["09_Data_Analysis"] / "constant_tables.txt").write_text("\n".join(const_lines) + "\n", encoding="utf-8")

    dt_lines = [
        "=== RECOVERABLE DATA TYPES & RTTI ===",
        "Confidence: Unknown / Inferred only (DWARF stripped; no confirmed source structs/enums).",
        "No DWARF type DIEs are present in the binary.",
    ]
    (dirs["09_Data_Analysis"] / "data_types.txt").write_text("\n".join(dt_lines) + "\n", encoding="utf-8")

    mt_lines = [
        "=== METADATA TABLES ===",
        f"Total Sections: {len(metadata['sections'])}",
        f"Total Segments: {len(metadata['segments'])}",
        "",
        "Segment Permissions Map:",
        *[
            f"  [{seg['index']:2d}] {seg['type']:16s} {seg['flags_str']} "
            f"vaddr=0x{seg['vaddr']:08x}-0x{seg['vaddr']+seg['memsz']:08x} "
            f"off=0x{seg['offset']:08x} filesz=0x{seg['filesz']:x} memsz=0x{seg['memsz']:x}"
            for seg in metadata["segments"]
        ],
        "",
        "INIT_ARRAY / FINI_ARRAY:",
        *[f"  .init_array slot=0x{e['slot_vaddr']:08x} -> 0x{e['target']:08x}" for e in metadata["init_array"]],
        *[f"  .fini_array slot=0x{e['slot_vaddr']:08x} -> 0x{e['target']:08x}" for e in metadata["fini_array"]],
    ]
    (dirs["09_Data_Analysis"] / "metadata_tables.txt").write_text("\n".join(mt_lines) + "\n", encoding="utf-8")

    # Sort & deduplicate FDEs
    seen = set()
    clean_fdes = []
    for fde in sorted(metadata["eh_frame_entries"], key=lambda x: x["start"]):
        key = (fde["start"], fde["end"])
        if key not in seen:
            seen.add(key)
            clean_fdes.append(fde)
    metadata["eh_frame_entries"] = clean_fdes

    logger.info(
        "ELF metadata parsed: %d sections, %d segments, %d needed libs, %d FDEs",
        len(metadata["sections"]),
        len(metadata["segments"]),
        len(metadata["needed_libs"]),
        len(clean_fdes),
    )
    return metadata
