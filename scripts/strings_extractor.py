"""Printable string extraction (ASCII, UTF-8, UTF-16 LE/BE) and categorization."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from elf_parser import file_offset_to_vaddr

logger = logging.getLogger("elf_analysis.strings_extractor")

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
UTF16BE_RE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|cn|ru|uk|de|jp|app|dev|cloud|info|co)\b", re.IGNORECASE)
PATH_RE = re.compile(r"(?:/[a-zA-Z0-9_.\-]+){2,}")
LIB_RE = re.compile(r"\blib[a-zA-Z0-9_+\-]+\.so(?:\.\d+)*\b")
SOURCE_FILE_RE = re.compile(r"[a-zA-Z0-9_./\\\-]+\.(?:c|cc|cpp|cxx|h|hpp|S|s|java|kt|rs)\b")
ERR_RE = re.compile(r"\b(?:error|fail(?:ed|ure)?|fatal|exception|invalid|abort|crash|panic|denied|timeout|corrupt|cannot|unable)\b", re.IGNORECASE)
LOG_RE = re.compile(r"\b(?:log|warn(?:ing)?|info|notice|trace|verbose|debug)\b", re.IGNORECASE)
VER_RE = re.compile(r"\b(?:v?\d+\.\d+(?:\.\d+)+|clang|gcc|android|ndk|version|build)\b", re.IGNORECASE)
API_RE = re.compile(r"^(?:Java_|JNI_|_Z[A-Z0-9_]+|pthread_|dlopen|dlsym|__android_log|malloc|calloc|realloc|free|mmap|mprotect|ioctl|syscall|socket|connect|send|recv|open|read|write|close|stat|proc|sys)")
CONFIG_RE = re.compile(r"^[A-Za-z0-9_.\-]+=.+$")
CLASS_FUNC_RE = re.compile(r"(?:::|\b[A-Z][a-zA-Z0-9]+(?:Manager|Service|Handler|Factory|Client|Server|Context|Engine|Helper|Util|Impl|Monitor|Reporter|Checker|Parser|Reader|Writer)\b)")


def categorize_string(text: str) -> str:
    """Assign a single primary category to an extracted string."""
    if URL_RE.search(text):
        return "URLs"
    if LIB_RE.search(text):
        return "Library Names"
    if SOURCE_FILE_RE.search(text):
        return "Source References"
    if PATH_RE.search(text) and ("/" in text and not text.startswith("http")):
        return "File Paths"
    if API_RE.search(text):
        return "API / Symbol Names"
    if DOMAIN_RE.search(text) and " " not in text:
        return "Domain Names"
    if ERR_RE.search(text):
        return "Error Messages"
    if LOG_RE.search(text):
        return "Logging / Debug Messages"
    if VER_RE.search(text):
        return "Version Information"
    if CONFIG_RE.search(text):
        return "Configuration Values"
    if CLASS_FUNC_RE.search(text):
        return "Class / Function Strings"
    return "Other Strings"


def extract_utf8_multibyte(raw: bytes, min_chars: int = 4) -> List[Tuple[int, str]]:
    """Extract contiguous valid UTF-8 strings containing at least one multibyte sequence."""
    results: List[Tuple[int, str]] = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b < 0x20 and b not in (0x09,):
            i += 1
            continue
        if b >= 0x80 or (0x20 <= b <= 0x7E):
            start = i
            j = i
            has_multibyte = False
            while j < n:
                ch = raw[j]
                if 0x20 <= ch <= 0x7E or ch == 0x09:
                    j += 1
                elif 0xC2 <= ch <= 0xDF and j + 1 < n and 0x80 <= raw[j + 1] <= 0xBF:
                    has_multibyte = True
                    j += 2
                elif 0xE0 <= ch <= 0xEF and j + 2 < n and 0x80 <= raw[j + 1] <= 0xBF and 0x80 <= raw[j + 2] <= 0xBF:
                    has_multibyte = True
                    j += 3
                elif 0xF0 <= ch <= 0xF4 and j + 3 < n and all(0x80 <= raw[j + k] <= 0xBF for k in (1, 2, 3)):
                    has_multibyte = True
                    j += 4
                else:
                    break
            if has_multibyte and (j - start) >= min_chars:
                chunk = raw[start:j]
                try:
                    decoded = chunk.decode("utf-8")
                    if len(decoded) >= min_chars and all(c.isprintable() or c == "\t" for c in decoded):
                        results.append((start, decoded))
                except UnicodeDecodeError:
                    pass
            i = max(j, i + 1)
        else:
            i += 1
    return results


def extract_strings(
    binary_path: Path,
    dirs: Dict[str, Path],
    metadata: Dict[str, Any],
) -> Dict[str, Any]:
    """Extract ASCII, UTF-8, UTF-16 LE, and UTF-16 BE strings and build a vaddr->string map."""
    raw = binary_path.read_bytes()
    segments = metadata["segments"]

    # Map file offsets to section names for context
    sections = metadata["sections"]

    def offset_to_sec(off: int) -> str:
        for s in sections:
            if s["type"] != "SHT_NOBITS" and s["size"] > 0 and s["offset"] <= off < s["offset"] + s["size"]:
                return s["name"]
        return "unmapped"

    ascii_items: List[Dict[str, Any]] = []
    for m in ASCII_RE.finditer(raw):
        off = m.start()
        val = m.group().decode("ascii", errors="ignore")
        vaddr = file_offset_to_vaddr(segments, off)
        ascii_items.append(
            {
                "offset": off,
                "vaddr": vaddr,
                "length": len(val),
                "encoding": "ASCII",
                "section": offset_to_sec(off),
                "value": val,
            }
        )

    utf8_items: List[Dict[str, Any]] = []
    for off, val in extract_utf8_multibyte(raw):
        vaddr = file_offset_to_vaddr(segments, off)
        utf8_items.append(
            {
                "offset": off,
                "vaddr": vaddr,
                "length": len(val),
                "encoding": "UTF-8",
                "section": offset_to_sec(off),
                "value": val,
            }
        )

    unicode_items: List[Dict[str, Any]] = []
    for m in UTF16LE_RE.finditer(raw):
        off = m.start()
        val = m.group().decode("utf-16-le", errors="ignore")
        vaddr = file_offset_to_vaddr(segments, off)
        unicode_items.append(
            {
                "offset": off,
                "vaddr": vaddr,
                "length": len(val),
                "encoding": "UTF-16LE",
                "section": offset_to_sec(off),
                "value": val,
            }
        )
    for m in UTF16BE_RE.finditer(raw):
        off = m.start()
        val = m.group().decode("utf-16-be", errors="ignore")
        vaddr = file_offset_to_vaddr(segments, off)
        unicode_items.append(
            {
                "offset": off,
                "vaddr": vaddr,
                "length": len(val),
                "encoding": "UTF-16BE",
                "section": offset_to_sec(off),
                "value": val,
            }
        )

    all_items = sorted(ascii_items + utf8_items + unicode_items, key=lambda x: x["offset"])

    def fmt_item(it: Dict[str, Any]) -> str:
        va = f"0x{it['vaddr']:08x}" if it["vaddr"] is not None else "   unmapped"
        return f"off=0x{it['offset']:08x} va={va} len={it['length']:4d} [{it['encoding']:8s}] ({it['section']}) {it['value']}"

    sdir = dirs["02_Strings"]
    (sdir / "ascii_strings.txt").write_text("\n".join(fmt_item(x) for x in ascii_items) + "\n", encoding="utf-8")
    (sdir / "utf8_strings.txt").write_text("\n".join(fmt_item(x) for x in utf8_items) + "\n", encoding="utf-8")
    (sdir / "unicode_strings.txt").write_text("\n".join(fmt_item(x) for x in unicode_items) + "\n", encoding="utf-8")
    (sdir / "all_strings.txt").write_text("\n".join(fmt_item(x) for x in all_items) + "\n", encoding="utf-8")

    # Categorize
    categories: Dict[str, List[Dict[str, Any]]] = {}
    for it in all_items:
        cat = categorize_string(it["value"])
        categories.setdefault(cat, []).append(it)

    cat_lines = [
        "=== CATEGORIZED STRINGS REPORT ===",
        f"Total extracted strings: {len(all_items)}",
        f"  ASCII    : {len(ascii_items)}",
        f"  UTF-8    : {len(utf8_items)}",
        f"  UTF-16   : {len(unicode_items)}",
        "",
        "=== CATEGORY COUNTS ===",
    ]
    for cat, items in sorted(categories.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        cat_lines.append(f"  {cat:28s}: {len(items)}")
    cat_lines.append("")
    for cat, items in sorted(categories.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        cat_lines.append(f"=== {cat} ({len(items)}) ===")
        for it in items:
            cat_lines.append("  " + fmt_item(it))
        cat_lines.append("")
    (sdir / "categorized_strings.txt").write_text("\n".join(cat_lines), encoding="utf-8")

    # Source references for 10_Debug_Information
    src_refs = categories.get("Source References", [])
    src_lines = [
        "=== RECOVERABLE SOURCE FILE REFERENCES (FROM STRINGS) ===",
        f"Count: {len(src_refs)}",
        "Confidence: Inferred (string literals matching source-file extensions; not DWARF DW_TAG_compile_unit).",
        "",
        *[fmt_item(x) for x in src_refs],
    ]
    (dirs["10_Debug_Information"] / "source_references.txt").write_text("\n".join(src_lines) + "\n", encoding="utf-8")

    # Virtual address map for cross-references (prioritize .rodata/.data/.dynstr strings)
    vaddr_map: Dict[int, str] = {}
    for it in all_items:
        if it["vaddr"] is not None and it["vaddr"] not in vaddr_map:
            vaddr_map[it["vaddr"]] = it["value"]

    logger.info(
        "Strings extracted: total=%d (ascii=%d, utf8=%d, unicode=%d)",
        len(all_items),
        len(ascii_items),
        len(utf8_items),
        len(unicode_items),
    )
    return {
        "total": len(all_items),
        "ascii": len(ascii_items),
        "utf8": len(utf8_items),
        "unicode": len(unicode_items),
        "category_counts": {k: len(v) for k, v in categories.items()},
        "vaddr_map": vaddr_map,
        "source_refs_count": len(src_refs),
    }
