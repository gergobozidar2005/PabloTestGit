"""A complete, file-by-file inventory of a program's folder.

For every file: where it is, how big, what it is (decided from its content, not
just its extension) and, for containers, what is inside. From this comes the
list of *modules*: the files that hold code and need to be studied.
"""

from __future__ import annotations

import os
import zipfile
from collections import Counter
from typing import Any

from . import asar, assets, dotnet
from .binary import TargetError, entropy

SKIP_DIRS = {".git", "__pycache__"}
MAX_FILES = 60000
TEXT_EXT = {".txt", ".md", ".json", ".xml", ".ini", ".cfg", ".toml", ".yaml", ".yml", ".csv", ".log",
            ".html", ".htm", ".css", ".config", ".manifest", ".resx", ".xaml", ".plist", ".properties"}
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".lua", ".py", ".gd", ".rb", ".cs", ".ps1", ".bat", ".cmd", ".sh", ".vbs"}

MAGIC: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"),
    (b"BM", "BMP image"), (b"DDS ", "DDS texture"), (b"OggS", "Ogg audio"), (b"ID3", "MP3 audio"),
    (b"fLaC", "FLAC audio"), (b"FSB5", "FMOD sound bank"), (b"XNBw", "XNA content (Windows)"),
    (b"XNBx", "XNA content (Xbox)"), (b"XNBm", "XNA content (phone)"), (b"UnityFS", "Unity asset bundle"),
    (b"SQLite format 3\0", "SQLite database"), (b"\x1f\x8b\x08", "gzip data"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!", "RAR archive"), (b"%PDF", "PDF document"), (b"\x00\x01\x00\x00\x00", "TrueType font"),
    (b"OTTO", "OpenType font"), (b"wOFF", "web font"), (b"wOF2", "web font"), (b"\x1bLua", "compiled Lua"),
    (b"MSCF", "Windows cabinet"), (b"\xd0\xcf\x11\xe0", "OLE document or MSI installer"),
    (b"glTF", "glTF model"), (b"\x1a\x45\xdf\xa3", "WebM/Matroska video"), (b"<?xml", "XML text"),
    (b"\xef\xbb\xbf", "UTF-8 text"), (b"{", "JSON or text"),
]
ARCH = {0x8664: "x86-64", 0x14C: "x86", 0xAA64: "ARM64", 0x1C4: "ARM"}


def describe(path: str, size: int) -> dict[str, Any]:
    """What one file is: {"kind", "what", and for code a "module" type}."""
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        return {"kind": "unreadable", "what": f"cannot be read: {exc.strerror}"}
    if not head:
        return {"kind": "empty", "what": "empty file"}
    if head[:2] == b"MZ":
        pe = int.from_bytes(head[0x3C:0x40], "little")
        machine = int.from_bytes(head[pe + 4 : pe + 6], "little") if pe + 6 <= len(head) else 0
        arch = ARCH.get(machine, "unknown CPU")
        role = "library" if ext in (".dll", ".ocx", ".pyd") else "driver" if ext == ".sys" else "program"
        if dotnet.is_managed(path):
            own = not dotnet.is_framework(path)
            return {"kind": "code", "module": "dotnet", "own": own,
                    "what": f".NET {role}" + ("" if own else ", framework or well-known library")}
        return {"kind": "code", "module": "native", "own": not dotnet.is_framework(path),
                "what": f"native Windows {role} ({arch})"}
    if head[:4] == b"\x7fELF":
        return {"kind": "code", "module": "native", "own": True, "what": "native Linux program or library"}
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return {"kind": "code", "module": "native", "own": True, "what": "native macOS program or library"}
    if ext == ".asar":
        try:
            items = asar.entries(path)
            scripts = asar.own_scripts(path)
            return {"kind": "code", "module": "js", "own": True,
                    "what": f"Electron app archive: {len(items)} files, {len(scripts)} of them the app's own scripts"}
        except TargetError:
            return {"kind": "archive", "what": "asar archive (unreadable header)"}
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            top = Counter(n.split("/")[0] for n in names).most_common(4)
            label = {".jar": "Java archive", ".love": "LOVE2D game (Lua source)", ".nupkg": "NuGet package",
                     ".apk": "Android app", ".nw": "NW.js app"}.get(ext, "ZIP archive")
            return {"kind": "archive", "what": f"{label}: {len(names)} entries ({', '.join(t for t, _ in top)})"}
        except (zipfile.BadZipFile, OSError):
            return {"kind": "archive", "what": "ZIP archive (damaged or encrypted)"}
    for magic, label in MAGIC[:-3]:
        if head.startswith(magic):
            kind = "image" if "image" in label or "texture" in label else \
                "audio" if "audio" in label or "sound" in label else \
                "archive" if any(w in label for w in ("archive", "cabinet", "gzip", "bundle", "installer")) else \
                "font" if "font" in label else "data"
            return {"kind": kind, "what": label}
    if ext in SCRIPT_EXT:
        return {"kind": "script", "what": f"{ext[1:]} script, readable as text"}
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127) / len(head)
    if ext in TEXT_EXT or printable > 0.95:
        return {"kind": "text", "what": "text" + (f" ({ext[1:]})" if ext else "")}
    with open(path, "rb") as fh:
        sample = fh.read(1024 * 1024)
    e = entropy(sample)
    by_ext = next((k for k, exts in assets.KIND_BY_EXT.items() if ext in exts), "data")
    state = "compressed or encrypted" if e > 7.5 else "structured binary data" if e > 4 else "sparse binary data"
    return {"kind": by_ext if by_ext != "executable" else "data",
            "what": f"{state} (entropy {e:.1f})" + (f", {ext[1:]} file" if ext else "")}


def build(folder: str) -> dict[str, Any]:
    root = os.path.abspath(os.path.expanduser(folder))
    if os.path.isfile(root):
        root = os.path.dirname(root)
    if not os.path.isdir(root):
        raise TargetError(f"not a folder: {root}")
    files: list[dict[str, Any]] = []
    truncated = False
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            full = os.path.join(base, n)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            entry = {"path": os.path.relpath(full, root).replace(os.sep, "/"), "size": size}
            entry.update(describe(full, size))
            files.append(entry)
            if len(files) >= MAX_FILES:
                truncated = True
                break
        if truncated:
            break
    scan = assets.scan(root)
    modules = [f for f in files if f["kind"] == "code"]
    return {"folder": root, "file_count": len(files), "total_bytes": sum(f["size"] for f in files),
            "truncated": truncated, "engines": scan["engines"], "files": files,
            "modules": [{"path": m["path"], "type": m["module"], "own": m["own"], "size": m["size"], "what": m["what"]}
                        for m in sorted(modules, key=lambda m: (not m["own"], -m["size"]))]}


def markdown(inv: dict[str, Any]) -> str:
    md = [f"# Inventory: {os.path.basename(inv['folder'])}", "",
          f"`{inv['folder']}`: {inv['file_count']} files, {inv['total_bytes']:,} bytes"
          + (" (listing stopped at the file limit)" if inv["truncated"] else ""), "", "## Engine", ""]
    md += [f"- **{e['engine']}**: {e['next_step']}" for e in inv["engines"]]
    kinds: Counter[str] = Counter()
    sizes: Counter[str] = Counter()
    for f in inv["files"]:
        kinds[f["kind"]] += 1
        sizes[f["kind"]] += f["size"]
    md += ["", "## Summary by kind", "", "| kind | files | bytes |", "|---|---|---|"]
    md += [f"| {k} | {kinds[k]} | {sizes[k]:,} |" for k in sorted(kinds, key=lambda k: -sizes[k])]
    md += ["", "## Code modules", "", "| file | type | the program's own? | bytes | what |", "|---|---|---|---|---|"]
    md += [f"| `{m['path']}` | {m['type']} | {'yes' if m['own'] else 'no (framework/library)'} | {m['size']:,} | {m['what']} |"
           for m in inv["modules"]] or ["| none found | | | | |"]
    md += ["", "## Every file", ""]
    by_dir: dict[str, list[dict[str, Any]]] = {}
    for f in inv["files"]:
        by_dir.setdefault(os.path.dirname(f["path"]) or ".", []).append(f)
    shown = 0
    for folder in sorted(by_dir):
        if shown > 8000:
            md += ["", f"... {inv['file_count'] - shown} more files: see inventory.json"]
            break
        md += ["", f"### {folder}/", "", "| file | bytes | what |", "|---|---|---|"]
        for f in by_dir[folder]:
            md.append(f"| `{os.path.basename(f['path'])}` | {f['size']:,} | {f['what']} |")
            shown += 1
    return "\n".join(md) + "\n"
