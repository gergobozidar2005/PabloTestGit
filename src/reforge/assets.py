"""Look at a program's folder and data files: which engine built it, what is inside."""

from __future__ import annotations

import fnmatch
import os
import re
import struct
from collections import Counter
from typing import Any

from .binary import TargetError, entropy

# (label, glob patterns that must ALL match some path, what to do next)
ENGINES: list[tuple[str, list[str], str]] = [
    (
        "Unity (IL2CPP)",
        ["*GameAssembly.*", "*_Data/il2cpp_data/Metadata/global-metadata.dat"],
        "Game logic is native code in GameAssembly; method names are in global-metadata.dat. "
        "REA's il2cpp tools restore the names; then use binary_* tools on GameAssembly.",
    ),
    (
        "Unity (Mono)",
        ["*_Data/Managed/Assembly-CSharp.dll"],
        "Game logic is .NET bytecode in *_Data/Managed/Assembly-CSharp.dll: dotnet_types and "
        "dotnet_read return near-original C#. Disassembly is not needed.",
    ),
    (
        "Unreal Engine",
        ["*.pak"],
        "Assets live in .pak/.utoc containers; game logic is in the *-Shipping executable "
        "(C++) plus Blueprint bytecode inside the paks.",
    ),
    (
        "Godot",
        ["*.pck"],
        "The .pck holds scenes and GDScript (often as bytecode). The executable is the stock "
        "engine, so study the .pck, not the binary.",
    ),
    (
        "GameMaker",
        ["*data.win"],
        "data.win holds all code (GML bytecode), sprites and rooms; the executable is the stock runner.",
    ),
    (
        "RPG Maker MV/MZ",
        ["*js/rpg_core.js"],
        "Plain JavaScript and JSON under www/ or the game folder: read the files directly.",
    ),
    (
        "RPG Maker VX/XP",
        ["*.rgss*a"],
        "Scripts are Ruby inside the .rgss archive.",
    ),
    (
        "Ren'Py",
        ["*.rpa"],
        "Scripts are compiled .rpyc files inside .rpa archives (Python-based).",
    ),
    (
        "Electron",
        ["*resources/app.asar"],
        "The app is JavaScript inside resources/app.asar: asar_list and asar_read show it, "
        "and work_plan queues its own scripts. The executable is stock Chromium.",
    ),
    (
        "NW.js",
        ["*package.nw"],
        "The app is JavaScript inside package.nw (a zip file).",
    ),
    ("LOVE2D", ["*.love"], "A .love file is a zip of Lua source."),
    (
        "Java",
        ["*.jar"],
        "Logic is JVM bytecode in the .jar files: a Java decompiler (CFR, JADX) returns Java.",
    ),
    (
        "Source engine",
        ["*.vpk"],
        "Assets are in .vpk packages; logic is in client/server DLLs under bin/.",
    ),
    (
        "XNA / MonoGame / FNA",
        ["*.xnb"],
        "Logic is .NET bytecode in the main .exe: dotnet_types and dotnet_read return "
        "near-original C#. Assets are .xnb files.",
    ),
    (
        "MonoGame / FNA",
        ["*monogame.framework.dll"],
        "Logic is .NET bytecode in the game's own .exe/.dll: dotnet_types and dotnet_read return "
        "near-original C#.",
    ),
    (
        "FNA",
        ["*fna.dll"],
        "Logic is .NET bytecode in the game's own .exe/.dll: dotnet_types and dotnet_read return "
        "near-original C#.",
    ),
    (
        ".NET application",
        ["*.runtimeconfig.json"],
        "A .NET program: its logic is in the application's own .dll files next to the launcher "
        ".exe. work_plan finds them; dotnet_read returns near-original C#.",
    ),
    (
        "Flutter",
        ["*flutter_assets*"],
        "Dart code is AOT-compiled into libapp.so / App; REA has Flutter-specific tools.",
    ),
    (
        "PyInstaller",
        ["*_internal/base_library.zip"],
        "A Python program: the .pyc files can be decompiled back to Python.",
    ),
]

KIND_BY_EXT = {
    "executable": {".exe", ".dll", ".so", ".dylib", ".sys", ".bin", ".elf", ".app"},
    "script": {".lua", ".py", ".js", ".gd", ".rb", ".cs", ".json", ".xml", ".ini", ".cfg", ".toml", ".yaml", ".yml"},
    "image": {".png", ".jpg", ".jpeg", ".bmp", ".tga", ".dds", ".gif", ".webp", ".ktx", ".psd"},
    "audio": {".wav", ".ogg", ".mp3", ".flac", ".fsb", ".bank", ".wem", ".xm", ".mod", ".mid"},
    "video": {".mp4", ".webm", ".bik", ".bk2", ".avi", ".ogv", ".usm"},
    "model": {".fbx", ".obj", ".gltf", ".glb", ".mdl", ".mesh", ".x"},
    "font": {".ttf", ".otf", ".fnt"},
    "archive": {".zip", ".pak", ".pck", ".rpa", ".vpk", ".asar", ".assets", ".bundle", ".wad", ".dat", ".arc", ".7z", ".rar", ".love", ".jar", ".win", ".xnb"},
    "shader": {".glsl", ".hlsl", ".frag", ".vert", ".shader", ".fx", ".cso", ".spv"},
}

MAX_WALK = 50000


def scan(folder: str) -> dict[str, Any]:
    """Inventory a program folder and say which engine or runtime it uses."""
    root = os.path.abspath(os.path.expanduser(folder))
    if os.path.isfile(root):
        root = os.path.dirname(root)
    if not os.path.isdir(root):
        raise TargetError(f"not a folder: {root}")
    files: list[tuple[str, int]] = []
    truncated = False
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        for n in names:
            full = os.path.join(base, n)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            files.append((os.path.relpath(full, root).replace(os.sep, "/"), size))
            if len(files) >= MAX_WALK:
                truncated = True
                break
        if truncated:
            break
    rel = [f for f, _ in files]
    lower = [f.lower() for f in rel]
    engines = []
    for label, patterns, advice in ENGINES:
        proof = []
        for pat in patterns:
            hit = next((rel[i] for i, f in enumerate(lower) if fnmatch.fnmatch(f, pat.lower())), None)
            if hit is None:
                break
            proof.append(hit)
        else:
            engines.append({"engine": label, "evidence": proof, "next_step": advice})
    kinds: Counter[str] = Counter()
    bytes_by_kind: Counter[str] = Counter()
    for f, size in files:
        ext = os.path.splitext(f)[1].lower()
        kind = next((k for k, exts in KIND_BY_EXT.items() if ext in exts), "other")
        kinds[kind] += 1
        bytes_by_kind[kind] += size
    execs = []
    for f, size in sorted(files, key=lambda x: -x[1]):
        if _is_executable(os.path.join(root, f)):
            execs.append({"file": f, "size": size})
        if len(execs) >= 15:
            break
    if not engines:
        engines.append(
            {
                "engine": "none recognised (custom or statically linked engine)",
                "evidence": [],
                "next_step": "Run binary_triage on the largest executable below.",
            }
        )
    return {
        "folder": root,
        "file_count": len(files),
        "truncated": truncated,
        "total_bytes": sum(s for _, s in files),
        "engines": engines,
        "files_by_kind": {k: {"count": kinds[k], "bytes": bytes_by_kind[k]} for k in sorted(kinds)},
        "executables": execs,
        "largest_files": [{"file": f, "size": s} for f, s in sorted(files, key=lambda x: -x[1])[:15]],
    }


def _is_executable(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head[:2] == b"MZ" or head == b"\x7fELF" or head in (
        b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
    )


# -- embedded files ---------------------------------------------------------

SIGNATURES: list[tuple[str, bytes, str]] = [
    ("png", b"\x89PNG\r\n\x1a\n", "PNG image"),
    ("jpg", b"\xff\xd8\xff", "JPEG image"),
    ("ogg", b"OggS\x00\x02", "Ogg audio/video stream"),
    ("wav", b"RIFF", "RIFF container (WAV/AVI/WEBP)"),
    ("zip", b"PK\x03\x04", "ZIP archive entry"),
    ("gz", b"\x1f\x8b\x08", "gzip stream"),
    ("sqlite", b"SQLite format 3\x00", "SQLite database"),
    ("dds", b"DDS |\x00\x00\x00", "DirectDraw texture"),
    ("fsb", b"FSB5", "FMOD sound bank"),
    ("unityfs", b"UnityFS\x00", "Unity asset bundle"),
    ("ttf", b"\x00\x01\x00\x00\x00", "TrueType font (weak signature)"),
    ("otf", b"OTTO\x00", "OpenType font"),
    ("lua", b"\x1bLua", "compiled Lua chunk"),
    ("pyc_zlib", b"PYZ\x00", "PyInstaller archive"),
    ("elf", b"\x7fELF", "embedded ELF executable"),
    ("pe", b"MZ\x90\x00", "embedded Windows executable"),
    ("glb", b"glTF\x02\x00\x00\x00", "binary glTF model"),
    ("ktx", b"\xabKTX ", "KTX texture"),
    ("bik", b"BIK", "Bink video (weak signature)"),
    ("webm", b"\x1a\x45\xdf\xa3", "Matroska/WebM video"),
]
WEAK = {"ttf", "bik", "jpg", "gz", "pe"}


def _length(kind: str, data: bytes, at: int) -> int | None:
    """Exact size of an embedded file when its format states it."""
    if kind == "png":
        pos = at + 8
        while pos + 12 <= len(data):
            (n,) = struct.unpack(">I", data[pos : pos + 4])
            tag = data[pos + 4 : pos + 8]
            if not re.fullmatch(rb"[A-Za-z]{4}", tag) or n > len(data):
                return None
            pos += 12 + n
            if tag == b"IEND":
                return pos - at
        return None
    if kind == "wav":
        if data[at + 8 : at + 12] not in (b"WAVE", b"AVI ", b"WEBP"):
            return None
        (n,) = struct.unpack("<I", data[at + 4 : at + 8])
        return n + 8 if at + n + 8 <= len(data) else None
    if kind == "ogg":
        pos = at
        while data[pos : pos + 4] == b"OggS" and pos + 27 <= len(data):
            flags = data[pos + 5]
            segs = data[pos + 26]
            body = sum(data[pos + 27 : pos + 27 + segs])
            pos += 27 + segs + body
            if flags & 4:  # last page of the stream
                return pos - at
        return pos - at if pos > at else None
    return None


def carve(path: str, extract_to: str | None = None, kinds: list[str] | None = None,
          limit: int = 200) -> dict[str, Any]:
    """Find files embedded inside ``path``; optionally write out the ones with a known size."""
    full = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(full):
        raise TargetError(f"not a file: {full}")
    if os.path.getsize(full) > 2 * 1024**3:
        raise TargetError("file is larger than 2 GB")
    with open(full, "rb") as fh:
        data = fh.read()
    wanted = {k.lower() for k in kinds} if kinds else None
    counts: Counter[str] = Counter()
    hits: list[dict[str, Any]] = []
    for kind, magic, label in SIGNATURES:
        if wanted is not None and kind not in wanted:
            continue
        if wanted is None and kind in WEAK and kind != "jpg":
            continue  # too many false matches unless asked for by name
        for m in re.finditer(re.escape(magic), data):
            at = m.start()
            size = _length(kind, data, at)
            if kind in ("png", "wav") and size is None:
                continue  # signature bytes without a valid file behind them
            counts[kind] += 1
            if len(hits) < limit:
                hits.append({"offset": hex(at), "kind": kind, "what": label, "size": size})
    hits.sort(key=lambda h: int(h["offset"], 16))
    written = []
    if extract_to:
        out_dir = os.path.abspath(os.path.expanduser(extract_to))
        os.makedirs(out_dir, exist_ok=True)
        for h in hits:
            if h["size"]:
                at = int(h["offset"], 16)
                name = f"{at:08x}.{h['kind']}"
                with open(os.path.join(out_dir, name), "wb") as fh:
                    fh.write(data[at : at + h["size"]])
                written.append(name)
    return {
        "file": full,
        "size_bytes": len(data),
        "entropy": round(entropy(data), 2),
        "note": "entropy above 7.5 means the file is compressed or encrypted as a whole"
        if entropy(data) > 7.5 else "",
        "found": dict(counts),
        "items": hits,
        "items_truncated": sum(counts.values()) > len(hits),
        "extracted_to": os.path.abspath(os.path.expanduser(extract_to)) if extract_to else None,
        "extracted": written,
    }
