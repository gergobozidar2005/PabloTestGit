""".NET programs (C#, VB, F#): list their types and decompile them back to C#.

Managed code keeps names, types and structure, so decompiling returns something
close to the original source. Listing types needs ``dnfile``; decompiling needs
ILSpy's command-line tool (``dotnet tool install -g ilspycmd``).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from typing import Any

from . import store
from .binary import TargetError, clean_path, long_path

FRAMEWORK = re.compile(
    r"^(System|Microsoft|mscorlib|netstandard|WindowsBase|Presentation|Newtonsoft|NLog|log4net|"
    r"Mono\.|ICSharpCode|Ionic|SharpDX|OpenTK|SDL2|Steamworks|NAudio|protobuf|Google\.|Grpc|"
    r"EntityFramework|AutoMapper|Serilog|RestSharp|Castle|DotNetZip|CefSharp|Xilium|"
    r"api-ms-|clr|coreclr|hostfxr|hostpolicy|Accessibility|UIAutomation|ReachFramework|"
    r"DirectWriteForwarder|PenImc|wpfgfx|D3DCompiler|vcruntime|msvcp|ucrtbase)", re.IGNORECASE)


def is_managed(path: str) -> bool:
    """True for a PE file that carries .NET metadata."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(0x400)
            if head[:2] != b"MZ":
                return False
            pe = int.from_bytes(head[0x3C:0x40], "little")
            if pe + 0x108 > len(head):
                fh.seek(0)
                head = fh.read(pe + 0x200)
            if head[pe : pe + 4] != b"PE\0\0":
                return False
            magic = int.from_bytes(head[pe + 24 : pe + 26], "little")
            dirs = pe + 24 + (112 if magic == 0x20B else 96)
            clr = dirs + 14 * 8
            return int.from_bytes(head[clr : clr + 4], "little") != 0
    except OSError:
        return False


def is_framework(path: str) -> bool:
    """Assemblies that ship with .NET or are well-known libraries, not the program's own code."""
    return bool(FRAMEWORK.match(os.path.basename(path)))


def _need_managed(path: str) -> str:
    full = clean_path(path)
    if not os.path.isfile(full):
        raise TargetError(f"cannot open {full}: not a file")
    if not is_managed(full):
        raise TargetError(f"{os.path.basename(full)} is not a .NET assembly; use the binary_* tools for native code")
    return full


def types(path: str) -> list[dict[str, Any]]:
    """Every type the assembly defines: full name, kind, base type, number of methods and fields."""
    full = _need_managed(path)
    try:
        import dnfile
    except ImportError as exc:
        raise TargetError("listing .NET types needs dnfile: pip install dnfile") from exc
    pe = dnfile.dnPE(full)
    try:
        table = pe.net.mdtables.TypeDef
        rows = list(table.rows) if table is not None else []
        out = []
        for row in rows:
            name = str(row.TypeName)
            ns = str(row.TypeNamespace or "")
            if name == "<Module>":
                continue
            flags = int(row.Flags.value) if hasattr(row.Flags, "value") else 0
            base = ""
            ext = getattr(row, "Extends", None)
            if ext is not None and getattr(ext, "row", None) is not None:
                r = ext.row
                base = ".".join(x for x in (str(getattr(r, "TypeNamespace", "") or ""), str(getattr(r, "TypeName", ""))) if x)
            kind = "interface" if flags & 0x20 else "enum" if base == "System.Enum" else \
                "struct" if base == "System.ValueType" else "delegate" if base == "System.MulticastDelegate" else "class"
            out.append({
                "name": f"{ns}.{name}" if ns else name, "kind": kind, "base": base,
                "methods": len(row.MethodList or []), "fields": len(row.FieldList or []),
                "generated": name.startswith("<") or "<" in name or "__" in name and name.startswith("_"),
            })
        return out
    finally:
        pe.close()


def find_ilspy() -> str | None:
    env = os.environ.get("REFORGE_ILSPY")
    if env and os.path.isfile(env):
        return env
    found = shutil.which("ilspycmd")
    if found:
        return found
    for name in ("ilspycmd.exe", "ilspycmd"):
        cand = os.path.join(os.path.expanduser("~"), ".dotnet", "tools", name)
        if os.path.isfile(cand):
            return cand
    return None


def sources(path: str) -> str:
    """Decompile the whole assembly to a folder of .cs files (once; reused afterwards)."""
    full = _need_managed(path)
    tool = find_ilspy()
    if tool is None:
        raise TargetError(
            "decompiling .NET code needs ILSpy's command-line tool. Install the .NET SDK, then run: "
            "dotnet tool install -g ilspycmd"
        )
    with open(full, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()[:16]
    # debug symbols next to the assembly give back the original names of local variables
    pdb = os.path.splitext(full)[0] + ".pdb"
    has_pdb = os.path.isfile(pdb)
    # a short folder name: Windows limits whole paths to 260 characters unless told otherwise
    out = store.home("dotnet", f"{os.path.splitext(os.path.basename(full))[0][:24]}-{digest[:10]}"
                     + ("-pdb" if has_pdb else ""))
    marker = os.path.join(out, ".done")
    if os.path.exists(marker):
        return out
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    # --disable-updatecheck: no network access; -r: resolve the assembly's dependencies from its own folder
    base = [tool, "--disable-updatecheck", "-r", os.path.dirname(full), "-p", "-o", out]
    proc = None
    for extra in ((["-usepdb"] if has_pdb else []) + ["--nested-directories"], ["--nested-directories"], []):
        proc = subprocess.run([*base, *extra, full], capture_output=True, encoding="utf-8", errors="replace", timeout=3600, env=env)
        if any(n.endswith(".cs") for _b, _d, names in os.walk(long_path(out)) for n in names):
            break
    if not any(n.endswith(".cs") for _b, _d, names in os.walk(long_path(out)) for n in names):
        raise TargetError(f"ILSpy produced no source for {os.path.basename(full)}: {(proc.stderr or proc.stdout)[-300:]}")
    open(marker, "w").close()
    return out


def compiled_markup(path: str) -> int:
    """How many user-interface files stayed in compiled (BAML) form in the decompiled output."""
    root = long_path(sources(path))
    return sum(1 for _b, _d, names in os.walk(root) for n in names if n.lower().endswith(".baml"))


def looks_obfuscated(path: str) -> str:
    """A warning when the type names look machine-scrambled, else an empty string."""
    try:
        names = [t["name"].split(".")[-1] for t in types(path) if not t["generated"]]
    except TargetError:
        return ""
    if len(names) < 20:
        return ""
    odd = sum(1 for n in names if len(n) <= 2 or not n.isascii() or not re.match(r"[A-Za-z_]", n))
    if odd >= 0.3 * len(names):
        return (f"{odd} of {len(names)} type names are one or two characters or not plain text: the "
                "program was probably obfuscated, so the decompiled code will be hard to read")
    return ""


def embedded_assemblies(path: str) -> list[str]:
    """.NET assemblies stored inside this one as resources (how some games ship their libraries)."""
    root = long_path(sources(path))
    found = []
    for base, _dirs, names in os.walk(root):
        for n in sorted(names):
            full = os.path.join(base, n)
            if n.lower().endswith((".dll", ".exe")) and is_managed(full):
                found.append(full)
    return found


# The .NET host's launcher holds 8 bytes (offset of the bundle, zero when there is none)
# followed by this fixed marker.
BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")


def is_single_file_bundle(path: str) -> bool:
    """A .NET "single file" program: a native launcher with all assemblies packed inside it."""
    try:
        if os.path.getsize(path) > 2 * 1024**3:
            return False
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return False
    at = data.find(BUNDLE_SIGNATURE)
    return at >= 8 and int.from_bytes(data[at - 8 : at], "little") != 0


def unbundle(path: str) -> list[str]:
    """Unpack a single-file .NET program; returns the assemblies that were inside."""
    full = clean_path(path)
    tool = find_ilspy()
    if tool is None:
        raise TargetError("unpacking a single-file .NET program needs ILSpy: dotnet tool install -g ilspycmd")
    with open(full, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()[:16]
    out = store.home("dotnet", f"{os.path.splitext(os.path.basename(full))[0][:24]}-{digest[:10]}-bundle")
    marker = os.path.join(out, ".done")
    if not os.path.exists(marker):
        env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
        proc = subprocess.run([tool, "--disable-updatecheck", "-d", "-o", out, full], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=3600, env=env)
        if not any(n.lower().endswith(".dll") for n in os.listdir(out)):
            raise TargetError(f"could not unpack {os.path.basename(full)}: {(proc.stderr or proc.stdout)[-300:]}")
        open(marker, "w").close()
    return sorted(os.path.join(base, n) for base, _d, names in os.walk(out) for n in names
                  if n.lower().endswith((".dll", ".exe")) and is_managed(os.path.join(base, n)))


def source_files(path: str) -> list[tuple[str, int]]:
    """(relative path, line count) of every decompiled source file, excluding build boilerplate.

    C# files, and the XAML files ILSpy writes for a WPF program's compiled
    user-interface markup.
    """
    root = long_path(sources(path))
    out = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("Properties", "obj", "bin")]
        for n in sorted(names):
            if n.lower().endswith((".cs", ".xaml")) and n != "AssemblyInfo.cs":
                full = os.path.join(base, n)
                with open(full, encoding="utf-8", errors="replace") as fh:
                    count = sum(1 for _ in fh)
                out.append((os.path.relpath(full, root).replace(os.sep, "/"), count))
    return sorted(out)


def read_source(path: str, name: str, offset: int = 0, max_lines: int = 300) -> dict[str, Any]:
    """One decompiled file or type, paged. ``name`` is a file path from the listing or a type name."""
    root = long_path(sources(path))
    files = [f for f, _ in source_files(path)]
    wanted = name.replace("\\", "/").strip()
    hit = next((f for f in files if f == wanted), None)
    if hit is None:
        tail = wanted.replace(".", "/") + ".cs"
        short = wanted.split(".")[-1] + ".cs"
        hit = next((f for f in files if f.endswith(tail)), None) or \
            next((f for f in files if f.split("/")[-1] == short), None)
    if hit is None:
        near = [f for f in files if wanted.split(".")[-1].lower() in f.lower()][:8]
        raise TargetError(f"no decompiled type or file matches {name!r}."
                          + (f" Similar: {', '.join(near)}" if near else " Use dotnet_types to list them."))
    with open(os.path.join(root, *hit.split("/")), encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    first = max(0, int(offset))
    chunk = lines[first : first + max(1, min(int(max_lines), 800))]
    return {"file": hit, "first_line": first, "total_lines": len(lines),
            "truncated": first + len(chunk) < len(lines), "code": "\n".join(chunk)}
