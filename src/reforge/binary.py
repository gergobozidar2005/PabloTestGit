"""Load an executable (ELF, PE, Mach-O) and answer static questions about it.

Everything here is read-only: the target is parsed, never run.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import lief

lief.logging.disable()

MAX_FILE_BYTES = 2 * 1024**3


class TargetError(Exception):
    """A problem with the target that the caller can fix (bad path, bad format)."""


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    size: int  # bytes present in the file
    offset: int
    executable: bool
    writable: bool

    def contains(self, va: int) -> bool:
        return self.va <= va < self.va + self.size


class Target:
    """A parsed executable with a uniform view over the three formats."""

    def __init__(self, path: str) -> None:
        self.path = clean_path(path)
        if not os.path.isfile(self.path):
            raise TargetError(f"not a file: {self.path}")
        if os.path.getsize(self.path) > MAX_FILE_BYTES:
            raise TargetError("file is larger than 2 GB; analyse a smaller module")
        with open(self.path, "rb") as fh:
            self.data = fh.read()
        parsed = lief.parse(self.path)
        if parsed is None:
            raise TargetError(
                "not an ELF, PE or Mach-O executable. Use target_scan on its folder, "
                "or file_carve to look inside a data file."
            )
        if isinstance(parsed, lief.MachO.FatBinary):  # universal binary: pick one slice
            slices = list(parsed)
            parsed = next(
                (s for s in slices if s.header.cpu_type == lief.MachO.Header.CPU_TYPE.X86_64),
                slices[0],
            )
        self.bin = parsed
        self.fmt = {
            lief.Binary.FORMATS.ELF: "elf",
            lief.Binary.FORMATS.PE: "pe",
            lief.Binary.FORMATS.MACHO: "macho",
        }.get(parsed.format)
        if self.fmt is None:
            raise TargetError(f"unsupported container format: {parsed.format}")
        self.arch, self.bits = self._arch()
        self.imagebase = int(parsed.imagebase)
        self.sections = self._sections()
        self.entry = int(parsed.entrypoint)
        self.image_end = max((s.va + s.size for s in self.sections), default=0)

    # -- layout -----------------------------------------------------------

    def _arch(self) -> tuple[str, int]:
        hdr = self.bin.abstract.header
        A = lief.Header.ARCHITECTURES
        name = {
            A.X86_64: "x86_64",
            A.X86: "x86",
            A.ARM64: "arm64",
            A.ARM: "arm",
        }.get(hdr.architecture, str(hdr.architecture).split(".")[-1].lower())
        return name, 64 if hdr.is_64 else 32

    def _sections(self) -> list[Section]:
        out: list[Section] = []
        for s in self.bin.sections:
            va = int(s.virtual_address)
            if self.fmt == "pe":
                va += self.imagebase
                C = lief.PE.Section.CHARACTERISTICS
                executable = s.has_characteristic(C.MEM_EXECUTE)
                writable = s.has_characteristic(C.MEM_WRITE)
                size = min(int(s.sizeof_raw_data), int(s.virtual_size) or int(s.sizeof_raw_data))
            elif self.fmt == "elf":
                F = lief.ELF.Section.FLAGS
                if not s.has(F.ALLOC):
                    continue
                executable, writable = s.has(F.EXECINSTR), s.has(F.WRITE)
                size = 0 if s.type == lief.ELF.Section.TYPE.NOBITS else int(s.size)
            else:  # macho
                seg = s.segment
                prot = int(seg.init_protection) if seg is not None else 0
                writable = bool(prot & 2)
                executable = bool(prot & 4) and str(s.name) in (
                    "__text", "__stubs", "__stub_helper", "__auth_stubs",
                )
                size = int(s.size) if int(s.offset) else 0
            name = s.name if isinstance(s.name, str) else bytes(s.name).decode("latin-1")
            if self.fmt == "macho" and s.segment is not None:
                name = f"{s.segment.name},{name}"
            out.append(Section(name, va, size, int(s.offset), executable, writable))
        return sorted(out, key=lambda x: x.va)

    def section_at(self, va: int) -> Section | None:
        for s in self.sections:
            if s.contains(va):
                return s
        return None

    def section_bytes(self, s: Section) -> bytes:
        return self.data[s.offset : s.offset + s.size]

    def read(self, va: int, size: int) -> bytes:
        s = self.section_at(va)
        if s is None:
            return b""
        start = s.offset + (va - s.va)
        return self.data[start : min(start + size, s.offset + s.size)]

    def offset_to_va(self, offset: int) -> int | None:
        for s in self.sections:
            if s.size and s.offset <= offset < s.offset + s.size:
                return s.va + (offset - s.offset)
        return None

    def cstring(self, va: int, limit: int = 200) -> str | None:
        """A printable NUL-terminated ASCII or UTF-16LE string at ``va``, if any."""
        raw = self.read(va, limit * 2)
        if len(raw) < 4:
            return None
        m = re.match(rb"[\x20-\x7e\t\n\r]{4,}", raw)
        if m and (m.end() == len(raw) or raw[m.end()] == 0):
            return m.group().decode("ascii")[:limit]
        m = re.match(rb"(?:[\x20-\x7e\t\n\r]\x00){4,}", raw)
        if m:
            return m.group().decode("utf-16-le")[:limit]
        return None

    # -- symbols ----------------------------------------------------------

    @lru_cache(maxsize=1)
    def imports(self) -> dict[str, list[str]]:
        """Imported functions grouped by library (``?`` when the format does not say)."""
        out: dict[str, list[str]] = {}
        if self.fmt == "pe":
            for imp in list(self.bin.imports) + list(self.bin.delay_imports):
                names = [
                    f"ordinal_{e.ordinal}" if e.is_ordinal else str(e.name) for e in imp.entries
                ]
                out.setdefault(str(imp.name), []).extend(names)
        else:
            names = sorted({str(f.name) for f in self.bin.imported_functions if f.name})
            if names:
                out["?"] = names
        return out

    @lru_cache(maxsize=1)
    def libraries(self) -> list[str]:
        libs = []
        for lib in self.bin.libraries:
            libs.append(lib if isinstance(lib, str) else str(lib.name))
        return libs

    @lru_cache(maxsize=1)
    def exports(self) -> list[tuple[int, str]]:
        out = []
        for f in self.bin.exported_functions:
            if f.name:
                out.append((self._abs(int(f.address)), str(f.name)))
        return sorted(set(out))

    def _abs(self, addr: int) -> int:
        """PE tables store addresses relative to the image base; make them absolute."""
        if self.fmt == "pe" and addr < self.imagebase:
            return addr + self.imagebase
        return addr

    @lru_cache(maxsize=1)
    def import_slots(self) -> dict[int, str]:
        """Address of each import pointer (GOT / IAT / lazy pointer) -> imported name."""
        slots: dict[int, str] = {}
        if self.fmt == "pe":
            ps = self.bits // 8
            for imp in self.bin.imports:
                lib = str(imp.name).rsplit(".", 1)[0]
                for e in imp.entries:
                    name = f"ordinal_{e.ordinal}" if e.is_ordinal else str(e.name)
                    slots[self._abs(int(e.iat_address))] = f"{lib}!{name}"
            for imp in self.bin.delay_imports:  # resolved on first use; slots sit in their own table
                lib = str(imp.name).rsplit(".", 1)[0]
                for i, e in enumerate(imp.entries):
                    name = f"ordinal_{e.ordinal}" if e.is_ordinal else str(e.name)
                    slots[self._abs(int(imp.iat)) + i * ps] = f"{lib}!{name}"
        elif self.fmt == "elf":
            for r in self.bin.relocations:
                if r.has_symbol and r.symbol.name:
                    slots[int(r.address)] = str(r.symbol.name)
        else:
            for b in self.bin.bindings:
                if b.has_symbol and b.symbol.name:
                    slots[int(b.address)] = str(b.symbol.name)
        return slots

    @lru_cache(maxsize=1)
    def named_functions(self) -> dict[int, tuple[str, int]]:
        """address -> (name, size or 0) from every symbol source the file carries."""
        out: dict[int, tuple[str, int]] = {}

        def put(addr: int, name: str, size: int = 0) -> None:
            sec = self.section_at(addr)
            if not name or sec is None or not sec.executable:
                return
            old = out.get(addr)
            if old is None or (not old[1] and size):
                out[addr] = (name, size)

        if self.fmt == "elf":
            for sym in self.bin.symbols:
                if sym.is_function and sym.value:
                    put(int(sym.value), str(sym.name), int(sym.size))
        elif self.fmt == "macho":
            for sym in self.bin.symbols:
                if sym.value and sym.name:
                    put(int(sym.value), str(sym.name))
        else:
            for sym in self.bin.symbols:  # COFF symbols (MinGW, unstripped builds)
                try:
                    if sym.section is not None and sym.name:
                        va = self.imagebase + int(sym.section.virtual_address) + int(sym.value)
                        put(va, str(sym.name))
                except Exception:
                    continue
        for addr, name in self.exports():
            put(addr, name)
        for f in self.bin.functions:
            put(self._abs(int(f.address)), str(f.name or ""), int(getattr(f, "size", 0) or 0))
        return out

    @lru_cache(maxsize=1)
    def function_ranges(self) -> list[tuple[int, int]]:
        """(start, end) of functions the file itself records: unwind tables and sized symbols.

        These are exact, unlike boundaries inferred from the shape of the code.
        """
        out: set[tuple[int, int]] = set()
        if self.fmt == "pe" and self.arch == "x86_64":
            try:  # .pdata: one 12-byte entry per function that has unwind information
                entry = self.bin.data_directory(lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE)
                raw = self.read(self.imagebase + int(entry.rva), int(entry.size))
                for i in range(0, len(raw) - 11, 12):
                    begin, end = struct.unpack_from("<II", raw, i)
                    if begin and begin < end < begin + 0x1000000:
                        out.add((self.imagebase + begin, self.imagebase + end))
            except Exception:
                pass
        for f in self.bin.functions:
            size = int(getattr(f, "size", 0) or 0)
            if size:
                start = self._abs(int(f.address))
                out.add((start, start + size))
        for start, (_name, size) in self.named_functions().items():
            if size:
                out.add((start, start + size))
        code = [(s.va, s.va + s.size) for s in self.sections if s.executable]
        return sorted(r for r in out if any(lo <= r[0] < hi for lo, hi in code))

    @lru_cache(maxsize=1)
    def unnamed_function_starts(self) -> list[int]:
        """Function starts the file records without a name (unwind tables, ctors)."""
        named = self.named_functions()
        out = set()
        for f in self.bin.functions:
            addr = self._abs(int(f.address))
            sec = self.section_at(addr)
            if addr not in named and sec is not None and sec.executable:
                out.add(addr)
        return sorted(out)

    # -- triage -----------------------------------------------------------

    def triage(self) -> dict[str, Any]:
        info: dict[str, Any] = {
            "path": self.path,
            "size_bytes": len(self.data),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "format": self.fmt,
            "arch": self.arch,
            "bits": self.bits,
            "entry": hex(self.entry),
            "image_base": hex(self.imagebase),
            "position_independent": bool(self.bin.is_pie),
            "nx": bool(self.bin.has_nx),
        }
        named = self.named_functions()
        info["has_function_names"] = self._has_local_names()
        info["named_function_count"] = len(named)
        info["libraries"] = self.libraries()
        imports = self.imports()
        info["import_count"] = sum(len(v) for v in imports.values())
        info["export_count"] = len(self.exports())
        secs = []
        for s in self.sections:
            secs.append(
                {
                    "name": s.name,
                    "va": hex(s.va),
                    "size": s.size,
                    "flags": ("x" if s.executable else "-") + ("w" if s.writable else "-"),
                    "entropy": round(entropy(self.section_bytes(s)), 2),
                }
            )
        info["sections"] = secs
        info["built_with"] = self._toolchain_hints()
        info["packing"] = self._packing(secs)
        info["capabilities"] = self._capabilities(imports)
        return info

    def _has_local_names(self) -> bool:
        if self.fmt == "elf":
            return any(True for _ in self.bin.symtab_symbols)
        exported = {a for a, _ in self.exports()}
        return sum(a not in exported for a in self.named_functions()) >= 8

    def _toolchain_hints(self) -> list[str]:
        hints = []
        names = {s.name for s in self.sections}
        d = self.data
        if ".gopclntab" in names or b"Go build ID:" in d or b"\xff Go buildinf:" in d:
            hints.append("Go")
        if b"/rustc/" in d or b"rust_panic" in d or b"rust_begin_unwind" in d:
            hints.append("Rust")
        if self.fmt == "pe" and self.bin.data_directory(
            lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER
        ).rva:
            hints.append(".NET (managed code: use dotnet_types and dotnet_read, not disassembly)")
        if b"_MEIPASS" in d or b"PyInstaller" in d:
            hints.append("PyInstaller bundle (Python inside)")
        if b"Nuitka" in d:
            hints.append("Nuitka (compiled Python)")
        if b"GCC: (" in d:
            m = re.search(rb"GCC: \(([^)]*)\) ([0-9.]+)", d)
            hints.append("GCC " + (m.group(2).decode() if m else ""))
        if b"clang version" in d:
            m = re.search(rb"clang version ([0-9.]+)", d)
            hints.append("Clang " + (m.group(1).decode() if m else ""))
        if self.fmt == "pe" and self.bin.has_rich_header:
            hints.append("MSVC (Rich header present)")
        if self.fmt == "pe" and (b"mingw" in d[: 32 * 1024 * 1024].lower() or b"__mingw" in d):
            hints.append("MinGW")
        mangled = [n for n, _ in self.named_functions().values()]
        mangled += [n for v in self.imports().values() for n in v]
        if any(n.startswith(("_Z", "__Z", "?")) for n in mangled):
            hints.append("C++")
        for marker, label in (
            (b"UnityPlayer", "Unity engine"),
            (b"il2cpp_", "Unity IL2CPP"),
            (b"UnrealEngine", "Unreal Engine"),
            (b"Godot Engine", "Godot engine"),
            (b"SDL_Init", "SDL"),
            (b"glfwInit", "GLFW"),
            (b"lua_newstate", "embedded Lua"),
            (b"Py_Initialize", "embedded Python"),
        ):
            if marker in d:
                hints.append(label)
        return hints

    def _packing(self, secs: list[dict[str, Any]]) -> dict[str, Any]:
        reasons = []
        if b"UPX!" in self.data:
            reasons.append("UPX signature found (unpack with `upx -d` first)")
        for s in secs:
            if "x" in s["flags"] and s["size"] > 4096 and s["entropy"] > 7.2:
                reasons.append(f"executable section {s['name']} has entropy {s['entropy']}")
        if self.fmt == "pe" and self.imports() and sum(map(len, self.imports().values())) < 8:
            reasons.append("very few imports for a Windows program")
        return {"likely_packed": bool(reasons), "reasons": reasons}

    def _capabilities(self, imports: dict[str, list[str]]) -> dict[str, list[str]]:
        """Group notable imports by what the program can do with them."""
        groups = {
            "network": r"^(socket|connect|send|recv|bind|listen|getaddrinfo|WSA|Internet|Http|WinHttp|curl_|SSL_)",
            "files": r"^(fopen|open|openat|CreateFile|ReadFile|WriteFile|unlink|DeleteFile|FindFirstFile|opendir|mmap)",
            "process": r"^(fork|exec|system|popen|CreateProcess|ShellExecute|WinExec|ptrace|CreateRemoteThread)",
            "graphics": r"^(gl[A-Z]|SDL_|glfw|Direct3D|D3D|vk[A-Z]|CreateWindow|XOpenDisplay|BitBlt)",
            "audio": r"^(al[A-Z]|waveOut|DirectSound|snd_|Mix_|FMOD|XAudio|PlaySound)",
            "input": r"^(GetAsyncKeyState|GetKeyState|DirectInput|XInput|SDL_PollEvent|glfwGetKey|getch|read$)",
            "crypto": r"^(Crypt|BCrypt|EVP_|AES_|SHA|MD5|RSA_)",
            "registry": r"^Reg(Open|Set|Query|Create|Delete)",
            "console": r"^(puts|printf|__printf_chk|fgets|scanf|getchar|putchar|WriteConsole|ReadConsole|GetStdHandle)",
            "time_random": r"^(time|clock|rand|srand|QueryPerformance|GetTickCount|gettimeofday|clock_gettime)",
        }
        flat = sorted({n[1:] if self.fmt == "macho" and n.startswith("_") else n
                       for v in imports.values() for n in v})
        out = {}
        for label, pattern in groups.items():
            hits = [n for n in flat if re.match(pattern, n)]
            if hits:
                out[label] = hits[:25]
        return out

    # -- strings ----------------------------------------------------------

    @lru_cache(maxsize=4)
    def strings(self, min_len: int = 5) -> list[tuple[int, int | None, str, str]]:
        """All printable strings as (file offset, va or None, encoding, text)."""
        n = max(3, int(min_len))
        found: list[tuple[int, int | None, str, str]] = []
        for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % n, self.data):
            found.append((m.start(), self.offset_to_va(m.start()), "ascii", m.group().decode("ascii")))
        for m in re.finditer(rb"(?:[\x20-\x7e\t]\x00){%d,}" % n, self.data):
            found.append(
                (m.start(), self.offset_to_va(m.start()), "utf16", m.group().decode("utf-16-le"))
            )
        found.sort()
        return found


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (8.0 = random, compressed or encrypted)."""
    if not data:
        return 0.0
    sample = data if len(data) <= 4 * 1024 * 1024 else data[:: len(data) // (4 * 1024 * 1024) + 1]
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    total = len(sample)
    return -sum(c / total * math.log2(c / total) for c in counts if c)


_CACHE: dict[tuple[str, float, int], Target] = {}


def clean_path(path: str) -> str:
    """An absolute path from what a person or a model typed: quotes and stray spaces removed."""
    text = str(path).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    return os.path.abspath(os.path.expanduser(text))


def long_path(path: str) -> str:
    """On Windows, the form of ``path`` that is not limited to 260 characters."""
    if os.name == "nt" and not path.startswith("\\\\?\\"):
        full = os.path.abspath(path)
        return ("\\\\?\\UNC\\" + full[2:]) if full.startswith("\\\\") else "\\\\?\\" + full
    return path


def load(path: str) -> Target:
    """Parse ``path`` once and reuse the result until the file changes."""
    full = clean_path(path)
    try:
        st = os.stat(full)
    except OSError as exc:
        raise TargetError(f"cannot open {full}: {exc.strerror}") from exc
    key = (full, st.st_mtime, st.st_size)
    if key not in _CACHE:
        if len(_CACHE) >= 4:
            _CACHE.pop(next(iter(_CACHE)))
        _CACHE[key] = Target(full)
    return _CACHE[key]
