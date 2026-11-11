"""Recover C++ classes from run-time type information (RTTI).

A C++ program built with RTTI (the default) carries, for every class that has
virtual methods, its name, its base classes and a table of its virtual methods.
Both layouts are read: the Itanium ABI (GCC, Clang, MinGW) and the Microsoft
ABI (Visual C++). Programs built with RTTI switched off, and classes without
virtual methods, leave nothing to find.

Only ELF and PE files are handled; 32-bit Microsoft-ABI programs are untested.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .binary import Target


class _Slots:
    """Pointer-sized values in the data sections, as the loader would leave them."""

    def __init__(self, t: Target) -> None:
        self.t = t
        self.ps = t.bits // 8
        self.fmt = "<Q" if self.ps == 8 else "<I"
        self.value: dict[int, int] = {}
        self.symbol: dict[int, str] = {}
        for sec in t.sections:
            if sec.executable or not sec.size:
                continue
            raw = t.section_bytes(sec)
            usable = len(raw) - len(raw) % self.ps
            for i, (v,) in enumerate(struct.iter_unpack(self.fmt, raw[:usable])):
                if v:
                    self.value[sec.va + i * self.ps] = v
        if t.fmt == "elf":  # position-independent files keep pointers in relocations
            for r in t.bin.relocations:
                addr = int(r.address)
                if r.has_symbol and r.symbol.name:
                    self.symbol[addr] = str(r.symbol.name)
                    self.value.pop(addr, None)
                elif int(r.addend):
                    self.value[addr] = int(r.addend) & (2 ** t.bits - 1)

    def get(self, addr: int) -> int:
        return self.value.get(addr, 0)

    def is_code(self, addr: int) -> bool:
        sec = self.t.section_at(addr)
        return sec is not None and sec.executable


def _itanium_name(s: str) -> str | None:
    """'4Boss' -> 'Boss', 'N4game4BossE' -> 'game::Boss'; None when not a mangled class name."""

    def parts(text: str) -> list[str] | None:
        out = []
        while text:
            m = re.match(r"\d+", text)
            if not m:
                return None
            n = int(m.group())
            name = text[m.end() : m.end() + n]
            if n == 0 or len(name) != n or not re.fullmatch(r"[A-Za-z_][\w$.]*|_GLOBAL__N_1", name):
                return None
            out.append("(anonymous)" if name == "_GLOBAL__N_1" else name)
            text = text[m.end() + n :]
        return out or None

    if s.startswith("N") and s.endswith("E"):
        body = s[1:-1]
        prefix = ""
        if body.startswith("St"):
            prefix, body = "std::", body[2:]
        got = parts(body)
        return prefix + "::".join(got) if got else None
    if s.startswith("St"):
        got = parts(s[2:])
        return "std::" + "::".join(got) if got and len(got) == 1 else None
    got = parts(s)
    return got[0] if got and len(got) == 1 else None


def _msvc_name(s: str) -> str | None:
    """'.?AVBoss@game@@' -> 'game::Boss'."""
    m = re.fullmatch(r"\.\?A[UVTW]((?:[^@]+@)+)@", s)
    if not m:
        return None
    return "::".join(reversed(m.group(1).rstrip("@").split("@")))


def _methods(slots: _Slots, first: int, stop: set[int] = frozenset(), limit: int = 400) -> list[dict[str, Any]]:
    out = []
    addr = first
    while len(out) < limit and addr not in stop:
        sym = slots.symbol.get(addr)
        v = slots.get(addr)
        if sym and sym.startswith(("_ZTV", "_ZTI", "__ZTV", "__ZTI")):
            break  # the next object (a typeinfo) starts here
        if sym and "pure_virtual" in sym:
            out.append({"slot": len(out), "address": None, "pure": True})
        elif sym:
            out.append({"slot": len(out), "address": None, "import": sym})
        elif v and slots.is_code(v):
            out.append({"slot": len(out), "address": v})
        else:
            break
        addr += slots.ps
    return out


def _itanium(t: Target, slots: _Slots) -> list[dict[str, Any]]:
    ps = slots.ps
    info: dict[int, dict[str, Any]] = {}  # typeinfo address -> class
    for addr, v in slots.value.items():
        sec = t.section_at(v)
        if sec is None or sec.executable:
            continue
        raw = t.read(v, 200).split(b"\0", 1)[0]
        if not 2 <= len(raw) < 200:
            continue
        try:
            name = _itanium_name(raw.decode("ascii"))
        except UnicodeDecodeError:
            continue
        if name is None:
            continue
        ti = addr - ps
        kind = slots.symbol.get(ti, "")
        if not kind and not slots.get(ti):
            continue  # a typeinfo starts with a pointer to its own class's table
        if kind and "class_type_info" not in kind:
            continue
        info[ti] = {"name": name, "typeinfo": ti, "bases": [], "vtables": [], "abi": "itanium",
                    "sure": bool(kind)}
    # with symbols to go by, a look-alike without one is a coincidence
    sure_names = {c["name"] for c in info.values() if c["sure"]}
    info = {ti: c for ti, c in info.items() if c["sure"] or c["name"] not in sure_names}
    for ti, cls in info.items():
        after = ti + 2 * ps
        if slots.get(after) in info:  # single inheritance
            cls["bases"].append(info[slots.get(after)]["name"])
        else:  # multiple/virtual inheritance: flags, count, then (typeinfo, offset) pairs
            head = t.read(after, 8)
            if len(head) == 8:
                _flags, count = struct.unpack("<II", head)
                if 0 < count <= 16:
                    for i in range(count):
                        base = slots.get(after + 8 + i * 2 * ps)
                        if base in info:
                            cls["bases"].append(info[base]["name"])
    inside = set()
    for ti in info:
        inside.update(range(ti, ti + 3 * ps, ps))
    for addr, v in slots.value.items():
        if v in info and addr not in inside:
            top = slots.get(addr - ps)
            if top and top < 2 ** (t.bits - 1) - 0x100000 and top > 0x10000:
                continue  # the word before a vtable's typeinfo is a small offset, not a pointer
            methods = _methods(slots, addr + ps, set(info))
            if methods:
                signed = top - 2 ** t.bits if top >= 2 ** (t.bits - 1) else top
                info[v]["vtables"].append({"address": addr + ps, "offset": signed, "methods": methods})
    return list(info.values())


def _msvc(t: Target, slots: _Slots) -> list[dict[str, Any]]:
    ps = slots.ps
    base = t.imagebase if t.bits == 64 else 0  # 64-bit records hold image-relative addresses
    names: dict[int, str] = {}  # TypeDescriptor address -> class name
    for m in re.finditer(rb"\.\?A[UVTW][^\0]{1,200}?@@\0", t.data):
        va = t.offset_to_va(m.start())
        if va is None:
            continue
        name = _msvc_name(m.group()[:-1].decode("ascii", "replace"))
        if name:
            names[va - 2 * ps] = name
    if not names:
        return []

    def u32(addr: int) -> int:
        raw = t.read(addr, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0

    classes: dict[int, dict[str, Any]] = {}
    locators: dict[int, tuple[int, int]] = {}  # locator address -> (TypeDescriptor, offset)
    for sec in t.sections:
        if sec.executable or not sec.size:
            continue
        raw = t.section_bytes(sec)
        for i in range(0, len(raw) - 24, 4):
            td = struct.unpack_from("<I", raw, i + 12)[0] + base
            if td not in names:
                continue
            sig, offset = struct.unpack_from("<II", raw, i)
            col = sec.va + i
            if t.bits == 64 and (sig != 1 or struct.unpack_from("<I", raw, i + 20)[0] + base != col):
                continue
            if t.bits == 32 and sig != 0:
                continue
            locators[col] = (td, offset)
            if td not in classes:
                cls = {"name": names[td], "typeinfo": td, "bases": [], "vtables": [], "abi": "msvc"}
                hierarchy = u32(col + 16) + base
                count, array = u32(hierarchy + 8), u32(hierarchy + 12) + base
                for k in range(1, min(count, 32)):  # entry 0 is the class itself
                    parent = u32(u32(array + 4 * k) + base) + base
                    if parent in names:
                        cls["bases"].append(names[parent])
                classes[td] = cls
    for addr, v in slots.value.items():
        if v in locators:
            td, offset = locators[v]
            methods = _methods(slots, addr + ps)
            if methods:
                classes[td]["vtables"].append({"address": addr + ps, "offset": -offset, "methods": methods})
    return list(classes.values())


def classes(t: Target) -> list[dict[str, Any]]:
    """Every class found, base classes first, each with its vtables and methods."""
    cached = getattr(t, "_classes_cxx", None)
    if cached is not None:
        return cached
    found: list[dict[str, Any]] = []
    if t.fmt in ("elf", "pe"):
        slots = _Slots(t)
        found = _msvc(t, slots) if t.fmt == "pe" else []
        if not found:
            found = _itanium(t, slots)
    merged: dict[str, dict[str, Any]] = {}
    for c in found:  # one entry per class name; keep the one that carries information
        best = merged.get(c["name"])
        if best is None or (len(c["vtables"]), len(c["bases"])) > (len(best["vtables"]), len(best["bases"])):
            merged[c["name"]] = c
    found = list(merged.values())
    used_as_base = {b for c in found for b in c["bases"]}
    found = [c for c in found if c["vtables"] or c["bases"] or c["name"] in used_as_base]
    by_name = {c["name"]: c for c in found}

    def depth(c: dict[str, Any], seen: frozenset = frozenset()) -> int:
        parents = [by_name[b] for b in c["bases"] if b in by_name and b not in seen]
        return 1 + max((depth(p, seen | {c["name"]}) for p in parents), default=0)

    found.sort(key=lambda c: (depth(c), c["name"]))
    t._classes_cxx = found  # type: ignore[attr-defined]
    return found


def method_names(t: Target) -> dict[int, str]:
    """Automatic names for virtual methods: ``Class::vf<slot>``, owned by the most basic class."""
    out: dict[int, str] = {}
    for cls in classes(t):  # base classes come first, so an inherited method keeps its origin
        for table in cls["vtables"]:
            if table["offset"] != 0:
                continue
            for m in table["methods"]:
                if m.get("address") and m["address"] not in out:
                    out[m["address"]] = f"{cls['name']}::vf{m['slot']}"
    return out
