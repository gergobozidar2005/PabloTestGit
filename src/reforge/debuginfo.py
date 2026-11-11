"""Read debug information when the program still has it: original names and prototypes.

* Windows: a ``.pdb`` file next to the executable (function names and addresses).
* Linux: DWARF inside the file or in ``<file>.debug`` (names, parameters, source
  files). Needs ``pyelftools`` (``pip install reforge[debug]``).

Shipped games rarely include either, but when they do it replaces guesswork.
"""

from __future__ import annotations

import os
import struct
from typing import Any

from .binary import Target

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"


def find_pdb(t: Target) -> str | None:
    folder, base = os.path.split(t.path)
    names = [os.path.splitext(base)[0] + ".pdb"]
    try:
        recorded = t.bin.codeview_pdb
        if recorded is not None and recorded.filename:
            names.append(os.path.basename(str(recorded.filename).replace("\\", "/")))
    except Exception:
        pass
    for name in names:
        for entry in (name, name.lower()):
            path = os.path.join(folder, entry)
            if os.path.isfile(path):
                return path
    return None


def _pdb_streams(data: bytes) -> list[bytes]:
    if not data.startswith(MSF_MAGIC):
        raise ValueError("not a PDB 7 file")
    block, _free, _count, dir_bytes, _unk, map_addr = struct.unpack_from("<6I", data, len(MSF_MAGIC))

    def read(blocks: list[int], size: int) -> bytes:
        return b"".join(data[b * block : (b + 1) * block] for b in blocks)[:size]

    n_dir = -(-dir_bytes // block)
    dir_blocks = list(struct.unpack_from(f"<{n_dir}I", data, map_addr * block))
    directory = read(dir_blocks, dir_bytes)
    (n,) = struct.unpack_from("<I", directory, 0)
    sizes = struct.unpack_from(f"<{n}I", directory, 4)
    pos = 4 + 4 * n
    streams = []
    for size in sizes:
        if size in (0, 0xFFFFFFFF):
            streams.append(b"")
            continue
        count = -(-size // block)
        streams.append(read(list(struct.unpack_from(f"<{count}I", directory, pos)), size))
        pos += 4 * count
    return streams


def _records(buf: bytes, start: int, end: int):
    pos = start
    while pos + 4 <= end:
        length, kind = struct.unpack_from("<HH", buf, pos)
        if length < 2:
            return
        yield kind, buf[pos + 4 : pos + 2 + length]
        pos += 2 + length


def _cstr(raw: bytes, at: int) -> str:
    return raw[at:].split(b"\0", 1)[0].decode("utf-8", "replace")


def read_pdb(t: Target, path: str) -> dict[int, dict[str, Any]]:
    """address -> {"name"} for the functions a PDB names (public and private)."""
    with open(path, "rb") as fh:
        data = fh.read()
    streams = _pdb_streams(data)
    dbi = streams[3]
    if len(dbi) < 64:
        raise ValueError("PDB has no debug-information stream")
    sym_stream = struct.unpack_from("<H", dbi, 20)[0]
    mod_size = struct.unpack_from("<i", dbi, 24)[0]
    pe_sections = [t.imagebase + int(s.virtual_address) for s in t.bin.sections]

    def va(segment: int, offset: int) -> int | None:
        if 1 <= segment <= len(pe_sections):
            addr = pe_sections[segment - 1] + offset
            sec = t.section_at(addr)
            if sec is not None and sec.executable:
                return addr
        return None

    out: dict[int, dict[str, Any]] = {}
    # private symbols, one stream per object file: S_LPROC32 / S_GPROC32
    pos = 64
    while pos + 64 <= 64 + mod_size:
        stream, sym_bytes = struct.unpack_from("<HI", dbi, pos + 34)
        names_at = pos + 64
        module = _cstr(dbi, names_at)
        obj_at = names_at + len(module.encode("utf-8", "replace")) + 1
        obj = _cstr(dbi, obj_at)
        pos = (obj_at + len(obj.encode("utf-8", "replace")) + 1 + 3) & ~3
        if stream == 0xFFFF or stream >= len(streams):
            continue
        for kind, body in _records(streams[stream], 4, sym_bytes):
            if kind in (0x110F, 0x1110) and len(body) > 35:
                offset, segment = struct.unpack_from("<IH", body, 28)
                addr = va(segment, offset)
                if addr is not None:
                    out[addr] = {"name": _cstr(body, 35), "object": os.path.basename(module.replace("\\", "/"))}
    # public symbols: S_PUB32, flag bit 1 = function
    if sym_stream < len(streams):
        for kind, body in _records(streams[sym_stream], 0, len(streams[sym_stream])):
            if kind == 0x110E and len(body) > 10:
                flags, offset, segment = struct.unpack_from("<IIH", body, 0)
                addr = va(segment, offset)
                if addr is not None and (flags & 2 or addr not in out):
                    out.setdefault(addr, {"name": _cstr(body, 10)})
    return out


def read_dwarf(t: Target) -> dict[int, dict[str, Any]]:
    """address -> {"name", "prototype", "file"} from DWARF, when pyelftools is installed."""
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {}
    out: dict[int, dict[str, Any]] = {}
    for path in (t.path, t.path + ".debug"):
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as fh:
            try:
                elf = ELFFile(fh)
                if not elf.has_dwarf_info():
                    continue
                dwarf = elf.get_dwarf_info()
            except Exception:
                continue
            for cu in dwarf.iter_CUs():
                top = cu.get_top_DIE()
                unit = top.attributes.get("DW_AT_name")
                unit_name = unit.value.decode("utf-8", "replace") if unit else ""
                for die in top.iter_children():
                    if die.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in die.attributes:
                        continue
                    name = _die_name(cu, die)
                    if not name:
                        continue
                    params = []
                    for child in die.iter_children():
                        if child.tag == "DW_TAG_formal_parameter":
                            pname = child.attributes.get("DW_AT_name")
                            params.append(f"{_type_name(cu, child)} "
                                          f"{pname.value.decode('utf-8', 'replace') if pname else ''}".strip())
                    out[int(die.attributes["DW_AT_low_pc"].value)] = {
                        "name": name,
                        "prototype": f"{_type_name(cu, die) or 'void'} {name}({', '.join(params)})",
                        "file": unit_name,
                    }
        if out:
            break
    return out


def _ref(cu, die, attr: str):
    a = die.attributes.get(attr)
    if a is None:
        return None
    try:
        return cu.dwarfinfo.get_DIE_from_refaddr(a.value + (cu.cu_offset if a.form.startswith("DW_FORM_ref") and
                                                             a.form != "DW_FORM_ref_addr" else 0))
    except Exception:
        return None


def _die_name(cu, die) -> str:
    a = die.attributes.get("DW_AT_name")
    if a is not None:
        return a.value.decode("utf-8", "replace")
    for link in ("DW_AT_specification", "DW_AT_abstract_origin"):
        other = _ref(cu, die, link)
        if other is not None:
            return _die_name(cu, other)
    return ""


def _type_name(cu, die, depth: int = 0) -> str:
    target = _ref(cu, die, "DW_AT_type")
    if target is None:
        other = _ref(cu, die, "DW_AT_specification") or _ref(cu, die, "DW_AT_abstract_origin")
        return _type_name(cu, other, depth + 1) if other is not None and depth < 4 else ""
    if depth > 6:
        return "?"
    wrap = {"DW_TAG_pointer_type": "{} *", "DW_TAG_reference_type": "{} &", "DW_TAG_const_type": "const {}",
            "DW_TAG_volatile_type": "volatile {}", "DW_TAG_rvalue_reference_type": "{} &&"}
    if target.tag in wrap:
        return wrap[target.tag].format(_type_name(cu, target, depth + 1) or "void")
    a = target.attributes.get("DW_AT_name")
    if a is not None:
        return a.value.decode("utf-8", "replace")
    return _type_name(cu, target, depth + 1) if target.tag == "DW_TAG_typedef" else "?"


def load(t: Target) -> tuple[dict[int, dict[str, Any]], str]:
    """Debug information for ``t`` and where it came from ("" when there is none)."""
    try:
        if t.fmt == "pe":
            pdb = find_pdb(t)
            if pdb:
                return read_pdb(t, pdb), f"PDB {os.path.basename(pdb)}"
        elif t.fmt == "elf":
            found = read_dwarf(t)
            if found:
                return found, "DWARF"
    except Exception:
        pass  # damaged or mismatched debug files are simply not used
    return {}, ""
