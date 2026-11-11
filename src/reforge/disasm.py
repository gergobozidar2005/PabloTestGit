"""Disassembly, function discovery and cross-references.

One linear pass over the executable sections builds an index of every call and
every reference to data. The index is cached on the Target, so the first query
on a large program is slow and later ones are instant.
"""

from __future__ import annotations

import os
import pickle
import re
from bisect import bisect_right
from dataclasses import dataclass, field

import capstone
from capstone import arm64_const as A64
from capstone import x86_const as X86

from . import store
from .binary import Target, TargetError

MAX_CODE_BYTES = 96 * 1024 * 1024


@dataclass
class Index:
    calls_to: dict[int, list[int]] = field(default_factory=dict)  # target -> call sites
    data_to: dict[int, list[int]] = field(default_factory=dict)  # data address -> users
    thunks: dict[int, str] = field(default_factory=dict)  # stub address -> import name
    starts: list[int] = field(default_factory=list)  # sorted function starts
    guessed: set[int] = field(default_factory=set)  # starts inferred from code layout
    debug: dict[int, dict] = field(default_factory=dict)  # names/prototypes from PDB or DWARF
    debug_source: str = ""
    names: dict[int, str] = field(default_factory=dict)
    sizes: dict[int, int] = field(default_factory=dict)
    truncated: bool = False


def _engine(t: Target) -> capstone.Cs:
    if t.arch == "x86_64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif t.arch == "x86":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif t.arch == "arm64":
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    else:
        raise TargetError(
            f"disassembly supports x86, x86_64 and arm64; this file is {t.arch}. "
            "binary_triage and binary_strings still work."
        )
    md.detail = True
    md.skipdata = True
    return md


def _insns(md: capstone.Cs, code: bytes, base: int, chunk: int = 1 << 16):
    """Yield instructions for ``code`` a slice at a time.

    capstone decodes the whole buffer it is given before returning, at well over
    a kilobyte per instruction, so a 30 MB program would need gigabytes at once.
    """
    pos, size = 0, len(code)
    while pos < size:
        stop = min(pos + chunk, size)
        nxt = pos
        # 16 spare bytes let an instruction that straddles the slice decode whole
        for insn in md.disasm(code[pos : stop + 16], base + pos):
            off = insn.address - base
            if off >= stop:
                break
            yield insn
            nxt = off + insn.size
        pos = nxt if nxt > pos else pos + 1


def _refs(t: Target, insn) -> tuple[int | None, int | None, int | None]:
    """(direct branch target, address of a pointer being called/jumped through, data address)."""
    call = via = data = None
    if t.arch in ("x86_64", "x86"):
        is_call = insn.id == X86.X86_INS_CALL
        is_branch = is_call or insn.id == X86.X86_INS_JMP
        for op in insn.operands:
            if op.type == X86.X86_OP_IMM and is_branch:
                call = op.imm & 0xFFFFFFFFFFFFFFFF
            elif op.type == X86.X86_OP_MEM:
                m = op.mem
                if m.base == X86.X86_REG_RIP:
                    addr = insn.address + insn.size + m.disp
                elif t.bits == 32 and m.base == 0 and m.index == 0 and m.disp:
                    addr = m.disp & 0xFFFFFFFF
                else:
                    continue
                if is_branch:
                    via = addr
                else:
                    data = addr
            elif op.type == X86.X86_OP_IMM and not is_branch and t.imagebase >= 0x10000:
                # programs loaded at a fixed address refer to data by absolute value
                imm = op.imm & 0xFFFFFFFFFFFFFFFF
                if t.imagebase + 0x1000 <= imm < t.image_end and t.section_at(imm) is not None:
                    data = imm
    return call, via, data


INDEX_VERSION = 4


def _index_file(t: Target) -> str:
    return os.path.join(store.home("index"), f"{store.digest(t)[:32]}.v{INDEX_VERSION}.pickle")


def apply_user_names(t: Target, idx: Index) -> None:
    """Lay the names given with binary_rename over the automatic ones."""
    for addr, entry in store.user_names(t).items():
        if addr not in idx.names:
            idx.starts = sorted({*idx.starts, addr})
        idx.names[addr] = entry["name"]


def forget_index(t: Target) -> None:
    """Drop the in-memory index so the next query reloads it (after a name is removed)."""
    t._index = None  # type: ignore[attr-defined]


def build_index(t: Target) -> Index:
    """Scan all code once. Kept in memory, and on disk so the next session is instant."""
    cached = getattr(t, "_index", None)
    if cached is not None:
        return cached
    path = _index_file(t)
    try:
        with open(path, "rb") as fh:
            idx = pickle.load(fh)
        if isinstance(idx, Index):
            apply_user_names(t, idx)
            t._index = idx  # type: ignore[attr-defined]
            return idx
    except Exception:
        pass  # missing or unreadable cache: rebuild
    idx = _scan(t)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "wb") as fh:
            pickle.dump(idx, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, path)
    except OSError:
        pass  # the cache is an optimisation only
    apply_user_names(t, idx)
    t._index = idx  # type: ignore[attr-defined]
    return idx


def _scan(t: Target) -> Index:
    md = _engine(t)
    idx = Index()
    slots = t.import_slots()
    budget = MAX_CODE_BYTES
    for sec in t.sections:
        if not sec.executable or not sec.size:
            continue
        code = t.section_bytes(sec)[:budget]
        budget -= len(code)
        if len(code) < sec.size:
            idx.truncated = True
        page: dict[int, int] = {}  # arm64: register -> page loaded by adrp
        ended = padded = False  # previous code ended a function / padding followed it
        for insn in _insns(md, code, sec.va):
            if insn.id == 0:
                continue
            if t.arch == "arm64":
                _arm64_step(t, insn, page, idx, slots)
                continue
            # Compilers pad between functions, so code that follows a return plus
            # padding on a 16-byte boundary starts a new function even if nothing
            # calls it directly (callbacks, the real entry behind the CRT stub).
            if insn.id in (X86.X86_INS_INT3, X86.X86_INS_NOP):
                padded = ended
            else:
                if ended and padded and insn.address % 16 == 0:
                    idx.guessed.add(insn.address)
                ended = insn.id in (X86.X86_INS_RET, X86.X86_INS_JMP)
                padded = False
            call, via, data = _refs(t, insn)
            if call is not None and insn.id == X86.X86_INS_CALL:
                idx.calls_to.setdefault(call, []).append(insn.address)
            elif via is not None:
                name = slots.get(via)
                if insn.id == X86.X86_INS_CALL:
                    idx.calls_to.setdefault(via, []).append(insn.address)
                elif name:  # `jmp [import]` is an import stub
                    idx.thunks[_stub_start(t, insn.address)] = name
            if data is not None:
                idx.data_to.setdefault(data, []).append(insn.address)
                if insn.id == X86.X86_INS_LEA and sec.contains(data) and data % 16 == 0:
                    idx.guessed.add(data)  # address of a function taken as a pointer
        if budget <= 0:
            break
    _collect_functions(t, idx)
    return idx


def _stub_start(t: Target, addr: int) -> int:
    """Start of the import stub containing ``addr`` (stubs may begin with endbr64)."""
    back = t.read(addr - 4, 4)
    if back in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb"):
        return addr - 4
    return addr


def _arm64_step(t: Target, insn, page: dict[int, int], idx: Index, slots: dict[int, str]) -> None:
    ops = insn.operands
    if insn.id == A64.ARM64_INS_BL and ops and ops[0].type == A64.ARM64_OP_IMM:
        idx.calls_to.setdefault(ops[0].imm, []).append(insn.address)
        page.clear()
    elif insn.id == A64.ARM64_INS_ADRP and len(ops) == 2:
        page[ops[0].reg] = ops[1].imm
    elif insn.id == A64.ARM64_INS_ADR and len(ops) == 2:
        idx.data_to.setdefault(ops[1].imm, []).append(insn.address)
    elif insn.id == A64.ARM64_INS_ADD and len(ops) == 3 and ops[2].type == A64.ARM64_OP_IMM:
        base = page.get(ops[1].reg)
        if base is not None:
            idx.data_to.setdefault(base + ops[2].imm, []).append(insn.address)
            page.pop(ops[0].reg, None)
    elif insn.id in (A64.ARM64_INS_LDR, A64.ARM64_INS_LDRB, A64.ARM64_INS_LDRSW, A64.ARM64_INS_STR):
        for op in ops:
            if op.type == A64.ARM64_OP_MEM and op.mem.base in page:
                addr = page[op.mem.base] + op.mem.disp
                idx.data_to.setdefault(addr, []).append(insn.address)
                if addr in slots and ops[0].type == A64.ARM64_OP_REG:
                    page[-ops[0].reg] = addr  # remember which import this register holds
    elif insn.id == A64.ARM64_INS_BR and ops:
        slot = page.get(-ops[0].reg)
        if slot is not None:  # adrp / ldr / br: an import stub
            idx.thunks[_arm64_stub_start(t, insn.address)] = slots[slot]
        page.clear()
    elif insn.id == A64.ARM64_INS_BLR and ops:
        slot = page.get(-ops[0].reg)
        if slot is not None:
            idx.calls_to.setdefault(slot, []).append(insn.address)
        page.clear()
    elif insn.id in (A64.ARM64_INS_RET, A64.ARM64_INS_B):
        page.clear()


def _arm64_stub_start(t: Target, br_addr: int) -> int:
    """Walk back from the ``br`` over the adrp/ldr(/add) that feed it."""
    addr = br_addr
    for _ in range(3):
        word = int.from_bytes(t.read(addr - 4, 4), "little")
        if word & 0x9F000000 == 0x90000000:  # adrp
            return addr - 4
        addr -= 4
    return br_addr - 8


def _collect_functions(t: Target, idx: Index) -> None:
    names: dict[int, str] = {}
    sizes: dict[int, int] = {}
    for addr, (name, size) in t.named_functions().items():
        names[addr] = name
        if size:
            sizes[addr] = size
    for addr in t.unnamed_function_starts():
        names.setdefault(addr, f"sub_{addr:x}")
    for target in idx.calls_to:
        sec = t.section_at(target)
        if sec is not None and sec.executable:
            names.setdefault(target, f"sub_{target:x}")
    for addr in idx.guessed:
        names.setdefault(addr, f"sub_{addr:x}")
    try:  # original names, when the program still has its debug information
        from . import debuginfo

        idx.debug, idx.debug_source = debuginfo.load(t)
        for addr, entry in idx.debug.items():
            if names.get(addr, "sub_").startswith("sub_") and entry.get("name"):
                names[addr] = entry["name"]
    except Exception:
        pass
    try:  # virtual methods are reached through tables, never called directly
        from .cxx import method_names

        for addr, label in method_names(t).items():
            if names.get(addr, "sub_").startswith("sub_"):
                names[addr] = label
    except Exception:
        pass  # class recovery is a bonus; a malformed table must not stop the scan
    seen_names: dict[str, int] = {}
    for addr in sorted(names):  # two functions may not share a name: later ones get a suffix
        label = names[addr]
        if label in seen_names and not label.startswith("sub_"):
            names[addr] = f"{label}_{addr:x}"
        seen_names.setdefault(label, addr)
    for addr, imp in idx.thunks.items():
        names[addr] = f"{imp}@stub"
    if t.section_at(t.entry) is not None and names.get(t.entry, "sub_").startswith("sub_"):
        names[t.entry] = "entry"
    idx.names = names
    idx.sizes = sizes
    idx.starts = sorted(names)
    if t.section_at(t.entry) is not None and "main" not in names.values():
        main = _find_main(t) if t.fmt == "elf" else _find_main_windows(t, idx)
        if main is not None and names.get(main, "sub_").startswith("sub_"):
            names[main] = "main"
            idx.starts = sorted(names)


def _find_main(t: Target) -> int | None:
    """On Linux x86_64 the entry stub passes main to __libc_start_main in rdi."""
    if t.fmt != "elf" or t.arch != "x86_64":
        return None
    md = _engine(t)
    candidate = None
    for insn in md.disasm(t.read(t.entry, 96), t.entry):
        if insn.id == 0:
            return None
        if insn.id == X86.X86_INS_CALL:
            return candidate
        ops = insn.operands
        if len(ops) == 2 and ops[0].type == X86.X86_OP_REG and ops[0].reg == X86.X86_REG_RDI:
            if insn.id == X86.X86_INS_LEA and ops[1].mem.base == X86.X86_REG_RIP:
                candidate = insn.address + insn.size + ops[1].mem.disp
            elif insn.id == X86.X86_INS_MOV and ops[1].type == X86.X86_OP_IMM:
                candidate = ops[1].imm
    return None


_EXIT = re.compile(r"(^|!)(exit|_exit|_cexit|_c_exit|ExitProcess|quick_exit)@stub$")


def _find_main_windows(t: Target, idx: Index) -> int | None:
    """The C runtime start-up loads argc/argv/envp, calls main, then calls exit.

    Follow the entry point a couple of jumps deep and look for that shape. This
    is a guess from code layout: when it finds nothing, no function is named main.
    """
    if t.fmt != "pe" or t.arch not in ("x86_64", "x86"):
        return None
    t._index = idx  # type: ignore[attr-defined]  (function_bounds needs it mid-build)
    try:
        todo, seen = [t.entry], set()
        while todo and len(seen) < 6:
            start, end = function_bounds(t, todo.pop(0))
            if start in seen:
                continue
            seen.add(start)
            lines, _ = disassemble(t, start, end, max_insns=1500)
            for i, ln in enumerate(lines):
                op, _, arg = ln.text.partition(" ")
                if op not in ("call", "jmp") or not re.fullmatch(r"0x[0-9a-f]+", arg):
                    continue
                target = int(arg, 16)
                if idx.names.get(target, "").endswith("@stub") or target not in idx.names:
                    continue
                before = [x.text for x in lines[max(0, i - 5) : i]]
                if t.bits == 64:
                    loads = any(b.startswith(("mov rdx,", "mov edx,", "lea rdx,")) for b in before) \
                        and any(b.startswith(("mov r8,", "mov r8d,", "lea r8,")) for b in before)
                else:
                    loads = sum(b.startswith(("push ", "mov dword ptr [esp")) for b in before) >= 3
                exits = any(x.call and _EXIT.search(x.call) for x in lines[i + 1 : i + 40])
                if op == "call" and loads and exits:
                    return target
                if len(seen) + len(todo) < 6:
                    todo.append(target)
    except TargetError:
        pass
    finally:
        t._index = None  # type: ignore[attr-defined]
    return None


# -- queries --------------------------------------------------------------


def resolve(t: Target, ref: str | int) -> int:
    """Turn a function name, ``sub_...`` label or hex/decimal address into an address."""
    if isinstance(ref, int):
        return ref
    text = str(ref).strip()
    idx = build_index(t)
    for addr, name in idx.names.items():
        if name == text:
            return addr
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text, 16)
    except ValueError:
        pass
    close = [n for n in idx.names.values() if text.lower() in n.lower()][:8]
    hint = f" Similar names: {', '.join(close)}." if close else ""
    raise TargetError(f"no function or address matches {text!r}.{hint} Use binary_functions to list them.")


def function_bounds(t: Target, addr: int) -> tuple[int, int]:
    """Start and end of the function containing ``addr``."""
    idx = build_index(t)
    sec = t.section_at(addr)
    if sec is None or not sec.executable:
        raise TargetError(f"{addr:#x} is not inside executable code")
    i = bisect_right(idx.starts, addr) - 1
    start = idx.starts[i] if i >= 0 and idx.starts[i] >= sec.va else sec.va
    end = sec.va + sec.size
    if i + 1 < len(idx.starts) and idx.starts[i + 1] < end:
        end = idx.starts[i + 1]
    size = idx.sizes.get(start)
    if size and start + size > addr:
        end = min(end, start + size)
    return start, end


def name_of(t: Target, addr: int) -> str | None:
    """Best label for a code or import address."""
    idx = build_index(t)
    if addr in idx.names:
        return idx.names[addr]
    return t.import_slots().get(addr)


@dataclass
class Line:
    address: int
    text: str
    note: str = ""
    call: str | None = None
    string: str | None = None
    raw: bytes = b""
    target: int | None = None  # code address this instruction calls or jumps to
    data: int | None = None  # data address this instruction refers to


def disassemble(t: Target, addr: int, end: int, max_insns: int = 400) -> tuple[list[Line], bool]:
    """Disassemble [addr, end) with calls and data references annotated."""
    md = _engine(t)
    idx = build_index(t)
    lines: list[Line] = []
    page: dict[int, int] = {}
    for insn in _insns(md, t.read(addr, end - addr), addr):
        if len(lines) >= max_insns:
            return lines, True
        line = Line(insn.address, f"{insn.mnemonic} {insn.op_str}".strip(), raw=bytes(insn.bytes))
        if insn.id == 0:
            lines.append(line)
            continue
        if t.arch == "arm64":
            scratch = Index()
            _arm64_step(t, insn, page, scratch, t.import_slots())
            call = next(iter(scratch.calls_to), None)
            data = next(iter(scratch.data_to), None)
            via = None
            if call is not None and call in t.import_slots():
                via, call = call, None
        else:
            call, via, data = _refs(t, insn)
        target = call if call is not None else via
        line.target, line.data = target, data
        if target is not None:
            label = name_of(t, target)
            if label:
                line.note = label
                tail_call = target in idx.names and not addr <= target < end
                if insn.mnemonic.startswith(("call", "bl")) or label.endswith("@stub") or tail_call:
                    line.call = label
            elif via is not None:
                line.note = f"[{via:#x}]"
        if data is not None:
            s = t.cstring(data)
            if s is not None:
                line.string = s
                line.note = repr(s[:70])
            elif not line.note:
                label = idx.names.get(data) or t.import_slots().get(data)
                sec = t.section_at(data)
                line.note = label or (f"{sec.name}:{data:#x}" if sec else "")
        lines.append(line)
    return lines, False


def function_summary(t: Target, addr: int) -> dict:
    """What a function calls, which strings it uses and who calls it."""
    idx = build_index(t)
    start, end = function_bounds(t, addr)
    lines, truncated = disassemble(t, start, end, max_insns=20000)
    calls: list[str] = []
    strings: list[str] = []
    for ln in lines:
        if ln.call and ln.call not in calls:
            calls.append(ln.call)
        if ln.string and ln.string not in strings:
            strings.append(ln.string)
    callers = sorted({function_bounds(t, site)[0] for site in idx.calls_to.get(start, [])})
    return {
        "name": idx.names.get(start, f"sub_{start:x}"),
        "address": hex(start),
        "size_bytes": end - start,
        "instructions": len(lines),
        "truncated": truncated,
        "calls": calls,
        "strings": strings,
        "called_by": [f"{idx.names.get(c, f'sub_{c:x}')} ({c:#x})" for c in callers],
    }


def xrefs_to(t: Target, addr: int) -> list[dict]:
    """Every place that calls or refers to ``addr`` (a function, import, string or global)."""
    idx = build_index(t)
    out = []
    targets = {addr}
    # callers reach an import through its stub, so follow both
    slot_name = t.import_slots().get(addr)
    for stub, imp in idx.thunks.items():
        if imp == slot_name or stub == addr:
            targets.add(stub)
    seen = set()
    for target in targets:
        for kind, table in (("call", idx.calls_to), ("data", idx.data_to)):
            for site in table.get(target, []):
                if site in seen:
                    continue
                seen.add(site)
                try:
                    fn = function_bounds(t, site)[0]
                    where = idx.names.get(fn, f"sub_{fn:x}")
                except TargetError:
                    where = "?"
                if where.endswith("@stub"):
                    continue
                out.append({"from": hex(site), "in_function": where, "kind": kind})
    return sorted(out, key=lambda r: int(r["from"], 16))
