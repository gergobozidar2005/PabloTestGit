"""One command that turns a program into a first-draft specification.

``brief`` runs the study, picks the functions that matter (reachable from main,
using strings, matching an optional focus), decompiles them in one batch and
writes ``brief.md``: a call map, each function's code and a list of what is
still unknown. The agent starts from a document instead of from nothing.
"""

from __future__ import annotations

import os
import re
from typing import Any

from . import decompile, project, store
from .binary import Target, TargetError, load
from .disasm import Index, build_index, disassemble, function_bounds, function_summary


def _callees(t: Target, idx: Index, addr: int, memo: dict[int, list[int]]) -> list[int]:
    if addr not in memo:
        by_name = {idx.names[a]: a for a in idx.starts}
        summary = function_summary(t, addr)
        memo[addr] = [
            by_name[c] for c in summary["calls"] if c in by_name and not c.endswith("@stub")
        ]
    return memo[addr]


def call_tree(t: Target, root: int, depth: int = 3, limit: int = 120) -> list[tuple[int, int]]:
    """(depth, function) pairs for the calls reachable from ``root``, each function once."""
    idx = build_index(t)
    memo: dict[int, list[int]] = {}
    out: list[tuple[int, int]] = []
    seen = {root}

    def walk(addr: int, level: int) -> None:
        out.append((level, addr))
        if level >= depth or len(out) >= limit:
            return
        for child in _callees(t, idx, addr, memo):
            if child not in seen and len(out) < limit:
                seen.add(child)
                walk(child, level + 1)

    walk(root, 0)
    return out


def choose(t: Target, focus: str = "", limit: int = 12) -> tuple[list[int], int | None]:
    """Pick the functions most worth reading, and the root they hang from."""
    idx = build_index(t)
    smap = project.strings_by_function(t)
    by_name = {idx.names[a]: a for a in idx.starts}
    root = next((by_name[n] for n in ("main", "_main", "wmain", "WinMain", "wWinMain") if n in by_name), None)
    score: dict[int, float] = {}
    if root is not None:
        for level, addr in call_tree(t, root, depth=4):
            score[addr] = 50 - 10 * level
    named_by_user = store.user_names(t)
    for addr in idx.starts:
        if idx.names[addr].endswith("@stub"):
            continue
        strings = smap.get(addr, [])
        if root is None or addr in score:
            score[addr] = score.get(addr, 0) + 3 * len(strings)
        if addr in named_by_user:
            score[addr] = score.get(addr, 0) + 40
    if focus:
        try:
            rx = re.compile(focus, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(focus), re.IGNORECASE)
        hits = 0
        for addr in idx.starts:
            name = idx.names[addr]
            if name.endswith("@stub"):
                continue
            if rx.search(name) or any(rx.search(text) for _, text in smap.get(addr, [])):
                score[addr] = score.get(addr, 0) + 200
                hits += 1
                for site in idx.calls_to.get(addr, [])[:20]:
                    try:
                        caller = function_bounds(t, site)[0]
                    except TargetError:
                        continue
                    score[caller] = score.get(caller, 0) + 60
        if not hits:
            raise TargetError(
                f"no function name or string used by code matches focus {focus!r}. "
                "Try binary_strings to see what text the program contains."
            )
    ranked = sorted(score, key=lambda a: (-score[a], a))
    picked = ranked[: max(1, min(int(limit), 40))]
    if root is not None and root not in picked:
        picked = [root, *picked[:-1]]
    return sorted(picked, key=lambda a: (a != root, a)), root


def brief(target: str, project_dir: str, focus: str = "", max_functions: int = 12,
          backend: str = "auto") -> dict[str, Any]:
    studied = project.study(target, project_dir)
    t = load(studied["executable"])
    idx = build_index(t)
    picked, root = choose(t, focus, max_functions)
    have = decompile.backends()
    usable = [b for b in (["ghidra", "angr"] if backend == "auto" else [backend]) if have.get(b)]
    code: dict[int, str] = {}
    used = "disassembly (no decompiler installed)"
    if usable:
        try:
            result = decompile.decompile_many(t, picked, backend)
            code, used = result["code"], result["backend"]
        except TargetError as exc:
            used = f"disassembly ({exc})"
    notes = store.user_names(t)
    md = [f"# Brief: {os.path.basename(t.path)}", ""]
    tri = studied["summary"]
    md += [
        f"- program: `{t.path}` ({tri['format']}, built with {', '.join(tri['built_with']) or 'unknown'})",
        f"- capabilities: {', '.join(tri['capabilities']) or 'none notable'}",
        f"- code read with: {used}",
        f"- focus: {focus or 'whole program'}",
        f"- {len(picked)} of {tri['functions']} functions are covered below",
        "",
        "This is a description of observed behaviour, to be rewritten as new code.",
        "Pseudocode is a reconstruction: variable names are invented and it can be wrong.",
        "",
    ]
    if root is not None:
        md += ["## Call map from main", "", "```"]
        for level, addr in call_tree(t, root, depth=3, limit=80):
            mark = "  *" if addr in picked else ""
            md.append(f"{'  ' * level}{idx.names.get(addr, hex(addr))} ({addr:#x}){mark}")
        md += ["```", "`*` = covered in this brief", ""]
    else:
        md += ["## Call map", "", "The main function was not identified, so functions were chosen "
               "by the strings they use. Name it with binary_rename once you find it.", ""]
    unknowns: list[str] = []
    md.append("## Functions")
    for addr in picked:
        s = function_summary(t, addr)
        md += ["", f"### {s['name']} ({s['address']}, {s['size_bytes']} bytes)", ""]
        if addr in notes and notes[addr].get("note"):
            md.append(f"Note: {notes[addr]['note']}")
        md.append(f"- called by: {', '.join(s['called_by'][:8]) or 'nothing found (entry, callback or via pointer)'}")
        md.append(f"- calls: {', '.join(s['calls'][:30]) or 'nothing'}")
        if s["strings"]:
            md.append("- strings: " + ", ".join(repr(x[:60]) for x in s["strings"][:15]))
        start, end = function_bounds(t, addr)
        lines, cut = disassemble(t, start, end, max_insns=4000)
        indirect = sum(1 for ln in lines if re.match(r"(call|jmp|blr|br) (r|e|x|qword ptr \[r|dword ptr \[e)", ln.text)
                       and not ln.call)
        if indirect:
            unknowns.append(f"{s['name']}: {indirect} indirect call(s) or jump(s); the target is decided "
                            "at run time (virtual method, callback or switch). Use trace_run to see where they go.")
        body = code.get(addr, "")
        if body and not body.lstrip().startswith("// "):
            md += ["", "```c", body.rstrip(), "```"]
        else:
            if body:
                unknowns.append(f"{s['name']}: decompiler failed ({body.strip()[3:120]}); assembly shown instead")
            shown = lines[:160]
            md += ["", "```asm"]
            md += [f"{ln.address:x}:  {ln.text:<40}" + (f" ; {ln.note}" if ln.note else "") for ln in shown]
            if len(lines) > len(shown) or cut:
                md.append(f"; ... {len(lines) - len(shown)} more instructions: binary_disassemble offset={len(shown)}")
                unknowns.append(f"{s['name']}: only the first {len(shown)} instructions are shown")
            md.append("```")
    unnamed = [idx.names[a] for a in picked if idx.names[a].startswith("sub_")]
    if unnamed:
        unknowns.append("unnamed functions: " + ", ".join(unnamed[:20])
                        + ". Give each a name with binary_rename once you know what it does.")
    md += ["", "## Still unknown", ""]
    md += [f"- {u}" for u in unknowns] or ["- nothing flagged automatically"]
    md += [
        "", "## Specification (fill this in)", "",
        "Write what the program does in plain words, citing the functions above. Suggested headings:", "",
        "1. Inputs: arguments, files, keys, network",
        "2. State: the variables and data structures that persist",
        "3. Rules: what each input does to the state, with exact constants and formulas",
        "4. Outputs: text, files, drawing, sound",
        "5. Test cases: inputs with the outputs the original gives (verify with project_check or visual_check)",
        "",
    ]
    path = os.path.join(studied["dossier"].rsplit(os.sep, 1)[0], "brief.md")
    text = "\n".join(md)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return {"file": path, "text": text, "functions": [idx.names[a] for a in picked], "backend": used}
