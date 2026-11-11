"""The study -> record -> rebuild -> check loop.

A *project* is a folder. ``study`` writes a dossier about the original into it,
``evidence_add`` records what has been established (with the addresses that
prove it), and ``check`` runs the original and the rebuilt program side by side
to show where they still differ.
"""

from __future__ import annotations

import difflib
import json
import os
import shlex
import subprocess
import time
from typing import Any

from . import assets, decompile
from .binary import Target, TargetError, load
from .disasm import build_index, function_bounds, function_summary


def _project_dir(project: str) -> str:
    path = os.path.abspath(os.path.expanduser(project))
    os.makedirs(path, exist_ok=True)
    return path


def strings_by_function(t: Target) -> dict[int, list[tuple[int, str]]]:
    """function start -> [(string address, text)] for every string the code refers to."""
    cached = getattr(t, "_strmap", None)
    if cached is not None:
        return cached
    idx = build_index(t)
    out: dict[int, list[tuple[int, str]]] = {}
    for target, sites in idx.data_to.items():
        sec = t.section_at(target)
        if sec is None or sec.executable:
            continue
        text = t.cstring(target)
        if text is None:
            continue
        for site in sites:
            try:
                fn = function_bounds(t, site)[0]
            except TargetError:
                continue
            bucket = out.setdefault(fn, [])
            if (target, text) not in bucket:
                bucket.append((target, text))
    t._strmap = out  # type: ignore[attr-defined]
    return out


def study(target: str, project: str) -> dict[str, Any]:
    """Write ``dossier.md`` and ``study.json`` describing the original program."""
    out_dir = _project_dir(project)
    full = os.path.abspath(os.path.expanduser(target))
    result: dict[str, Any] = {"target": full, "project": out_dir}
    md: list[str] = [f"# Dossier: {os.path.basename(full)}", ""]
    folder = full if os.path.isdir(full) else os.path.dirname(full)
    scan = assets.scan(folder)
    result["folder"] = scan
    md += ["## Folder", f"`{scan['folder']}`: {scan['file_count']} files, {scan['total_bytes']:,} bytes", ""]
    for e in scan["engines"]:
        md.append(f"- **{e['engine']}** {('(' + ', '.join(e['evidence']) + ')') if e['evidence'] else ''}: {e['next_step']}")
    md.append("")
    if os.path.isdir(full):
        if not scan["executables"]:
            raise TargetError(f"no executable found under {full}; pass the program file itself")
        full = os.path.join(scan["folder"], scan["executables"][0]["file"])
        md += [f"Largest executable chosen for analysis: `{full}`", ""]
    t = load(full)
    tri = t.triage()
    result["triage"] = tri
    md += [
        "## Executable",
        f"- file: `{tri['path']}` ({tri['size_bytes']:,} bytes, sha256 `{tri['sha256']}`)",
        f"- format: {tri['format']} {tri['arch']} {tri['bits']}-bit, entry {tri['entry']}",
        f"- built with: {', '.join(tri['built_with']) or 'unknown'}",
        f"- packed: {'YES: ' + '; '.join(tri['packing']['reasons']) if tri['packing']['likely_packed'] else 'no sign of packing'}",
        f"- libraries: {', '.join(tri['libraries']) or 'none (static)'}",
        "",
        "## What it can do (from imports)",
    ]
    for label, names in tri["capabilities"].items():
        md.append(f"- {label}: {', '.join(names)}")
    if not tri["capabilities"]:
        md.append("- no notable system imports")
    md.append("")
    idx = build_index(t)
    smap = strings_by_function(t)
    callers = {a: len(idx.calls_to.get(a, [])) for a in idx.starts}
    funcs = []
    for a in idx.starts:
        name = idx.names[a]
        if name.endswith("@stub"):
            continue
        start, end = function_bounds(t, a)
        funcs.append(
            {"address": hex(a), "name": name, "size": end - start,
             "callers": callers[a], "strings": len(smap.get(a, []))}
        )
    result["function_count"] = len(funcs)
    result["index_truncated"] = idx.truncated
    md += ["## Code", f"{len(funcs)} functions found"
           + (" (code larger than the scan limit: list is partial)" if idx.truncated else ""), ""]
    roots = [a for a in idx.starts if idx.names[a] in ("SDL_main", "main", "_main", "WinMain", "wmain", "entry")]
    if roots:
        md.append("### Start of the program")
        for a in roots[:3]:
            s = function_summary(t, a)
            md.append(f"- `{s['name']}` at {s['address']} ({s['size_bytes']} bytes) calls: "
                      f"{', '.join(s['calls'][:25]) or 'nothing'}")
            for text in s["strings"][:12]:
                md.append(f"  - uses string {text!r}")
        md.append("")
    md += ["### Functions that use the most strings (usually the program's own logic)", "",
           "| function | address | bytes | callers | strings |", "|---|---|---|---|---|"]
    top = sorted(funcs, key=lambda f: (-f["strings"], -f["size"]))[:40]
    for f in top:
        md.append(f"| `{f['name']}` | {f['address']} | {f['size']} | {f['callers']} | {f['strings']} |")
    md += ["", "### Strings the code refers to, by function", ""]
    listed = 0
    for f in top:
        items = smap.get(int(f["address"], 16), [])
        if not items or listed > 400:
            continue
        md.append(f"- `{f['name']}` ({f['address']})")
        for addr, text in items[:20]:
            md.append(f"  - {addr:#x} {text[:120]!r}")
            listed += 1
    have = decompile.backends()
    md += ["", "## Tools available",
           f"- decompiler: {'Ghidra' if have['ghidra'] else 'angr' if have['angr'] else 'none installed (disassembly only)'}",
           "", "## How to continue",
           "1. Read functions with `binary_function`, then `binary_decompile` or `binary_disassemble`.",
           "2. Record each thing you establish with `evidence_add`, citing addresses.",
           "3. Write the specification from the evidence, then write new code from the specification.",
           "4. Compare your build with the original using `project_check`.", ""]
    result["top_functions"] = top[:15]
    with open(os.path.join(out_dir, "dossier.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    with open(os.path.join(out_dir, "study.json"), "w", encoding="utf-8") as fh:
        json.dump({**result, "functions": funcs}, fh, indent=1)
    return {
        "dossier": os.path.join(out_dir, "dossier.md"),
        "study_json": os.path.join(out_dir, "study.json"),
        "executable": full,
        "summary": {
            "format": f"{tri['format']} {tri['arch']}",
            "built_with": tri["built_with"],
            "engines": [e["engine"] for e in scan["engines"]],
            "packed": tri["packing"]["likely_packed"],
            "functions": len(funcs),
            "capabilities": list(tri["capabilities"]),
        },
        "start_here": top[:12],
    }


# -- evidence ---------------------------------------------------------------


def evidence_add(project: str, claim: str, evidence: str, confidence: str = "medium",
                 topic: str = "") -> dict[str, Any]:
    if confidence not in ("low", "medium", "high"):
        raise TargetError("confidence must be low, medium or high")
    if not claim.strip() or not evidence.strip():
        raise TargetError("both a claim and the evidence for it (addresses, strings) are required")
    path = os.path.join(_project_dir(project), "evidence.jsonl")
    count = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            count = sum(1 for line in fh if line.strip())
    entry = {
        "id": count + 1,
        "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "topic": topic,
        "claim": claim.strip(),
        "evidence": evidence.strip(),
        "confidence": confidence,
    }
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return {"saved": entry["id"], "file": path}


def evidence_list(project: str, query: str = "") -> list[dict[str, Any]]:
    path = os.path.join(_project_dir(project), "evidence.jsonl")
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            entry = json.loads(line)
            if not query or query.lower() in json.dumps(entry).lower():
                out.append(entry)
    return out


# -- check ------------------------------------------------------------------


def _argv(cmd: str | list[str]) -> list[str]:
    if isinstance(cmd, list):
        return [str(c) for c in cmd]
    parts = shlex.split(cmd, posix=os.name != "nt")
    return [p.strip('"') for p in parts] if os.name == "nt" else parts


def _run(argv: list[str], args: list[str], stdin: str, timeout: float, cwd: str) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            argv + args, input=stdin.encode(), capture_output=True, timeout=timeout, cwd=cwd
        )
    except subprocess.TimeoutExpired as exc:
        return {"exit": None, "stdout": (exc.stdout or b"").decode("utf-8", "replace"),
                "stderr": "", "error": f"still running after {timeout}s"}
    except OSError as exc:
        return {"exit": None, "stdout": "", "stderr": "", "error": f"could not start: {exc}"}
    return {
        "exit": proc.returncode,
        "stdout": proc.stdout.decode("utf-8", "replace").replace("\r\n", "\n"),
        "stderr": proc.stderr.decode("utf-8", "replace").replace("\r\n", "\n"),
        "error": None,
    }


def check(original: str | list[str], rebuild: str | list[str], cases: list[dict[str, Any]],
          timeout: float = 10.0, project: str = "") -> dict[str, Any]:
    """Run both programs on the same inputs and report where the outputs differ.

    This EXECUTES both commands on this machine. Only use it on programs you trust.
    """
    if not cases:
        raise TargetError('give at least one case, e.g. [{"args": ["7"], "stdin": "50\\n"}]')
    a, b = _argv(original), _argv(rebuild)
    cwd = _project_dir(project) if project else os.getcwd()
    results = []
    passed = 0
    for i, case in enumerate(cases[:50]):
        args = [str(x) for x in case.get("args", [])]
        stdin = str(case.get("stdin", ""))
        ra = _run(a, args, stdin, timeout, cwd)
        rb = _run(b, args, stdin, timeout, cwd)
        same_out = ra["stdout"] == rb["stdout"]
        same_exit = ra["exit"] == rb["exit"]
        ok = same_out and same_exit and not ra["error"] and not rb["error"]
        passed += ok
        entry: dict[str, Any] = {
            "case": case.get("name", f"case {i + 1}"),
            "match": ok,
            "similarity": round(
                difflib.SequenceMatcher(None, ra["stdout"], rb["stdout"]).ratio(), 3
            ),
        }
        if not ok:
            entry["exit_codes"] = {"original": ra["exit"], "rebuild": rb["exit"]}
            for side, r in (("original", ra), ("rebuild", rb)):
                if r["error"]:
                    entry[f"{side}_error"] = r["error"]
            diff = list(
                difflib.unified_diff(
                    ra["stdout"].splitlines(), rb["stdout"].splitlines(),
                    "original", "rebuild", lineterm="", n=1,
                )
            )
            entry["output_diff"] = diff[:40]
            if rb["stderr"].strip():
                entry["rebuild_stderr"] = rb["stderr"][-400:]
        results.append(entry)
    report = {
        "passed": passed,
        "total": len(results),
        "all_match": passed == len(results),
        "compared": "standard output and exit code",
        "results": results,
    }
    if project:
        with open(os.path.join(cwd, "check.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1)
    return report
