"""Turn one function back into C-like pseudocode.

Two optional backends, tried in this order:

* Ghidra (best output) when ``GHIDRA_INSTALL_DIR`` is set or ``analyzeHeadless`` is on PATH.
* angr (``pip install reforge[decompile]``), pure Python, no separate install.

With neither present the caller is told how to get one and can fall back to
``binary_disassemble``.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from . import store
from .binary import Target, TargetError
from .disasm import build_index, function_bounds

GHIDRA_SCRIPT_DIR = os.path.join(os.path.dirname(__file__), "ghidra")


def backends() -> dict[str, str | None]:
    """Which decompilers are usable on this machine."""
    has_angr = "installed" if importlib.util.find_spec("angr") else None
    return {"ghidra": _find_ghidra(), "angr": has_angr}


def _find_ghidra() -> str | None:
    names = ["analyzeHeadless.bat", "analyzeHeadless"] if os.name == "nt" else ["analyzeHeadless"]
    home = os.environ.get("GHIDRA_INSTALL_DIR")
    if home:
        for n in names:
            cand = os.path.join(home, "support", n)
            if os.path.isfile(cand):
                return cand
    for n in names + ["ghidra-analyzeHeadless"]:
        found = shutil.which(n)
        if found:
            return found
    return None


def decompile(t: Target, addr: int, backend: str = "auto") -> dict[str, str]:
    start = function_bounds(t, addr)[0]
    out = decompile_many(t, [start], backend)
    return {"backend": out["backend"], "function": hex(start), "code": out["code"][start]}


def decompile_many(t: Target, addrs: list[int], backend: str = "auto") -> dict:
    """Decompile several functions with one backend start-up (Ghidra takes seconds to launch)."""
    starts = list(dict.fromkeys(function_bounds(t, a)[0] for a in addrs))
    have = backends()
    order = ["ghidra", "angr"] if backend == "auto" else [backend]
    errors = []
    note = ""
    for name in order:
        if name not in have:
            raise TargetError(f"unknown backend {name!r}; use auto, ghidra or angr")
        if not have[name]:
            errors.append(f"{name}: not installed")
            continue
        try:
            if name == "ghidra":
                code = _ghidra(t, starts, have[name])
            else:
                code = {}
                for s in starts:
                    try:
                        code[s] = _rename(t, _angr(t, s, function_bounds(t, s)[1]), 0)
                    except Exception as exc:
                        if len(starts) == 1:
                            raise
                        code[s] = f"// angr could not decompile this function: {str(exc)[:200]}"
        except GhidraBusy as exc:
            errors.append(str(exc))
            note = " (Ghidra is still analysing in the background; ask again later for better output)"
            continue
        except Exception as exc:  # a backend failing must not hide the other one
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:300]}")
            continue
        return {"backend": name + note, "code": code}
    if note and len(errors) == 1:
        raise TargetError(errors[0])
    raise TargetError(
        "no decompiler produced output (" + "; ".join(errors) + "). Install one with "
        "`pip install angr`, or install Ghidra and set GHIDRA_INSTALL_DIR. "
        "Until then use binary_disassemble and binary_function, which need neither."
    )


def _rename(t: Target, code: str, delta: int) -> str:
    """Use reforge's addresses and names in place of the decompiler's placeholders.

    ``delta`` is how far the decompiler relocated the program (Ghidra loads
    position-independent files at its own base).
    """
    idx = build_index(t)

    def swap(m: re.Match[str]) -> str:
        addr = int(m.group(2), 16) - delta
        if m.group(1) in ("DAT_", "PTR_DAT_"):
            return f"g_{addr:x}"
        if m.group(1) == "LAB_":
            return f"L_{addr:x}"
        name = idx.names.get(addr)
        if not name:
            return f"sub_{addr:x}"
        name = name.removesuffix("@stub").split("!")[-1]
        return name if re.fullmatch(r"[A-Za-z_][\w:.~<>]*", name) else f"sub_{addr:x}"

    return re.sub(r"\b(sub_|thunk_FUN_|FUN_|PTR_DAT_|DAT_|LAB_)([0-9a-fA-F]{4,16})\b", swap, code)


def _angr(t: Target, start: int, end: int) -> str:
    logging.disable(logging.ERROR)  # angr logs optional-component warnings on import
    try:
        import angr
    finally:
        logging.disable(logging.NOTSET)
    for noisy in ("angr", "cle", "pyvex", "claripy", "ailment"):
        logging.getLogger(noisy).setLevel(logging.CRITICAL)
    proj = getattr(t, "_angr", None)
    if proj is None:
        opts = {"base_addr": t.imagebase} if t.fmt == "elf" and t.bin.is_pie else {}
        proj = angr.Project(t.path, auto_load_libs=False, main_opts=opts)
        t._angr = proj  # type: ignore[attr-defined]
    cfg = proj.analyses.CFGFast(
        normalize=True,
        function_starts=[start],
        regions=[(start, end)],
        start_at_entry=False,
        symbols=False,
        function_prologues=False,
        force_smart_scan=False,
        force_complete_scan=False,
    )
    fn = cfg.kb.functions.get_by_addr(start)
    dec = proj.analyses.Decompiler(fn, cfg=cfg.model)
    if dec.codegen is None or not dec.codegen.text:
        raise RuntimeError("angr could not structure this function")
    return dec.codegen.text


class GhidraBusy(TargetError):
    """Ghidra is still doing its one-time analysis of the program."""


def _ghidra_prepare(t: Target, headless: str, cache: str) -> None:
    """Make sure the program has been imported and analysed by Ghidra.

    Analysis of a large program can take an hour, far longer than an agent waits
    for a tool. So it runs as a separate background process that outlives this
    call; we wait a few minutes and otherwise report that it is still going.
    """
    done = os.path.join(cache, "analysed")
    failed = os.path.join(cache, "failed")
    busy = os.path.join(cache, "analysing")
    if os.path.exists(done):
        return
    if os.path.exists(failed):
        with open(failed, encoding="utf-8", errors="replace") as fh:
            why = fh.read()[-500:]
        os.unlink(failed)  # so the next request starts a fresh attempt
        raise RuntimeError(f"Ghidra analysis failed: {why}")
    running = os.path.exists(busy) and time.time() - os.path.getmtime(busy) < 90
    if not running:
        with open(busy, "w") as fh:
            fh.write(str(time.time()))
        flags = {}
        if os.name == "nt":
            flags["creationflags"] = 0x00000008 | 0x00000200  # detached, own process group
        else:
            flags["start_new_session"] = True
        with open(os.path.join(cache, "analysis.log"), "w") as log:
            subprocess.Popen(
                [sys.executable, "-m", "reforge", "_ghidra_import", headless, cache, t.path],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, **flags,
            )
    wait = float(os.environ.get("REFORGE_GHIDRA_WAIT", "75"))  # stay under the per-call time limit
    deadline = time.time() + wait
    while time.time() < deadline:
        if os.path.exists(done):
            return
        if os.path.exists(failed):
            return _ghidra_prepare(t, headless, cache)
        time.sleep(1)
    with open(busy) as fh:
        started = float(fh.read().strip() or time.time())
    raise GhidraBusy(
        f"Ghidra is analysing the whole program in the background (running for "
        f"{int(time.time() - started)}s; large programs take minutes to an hour, once). "
        "Ask again later. Meanwhile binary_disassemble, binary_function and the angr backend work."
    )


def ghidra_import(headless: str, cache: str, path: str) -> int:
    """Background worker: import + analyse, keep a heartbeat, leave a result marker."""
    busy = os.path.join(cache, "analysing")
    cmd = [headless, cache, "reforge", "-import", path, "-overwrite"]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
    while proc.poll() is None:
        try:
            os.utime(busy)
        except OSError:
            pass
        time.sleep(10)
    ok = proc.returncode == 0 and os.path.isdir(os.path.join(cache, "reforge.rep"))
    marker = "analysed" if ok else "failed"
    with open(os.path.join(cache, marker), "w") as fh:
        fh.write("" if ok else f"analyzeHeadless exited with code {proc.returncode}; see analysis.log in {cache}")
    try:
        os.unlink(busy)
    except OSError:
        pass
    return 0 if ok else 1


def _ghidra(t: Target, starts: list[int], headless: str) -> dict[int, str]:
    """Decompile with Ghidra headless, reusing the analysed project."""
    cache = store.home("ghidra", store.digest(t)[:16])
    _ghidra_prepare(t, headless, cache)
    name = os.path.basename(t.path)
    out = tempfile.NamedTemporaryFile(prefix="reforge_", suffix=".txt", delete=False)
    out.close()
    cmd = [headless, cache, "reforge", "-process", name, "-noanalysis",
           "-scriptPath", GHIDRA_SCRIPT_DIR, "-postScript", "ReforgeDecompile.java",
           out.name, hex(t.imagebase), *(hex(s) for s in starts)]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=1800)
        with open(out.name, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    finally:
        os.unlink(out.name)
    if "//@@delta " not in text:
        tail = (proc.stdout + proc.stderr)[-600:]
        raise RuntimeError(f"Ghidra wrote no output (exit {proc.returncode}): {tail}")
    delta = int(re.search(r"//@@delta (-?\d+)", text).group(1))
    code: dict[int, str] = {}
    for block in text.split("//@@function ")[1:]:
        head, _, body = block.partition("\n")
        code[int(head.strip(), 16)] = _rename(t, body.strip() + "\n", delta)
    for s in starts:
        code.setdefault(s, "// Ghidra returned nothing for this function")
    return code
