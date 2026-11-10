"""Turn one function back into C-like pseudocode.

Two optional backends, tried in this order:

* Ghidra (best output) when ``GHIDRA_INSTALL_DIR`` is set or ``analyzeHeadless`` is on PATH.
* angr (``pip install reforge[decompile]``), pure Python, no separate install.

With neither present the caller is told how to get one and can fall back to
``binary_disassemble``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import logging
import os
import re
import shutil
import subprocess
import tempfile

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
    start, end = function_bounds(t, addr)
    have = backends()
    order = ["ghidra", "angr"] if backend == "auto" else [backend]
    errors = []
    for name in order:
        if name not in have:
            raise TargetError(f"unknown backend {name!r}; use auto, ghidra or angr")
        if not have[name]:
            errors.append(f"{name}: not installed")
            continue
        try:
            code = _ghidra(t, start, have[name]) if name == "ghidra" else _angr(t, start, end)
        except Exception as exc:  # a backend failing must not hide the other one
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:300]}")
            continue
        return {"backend": name, "function": hex(start), "code": _rename(t, code)}
    raise TargetError(
        "no decompiler produced output (" + "; ".join(errors) + "). Install one with "
        "`pip install angr`, or install Ghidra and set GHIDRA_INSTALL_DIR. "
        "Until then use binary_disassemble and binary_function, which need neither."
    )


def _rename(t: Target, code: str) -> str:
    """Replace the decompiler's placeholder names with the names reforge knows."""
    idx = build_index(t)

    def swap(m: re.Match[str]) -> str:
        name = idx.names.get(int(m.group(2), 16))
        if not name or name.startswith("sub_"):
            return m.group(0)
        name = name.removesuffix("@stub").split("!")[-1]
        return name if re.fullmatch(r"[A-Za-z_]\w*", name) else m.group(0)

    return re.sub(r"\b(sub_|FUN_|thunk_FUN_)([0-9a-fA-F]{4,16})\b", swap, code)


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


def _ghidra(t: Target, start: int, headless: str) -> str:
    """Run Ghidra headless; the analysed project is kept so later calls are fast."""
    digest = hashlib.sha256(t.data).hexdigest()[:16]
    cache = os.path.join(_cache_dir(), "ghidra", digest)
    os.makedirs(cache, exist_ok=True)
    name = os.path.basename(t.path)
    out = tempfile.NamedTemporaryFile(prefix="reforge_", suffix=".txt", delete=False)
    out.close()
    script = ["-scriptPath", GHIDRA_SCRIPT_DIR, "-postScript", "ReforgeDecompile.java",
              out.name, hex(t.imagebase), hex(start)]
    analysed = os.path.exists(os.path.join(cache, "analysed"))
    if analysed:
        cmd = [headless, cache, "reforge", "-process", name, "-noanalysis", *script]
    else:
        cmd = [headless, cache, "reforge", "-import", t.path, "-overwrite", *script]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        with open(out.name, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    finally:
        os.unlink(out.name)
    if not text.strip():
        tail = (proc.stdout + proc.stderr)[-600:]
        raise RuntimeError(f"Ghidra wrote no output (exit {proc.returncode}): {tail}")
    if not analysed:
        open(os.path.join(cache, "analysed"), "w").close()
    return text


def _cache_dir() -> str:
    base = os.environ.get("REFORGE_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "reforge")
    os.makedirs(base, exist_ok=True)
    return base
