"""Where reforge keeps what it learns between sessions.

``~/.reforge`` (or ``$REFORGE_HOME``) holds the scan cache, Ghidra projects and
the names you give to functions. Everything is keyed by the SHA-256 of the
program, so moving or renaming the file keeps its history.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

from .binary import Target, TargetError


def home(*parts: str) -> str:
    base = os.environ.get("REFORGE_HOME") or os.path.join(os.path.expanduser("~"), ".reforge")
    path = os.path.join(base, *parts)
    os.makedirs(path, exist_ok=True)
    return path


def digest(t: Target) -> str:
    cached = getattr(t, "_sha", None)
    if cached is None:
        cached = hashlib.sha256(t.data).hexdigest()
        t._sha = cached  # type: ignore[attr-defined]
    return cached


def _names_file(t: Target) -> str:
    return os.path.join(home("names"), f"{digest(t)[:32]}.json")


def user_names(t: Target) -> dict[int, dict[str, str]]:
    """address -> {"name", "note"} for every function the user or agent has named."""
    cached = getattr(t, "_user_names", None)
    if cached is not None:
        return cached
    out: dict[int, dict[str, str]] = {}
    try:
        with open(_names_file(t), encoding="utf-8") as fh:
            for key, value in json.load(fh).items():
                out[int(key, 16)] = value
    except (OSError, ValueError):
        pass
    t._user_names = out  # type: ignore[attr-defined]
    return out


def set_name(t: Target, addr: int, name: str, note: str = "") -> None:
    """Name a function (empty name removes the name). Saved for later sessions."""
    names = user_names(t)
    if name:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:.~<>]{0,119}", name):
            raise TargetError(
                "a name must start with a letter or underscore and use only letters, digits, "
                "_ : . ~ < > (no spaces), e.g. update_score or Player::takeDamage"
            )
        if name.startswith("sub_"):
            raise TargetError("names starting with sub_ are reserved for unnamed functions")
        clash = next((a for a, v in names.items() if v["name"] == name and a != addr), None)
        if clash is not None:
            raise TargetError(f"{name!r} is already the name of the function at {clash:#x}")
        names[addr] = {"name": name, "note": note or names.get(addr, {}).get("note", "")}
    else:
        names.pop(addr, None)
    tmp = _names_file(t) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({hex(a): v for a, v in sorted(names.items())}, fh, indent=1)
    os.replace(tmp, _names_file(t))
