"""Electron apps keep their JavaScript in ``app.asar``: list and read what is inside."""

from __future__ import annotations

import json
import os
import struct
from typing import Any

from .binary import TargetError


def _header(path: str) -> tuple[dict[str, Any], int]:
    full = os.path.abspath(os.path.expanduser(path))
    try:
        with open(full, "rb") as fh:
            head = fh.read(16)
            if len(head) < 16:
                raise TargetError(f"{full} is too small to be an asar archive")
            size_len, header_size, _inner, json_len = struct.unpack("<4I", head)
            if size_len != 4 or json_len > 256 * 1024 * 1024 or json_len > header_size:
                raise TargetError(f"{os.path.basename(full)} is not an asar archive")
            raw = fh.read(json_len)
    except OSError as exc:
        raise TargetError(f"cannot open {full}: {exc.strerror}") from exc
    try:
        return json.loads(raw.decode("utf-8")), 8 + header_size
    except (ValueError, UnicodeDecodeError) as exc:
        raise TargetError(f"{os.path.basename(full)} has a damaged asar header") from exc


def entries(path: str) -> list[dict[str, Any]]:
    """Every file in the archive: path, size, and where its bytes are."""
    header, base = _header(path)
    out: list[dict[str, Any]] = []

    def walk(node: dict[str, Any], prefix: str) -> None:
        for name, item in sorted(node.get("files", {}).items()):
            full = f"{prefix}{name}"
            if "files" in item:
                walk(item, full + "/")
            else:
                out.append({"path": full, "size": int(item.get("size", 0)),
                            "offset": base + int(item["offset"]) if "offset" in item else None,
                            "unpacked": bool(item.get("unpacked"))})

    walk(header, "")
    return out


def read(path: str, name: str, limit: int = 4 * 1024 * 1024) -> bytes:
    hit = next((e for e in entries(path) if e["path"] == name.replace("\\", "/").lstrip("/")), None)
    if hit is None:
        raise TargetError(f"{name!r} is not in the archive; use asar_list to see what is")
    if hit["offset"] is None:
        side = os.path.abspath(os.path.expanduser(path)) + ".unpacked"
        target = os.path.join(side, *hit["path"].split("/"))
        if not os.path.isfile(target):
            raise TargetError(f"{name!r} is stored outside the archive, in {side}, and is not there")
        with open(target, "rb") as fh:
            return fh.read(limit)
    with open(os.path.abspath(os.path.expanduser(path)), "rb") as fh:
        fh.seek(hit["offset"])
        return fh.read(min(hit["size"], limit))


def own_scripts(path: str) -> list[dict[str, Any]]:
    """The app's own JavaScript/TypeScript/JSON, leaving out bundled dependencies."""
    return [e for e in entries(path)
            if e["path"].rsplit(".", 1)[-1].lower() in ("js", "mjs", "cjs", "ts", "jsx", "tsx", "html", "json")
            and "node_modules/" not in e["path"] and not e["path"].endswith(".map")]
