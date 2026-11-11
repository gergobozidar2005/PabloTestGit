"""Keep code payloads inside the size an answer may have.

Answers travel as ASCII-only JSON, where a tab or quote costs two bytes and a
non-ASCII character six, so the size that matters is the encoded one, not the
number of characters.
"""

from __future__ import annotations

import json

SLICE_BYTES = 9000   # one unit of code handed to the agent
ANSWER_BYTES = 15000  # all code in one answer


def encoded(text: str) -> int:
    """Bytes ``text`` occupies inside a JSON string."""
    return len(json.dumps(text)) - 2


def cut(text: str, budget: int) -> str:
    """The longest prefix of ``text`` whose encoded size fits ``budget``."""
    if encoded(text) <= budget:
        return text
    lo, hi = 0, len(text)
    while lo < hi:  # encoded size grows with length, so bisect
        mid = (lo + hi + 1) // 2
        if encoded(text[:mid]) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo]


def fit_lines(lines: list[str], budget: int) -> list[str]:
    """As many whole leading lines as fit; a single over-long first line is cut instead."""
    out: list[str] = []
    used = 0
    for line in lines:
        cost = encoded(line) + 2  # the newline, escaped
        if used + cost > budget:
            break
        out.append(line)
        used += cost
    if not out and lines:
        out = [cut(lines[0], budget)]
    return out


def slices(text: str, max_lines: int = 250, budget: int = SLICE_BYTES) -> list[str]:
    """Cut text into pieces small enough to read in one go (also splits minified one-liners)."""
    out: list[str] = []
    cur: list[str] = []
    used = 0
    for line in text.splitlines() or [""]:
        while encoded(line) + 2 > budget:
            if cur:
                out.append("\n".join(cur))
                cur, used = [], 0
            head = cut(line, budget - 2)
            out.append(head)
            line = line[len(head):]
        cost = encoded(line) + 2
        if cur and (len(cur) >= max_lines or used + cost > budget):
            out.append("\n".join(cur))
            cur, used = [], 0
        cur.append(line)
        used += cost
    if cur:
        out.append("\n".join(cur))
    return out
