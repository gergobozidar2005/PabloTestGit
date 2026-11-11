"""Sort functions into the program's own code, known libraries and runtime start-up.

A game executable is mostly code its authors did not write: the C/C++ runtime
and statically linked libraries. Reading it is wasted effort, so each function
gets a label with the evidence behind it:

* ``name``    the symbol name says so (strong)
* ``string``  it uses text only that library contains (strong)
* ``callers`` everything that calls it is library code (medium)
* ``layout``  it sits beside main, where linkers usually put the program's own
              object files (weak). Code far from main is left as ``unknown``.

This is heuristic. It does not match library code byte-for-byte against a
signature database, so "program" can still contain library functions.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter

from .binary import Target
from .disasm import build_index
from .project import strings_by_function

# library -> regex over the strings a function refers to
STRING_MARKS: list[tuple[str, str]] = [
    ("zlib", r"incorrect header check|invalid distance too far back|invalid stored block lengths|"
             r"unknown compression method|incorrect data check|deflate \d\.\d|inflate \d\.\d|need dictionary"),
    ("libpng", r"libpng|IHDR: CRC error|Not a PNG file|png_|Invalid IHDR|bad adaptive filter"),
    ("libjpeg", r"JFIF|Huffman table 0x%02x|Bogus marker length|Unsupported JPEG|Corrupt JPEG data"),
    ("Lua", r"attempt to %s a %s value|stack overflow \(message handler\)|\bLua \d\.\d|"
            r"cannot resume dead coroutine|'for' initial value must be a number|bad argument #%d"),
    ("SDL", r"\bSDL_[A-Z]|SDL_VIDEODRIVER|Couldn't (open|create) (audio|window)|Parameter '%s' is invalid"),
    ("OpenAL", r"\bAL_[A-Z_]{4,}|OpenAL Soft|alc[A-Z]\w+ failed"),
    ("OpenSSL", r"OpenSSL \d|ssl/[a-z_0-9]+\.c|crypto/[a-z_0-9/]+\.c|SSL routines"),
    ("SQLite", r"sqlite_|SQL logic error|database disk image is malformed|no such table: %s"),
    ("FreeType", r"FreeType|truetype|FT_[A-Z][a-z]|no font data"),
    ("libcurl", r"libcurl|CURLOPT_|Couldn't resolve host|curl_easy"),
    ("Ogg/Vorbis", r"Xiph\.Org|libVorbis|vorbis_|OggS stream"),
    ("stb", r"stb_image|bad zlib header|not BMP|bad huffman code|outofmem"),
    ("Dear ImGui", r"Dear ImGui|##Combo_|imgui\.ini|ImGuiWindow"),
    ("Box2D", r"b2_[a-z]|b2World|Box2D"),
    ("FMOD", r"FMOD_|fmod\.cpp|FMOD Studio"),
    ("C++ runtime", r"basic_string::|vector::_M_|std::bad_|bad_alloc|bad allocation|invalid string position|"
                    r"string too long|vector<T> too long|map/set<T> too long|pure virtual method called|"
                    r"terminate called|__gnu_cxx|bad_function_call|bad cast|bad typeid|ios_base::"),
    ("C runtime", r"Microsoft Visual C\+\+ Runtime|R60\d\d|Runtime Error!|__mingw|Mingw-w64 runtime failure|"
                  r"VirtualProtect failed|VirtualQuery failed|_matherr\(\)|Unknown pseudo relocation|"
                  r"\*\*\* %s \*\*\*: terminated|malloc\(\): |free\(\): |corrupted (size|double-linked)|"
                  r"LIBC_FATAL|ld\.so|GLIBC_|__libc_|buffer overflow detected|stack smashing detected|"
                  r"0123456789abcdefghijklmnopqrstuvwxyz|/proc/self/|/etc/ld\.so|ANSI_X3\.4-1968"),
    ("Go runtime", r"runtime: |fatal error: |goroutine \d|GOMAXPROCS|schedule: "),
    ("Rust std", r"library/(std|core|alloc)/src|/rustc/[0-9a-f]{8}|called `(Option|Result)::unwrap"),
]
_MARKS = [(lib, re.compile(rx)) for lib, rx in STRING_MARKS]

# library -> regex over the function's own name
NAME_MARKS: list[tuple[str, str]] = [
    ("C runtime", r"^(_start|_init|_fini|__libc_|__do_global|frame_dummy|(de)?register_tm_clones|_dl_|"
                  r"__cxa_(atexit|finalize)|__stack_chk|_IO_|__GI_|__mingw|_?mainCRTStartup|_?WinMainCRTStartup|"
                  r"__tmainCRTStartup|__security_|_RTC_|__scrt_|_onexit|atexit|__acrt_|__vcrt_|_pei386|"
                  r"__gcc_|__udiv|__div|__mul|__chkstk|_alloca|__main$|tls_\d|__dt_(init|fini)|entry$)"),
    ("C++ runtime", r"^(std|__cxxabiv1|__gnu_cxx|\(anonymous\)::itanium_demangle|type_info)::"),
    ("C++ runtime", r"^(_?_Z(N?St|N?9__gnu_cxx|N10__cxxabiv)|__cxa_|__gxx_|_Unwind_|\?\?[0-9_].*@std@@|"
                    r"std::|operator (new|delete))"),
    ("zlib", r"^_?(inflate|deflate|adler32|crc32|compress2?|uncompress|zlib|gz(open|read|write|close))"),
    ("libpng", r"^_?png_"), ("Lua", r"^_?lua[LV_]?[a-z_]*_|^_?luaopen_"), ("SDL", r"^_?SDL_"),
    ("OpenSSL", r"^_?(SSL|EVP|BIO|X509|RSA|AES|SHA\d+|MD5|CRYPTO|OPENSSL)_"), ("SQLite", r"^_?sqlite3"),
    ("FreeType", r"^_?FT_"), ("libcurl", r"^_?curl_"), ("stb", r"^_?stb[a-z]*_"),
    ("libjpeg", r"^_?(jpeg_|jinit_|jpeg[A-Z])"), ("Ogg/Vorbis", r"^_?(ogg_|vorbis_|ov_)"),
    ("Dear ImGui", r"ImGui"), ("Box2D", r"^_?(_ZN?\d*b2|b2[A-Z])"),
]
_NAMES = [(lib, re.compile(rx)) for lib, rx in NAME_MARKS]
RUNTIME = {"C runtime", "C++ runtime", "Go runtime", "Rust std", "Go standard library"}
ROOTS = ("main", "_main", "wmain", "WinMain", "wWinMain", "main.main")


def _go_library(name: str) -> str | None:
    """Go keeps package paths in names: main.* is the program, the rest is not."""
    pkg = name.split(".(")[0].rsplit(".", 1)[0] if "." in name else ""
    if not pkg or name.startswith("main.") or pkg == "main":
        return None
    if name.startswith("runtime.") or name.startswith("runtime/"):
        return "Go runtime"
    first = pkg.split("/")[0]
    return pkg.rsplit("/", 1)[0] if "." in first else "Go standard library"


def classify(t: Target) -> dict[int, dict[str, str]]:
    """function start -> {"kind": program|library|runtime|unknown, "library", "evidence"}."""
    cached = getattr(t, "_classes", None)
    if cached is not None:
        return cached
    idx = build_index(t)
    smap = strings_by_function(t)
    starts = [a for a in idx.starts if not idx.names[a].endswith("@stub")]
    is_go = "Go" in " ".join(t.triage()["built_with"])
    out: dict[int, dict[str, str]] = {}

    def mark(addr: int, library: str, evidence: str) -> None:
        kind = "runtime" if library in RUNTIME else "library"
        out[addr] = {"kind": kind, "library": library, "evidence": evidence}

    for a in starts:
        name = idx.names[a]
        sec = t.section_at(a)
        if sec is not None and re.search(r"plt|\.init|\.fini|__stub", sec.name):
            mark(a, "C runtime", "linker-generated section " + sec.name)
            continue
        if not name.startswith("sub_"):
            if is_go:
                lib = _go_library(name)
                if lib:
                    mark(a, lib, "name")
                    continue
            hit = next((lib for lib, rx in _NAMES if rx.search(name)), None)
            if hit:
                mark(a, hit, "name")
                continue
        texts = [text for _addr, text in smap.get(a, [])]
        if texts:
            votes = Counter(lib for text in texts for lib, rx in _MARKS if rx.search(text))
            if votes:
                mark(a, votes.most_common(1)[0][0], "string")

    # call graph between functions
    callers: dict[int, set[int]] = {}
    callees: dict[int, set[int]] = {}
    for target, sites in idx.calls_to.items():
        if target not in idx.names or idx.names[target].endswith("@stub"):
            continue
        for site in sites:
            i = bisect_right(idx.starts, site) - 1
            if i < 0:
                continue
            src = idx.starts[i]
            if src != target:
                callers.setdefault(target, set()).add(src)
                callees.setdefault(src, set()).add(target)

    def reach(root: int, stop: set[int]) -> set[int]:
        seen, todo = {root}, [root]
        while todo:
            for nxt in callees.get(todo.pop(), ()):
                if nxt not in seen and nxt not in stop:
                    seen.add(nxt)
                    todo.append(nxt)
        return seen

    by_name = {idx.names[a]: a for a in starts}
    root = next((by_name[n] for n in ROOTS if n in by_name), None)

    # a function called only from library code belongs to that library
    for _ in range(6):
        changed = False
        for a in starts:
            if a in out or a == root or not callers.get(a):
                continue
            libs = {out[c]["library"] for c in callers[a] if c in out}
            if len(libs) == 1 and all(c in out for c in callers[a]):
                mark(a, libs.pop(), "callers")
                changed = True
        if not changed:
            break

    if root is not None and idx.debug.get(root):
        # debug information says which object or source file each function came from
        home_unit = idx.debug[root].get("file") or idx.debug[root].get("object")
        for a in starts:
            unit = idx.debug.get(a, {}).get("file") or idx.debug.get(a, {}).get("object")
            if home_unit and unit == home_unit and a not in out:
                out[a] = {"kind": "program", "library": "", "evidence": f"debug info: built from {unit}"}
    if root is not None:
        keep = out.get(root) if out.get(root, {}).get("kind") == "program" else None
        out.pop(root, None)
        if keep:
            out[root] = keep
        # start-up code: reachable from the entry point without going through main
        entry = by_name.get("entry") or (t.entry if t.entry in idx.names else None)
        if entry is not None and entry != root:
            for a in reach(entry, {root}):
                if a not in out:
                    out[a] = {"kind": "runtime", "library": "C runtime", "evidence": "start-up code before main"}
        marked = set(out)
        from_main = reach(root, marked)
        # the program's own object files are normally linked next to each other:
        # grow a block around main until a function known to be library code
        pos = starts.index(root)
        lo = hi = pos
        while lo > 0 and starts[lo - 1] not in marked:
            lo -= 1
        while hi + 1 < len(starts) and starts[hi + 1] not in marked:
            hi += 1
        # a block that swallows nearly everything means the markers found no
        # library boundary; layout then says nothing
        bounded = (hi - lo + 1) < 0.6 * len(starts) or len(starts) < 200
        block = set(starts[lo : hi + 1]) if bounded else set()
        for a in starts:
            if a in out:
                continue
            if a in from_main and (a in block or not bounded):
                out[a] = {"kind": "program", "library": "", "evidence": "reachable from main"}
            elif a in block:
                out[a] = {"kind": "program", "library": "",
                          "evidence": "layout (beside main but not called directly: callback, method or unused)"}
            elif a in from_main:
                out[a] = {"kind": "unknown", "library": "",
                          "evidence": "called from the program but outside the block around main: "
                                      "a library, or a second module of the program"}
            elif bounded:
                out[a] = {"kind": "unknown", "library": "",
                          "evidence": "outside the block around main and not called from it: "
                                      "most likely library code"}
    for a in starts:
        out.setdefault(a, {"kind": "unknown", "library": "", "evidence": "no evidence either way"})
    t._classes = out  # type: ignore[attr-defined]
    return out


def overview(t: Target) -> dict:
    """Counts and code size per kind and per library."""
    from .disasm import function_bounds

    classes = classify(t)
    kinds: Counter[str] = Counter()
    size: Counter[str] = Counter()
    libs: Counter[str] = Counter()
    for a, c in classes.items():
        start, end = function_bounds(t, a)
        kinds[c["kind"]] += 1
        size[c["kind"]] += end - start
        if c["library"]:
            libs[c["library"]] += 1
    total = sum(size.values()) or 1
    return {
        "functions": sum(kinds.values()),
        "by_kind": {k: {"functions": kinds[k], "bytes": size[k], "share": round(size[k] / total, 3)}
                    for k in ("program", "library", "runtime", "unknown") if kinds[k]},
        "libraries": dict(libs.most_common(25)),
        "note": "Heuristic labels from names, strings, callers and layout; not signature matching. "
                "'program' may still include library functions, most often in statically linked builds.",
    }
