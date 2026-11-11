"""Sort functions into the program's own code, known libraries and runtime start-up.

A game executable is mostly code its authors did not write: the C/C++ runtime
and statically linked libraries. Reading it is wasted effort, so each function
gets a label with the evidence behind it:

* ``name``     the symbol name says so (strong)
* ``string``   it uses text only that library contains (strong)
* ``class``    it is a method of a C++ class in that library's namespace (strong)
* ``debug``    debug information names the file it was built from (strong)
* ``callers``  everything that calls it is library code (medium)
* ``layout``   it sits between functions of one library; linkers keep each
               library's code together (medium)
* ``reachable from main``  called, directly or through other unrecognised
               functions, from the program's main (weak: an unrecognised
               library function called by the program is counted as program)

This is heuristic. It does not match library code byte-for-byte against a
signature database, so "program" can still contain library functions.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter

from .binary import Target
from .disasm import build_index, call_graph, program_root
from .project import strings_by_function

# library -> regex over the strings a function refers to
STRING_MARKS: list[tuple[str, str]] = [
    ("zlib", r"incorrect header check|invalid distance too far back|invalid stored block lengths|"
             r"unknown compression method|incorrect data check|deflate \d\.\d|inflate \d\.\d|need dictionary"),
    ("libpng", r"libpng (error|warning)|IHDR: CRC error|Not a PNG file|Invalid IHDR|bad adaptive filter|libpng version"),
    ("libjpeg", r"JFIF|Huffman table 0x%02x|Bogus marker length|Unsupported JPEG|Corrupt JPEG data"),
    ("Lua", r"attempt to %s a %s value|stack overflow \(message handler\)|\bLua \d\.\d|"
            r"cannot resume dead coroutine|'for' initial value must be a number|bad argument #%d"),
    ("SDL", r"SDL_VIDEODRIVER|SDL_AUDIODRIVER|Parameter '%s' is invalid|That operation is not supported|Couldn't (open|create) (audio|window)"),
    ("OpenAL", r"OpenAL Soft|AL lib: |ALSOFT_"),
    ("OpenSSL", r"OpenSSL \d|ssl/[a-z_0-9]+\.c|crypto/[a-z_0-9/]+\.c|SSL routines"),
    ("SQLite", r"SQL logic error|database disk image is malformed|no such table: %s|unable to open database file"),
    ("FreeType", r"^(truetype|type1|cff|psaux|psnames|pshinter|sfnt|autofitter|raster\\d|smooth)$|FreeType"),
    ("libcurl", r"libcurl/\\d|Couldn't resolve (host|proxy)|Failed to connect to %s port"),
    ("Ogg/Vorbis", r"Xiph\.Org|libVorbis|vorbis_|OggS stream"),
    ("stb", r"stb_image|bad zlib header|not BMP|bad huffman code|outofmem"),
    ("Dear ImGui", r"Dear ImGui|##Combo_|imgui\.ini|ImGuiWindow"),
    ("Box2D", r"b2_[a-z]|b2World|Box2D"),
    ("FMOD", r"FMOD_|fmod\.cpp|FMOD Studio"),
    # only text that lives inside the runtime itself: messages such as "basic_string::append"
    # are compiled into every program function that uses a std::string
    ("C++ runtime", r"pure virtual method called|terminate called (after|without|recursively)|"
                    r"__gnu_cxx::__concurrence_|std::bad_alloc|bad_array_new_length|"
                    r"cannot create shim for unknown locale|locale::_S_normalize_category"),
    ("C runtime", r"Microsoft Visual C\+\+ Runtime|R60\d\d|Runtime Error!|__mingw|Mingw-w64 runtime failure|"
                  r"VirtualProtect failed|VirtualQuery failed|_matherr\(\)|Unknown pseudo relocation|"
                  r"\*\*\* %s \*\*\*: terminated|malloc\(\): |free\(\): |corrupted (size|double-linked)|"
                  r"LIBC_FATAL|ld\.so|GLIBC_|__libc_|buffer overflow detected|stack smashing detected|"
                  r"0123456789abcdefghijklmnopqrstuvwxyz|/proc/self/|/etc/ld\.so|ANSI_X3\.4-1968|^\(null\)$"),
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


RUNTIME_NAMESPACES = {"std": "C++ runtime", "__gnu_cxx": "C++ runtime", "__cxxabiv1": "C++ runtime",
                      "stdext": "C++ runtime", "Concurrency": "C++ runtime", "boost": "Boost", "fmt": "fmt",
                      "asio": "Asio", "google": "Google libraries", "absl": "Abseil", "nlohmann": "nlohmann JSON",
                      "sol": "sol2", "Json": "JsonCpp", "tinyxml2": "TinyXML-2", "pugi": "pugixml",
                      "spdlog": "spdlog", "glm": "GLM", "sf": "SFML", "Ogre": "OGRE", "irr": "Irrlicht",
                      "physx": "PhysX", "FMOD": "FMOD", "ImGui": "Dear ImGui", "glslang": "glslang",
                      "spv": "SPIR-V tools", "Assimp": "Assimp", "CryptoPP": "Crypto++", "icu": "ICU",
                      "QtPrivate": "Qt", "v8": "V8", "WTF": "WebKit", "cv": "OpenCV", "Eigen": "Eigen"}


def _own_words(t: Target) -> set[str]:
    """Lower-case words that identify the program itself: its file name and declared product."""
    import os

    words = {re.sub(r"[^a-z0-9]", "", os.path.splitext(os.path.basename(t.path))[0].lower())}
    try:
        from .inventory import version_info

        vi = version_info(t.path) if t.fmt == "pe" else {}
        for key in ("product", "description"):
            words.add(re.sub(r"[^a-z0-9]", "", vi.get(key, "").lower()))
    except Exception:
        pass
    return {w for w in words if len(w) >= 4}


def classify(t: Target) -> dict[int, dict[str, str]]:
    """function start -> {"kind": program|library|runtime|unknown, "library", "evidence"}."""
    cached = getattr(t, "_classes", None)
    if cached is not None:
        return cached
    idx = build_index(t)
    smap = strings_by_function(t)
    starts = [a for a in idx.starts if not idx.names[a].endswith("@stub")]
    known = set(starts)
    is_go = "Go" in " ".join(t.triage()["built_with"])
    out: dict[int, dict[str, str]] = {}

    def mark(addr: int, library: str, evidence: str) -> None:
        kind = "runtime" if library in RUNTIME else "library"
        out[addr] = {"kind": kind, "library": library, "evidence": evidence}

    # a library the program imports from a DLL or shared object is not inside this file, so text
    # that mentions it (error messages naming its functions) belongs to the program
    imported = [n.rpartition("!")[2] for n in t.import_slots().values()]
    dynamic = {lib for lib, rx in _NAMES if lib not in RUNTIME and any(rx.search(n) for n in imported)}

    # 1. names, strings, debug information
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
            if hit and hit not in dynamic:
                mark(a, hit, "name")
                continue
        texts = [text for _addr, text in smap.get(a, [])]
        if texts:
            votes = Counter(lib for text in texts for lib, rx in _MARKS if lib not in dynamic and rx.search(text))
            if votes:
                mark(a, votes.most_common(1)[0][0], "string")

    # 2. C++ classes: a method belongs to whoever owns the class's namespace
    own_words = _own_words(t)
    program: dict[int, str] = {}
    try:
        from .cxx import classes as cxx_classes

        for cls in cxx_classes(t):
            ns = cls["name"].split("::")[0] if "::" in cls["name"] else ""
            if not ns or ns.startswith("("):
                continue
            mine = any(w in ns.lower() or ns.lower() in w for w in own_words if len(ns) >= 4)
            for table in cls["vtables"]:
                for m in table["methods"]:
                    a = m.get("address")
                    if a not in known or a in out:
                        continue
                    if mine:
                        program[a] = f"class: method of {cls['name']}, the program's own namespace"
                    elif ns in RUNTIME_NAMESPACES:
                        mark(a, RUNTIME_NAMESPACES[ns], f"class: method of {cls['name']}")
    except Exception:
        pass

    callers, callees = call_graph(t)

    def reach(root_addr: int, stop: set[int]) -> set[int]:
        seen, todo = {root_addr}, [root_addr]
        while todo:
            for nxt in callees.get(todo.pop(), ()):
                if nxt not in seen and nxt not in stop:
                    seen.add(nxt)
                    todo.append(nxt)
        return seen

    root = program_root(t)
    if root is not None:
        out.pop(root, None)
        program.setdefault(root, "the program's main function")
    else:
        # a library has no main; what it exports is where its users enter it
        exported = [a for a, _name in t.exports() if a in known and a not in out]
        if 0 < len(exported) <= 400:
            for a in exported:
                program.setdefault(a, "exported: an entry point of this library")
    # debug information says which object or source file each function came from
    if root is not None and idx.debug.get(root):
        home_unit = idx.debug[root].get("file") or idx.debug[root].get("object")
        for a in starts:
            unit = idx.debug.get(a, {}).get("file") or idx.debug.get(a, {}).get("object")
            if home_unit and unit == home_unit:
                out.pop(a, None)
                program[a] = f"debug info: built from {unit}"

    # 3. a function called only from one library's code belongs to that library
    def spread_by_callers() -> None:
        for _ in range(8):
            changed = False
            for a in starts:
                if a in out or a in program or not callers.get(a):
                    continue
                if all(c in out for c in callers[a]):
                    libs = {out[c]["library"] for c in callers[a]}
                    if len(libs) == 1:
                        mark(a, libs.pop(), "callers")
                        changed = True
            if not changed:
                return

    spread_by_callers()

    # 4. linkers keep each library's code together: fill the gaps between two functions of one library
    order = {a: i for i, a in enumerate(starts)}
    last: int | None = None
    for a in starts:
        if a in program:
            last = None
        elif a in out:
            if out[a]["evidence"].startswith("class"):
                continue  # header-only library code is compiled into the program's own object files
            if last is not None and out[last]["library"] == out[a]["library"] \
                    and 1 < order[a] - order[last] <= 120 and a - last <= 192 * 1024:
                for between in starts[order[last] + 1 : order[a]]:
                    if between not in out and between not in program:
                        mark(between, out[a]["library"], f"layout: between functions of {out[a]['library']}")
            last = a
    spread_by_callers()

    # 5. start-up code: reached from the entry point without going through main
    entry = t.entry if t.entry in known else None
    if root is not None and entry is not None and entry != root:
        for a in reach(entry, {root} | set(program)):
            if a not in out and a not in program:
                out[a] = {"kind": "runtime", "library": "C runtime", "evidence": "start-up code before main"}

    # 6. the program: what main reaches without passing through recognised library code
    for a, why in program.items():
        out[a] = {"kind": "program", "library": "", "evidence": why}
    if program:
        stop = {a for a, c in out.items() if c["kind"] in ("library", "runtime")}
        via = "main" if root is not None else "an exported function or one of the program's own classes"
        for anchor in list(program):
            for a in reach(anchor, stop):
                if a not in out:
                    out[a] = {"kind": "program", "library": "",
                              "evidence": f"reachable from {via} and not recognised as library code"}
    for a in starts:
        out.setdefault(a, {"kind": "unknown", "library": "",
                           "evidence": "not called from main by any direct call: a callback, a virtual "
                                       "method, or unused library code"})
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
