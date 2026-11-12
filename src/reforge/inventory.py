"""A complete, file-by-file inventory of a program's folder.

For every file: where it is, how big, what it is (decided from its content, not
just its extension) and, for containers, what is inside. From this comes the
list of *modules*: the files that hold code and need to be studied.
"""

from __future__ import annotations

import json
import os
import re
import zipfile
from collections import Counter
from typing import Any

import lief

from . import asar, assets, dotnet
from .binary import TargetError, clean_path, entropy

SKIP_DIRS = {".git", "__pycache__"}
# folders of bundled third-party source: listed in the inventory, not queued for study
VENDOR_DIRS = {"node_modules", "site-packages", "dist-packages", "vendor", "third_party", "thirdparty",
               "bower_components", "__pypackages__"}
MAX_FILES = 60000
TEXT_EXT = {".txt", ".md", ".json", ".xml", ".ini", ".cfg", ".toml", ".yaml", ".yml", ".csv", ".log",
            ".html", ".htm", ".css", ".config", ".manifest", ".resx", ".xaml", ".plist", ".properties"}
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".lua", ".py", ".gd", ".rb", ".cs", ".ps1", ".bat", ".cmd", ".sh", ".vbs"}

MAGIC: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"),
    (b"BM", "BMP image"), (b"DDS ", "DDS texture"), (b"OggS", "Ogg audio"), (b"ID3", "MP3 audio"),
    (b"fLaC", "FLAC audio"), (b"FSB5", "FMOD sound bank"), (b"XNBw", "XNA content (Windows)"),
    (b"XNBx", "XNA content (Xbox)"), (b"XNBm", "XNA content (phone)"), (b"UnityFS", "Unity asset bundle"),
    (b"SQLite format 3\0", "SQLite database"), (b"\x1f\x8b\x08", "gzip data"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!", "RAR archive"), (b"%PDF", "PDF document"), (b"\x00\x01\x00\x00\x00", "TrueType font"),
    (b"OTTO", "OpenType font"), (b"wOFF", "web font"), (b"wOF2", "web font"), (b"\x1bLua", "compiled Lua"),
    (b"MSCF", "Windows cabinet"), (b"\xd0\xcf\x11\xe0", "OLE document or MSI installer"),
    (b"glTF", "glTF model"), (b"\x1a\x45\xdf\xa3", "WebM/Matroska video"),
    (b"\x00\x00\x01\x00", "Windows icon image"), (b"\x00\x00\x02\x00", "Windows cursor image"),
    (b"BSJB", "debug symbols (portable PDB)"), (b"Microsoft C/C++ MSF 7.00", "debug symbols (PDB)"),
    (b"RIFF", "RIFF container (WAV audio, AVI or WebP)"), (b"<?xml", "XML text"),
    (b"\xef\xbb\xbf", "UTF-8 text"), (b"{", "JSON or text"),
]
ARCH = {0x8664: "x86-64", 0x14C: "x86", 0xAA64: "ARM64", 0x1C4: "ARM"}


def describe(path: str, size: int) -> dict[str, Any]:
    """What one file is: {"kind", "what", and for code a "module" type}."""
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        return {"kind": "unreadable", "what": f"cannot be read: {exc.strerror}"}
    if not head:
        return {"kind": "empty", "what": "empty file"}
    if head[:2] == b"MZ":
        pe = int.from_bytes(head[0x3C:0x40], "little")
        machine = int.from_bytes(head[pe + 4 : pe + 6], "little") if pe + 6 <= len(head) else 0
        arch = ARCH.get(machine, "unknown CPU")
        role = "library" if ext in (".dll", ".ocx", ".pyd") else "driver" if ext == ".sys" else "program"
        if dotnet.is_managed(path):
            return {"kind": "code", "module": "dotnet", "what": f".NET {role}"}
        if role == "program" and dotnet.is_single_file_bundle(path):
            return {"kind": "code", "module": "bundle",
                    "what": f"single-file .NET program ({arch}): all its assemblies are packed inside"}
        return {"kind": "code", "module": "native", "what": f"native Windows {role} ({arch})"}
    if head[:4] == b"\x7fELF":
        return {"kind": "code", "module": "native", "what": "native Linux program or library"}
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return {"kind": "code", "module": "native", "what": "native macOS program or library"}
    if ext == ".asar":
        try:
            items = asar.entries(path)
            scripts = asar.own_scripts(path)
            return {"kind": "code", "module": "js",
                    "what": f"Electron app archive: {len(items)} files, {len(scripts)} of them the app's own scripts"}
        except TargetError:
            return {"kind": "archive", "what": "asar archive (unreadable header)"}
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            top = Counter(n.split("/")[0] for n in names).most_common(4)
            label = {".jar": "Java archive", ".love": "LOVE2D game (Lua source)", ".nupkg": "NuGet package",
                     ".apk": "Android app", ".nw": "NW.js app"}.get(ext, "ZIP archive")
            return {"kind": "archive", "what": f"{label}: {len(names)} entries ({', '.join(t for t, _ in top)})"}
        except (zipfile.BadZipFile, OSError):
            return {"kind": "archive", "what": "ZIP archive (damaged or encrypted)"}
    for magic, label in MAGIC[:-3]:
        if label.startswith("Windows") and ext not in (".ico", ".cur"):
            continue  # four bytes are too weak a signature without the extension
        if head.startswith(magic):
            kind = "image" if "image" in label or "texture" in label else \
                "debug" if "debug symbols" in label else \
                "audio" if "audio" in label or "sound" in label else \
                "archive" if any(w in label for w in ("archive", "cabinet", "gzip", "bundle", "installer")) else \
                "font" if "font" in label else "data"
            return {"kind": kind, "what": label}
    if ext in SCRIPT_EXT:
        return {"kind": "script", "what": f"{ext[1:]} script, readable as text"}
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127) / len(head)
    if ext in TEXT_EXT or printable > 0.95:
        return {"kind": "text", "what": "text" + (f" ({ext[1:]})" if ext else "")}
    with open(path, "rb") as fh:
        sample = fh.read(1024 * 1024)
    e = entropy(sample)
    by_ext = next((k for k, exts in assets.KIND_BY_EXT.items() if ext in exts), "data")
    state = "compressed or encrypted" if e > 7.5 else "structured binary data" if e > 4 else "sparse binary data"
    return {"kind": by_ext if by_ext in ("image", "audio", "video", "model", "font", "shader") else "data",
            "what": f"{state} (entropy {e:.1f})" + (f", {ext[1:]} file" if ext else "")}


# -- whose code is it? ------------------------------------------------------------

# file-name patterns (lower case) of runtimes and libraries that ship with many programs
KNOWN_FILES: list[tuple[str, str]] = [
    (r"^(api-ms-win-|ext-ms-)", "Windows API forwarder"),
    (r"^(ucrtbase|vcruntime\d+(_\d+)?|msvcp\d+(_\w+)?|msvcr\d+|concrt\d+|vccorlib\d+|mfc\d+u?|vcomp\d+|atl\d+)\.dll$",
     "Microsoft C/C++ runtime"),
    (r"^(coreclr|clrjit|clrgc|clretwrc|hostfxr|hostpolicy|mscordaccore.*|mscordbi|mscorrc|dbgshim|createdump|"
     r"msquic|mscorlib|netstandard|windowsbase|system\.private\..*)\.(dll|exe)$", ".NET runtime"),
    (r"^(fna|monogame\.framework|microsoft\.xna\.framework.*)\.dll$", "XNA/MonoGame/FNA game framework"),
    (r"^(microsoft\..*|system\..*|system|presentation(core|framework).*|accessibility|uiautomation.*)\.dll$",
     ".NET framework library"),
    (r"^lib(stdc\+\+|gcc_s|gomp|winpthread|ssp|quadmath|atomic|gfortran|c\+\+|unwind|mingwex)[\w.+-]*\.dll$",
     "GCC/MinGW runtime"),
    (r"^(lib)?(sodium|samplerate|pcre\d*|mp3lame|readline|portaudio|termcap|glib|gmodule|gobject|gio|gthread|intl|"
     r"iconv|charset|fluidsynth|harfbuzz|bz2|lzma|zstd|brotli\w*|xml2|expat|ffi|gmp|nettle|hogweed|gnutls|idn2?|"
     r"unistring|tasn1|ssh2|nghttp2|psl|crypto|ssl|cairo|pango\w*|pixman|fontconfig|fribidi|graphite2|avcodec|"
     r"avformat|avutil|avfilter|avdevice|swscale|swresample|postproc|x26[45]|theora\w*|speex\w*|mikmod|enet|"
     r"physfs|openjp2|lcms2|archive|lz4|boost_\w+|glew\d*|glfw\d*|assimp|epoxy|uv|event\w*|protobuf|yaml|"
     r"jansson|json-c|tinyxml\d*|minizip|smpeg\d*|openmpt|xmp|gme|wavpack|tre|pdcurses|ncurses\w*)"
     r"[\d.\-_]*\.dll$", "well-known open-source library"),
    (r"^sdl\d?(_(image|mixer|ttf|net|gfx))?\.dll$", "SDL"),
    (r"^(lib)?freetype[\d-]*\.dll$", "FreeType"),
    (r"^lua(jit)?[\d.\-_]*\.dll$", "Lua"),
    (r"^(soft_oal|openal(32|64)?|wrap_oal)\.dll$", "OpenAL"),
    (r"^lib(egl|glesv2)\.dll$", "ANGLE (OpenGL ES)"),
    (r"^(d3dcompiler_\d+|d3dx\d+_\d+|xinput\d(_\d)?|x3daudio\d_\d|xaudio2_\d|dxgi|d3d\d+|dinput8?)\.dll$",
     "DirectX component"),
    (r"^(zlib1?|zlibwapi|libz)\.dll$", "zlib"),
    (r"^libpng\d*(-\d+)?\.dll$", "libpng"),
    (r"^(lib)?(ogg|vorbis|vorbisfile|vorbisenc|opus|opusfile|flac|mpg123|modplug|sndfile)(-\d+)?\.dll$",
     "audio codec library"),
    (r"^(lib)?(jpeg|turbojpeg|tiff|webp|gif)[\d-]*\.dll$", "image codec library"),
    (r"^fmod(ex|studio|l|_event)?(64)?\.dll$", "FMOD"),
    (r"^(bass|bass_\w+|bassmidi)\.dll$", "BASS audio"),
    (r"^(steam_api(64)?|steamclient(64)?|csteamworks|sdkencryptedappticket(64)?|tier0_s(64)?|vstdlib_s(64)?)\.dll$",
     "Steam SDK"),
    (r"^(galaxy(64)?|galaxycsharpglue|eossdk-win(32|64)-shipping|discord_game_sdk|discord-rpc)\.dll$",
     "store or platform SDK"),
    (r"^(unityplayer|unitycrashhandler(32|64)?|mono-2\.0-bdwgc|mono|monoposixhelper|baselib|winpixeventruntime)"
     r"\.(dll|exe)$", "Unity engine runtime"),
    (r"^(libcef|chrome_elf|vk_swiftshader|vulkan-1|ffmpeg|libcrypto.*|libssl.*|icu(uc|in|dt|i18n)\d*|"
     r"webview2loader|cefsharp.*|node)\.(dll|exe)$", "Chromium, Electron or other bundled runtime"),
    (r"^qt\d\w+\.dll$", "Qt"),
    (r"^(e_)?sqlite3?\.dll$", "SQLite"),
    (r"^(lib)?curl(-\d+)?\.dll$", "libcurl"),
    (r"^(physx\w*|nvtt|bink2?w(32|64)|binkw32|mss(32|64)|oo2core\w*|amd_ags\w*|gfsdk\w*|dbghelp|dbgcore|symsrv)\.dll$",
     "game middleware"),
    (r"^(unins\d+|uninstall|vc_?redist.*|dxsetup|dotnetfx.*|crashpad_handler|crashreporter)\.exe$",
     "installer or helper"),
    (r"^(newtonsoft\.json|nlog|log4net|icsharpcode\..*|ionic\..*|sharpdx.*|opentk.*|naudio.*|protobuf-net|"
     r"google\.protobuf|grpc\..*|entityframework.*|automapper|serilog.*|restsharp|castle\..*|dotnetzip|mono\..*|"
     r"steamworks\.net|0harmony|harmony|bepinex.*|monomod.*|sdl2-cs|taglibsharp|nvorbis|mp3sharp|csvhelper|"
     r"railsdk\.net|lz4|k4os\..*|yamldotnet|sharpcompress|dotnetty.*|polly|dapper|ninject|autofac.*|unity\..*|"
     r"prism.*|mahapps.*|materialdesign.*|livecharts.*|oxyplot.*|caliburn.*|reactiveui.*|websocket.*|"
     r"quartz|humanizer|fluentvalidation|mediatr|hardcodet.*|gongsolutions.*|xceed.*|telerik.*|devexpress.*|"
     r"syncfusion.*|infragistics.*|sqlite.*|bouncycastle.*|nvapi.*|discordrpc|discord-rpc)\.dll$",
     "well-known .NET library"),
]
_KNOWN = [(re.compile(rx), label) for rx, label in KNOWN_FILES]
# engine conventions where a generically named file IS the game's code
OWN_NAMES = re.compile(r"^(assembly-csharp(-firstpass)?|gameassembly)\.dll$")
EXPORT_MARKS = [("Lua", r"^lua[LV_]"), ("SDL", r"^SDL_"), ("FreeType", r"^FT_"), ("OpenAL", r"^alc?[A-Z]"),
                ("libpng", r"^png_"), ("zlib", r"^(inflate|deflate|gz|adler32|crc32|compress|uncompress|zlib)"),
                ("SQLite", r"^sqlite3_"), ("libcurl", r"^curl_"), ("Ogg/Vorbis", r"^(ogg|vorbis|ov)_"),
                ("OpenSSL", r"^(SSL|EVP|BIO|X509|RSA|CRYPTO|OPENSSL|ERR)_"), ("Steam SDK", r"^Steam(API|Internal|GameServer)_"),
                ("libjpeg", r"^(jpeg_|jinit_|tj[A-Z])"), ("OpenGL ES (ANGLE)", r"^(gl[A-Z]|egl[A-Z])")]


def version_info(path: str) -> dict[str, str]:
    """Company, product and description a Windows program declares about itself."""
    try:
        cfg = lief.PE.ParserConfig()
        for flag in ("parse_signature", "parse_imports", "parse_reloc", "parse_exceptions", "parse_arm64x_binary",
                     "parse_exports"):
            if hasattr(cfg, flag):
                setattr(cfg, flag, False)
        pe = lief.PE.parse(path, cfg)
        versions = pe.resources_manager.version
        found: dict[str, str] = {}
        for v in versions if isinstance(versions, list) else [versions]:
            info = v.string_file_info
            if info is None:
                continue
            for table in info.children:
                for entry in table.entries:
                    found.setdefault(str(entry.key), str(entry.value).strip())
        return {"company": found.get("CompanyName", ""), "product": found.get("ProductName", ""),
                "description": found.get("FileDescription", ""), "copyright": found.get("LegalCopyright", "")}
    except Exception:
        return {"company": "", "product": "", "description": "", "copyright": ""}


def _export_vote(path: str) -> str:
    """Which well-known library a native DLL is, judged by the names it exports."""
    try:
        names = [str(f.name) for f in lief.parse(path).exported_functions if f.name]
    except Exception:
        return ""
    if len(names) < 8:
        return ""
    votes = Counter(lib for n in names for lib, rx in EXPORT_MARKS if re.match(rx, n))
    if votes:
        lib, hits = votes.most_common(1)[0]
        if hits >= 0.5 * len(names):
            return lib
    return ""


def _deps_json(root: str) -> dict[tuple[str, str], tuple[bool, str]]:
    """What .NET's own dependency manifests say: (folder, file name) -> (own?, reason)."""
    out: dict[tuple[str, str], tuple[bool, str]] = {}
    for base, _dirs, names in os.walk(root):
        for n in names:
            if not n.lower().endswith(".deps.json"):
                continue
            try:
                with open(os.path.join(base, n), encoding="utf-8-sig") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError):
                continue
            libs = doc.get("libraries", {})
            for target in doc.get("targets", {}).values():
                for key, entry in target.items():
                    kind = libs.get(key, {}).get("type", "")
                    files = list(entry.get("runtime", {})) + list(entry.get("native", {}))
                    for f in files:
                        slot = (os.path.abspath(base), os.path.basename(f).lower())
                        if kind == "project":
                            out[slot] = (True, f"the application's own project according to {n}")
                        elif kind == "runtimepack":
                            out.setdefault(slot, (False, ".NET runtime"))
                        elif kind:
                            out.setdefault(slot, (False, f"NuGet package {key.split('/')[0]}"))
    return out


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


# strings that build tools fill in when the author did not: they say nothing about who wrote the file
GENERIC = re.compile(
    r"windows \(r\) win ?\d* ddk|windows \(r\) .*(ddk|wdk) (driver|provider)|microsoft.? windows.? operating system|"
    r"microsoft corporation|visual studio|^(unknown|n/?a|none|company name|product name|your company)$|"
    r"^\.?net$|^copyright$", re.IGNORECASE)


def _identity(vi: dict[str, str]) -> dict[str, str]:
    """Product, company and copyright holder as real names: toolchain placeholders removed."""
    out = {k: ("" if GENERIC.search(vi.get(k, "")) else vi.get(k, "")) for k in ("company", "product")}
    holder = re.sub(r"(?i)copyright|\(c\)|©|all rights reserved|\d{4}(\s*-\s*\d{4})?|[.,;]", " ", vi.get("copyright", ""))
    holder = " ".join(w for w in holder.split() if w)
    out["holder"] = "" if GENERIC.search(holder) or not holder else holder
    return out


def _holder_words(holder: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]{4,}", holder.lower()) if w not in ("inc", "corp", "ltd", "llc", "all")}


def known_library(name: str) -> str:
    """The well-known runtime or library a file name stands for, if any.

    Also recognises names with a prefix, as embedded resources have
    (``Game.Libraries.JSON.Newtonsoft.Json.dll``).
    """
    parts = name.lower().split(".")
    for start in range(len(parts) - 1):
        tail = ".".join(parts[start:])
        label = next((label for rx, label in _KNOWN if rx.search(tail)), "")
        if label:
            return label
    return ""


def ownership(root: str, modules: list[dict[str, Any]]) -> None:
    """Decide for each code module whether it is the program's own code; sets own/why in place.

    Evidence, strongest first: .NET dependency manifests, engine naming conventions,
    a table of well-known runtime and library files, the company and product a
    file declares compared with the main program's, and the names a DLL exports.
    """
    deps = _deps_json(root)
    info: dict[str, dict[str, str]] = {}
    for m in modules:
        full = os.path.join(root, *m["path"].split("/"))
        base = os.path.basename(m["path"]).lower()
        m["own"], m["why"] = None, ""
        if m["module"] == "js":
            m["own"], m["why"] = True, "the application's script archive"
            continue
        hit = deps.get((os.path.dirname(full), base))
        if hit:
            m["own"], m["why"] = hit
        elif m["module"] == "bundle":
            m["own"], m["why"] = True, "single-file .NET program (unpacked for study)"
        elif OWN_NAMES.match(base):
            m["own"], m["why"] = True, "the game's own code by engine convention"
        else:
            label = next((label for rx, label in _KNOWN if rx.search(base)), "")
            if label:
                m["own"], m["why"] = False, label
        if m["what"].startswith(("native Windows", ".NET")):
            info[m["path"]] = _identity(version_info(full))
            info[m["path"]]["description"] = version_info(full)["description"]
    managed = {m["path"].lower().rsplit(".", 1)[0] for m in modules if m["module"] == "dotnet"}
    for m in modules:  # .NET Core ships a small native launcher next to each application assembly
        stem, _, ext = m["path"].lower().rpartition(".")
        if m["module"] == "native" and m["own"] is None and ext == "exe" and stem in managed:
            m["own"], m["why"] = False, ".NET launcher stub (the code is in the .dll of the same name)"
        elif m["module"] == "native" and m["own"] is None and not ext and m["path"].lower() in managed:
            m["own"], m["why"] = False, ".NET launcher stub (the code is in the .dll of the same name)"
    # the program's identity: what its own modules, or failing that its main executables, declare
    anchors = [m for m in modules if m["own"]]
    if not any(info.get(m["path"], {}).get("product") or info.get(m["path"], {}).get("company")
               or info.get(m["path"], {}).get("holder") for m in anchors):
        undecided = [m for m in modules if m["own"] is None and m["path"].lower().endswith(".exe")
                     and "microsoft" not in info.get(m["path"], {}).get("company", "").lower()]
        if undecided:
            depth = min(m["path"].count("/") for m in undecided)
            anchors = [m for m in undecided if m["path"].count("/") == depth]
    products = {_norm(info[m["path"]]["product"]) for m in anchors if info.get(m["path"], {}).get("product")}
    companies = {_norm(info[m["path"]]["company"]) for m in anchors if info.get(m["path"], {}).get("company")}
    holders = set().union(*(_holder_words(info[m["path"]]["holder"]) for m in anchors if info.get(m["path"])), set())
    products.discard("")
    companies.discard("")
    # a company name also appears in the copyright line and in file names: "Razer" in "Razer2019" and "RZ..."
    holders |= {w for c in companies for w in re.findall(r"[a-z]{4,}", c)}
    for m in modules:
        if m["own"] is not None:
            continue
        vi = info.get(m["path"], {})
        product, company = _norm(vi.get("product", "")), _norm(vi.get("company", ""))
        mine = _holder_words(vi.get("holder", "")) & holders
        if (product and product in products) or (company and company in companies):
            m["own"], m["why"] = True, "declares the same product or company as the main program"
        elif mine:
            m["own"], m["why"] = True, f"its copyright line names {sorted(mine)[0].capitalize()}, as the main program does"
        elif "microsoft" in company:
            m["own"], m["why"] = False, "Microsoft component"
        elif (product or company or vi.get("holder")) and (products or companies or holders):
            m["own"] = False
            m["why"] = "third-party: " + (vi.get("product") or vi.get("company") or vi.get("holder")
                                          or vi.get("description"))
        else:
            lib = _export_vote(os.path.join(root, *m["path"].split("/"))) if m["module"] == "native" else ""
            base = os.path.basename(m["path"]).lower()
            if lib:
                m["own"], m["why"] = False, f"{lib} (by the functions it exports)"
            elif m["module"] == "native" and re.search(r"^lib[\w.+-]+\.dll$|-\d+\.dll$", base) \
                    and not any(_norm(os.path.splitext(os.path.basename(a["path"]))[0]) in _norm(base)
                                for a in anchors if len(os.path.basename(a["path"])) > 6):
                # the lib<name>-<version>.dll convention marks a separately built shared library
                m["own"], m["why"] = False, "named like a third-party shared library (lib<name>-<version>.dll)"
            else:
                m["own"], m["why"] = True, "no sign that it is a library or runtime"
    for m in modules:
        if not m["own"]:
            m["what"] += f": {m['why']}"



def build(folder: str) -> dict[str, Any]:
    root = clean_path(folder)
    if os.path.isfile(root):
        root = os.path.dirname(root)
    if not os.path.isdir(root):
        raise TargetError(f"not a folder: {root}")
    files: list[dict[str, Any]] = []
    truncated = False
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            full = os.path.join(base, n)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            entry = {"path": os.path.relpath(full, root).replace(os.sep, "/"), "size": size}
            entry.update(describe(full, size))
            files.append(entry)
            if len(files) >= MAX_FILES:
                truncated = True
                break
        if truncated:
            break
    scan = assets.scan(root)
    modules = [f for f in files if f["kind"] == "code"]
    ownership(root, modules)
    scripts = [f for f in files if f["kind"] == "script"
               and not VENDOR_DIRS & set(f["path"].lower().split("/")[:-1])]
    return {"folder": root, "file_count": len(files), "total_bytes": sum(f["size"] for f in files),
            "truncated": truncated, "engines": scan["engines"], "files": files,
            "modules": [{"path": m["path"], "type": m["module"], "own": m["own"], "why": m["why"],
                         "size": m["size"], "what": m["what"]}
                        for m in sorted(modules, key=lambda m: (not m["own"], -m["size"]))],
            "scripts": [f["path"] for f in scripts]}


def markdown(inv: dict[str, Any]) -> str:
    md = [f"# Inventory: {os.path.basename(inv['folder'])}", "",
          f"`{inv['folder']}`: {inv['file_count']} files, {inv['total_bytes']:,} bytes"
          + (" (listing stopped at the file limit)" if inv["truncated"] else ""), "", "## Engine", ""]
    md += [f"- **{e['engine']}**: {e['next_step']}" for e in inv["engines"]]
    kinds: Counter[str] = Counter()
    sizes: Counter[str] = Counter()
    for f in inv["files"]:
        kinds[f["kind"]] += 1
        sizes[f["kind"]] += f["size"]
    md += ["", "## Summary by kind", "", "| kind | files | bytes |", "|---|---|---|"]
    md += [f"| {k} | {kinds[k]} | {sizes[k]:,} |" for k in sorted(kinds, key=lambda k: -sizes[k])]
    own = [m for m in inv["modules"] if m["own"]]
    other = [m for m in inv["modules"] if not m["own"]]
    md += ["", "## The program's own code", "", "| file | type | bytes | why it counts as its own |", "|---|---|---|---|"]
    md += [f"| `{m['path']}` | {m['type']} | {m['size']:,} | {m['why']} |" for m in own] or ["| none found | | | |"]
    if other:
        groups: Counter[str] = Counter()
        group_bytes: Counter[str] = Counter()
        for m in other:
            groups[m["why"]] += 1
            group_bytes[m["why"]] += m["size"]
        md += ["", "## Runtime and library code (not studied)", "", "| what | files | bytes |", "|---|---|---|"]
        md += [f"| {why} | {n} | {group_bytes[why]:,} |" for why, n in groups.most_common()]
        md += ["", "Each of these files is listed with its folder below. To study one anyway, "
               "pass it to work_plan as the target, or use include_libraries."]
    if inv.get("scripts"):
        langs = Counter(os.path.splitext(p)[1].lower() for p in inv["scripts"])
        md += ["", "## Loose script files", "",
               f"{len(inv['scripts'])} script files outside bundled third-party folders ("
               + ", ".join(f"{n} {ext}" for ext, n in langs.most_common()) + "). They are code and are studied too."]
    formats: dict[str, list[dict[str, Any]]] = {}
    for f in inv["files"]:
        if f["kind"] == "data":
            formats.setdefault(os.path.splitext(f["path"])[1].lower() or "(no extension)", []).append(f)
    if formats:
        md += ["", "## Data formats", "", "| extension | files | bytes | looks like | example |", "|---|---|---|---|---|"]
        for ext, items in sorted(formats.items(), key=lambda kv: -sum(f["size"] for f in kv[1]))[:60]:
            looks = Counter(re.sub(r" \(entropy [\d.]+\).*", "", f["what"]) for f in items).most_common(1)[0][0]
            md.append(f"| {ext} | {len(items)} | {sum(f['size'] for f in items):,} | {looks} | `{items[0]['path']}` |")
    md += ["", "## Every file", ""]
    by_dir: dict[str, list[dict[str, Any]]] = {}
    for f in inv["files"]:
        by_dir.setdefault(os.path.dirname(f["path"]) or ".", []).append(f)
    shown = 0
    for folder in sorted(by_dir):
        if shown > 8000:
            md += ["", f"... {inv['file_count'] - shown} more files: see inventory.json"]
            break
        md += ["", f"### {folder}/", "", "| file | bytes | what |", "|---|---|---|"]
        for f in by_dir[folder]:
            md.append(f"| `{os.path.basename(f['path'])}` | {f['size']:,} | {f['what']} |")
            shown += 1
    return "\n".join(md) + "\n"
