"""Command line: ``reforge mcp`` serves the tools, ``reforge <tool> key=value`` runs one."""

from __future__ import annotations

import importlib.util
import json
import os
import sys

from . import __version__, decompile, store
from .tools import TOOLS, call

USAGE = """reforge {version}

  reforge mcp                      serve the tools to an agent (Claude Code, Cursor, ...)
  reforge mcp --profile jarvis --home <folder> [--allow-run]
                                   serve the OpenJarvis RE-specification tool set, keeping
                                   all saved data in <folder>; --allow-run adds the tools
                                   that execute programs
  reforge doctor                   show what is installed and what is optional
  reforge jarvis-config            print the entry to put in OpenJarvis' mcp-servers.json
  reforge tools                    list the tools
  reforge <tool> key=value ...     run one tool, e.g.
                                   reforge binary_triage path=game.exe
                                   reforge binary_xrefs path=game.exe target="Game Over"
"""


def _value(raw: str):
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(USAGE.format(version=__version__))
        return 0
    cmd = args[0]
    if cmd == "mcp":
        from .server import Server

        opts = args[1:]
        profile = "default"
        if "--profile" in opts:
            profile = opts[opts.index("--profile") + 1]
        if "--home" in opts:  # keep caches, names and the change log inside the workspace
            os.environ["REFORGE_HOME"] = os.path.abspath(opts[opts.index("--home") + 1])
        if "--program" in opts:
            from . import contract

            contract.load_program(opts[opts.index("--program") + 1])
        try:
            Server(profile, allow_run="--allow-run" in opts).serve()
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        return 0
    if cmd == "_ghidra_import":  # internal: background worker started by the decompiler
        return decompile.ghidra_import(*args[1:4])
    if cmd == "tools":
        for name, spec in TOOLS.items():
            print(f"{name}\n    {spec['description']}\n")
        return 0
    if cmd == "doctor":
        have = decompile.backends()
        print(f"reforge {__version__} on Python {sys.version.split()[0]}")
        print("core analysis (triage, strings, functions, disassembly, xrefs): ready")
        print(f"decompiler, Ghidra: {have['ghidra'] or 'not found (optional; set GHIDRA_INSTALL_DIR)'}")
        print(f"decompiler, angr:   {have['angr'] or 'not installed (optional; pip install angr)'}")
        for label, module, hint in (("screenshots (visual_check)", "PIL", "pip install pillow"),
                                    ("live tracing (trace_run)", "frida", "pip install frida")):
            found = importlib.util.find_spec(module) is not None
            print(f"{label}: {'ready' if found else 'not installed (optional; ' + hint + ')'}")
        from . import dotnet

        print(f".NET decompiler (ILSpy): {dotnet.find_ilspy() or 'not installed (optional; dotnet tool install -g ilspycmd)'}")
        print(f"saved names and caches: {store.home()}")
        return 0
    if cmd == "jarvis-config":
        home = args[1] if len(args) > 1 else os.path.join("workspace", "re", ".reforge")
        print(json.dumps([{"name": "reforge", "command": sys.executable,
                           "args": ["-m", "reforge", "mcp", "--profile", "jarvis", "--home",
                                    os.path.abspath(home)]}], indent=2))
        return 0
    if cmd not in TOOLS:
        print(f"unknown command {cmd!r}\n\n{USAGE.format(version=__version__)}", file=sys.stderr)
        return 2
    params = {}
    for item in args[1:]:
        if "=" not in item:
            print(f"expected key=value, got {item!r}", file=sys.stderr)
            return 2
        key, raw = item.split("=", 1)
        params[key.lstrip("-")] = _value(raw)
    text, is_error = call(cmd, params)
    print(text, file=sys.stderr if is_error else sys.stdout)
    if True:  # helper threads of the native libraries make a normal interpreter exit noisy
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(1 if is_error else 0)
    return 1 if is_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
