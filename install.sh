#!/usr/bin/env bash
# Set up reforge in a private environment and print the OpenJarvis entry.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { echo "Python 3.10 or newer is required (found: $("$PY" --version 2>&1))"; exit 1; }
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -e ".[all]"
if command -v dotnet >/dev/null 2>&1 && ! command -v ilspycmd >/dev/null 2>&1 && [ ! -x "$HOME/.dotnet/tools/ilspycmd" ]; then
  dotnet tool install -g ilspycmd >/dev/null 2>&1 || echo "note: could not install ilspycmd (C# decompiling); run: dotnet tool install -g ilspycmd"
fi
echo
.venv/bin/python -m reforge doctor
echo
echo "Save the following as mcp-servers.json next to your OpenJarvis config.toml:"
.venv/bin/python -m reforge jarvis-config
