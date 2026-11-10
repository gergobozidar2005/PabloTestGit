# reforge

A tool for your Jarvis that studies a compiled program or game, helps an agent
rebuild it as new code, and checks the rebuild against the original.

It combines the two ideas from [REA](https://github.com/morluto/rea) (give an
agent evidence-backed reverse-engineering tools) and
[Craft Anything](https://github.com/storytold/craft-anything) (a study, build,
check loop), in a form built for [OpenJarvis](https://github.com/open-jarvis/openjarvis):

- **Small.** 15 tools instead of 300+, so a local model can pick the right one.
- **Short answers.** Every result is paged and capped, to fit a small context window.
- **No required extras.** Triage, strings, functions, disassembly and
  cross-references work with two pip packages. No Ghidra, IDA or Node needed.
- **Any agent.** It is a standard MCP server, so it also works in Claude Code,
  Cursor and Codex.

Reads Windows (`.exe`/`.dll`), Linux (ELF) and macOS (Mach-O) programs for
x86, x86-64 and ARM64. It never runs the program it studies; only
`project_check` executes anything, and only the commands you give it.

## Install

Python 3.10 or newer.

```bash
git clone https://github.com/gergobozidar2005/PabloTestGit reforge
cd reforge
pip install -e .                 # core tools
pip install -e ".[decompile]"    # optional: adds the angr decompiler (large download)
reforge doctor                   # shows what is ready
```

Install it into the same Python environment that runs Jarvis, or note the full
path of the `python` you used.

## Connect it to OpenJarvis

1. Print the entry for your machine:

   ```bash
   reforge jarvis-config
   ```

   It prints something like
   `[{"name": "reforge", "command": "C:\\...\\python.exe", "args": ["-m", "reforge", "mcp"]}]`.

2. Save that output as `mcp-servers.json` next to your OpenJarvis config
   (`~/.openjarvis/config.toml`, on Windows `C:\Users\<you>\.openjarvis\config.toml`).

3. In `config.toml` add:

   ```toml
   [tools.mcp]
   enabled = true
   servers = "mcp-servers.json"
   ```

4. Restart Jarvis. The 15 tools below appear next to its built-in ones.

A ready-made example, including optional entries for REA and Craft Anything,
is in [`integrations/openjarvis/`](integrations/openjarvis/).

For Claude Code: `claude mcp add reforge -- python -m reforge mcp`.

## What to ask Jarvis

> Study `C:\Games\Foo\foo.exe` into the project folder `C:\re\foo`, then tell me
> how scoring works.

> Find where the text "Game Over" is used in `foo.exe` and explain that function.

> Rewrite `guess.exe` in Python, then check your version against the original
> with seeds 1, 2 and 3.

## The loop

| Step | Tools | What happens |
|---|---|---|
| 1. Study | `target_scan`, `project_study` | Detect the engine, compiler and packing; write `dossier.md` listing where the program starts and which functions hold its own logic. |
| 2. Dig | `binary_strings`, `binary_xrefs`, `binary_function`, `binary_decompile`, `binary_disassemble`, `binary_functions`, `binary_imports`, `binary_bytes`, `file_carve` | Follow strings and imports to the code behind a feature, then read it. |
| 3. Record | `evidence_add`, `evidence_list` | Save each finding with the addresses that prove it. |
| 4. Build | Jarvis' own file and code tools | The agent writes a specification from the evidence, then new code from the specification. |
| 5. Check | `project_check` | Run original and rebuild on the same inputs; get a diff of what still differs. |

## The tools

| Tool | Use it to |
|---|---|
| `target_scan` | Inventory a program folder and detect Unity, Unreal, Godot, GameMaker, Ren'Py, RPG Maker, Electron, Java and others, with the right next step for each. |
| `binary_triage` | See format, CPU, compiler, libraries, section entropy, packing and capabilities of one executable. |
| `binary_strings` | Search text in the executable; `referenced_only` keeps only strings the code uses. |
| `binary_imports` | List what the program asks the operating system for. |
| `binary_functions` | List functions, sortable by size, callers or strings used. |
| `binary_function` | Summarise one function: what it calls, strings it uses, who calls it. |
| `binary_disassemble` | Read a function's assembly with calls and strings named. |
| `binary_decompile` | Get C-like pseudocode (needs angr or Ghidra). |
| `binary_xrefs` | Find every use of a function, import, address or string. |
| `binary_bytes` | Hex dump data at an address. |
| `file_carve` | Find and extract images, audio and archives embedded in a data file. |
| `project_study` | Write the dossier for a target into a project folder. |
| `evidence_add` / `evidence_list` | Keep findings with their proof. |
| `project_check` | Compare the rebuild with the original by running both. |

Every tool is also a command: `reforge binary_xrefs path=game.exe target="Game Over"`.

## Decompilers

`binary_decompile` tries Ghidra first, then angr.

- **angr**: `pip install angr`. Decompiles one function in a few seconds. Output
  is rough on heavily optimised code.
- **Ghidra**: install Ghidra and set `GHIDRA_INSTALL_DIR` to its folder. Better
  output. The first call analyses the whole program (minutes); later calls reuse it.

Without either, `binary_disassemble` and `binary_function` still work.

## Using it together with REA and Craft Anything

reforge covers native code on its own. The other two go deeper in places it
does not:

- **Unity IL2CPP, .NET, Android, Electron, live tracing with Frida**: add REA as
  a second MCP server. `target_scan` tells you when that is the right move.
- **Websites and whole-app recreation with visual comparison**: add Craft
  Anything's `craft-anything-cli mcp`.

Both expose hundreds of tools, which overwhelms small local models, so the
example config uses OpenJarvis' `include_tools` to load only the ones you name.

## Limits

- The first question about a large program scans all its code: about 12 seconds
  for 6 MB, about 80 seconds for 32 MB. The result is cached on disk
  (`~/.cache/reforge`), so later sessions are instant.
- Packed or encrypted executables must be unpacked first; `binary_triage` says
  when that is the case.
- Function boundaries in stripped programs are inferred and can be wrong.
- 32-bit ARM, MIPS and other CPUs get triage and strings only.
- `project_check` compares standard output and exit codes, which suits
  command-line programs. It cannot judge a graphical game; for those, the
  evidence notes and your own play-testing are the check.
- Managed code (.NET, Java, Python) is better served by a decompiler for that
  runtime; `target_scan` and `binary_triage` point this out.

## Responsible use

Use it on software you own or are authorised to examine: interoperability,
learning how something works, security research, preservation, rebuilding your
own lost source. The rebuild step is meant to produce new code written from
observed behaviour. It is not for removing copy protection or licence checks,
building cheats for online games, or redistributing someone else's code and
assets. Reverse engineering can be restricted by law or by a product's licence
where you live; that is yours to check.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The fixtures in `tests/fixtures/` are built from `guess.c` in the same folder.

MIT licence.
