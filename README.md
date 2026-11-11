# reforge

A tool for your Jarvis that studies a compiled program or game, helps an agent
rebuild it as new code, and checks the rebuild against the original.

It combines the two ideas from [REA](https://github.com/morluto/rea) (give an
agent evidence-backed reverse-engineering tools) and
[Craft Anything](https://github.com/storytold/craft-anything) (a study, build,
check loop), in a form built for [OpenJarvis](https://github.com/open-jarvis/openjarvis):

- **Small.** A few dozen tools instead of 300+, so the model can pick the right one.
- **Short answers.** Every result is paged and capped, to fit a small context window.
- **No required extras.** Triage, strings, functions, disassembly and
  cross-references work with two pip packages. Decompiling, screenshots and
  live tracing are optional add-ons.
- **Any agent.** It is a standard MCP server, so it also works in Claude Code,
  Cursor and Codex.

Reads native Windows (`.exe`/`.dll`), Linux (ELF) and macOS (Mach-O) programs
for x86, x86-64 and ARM64, .NET assemblies (C# programs such as XNA/FNA, Unity
Mono, WPF and WinForms applications), and Electron app archives. The `binary_*` tools only read the file. Three tools
run programs, and only the commands you give them: `project_check`,
`screen_capture` and `trace_run`.

## Install

Python 3.10 or newer.

Windows: clone the repository, then double-click `install.cmd` (or run it in a
terminal). It starts `install.ps1` in a way that works even where Windows
blocks PowerShell scripts by default.

```powershell
git clone https://github.com/gergobozidar2005/PabloTestGit reforge
cd reforge
.\install.cmd
```

Linux or macOS:

```bash
git clone https://github.com/gergobozidar2005/PabloTestGit reforge
cd reforge
./install.sh
```

Both create a private environment in `.venv`, install everything including the
optional parts, run `reforge doctor`, and print the entry for OpenJarvis. To
pick the parts yourself:

```bash
pip install -e .                 # core tools only
pip install -e ".[decompile]"    # + angr decompiler (large download)
pip install -e ".[visual]"       # + screenshots (Pillow)
pip install -e ".[trace]"        # + live tracing (Frida)
pip install -e ".[debug]"        # + DWARF debug information (pyelftools)
dotnet tool install -g ilspycmd  # + C# decompiling for .NET programs (needs the .NET SDK)
pip install -e ".[all]"          # everything
reforge doctor                   # shows what is ready
```

## Connect it to OpenJarvis

reforge has a tool set made for the OpenJarvis RE integration specification
(`--profile jarvis`): the specification's tool names, hex-string addresses,
paged answers under 20 kB, coded errors, a time limit on every call, and write
tools that return the previous state and log each change.

1. Print the entry for your machine, giving the folder where reforge may keep
   its data (inside your RE workspace, so nothing is stored elsewhere):

   ```bash
   reforge jarvis-config workspace/re/.reforge
   ```

2. Save the output as `mcp-servers.json` next to your OpenJarvis config
   (`~/.openjarvis/config.toml`, on Windows `C:\Users\<you>\.openjarvis\config.toml`).

3. In `config.toml` add:

   ```toml
   [tools.mcp]
   enabled = true
   servers = "mcp-servers.json"
   ```

4. Restart Jarvis.

In this profile nothing can run a program. To allow `trace_run`,
`project_check` and `screen_capture` (for example on the separate server
machine), add `"--allow-run"` to the `args` list. Write tools are marked
`readOnlyHint: false` so Jarvis can ask before each one.

How the specification's points are met, and what is still open, is in
[`integrations/openjarvis/RE-INTEGRATION-valasz.md`](integrations/openjarvis/RE-INTEGRATION-valasz.md).

For Claude Code and other agents, the plain tool set takes a file path on every
call: `claude mcp add reforge -- python -m reforge mcp`.

## What to ask Jarvis

> Write a brief of `C:\Games\Foo\foo.exe` into `C:\re\foo`, focused on scoring,
> then explain how scoring works.

> Run `foo.exe` for ten seconds and tell me which files it opens and how often
> `sub_401a30` is called.

> Capture the original's title screen and my rebuild's, and tell me what differs.

> Find where the text "Game Over" is used in `foo.exe` and explain that function.

> Rewrite `guess.exe` in Python, then check your version against the original
> with seeds 1, 2 and 3.

## Studying a whole program

Point `work_plan` at an install folder. It works through everything in it:

| Step | Tool | What happens |
|---|---|---|
| 1 | `work_plan` | Lists **every file** (where it is, size, what it is from its content, what archives hold) in `inventory.md` and `inventory.json`, with a table of the data formats found. Decides which code files are the program's own and which are runtime or third-party libraries, and says why. Builds a queue of units for each of the program's own modules. |
| 2 | `work_next` | Hands out the next few undocumented units with their code. |
| 3 | `work_submit` | The agent returns a description for each (plus a name and prototype for native functions). |
| 4 | `work_status` | Progress per module and overall. Steps 2-3 repeat until nothing is left; the loop can stop and resume in any session. |
| 5 | `work_report` | Writes `documentation.md`: per module, what every function, class file and script does, with call trees and open points. The rewrite is built from this. |

What gets studied, and how good the result is:

| Module | Unit | What comes back |
|---|---|---|
| .NET assembly | a slice (up to 250 lines) of one decompiled C# file | Close to the original source: names, classes and structure survive, and with a `.pdb` next to the file the names of local variables too. Needs ILSpy. |
| Assemblies inside another | same | Libraries a program keeps as resources inside its main assembly, and the assemblies packed into a single-file .NET program, are unpacked and studied as modules of their own. |
| Electron archive | a slice of one of the app's own script files | The shipped JavaScript itself, usually minified. |
| Loose script files | a slice of one file | Lua, JavaScript, Python and other scripts lying in the folder, outside bundled third-party folders such as `node_modules`. |
| Native program or library | one function, callees first | A reconstruction: no original names unless debug info exists. |

**Whose code is a file?** A real install is mostly not the program's own code:
the .NET runtime, the C/C++ runtime, SDL, OpenAL and so on. The inventory
decides from, in order: .NET's own dependency manifests (`*.deps.json`), engine
conventions (`Assembly-CSharp.dll`), a table of well-known runtime and library
file names, the company and product a file declares compared with the main
program's, and the functions a DLL exports. Runtime and library files are
listed, grouped by what they are, and not queued. `include_libraries` queues
them anyway; passing one file as the target studies just that file.

### Then the rewrite

| Step | Tool | What happens |
|---|---|---|
| 6 | `rebuild_plan` | Turns the documentation into rewrite tasks: one per C# file or script file, one per native function together with the helpers only it uses. |
| 7 | `rebuild_next` | Gives the next task: what to build, the recorded description of each unit, and how to re-read the original. A failing task comes back before new ones. |
| 8 | `rebuild_submit` | The agent writes the code and a test with its own file tools, checks it (`project_check`, `visual_check` or its own tests), and records the task as written, tested or failing with a note. |
| 9 | `rebuild_status` | How many tasks are tested, which fail and why. Done when every task is tested. |

reforge keeps the list and the results; writing and running the new code is
the agent's work.

**How complete can it be?** For a .NET program the source is recovered almost
whole, so a full pass is realistic: it is mostly reading. A large game is still
hundreds of thousands of lines, which is thousands of model calls. For native
code the pass is far more expensive and the result is an interpretation;
`binary_overview` shows the size of the job first, and a `focus` brief
(`project_brief`) covers one feature at a time. What no pass recovers: comments,
the original names in native code, art and sound (those are the game's own
files, not yours to copy), and anything a packer or protection hides.

### Tried on real programs

The whole loop was run on four open-source programs as shipped for Windows
(analysed on Linux; nothing was executed):

| Program | Kind | Result |
|---|---|---|
| OpenRA (2,550 files, 129 MB) | .NET game | Plan in 31 s. Its 10 own assemblies chosen out of 260 code files; 222 runtime files and 16 third-party packages set aside. 3,203 units (about 200,000 lines of C# and 204 Lua scripts) handed out and documented end to end. |
| DevilutionX | native C++ (MinGW, x64) | 8,099 functions with exact boundaries from the unwind table; the game's `main` found behind SDL's; 2,983 functions (64% of the code) queued as the game's own. |
| Chocolate Doom | native C (MinGW, x86) | `main` found; 771 + 221 functions queued for the game and its setup tool; 18 third-party DLLs set aside. |
| LOVE | native C++ (Visual C++, x64) | The engine DLL has no `main`; entered through its exports and its own `love::` classes; FreeType, Box2D, glslang, Lua recognised inside it. |

These runs found and fixed several faults (see the commit history). They are
not a guarantee for your target: every program is laid out differently.



## The loop

| Step | Tools | What happens |
|---|---|---|
| 1. Brief | `project_brief` (or `target_scan`, `project_study`) | One command: detect engine, compiler and packing, pick the functions that matter, decompile them, and write `brief.md` with a call map, the code, what is still unknown, and a specification template. |
| 2. Dig | `binary_strings`, `binary_xrefs`, `binary_function`, `binary_decompile`, `binary_disassemble`, `binary_functions`, `binary_classes`, `binary_overview`, `binary_imports`, `binary_bytes`, `file_carve` | Follow strings and imports to the code behind a feature, then read it. |
| 3. Watch | `trace_run` | Run the program and record real calls, arguments and return values for the functions you name. |
| 4. Record | `binary_rename`, `evidence_add`, `evidence_list` | Name functions as you understand them; save findings with the addresses that prove them. Both persist between sessions. |
| 5. Build | The agent's own file and code tools | The agent writes the specification from the evidence, then new code from the specification. |
| 6. Check | `project_check`, `screen_capture` + `visual_check` | Compare text output and exit codes, or compare screenshots for games and windowed programs. |

## The tools

| Tool | Use it to |
|---|---|
| `project_brief` | One-shot: study the program and write a first-draft specification. `focus="score\|level"` narrows it to one feature. |
| `target_scan` | Inventory a program folder and detect Unity, Unreal, Godot, GameMaker, Ren'Py, RPG Maker, Electron, Java and others, with the right next step for each. |
| `project_study` | Write only the dossier (no decompiling) for a target. |
| `binary_triage` | See format, CPU, compiler, libraries, section entropy, packing and capabilities of one executable. |
| `binary_strings` | Search text in the executable; `referenced_only` keeps only strings the code uses. |
| `binary_imports` | List what the program asks the operating system for. |
| `binary_functions` | List functions, sortable by size, callers or strings used. |
| `binary_function` | Summarise one function: what it calls, strings it uses, who calls it. |
| `binary_disassemble` | Read a function's assembly with calls and strings named. |
| `binary_decompile` | Get C-like pseudocode (needs Ghidra or angr). |
| `binary_xrefs` | Find every use of a function, import, address or string. |
| `binary_bytes` | Hex dump data at an address. |
| `folder_inventory` | List every file in an install folder with what it is, and the code modules among them. |
| `dotnet_types` / `dotnet_read` | List the types of a .NET assembly and read their decompiled C#. |
| `asar_list` / `asar_read` | List and read the scripts inside an Electron `app.asar`. |
| `binary_overview` | See how much of the code is the program's own, and which libraries and runtime make up the rest. |
| `binary_classes` | List C++ classes with their base classes and virtual-method tables. |
| `binary_rename` | Give a function a name and a note. Saved per program and used by every tool afterwards, including inside decompiled code. |
| `file_carve` | Find and extract images, audio and archives embedded in a data file. |
| `trace_run` | Start a program (or attach by pid) and record calls to chosen functions and imports. |
| `screen_capture` | Screenshot the screen or one window; can start the program first and close it after. |
| `visual_check` | Score two screenshots, list the regions that differ, write a side-by-side difference image. |
| `evidence_add` / `evidence_list` | Keep findings with their proof. |
| `project_check` | Compare the rebuild with the original by running both on the same inputs. |

Every tool is also a command: `reforge binary_xrefs path=game.exe target="Game Over"`.

## Decompilers

`binary_decompile` and `project_brief` try Ghidra first, then angr.

- **Ghidra** gives the best output. Install [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases)
  (it needs Java 21) and set the environment variable `GHIDRA_INSTALL_DIR` to
  its folder. The first request for a program starts a one-time analysis of the
  whole file in the background: seconds for a small tool, up to an hour for a
  large game. Until it finishes, requests are answered by angr, or with a
  "still analysing" message; afterwards each request takes a few seconds.
- **angr** needs no separate install (`pip install angr`). It decompiles one
  function at a time in a few seconds with no up-front analysis, but its output
  is rough on optimised code.

Without either, `binary_disassemble` and `binary_function` still work, and
`project_brief` shows assembly instead of pseudocode.

## .NET programs

Many games and desktop applications are C#, not native code. `target_scan`,
`folder_inventory` and `binary_triage` say when a file is a .NET assembly; the
native tools then see only its small start-up stub.

- `dotnet_types` lists classes, structs, enums and interfaces (no extra install).
- `dotnet_read` returns decompiled C#. It needs ILSpy's command-line tool:
  install the [.NET SDK](https://dotnet.microsoft.com/download), then run
  `dotnet tool install -g ilspycmd`. The first read decompiles the whole
  assembly once into `~/.reforge/dotnet/`; a large game takes a minute or two.
- A `.pdb` next to the assembly is used automatically and brings back the
  original names of local variables.
- ILSpy is run without its update check, so decompiling makes no network
  connection.
- A program that carries its own libraries as resources inside the main
  assembly, or is published as a single file, is unpacked by `work_plan`.

Programs that were obfuscated, or compiled ahead of time to native code (Unity
IL2CPP, .NET Native AOT), do not decompile this way.

## Live tracing

`trace_run` uses [Frida](https://frida.re). It starts the program you name (or
attaches to a running one by pid), records each call to the functions and
library imports you list, and returns counts, arguments, return values and the
program's text output. Arguments that point to text are shown as text.

- It runs the program for real. Use it only on software you are allowed to run
  and instrument, and not on online games: anti-cheat systems treat
  instrumentation as cheating.
- Attaching to another process can need administrator rights on Windows, and on
  Linux `kernel.yama.ptrace_scope` must allow it.
- Function addresses come from the same file you studied, so names given with
  `binary_rename` work here too.

## Screenshots

`screen_capture` and `visual_check` use Pillow. On Windows the window's client
area is captured, so title bars and borders do not count as differences. On a
Linux server with no monitor there is no screen to capture: run Jarvis under a
virtual display (`xvfb-run -a jarvis ...`) and the programs it starts will draw
there.

`visual_check` compares single frames. For a game, capture both at a moment you
can reproduce (title screen, paused level), since animation makes any two
frames differ.

## Program code, libraries and classes

- **Function boundaries.** Where a program records its functions (the unwind
  table of 64-bit Windows programs, `.eh_frame` and sized symbols on Linux),
  those exact extents are used. Elsewhere, starts are inferred: call targets,
  addresses taken as pointers, and code after padding that begins the way
  functions begin and is not the target of a nearby jump.
- **Own code or library.** `binary_overview` and the `kind` filter of
  `binary_functions` label each function as program, library, runtime or
  unknown, with the evidence: its name, text only a library contains, the
  namespace of the C++ class it belongs to, debug information, what calls it,
  whether it sits between functions of one library, and whether `main` reaches
  it. Reaching counts direct calls, tail calls, callbacks whose address is
  taken, and tables of function pointers such as C++ vtables. Text that names
  a library the program loads from a DLL is not counted against the program.
  This is heuristic: it does not compare code against a signature database, so
  an unrecognised library function that the program calls is labelled program.
- **Where the program starts.** `main` is found from the symbol table, from the
  Linux entry stub, or by recognising the C runtime's start-up code on Windows.
  In SDL programs the program's own `main` is the function SDL's `main` hands
  over to. A library has no `main`; its exported functions are its entry points.
- **C++ classes.** `binary_classes` reads class names, inheritance and
  virtual-method tables from the type information that C++ compilers emit by
  default, in both the GCC/Clang/MinGW layout and the Visual C++ layout.
  Methods are named `Class::vf<slot>` until renamed. Programs built with type
  information switched off, and classes without virtual methods, leave nothing
  to read. Fields of a class are not recovered.
- **Debug information.** A `.pdb` next to a Windows program, or DWARF in a
  Linux one (`pip install pyelftools`), is loaded automatically and supplies
  original function names; DWARF also supplies prototypes and source files.

## Where things are saved

`~/.reforge` (override with `REFORGE_HOME`) holds the scan cache, Ghidra
projects and the names you gave. They are keyed by the program's SHA-256, so
they survive moving the file, and copying the folder to your Linux server
carries your work over.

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
  for 6 MB, about 80 seconds for 32 MB. The result is cached on disk, so later
  sessions are instant.
- Packed or encrypted executables must be unpacked first; `binary_triage` says
  when that is the case.
- Function boundaries are exact where the program records them and inferred
  elsewhere (32-bit Windows programs above all), where they can be wrong.
- Nothing here has been run on Windows itself. The Windows-specific parts
  (installer, window capture, tracing, long paths) were written and reviewed,
  not executed.
- 32-bit ARM, MIPS and other CPUs get triage and strings only.
- `project_check` compares standard output and exit codes, which suits
  command-line programs. `visual_check` compares still screenshots. Neither
  can judge how a game plays; that still needs you.
- On Windows programs without debug symbols, `main` is found by recognising the
  C runtime's start-up code (checked on MinGW builds and one Visual C++ build).
  When that fails nothing is named `main`; `project_brief` then chooses
  functions by the strings they use, and `work_plan` queues everything not
  recognised as library code.
- Kernel drivers (`.sys`) are listed in the inventory and can be opened like
  any native file, but nothing here is aimed at driver code.
- Class recovery gives names, inheritance and virtual methods, not the fields
  of each class; decompiled code still shows field access as pointer offsets.
  The 32-bit Visual C++ layout and macOS programs are not covered.
- The answers to "is this function the program's own?" are estimates; see
  above.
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
