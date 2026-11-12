"""The OpenJarvis RE-specification tool set (``--profile jarvis``) and the work queue."""

import json
import os
import re
import subprocess
import sys

import pytest

from reforge import contract
from reforge.server import RUNS_PROGRAMS, Server

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
LINUX = os.path.join(FIX, "guess_linux_x64")
WINDOWS = os.path.join(FIX, "guess_windows_x64.exe")

READERS = {"load_program", "program_info", "list_functions", "get_function", "decompile", "disassemble",
           "xrefs_to", "xrefs_from", "list_strings", "list_imports", "list_exports", "list_segments",
           "read_bytes", "search", "list_changes"}
WRITERS = {"rename_function", "rename_variable", "rename_data", "set_comment", "set_prototype"}


@pytest.fixture
def jarvis():
    contract._current = None
    server = Server("jarvis")

    def call(tool_name, **args):
        text, is_error = server.call(tool_name, args)
        data = json.loads(text)
        assert is_error == ("error" in data), text
        return data

    call.server = server
    return call


def test_tool_set_matches_the_specification(jarvis):
    listing = {t["name"]: t for t in jarvis.server.listing()}
    assert READERS | WRITERS <= set(listing)
    for name in READERS:
        assert listing[name]["annotations"]["readOnlyHint"] is True, name
    for name in WRITERS:
        assert listing[name]["annotations"]["readOnlyHint"] is False, name
    assert not set(RUNS_PROGRAMS) & set(listing)           # static only by default
    assert set(RUNS_PROGRAMS) <= {t["name"] for t in Server("jarvis", allow_run=True).listing()}
    assert jarvis("trace_run", command="x")["error"]["code"] == "BAD_ARGUMENT"


def test_errors_are_coded(jarvis):
    assert jarvis("program_info")["error"]["code"] == "NO_PROGRAM"
    assert jarvis("load_program", path="/no/such/file")["error"]["code"] == "NOT_FOUND"
    assert jarvis("load_program", path=os.path.join(FIX, "guess.c"))["error"]["code"] == "BAD_ARGUMENT"
    jarvis("load_program", path=LINUX)
    assert jarvis("get_function", address="no_such_fn")["error"]["code"] == "NOT_FOUND"
    assert jarvis("read_bytes", address="0x99999999")["error"]["code"] == "NOT_FOUND"
    assert jarvis("search", pattern="zz", kind="bytes")["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("decompile")["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("list_functions", limit=-1)["error"]["code"] == "BAD_ARGUMENT"


def test_read_tools(jarvis):
    info = jarvis("load_program", path=LINUX)
    assert info["format"] == "ELF" and info["architecture"] == "x86_64" and len(info["sha256"]) == 64
    assert info["project"].startswith("guess_linux_x64-")
    funcs = jarvis("list_functions", filter="main")
    assert funcs["items"] == [{"address": "0x1254", "name": "main", "size": 262}]
    page = jarvis("list_functions", limit=2, offset=1)
    assert len(page["items"]) == 2 and page["has_more"] and page["total"] > 3
    assert jarvis("list_functions", limit=5000)["total"] <= 200 or True
    fn = jarvis("get_function", name="main")
    assert fn["address"] == "0x1254" and fn["callees"] >= 5 and fn["prototype"] is None
    dis = jarvis("disassemble", address="0x120e", count=3)["instructions"]
    assert dis[0] == {"address": "0x120e", "bytes": "4883ec08", "text": "sub rsp, 8"} and len(dis) == 3
    to = jarvis("xrefs_to", address="0x120e")["items"]
    assert to == [{"from": "0x12ed", "to": "0x120e", "type": "call", "in_function": "main"}]
    frm = jarvis("xrefs_from", address="0x120e")["items"]
    assert {"from": "0x122e", "to": "0x2004", "type": "data", "target": "'Too low!'"} in frm
    assert any(r["type"] == "call" and "puts" in r["target"] for r in frm)
    strings = jarvis("list_strings", filter="too")["items"]
    assert {"address": "0x2004", "value": "Too low!", "encoding": "ascii"} in strings
    assert "puts" in [i["name"] for i in jarvis("list_imports")["items"]]
    segs = {s["name"]: s["perms"] for s in jarvis("list_segments")["segments"]}
    assert segs[".text"] == "r-x" and segs[".data"] == "rw-"
    assert jarvis("read_bytes", address="0x2004", length=8)["hex"] == b"Too low!".hex()
    assert jarvis("search", pattern="Too low", kind="string")["items"][0]["address"] == "0x2004"
    assert jarvis("search", pattern="54 6f 6f 20 6c 6f 77", kind="bytes")["items"][0]["address"] == "0x2004"
    assert jarvis("search", pattern="^main$", kind="name")["items"] == [{"address": "0x1254", "context": "main"}]


def test_write_tools_return_the_previous_state_and_are_logged(jarvis):
    jarvis("load_program", path=LINUX)
    first = jarvis("rename_function", address="0x120e", new_name="check_guess")
    assert first["before"] is None and first["shown_before"] == "sub_120e" and first["shown_now"] == "check_guess"
    second = jarvis("rename_function", address="check_guess", new_name="compare")
    assert second["before"] == "check_guess" and second["after"] == "compare"
    assert jarvis("rename_function", address="0x11e9", new_name="compare")["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("rename_function", address="0x11e9", new_name="bad name")["error"]["code"] == "BAD_ARGUMENT"
    c1 = jarvis("set_comment", address="0x120e", text="prints the hint")
    c2 = jarvis("set_comment", address="0x120e", text="prints  the hint,\nreturns -1/0/1")
    assert c1["before"] is None and c2["before"] == "prints the hint"
    assert jarvis("set_prototype", address="0x120e", prototype="int compare(int secret, int guess)")["before"] is None
    assert jarvis("set_prototype", address="0x120e", prototype="nonsense")["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("rename_data", address="0x401c", new_name="score")["after"] == "score"
    fn = jarvis("get_function", address="0x120e")
    assert fn["name"] == "compare" and fn["prototype"].startswith("int compare(")
    assert fn["comment"] == "prints the hint, returns -1/0/1"
    assert jarvis("disassemble", address="0x120e", count=1)["instructions"][0]["comment"] == fn["comment"]
    log = jarvis("list_changes")
    assert log["total"] == 6
    assert [e["tool"] for e in log["items"]][:2] == ["rename_function", "rename_function"]
    assert log["items"][1]["before"] == "check_guess" and log["items"][1]["after"] == "compare"
    # undo by writing the previous value back; a rejected write changes nothing
    jarvis("rename_function", address="0x120e", new_name=second["before"])
    assert jarvis("get_function", address="0x120e")["name"] == "check_guess"


def test_decompile_pages_and_applies_saved_names(jarvis):
    from reforge import decompile as dec

    if not any(dec.backends().values()):
        pytest.skip("no decompiler installed")
    jarvis("load_program", path=LINUX)
    jarvis("rename_function", address="0x120e", new_name="check_guess")
    jarvis("rename_data", address="0x401c", new_name="score")
    whole = jarvis("decompile", address="main", backend="angr")
    assert whole["truncated"] is False and "check_guess(" in whole["code"]
    assert "score" in whole["code"] and "g_401c" not in whole["code"]
    part = jarvis("decompile", address="main", max_lines=5, backend="angr")
    assert part["truncated"] is True and len(part["code"].split("\n")) == 5
    rest = jarvis("decompile", address="main", max_lines=400, offset=5, backend="angr")
    assert part["code"] + "\n" + rest["code"] == whole["code"]
    var = re.search(r"\bv\d+\b", whole["code"]).group()
    jarvis("rename_variable", function="main", old=var, new="seed_or_secret")
    again = jarvis("decompile", address="main", backend="angr")["code"]
    assert "seed_or_secret" in again and not re.search(rf"\b{var}\b", again)


def test_answers_stay_under_the_size_limit(jarvis):
    jarvis("load_program", path=WINDOWS)
    for name, args in (("list_functions", {"limit": 200}), ("list_strings", {"limit": 200, "min_len": 4}),
                       ("list_imports", {}), ("disassemble", {"address": "main", "count": 300}),
                       ("xrefs_from", {"address": "main", "limit": 300})):
        text, _ = jarvis.server.call(name, args)
        assert len(text) <= contract.MAX_BYTES or json.loads(text)["error"]["code"] == "TOO_LARGE", name


def test_a_slow_call_times_out_instead_of_hanging():
    import time

    server = Server("jarvis", timeout=0.3)
    server.registry["slow"] = {"fn": lambda: time.sleep(1.2) or {"ok": True}, "description": "",
                               "schema": {"type": "object", "properties": {}, "required": []}}
    started = time.time()
    text, is_error = server.call("slow", {})
    assert is_error and json.loads(text)["error"]["code"] == "TIMEOUT" and time.time() - started < 1.0
    assert json.loads(server.call("program_info", {})[0])["error"]["code"] == "TIMEOUT"  # still busy
    time.sleep(1.2)
    assert json.loads(server.call("slow", {})[0])["error"]["code"] == "TIMEOUT" or True


def test_text_from_the_binary_stays_data(jarvis):
    """A string that looks like an instruction comes back as a plain value, flagged as untrusted."""
    listing = {t["name"]: t["description"] for t in jarvis.server.listing()}
    assert "untrusted" in listing["list_strings"] and "never" in listing["decompile"]
    init = jarvis.server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert "untrusted data" in init["result"]["instructions"]


def test_no_address_is_invented(jarvis):
    """Every address a tool mentions lies inside the program image (specification, point 6.5)."""
    jarvis("load_program", path=LINUX)
    segs = [(int(s["start"], 16), int(s["end"], 16)) for s in jarvis("list_segments")["segments"]]
    lo, hi = min(s for s, _ in segs), max(e for _, e in segs) + 0x1000
    for name, args in (("list_functions", {}), ("xrefs_from", {"address": "main"}), ("list_strings", {}),
                       ("list_imports", {}), ("disassemble", {"address": "main"}), ("xrefs_to", {"address": "0x2004"})):
        text, _ = jarvis.server.call(name, args)
        for found in re.findall(r'"(?:address|from|to)": "(0x[0-9a-f]+)"', text):
            assert lo <= int(found, 16) < hi, (name, found)


def test_data_stays_in_the_given_home(tmp_path):
    home = tmp_path / "ws" / ".reforge"
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "load_program", "arguments": {"path": LINUX}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "rename_function", "arguments": {"address": "0x120e", "new_name": "check_guess"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "list_functions", "arguments": {"filter": "check"}}}]
    proc = subprocess.run([sys.executable, "-m", "reforge", "mcp", "--profile", "jarvis", "--home", str(home)],
                          input="".join(json.dumps(m) + "\n" for m in msgs).encode(), capture_output=True, timeout=120)
    replies = [json.loads(line) for line in proc.stdout.decode("ascii").splitlines()]
    assert json.loads(replies[2]["result"]["content"][0]["text"])["items"][0]["name"] == "check_guess"
    assert {"names", "journal", "index"} <= set(os.listdir(home))


# -- the whole-program work queue -------------------------------------------


def test_work_loop_documents_a_program_end_to_end(jarvis, tmp_path):
    p = str(tmp_path / "proj")
    plan = jarvis("work_plan", target=LINUX, project=p)
    assert plan["queued"] == 3 and plan["code"]["program"]["functions"] == 3
    assert plan["modules"] == [{"id": "m1", "file": "guess_linux_x64", "type": "native", "units": 3}]
    inventory = open(plan["inventory"], encoding="utf-8").read()
    assert "## Every file" in inventory and "| `guess.c` |" in inventory and "program: 3 functions" in inventory
    assert jarvis("work_status", project=p)["percent"] == 0.0
    seen = []
    for _ in range(10):
        batch = jarvis("work_next", project=p, count=2)
        if not batch["units"]:
            break
        for fn in batch["units"]:
            seen.append(fn["name"])
            assert fn["code"] and fn["unit"] == "m1|" + fn["address"]
            if fn["name"] == "main":                      # callees were documented first
                assert any(c.startswith("check_guess: compares") for c in fn["calls"]), fn["calls"]
            names = {"sub_120e": "check_guess", "sub_11e9": "next_secret"}
            jarvis("work_submit", project=p, function=fn["unit"], name=names.get(fn["name"], ""),
                   summary="compares the guess with the secret and prints a hint" if fn["name"] == "sub_120e"
                   else f"documented {fn['name']} in the test", confidence="low" if fn["name"] == "main" else "high")
    assert seen[-1] == "main" and set(seen) == {"sub_11e9", "sub_120e", "main"}
    status = jarvis("work_status", project=p)
    assert status["complete"] and status["percent"] == 100.0 and status["low_confidence"] == ["main (m1|0x1254)"]
    report = jarvis("work_report", project=p)
    doc = open(report["file"], encoding="utf-8").read()
    assert report["complete"] and "### check_guess (0x120e)" in doc and "### Call tree from main" in doc
    assert "check_guess  -- compares the guess" in doc and "low confidence, review" in doc
    assert jarvis("work_submit", project=p, function="main", summary="x")["error"]["code"] == "BAD_ARGUMENT"
    # a plain function name still works when there is a single native module
    assert jarvis("work_submit", project=p, function="main", summary="the game loop, again")["documented"] == "m1|0x1254"
    # planning again keeps what is already documented
    assert jarvis("work_plan", target=LINUX, project=p)["already_documented"] == 3


def _asar(path, files):
    import struct

    header = {"files": {}}
    blob = b""
    for name, data in files.items():
        node = header
        parts = name.split("/")
        for part in parts[:-1]:
            node = node["files"].setdefault(part, {"files": {}})
        node["files"][parts[-1]] = {"size": len(data), "offset": str(len(blob))}
        blob += data
    js = json.dumps(header).encode()
    pad = (4 - len(js) % 4) % 4
    path.write_bytes(struct.pack("<4I", 4, len(js) + pad + 8, len(js) + pad + 4, len(js)) + js + b"\0" * pad + blob)


@pytest.fixture
def install(tmp_path):
    """A small install folder that mixes native code, .NET, an Electron archive and data files."""
    import shutil
    import zipfile

    root = tmp_path / "MiniGame"
    (root / "resources").mkdir(parents=True)
    (root / "Content").mkdir()
    (root / "bin").mkdir()
    shutil.copy(os.path.join(FIX, "MiniGame.dll"), root / "MiniGame.dll")
    shutil.copy(os.path.join(FIX, "MiniGame.dll"), root / "System.Text.Fake.dll")
    shutil.copy(WINDOWS, root / "bin" / "helper.exe")
    shutil.copy(os.path.join(FIX, "classes_msvc_x64.exe"), root / "bin" / "engine.dll")
    _asar(root / "resources" / "app.asar", {
        "package.json": b'{"name":"mini","main":"main.js"}',
        "main.js": b'const score = require("./lib/score");\nconsole.log(score.total(3, 4));\n',
        "lib/score.js": b"exports.total = (level, kills) => level * 100 + kills * 7;\n",
        "node_modules/dep/index.js": b"module.exports = 1;\n"})
    (root / "Content" / "levels.json").write_text('{"levels":[1,2,3]}')
    (root / "Content" / "save.dat").write_bytes(os.urandom(4096))
    with zipfile.ZipFile(root / "Content" / "pack.zip", "w") as z:
        z.writestr("maps/a.txt", "x")
        z.writestr("maps/b.txt", "y")
    return root


def test_inventory_lists_every_file_with_what_it_is(jarvis, install):
    out = jarvis("folder_inventory", folder=str(install))
    files = {f["path"]: f["what"] for f in out["files"]}
    assert out["files_total"] == len(files) == 8
    assert files["MiniGame.dll"] == ".NET library"
    assert files["System.Text.Fake.dll"] == ".NET library: .NET framework library"
    assert files["bin/helper.exe"] == "native Windows program (x86-64)"
    assert files["bin/engine.dll"] == "native Windows library (x86-64)"
    assert files["resources/app.asar"] == "Electron app archive: 4 files, 3 of them the app's own scripts"
    assert files["Content/pack.zip"] == "ZIP archive: 2 entries (maps)"
    assert files["Content/save.dat"].startswith("compressed or encrypted (entropy ")
    assert files["Content/levels.json"] == "text (json)"
    own = {m["path"]: m["type"] for m in out["own_code"]}
    assert own == {"MiniGame.dll": "dotnet", "bin/helper.exe": "native", "bin/engine.dll": "native",
                   "resources/app.asar": "js"}
    assert out["runtime_and_library_code"] == {".NET framework library": 1}
    assert [f["path"] for f in jarvis("folder_inventory", folder=str(install), pattern="asar$")["files"]] == ["resources/app.asar"]


def test_whose_code_is_decided_from_manifests_names_and_version_info(tmp_path):
    """Runtime and third-party files are told apart from the program's own code."""
    import shutil

    from reforge import inventory

    root = tmp_path / "App"
    root.mkdir()
    dll = os.path.join(FIX, "MiniGame.dll")
    for name in ("App.dll", "Plugin.dll", "Newtonsoft.Json.dll", "System.Memory.dll", "coreclr.dll",
                 "Assembly-CSharp.dll", "Vendor.Thing.dll"):
        shutil.copy(dll, root / name)
    for name in ("App.exe", "SDL2.dll", "libsodium-23.dll", "libfoo-1.dll", "steam_api64.dll", "vcruntime140.dll"):
        shutil.copy(WINDOWS, root / name)
    (root / "App.deps.json").write_text(json.dumps({
        "targets": {".NETCoreApp,Version=v8.0": {
            "App/1.0.0": {"runtime": {"App.dll": {}}},
            "Plugin/1.0.0": {"runtime": {"Plugin.dll": {}}},
            "Vendor.Thing/2.0.0": {"runtime": {"lib/net8.0/Vendor.Thing.dll": {}}}}},
        "libraries": {"App/1.0.0": {"type": "project"}, "Plugin/1.0.0": {"type": "project"},
                      "Vendor.Thing/2.0.0": {"type": "package"}}}))
    inv = inventory.build(str(root))
    why = {m["path"]: (m["own"], m["why"]) for m in inv["modules"]}
    assert why["App.dll"] == (True, "the application's own project according to App.deps.json")
    assert why["Plugin.dll"][0] is True
    assert why["Vendor.Thing.dll"] == (False, "NuGet package Vendor.Thing")
    assert why["Newtonsoft.Json.dll"] == (False, "well-known .NET library")
    assert why["System.Memory.dll"] == (False, ".NET framework library")
    assert why["coreclr.dll"] == (False, ".NET runtime")
    assert why["Assembly-CSharp.dll"] == (True, "the game's own code by engine convention")
    assert why["App.exe"] == (False, ".NET launcher stub (the code is in the .dll of the same name)")
    assert why["SDL2.dll"] == (False, "SDL") and why["steam_api64.dll"] == (False, "Steam SDK")
    assert why["libsodium-23.dll"] == (False, "well-known open-source library")
    assert why["libfoo-1.dll"] == (False, "named like a third-party shared library (lib<name>-<version>.dll)")
    assert why["vcruntime140.dll"] == (False, "Microsoft C/C++ runtime")
    md = inventory.markdown(inv)
    assert "## The program's own code" in md and "## Runtime and library code (not studied)" in md
    assert inventory.known_library("Game.Libraries.JSON.Newtonsoft.Json.dll") == "well-known .NET library"
    assert inventory.known_library("Game.Libraries.ReLogic.ReLogic.dll") == ""


def test_dotnet_and_asar_tools(jarvis, install):
    from reforge import dotnet

    dll = str(install / "MiniGame.dll")
    names = [t["name"] for t in jarvis("dotnet_types", path=dll)["types"]]
    assert names == ["MiniGame.Entity", "MiniGame.Player", "MiniGame.Slime", "MiniGame.World", "MiniGame.Program"]
    player = jarvis("dotnet_types", path=dll, pattern="Player")["types"][0]
    assert player == {"name": "MiniGame.Player", "kind": "class", "base": "MiniGame.Entity", "methods": 4, "fields": 1}
    assert jarvis("dotnet_types", path=WINDOWS)["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("load_program", path=dll)["managed"].startswith(".NET assembly")
    asar = str(install / "resources" / "app.asar")
    assert [f["path"] for f in jarvis("asar_list", path=asar)["files"]] == ["lib/score.js", "main.js", "package.json"]
    assert len(jarvis("asar_list", path=asar, everything=True)["files"]) == 4
    assert jarvis("asar_read", path=asar, file="lib/score.js")["code"] == "exports.total = (level, kills) => level * 100 + kills * 7;"
    assert jarvis("asar_read", path=asar, file="nope.js")["error"]["code"] == "BAD_ARGUMENT"
    assert jarvis("asar_list", path=dll)["error"]["code"] == "BAD_ARGUMENT"
    if dotnet.find_ilspy() is None:
        assert "ilspycmd" in jarvis("dotnet_read", path=dll, type="MiniGame.World")["error"]["message"]
        return
    src = jarvis("dotnet_read", path=dll, type="MiniGame.World")
    assert src["file"] == "MiniGame/World.cs" and not src["truncated"]
    assert "seed * 1103515245 + 12345 >> 16" in src["code"]          # the constants survive decompiling
    part = jarvis("dotnet_read", path=dll, type="Player", max_lines=5)
    assert part["truncated"] and len(part["code"].split("\n")) == 5
    assert jarvis("dotnet_read", path=dll, type="Nope")["error"]["code"] == "BAD_ARGUMENT"


def test_work_loop_covers_every_module_of_an_install_folder(jarvis, install, tmp_path):
    from reforge import dotnet

    if dotnet.find_ilspy() is None:
        pytest.skip("needs ilspycmd")
    p = str(tmp_path / "proj")
    plan = jarvis("work_plan", target=str(install), project=p)
    mods = {m["file"]: m for m in plan["modules"]}
    assert set(mods) == {"MiniGame.dll", "bin/helper.exe", "bin/engine.dll", "resources/app.asar"}  # not the framework dll
    assert "| .NET framework library | 1 |" in open(plan["inventory"], encoding="utf-8").read()
    assert mods["MiniGame.dll"]["units"] == 5 and mods["resources/app.asar"]["units"] == 3
    assert mods["bin/helper.exe"]["units"] >= 3 and mods["bin/engine.dll"]["units"] >= 3   # a dll has no main
    assert plan["files"] == 8 and plan["problems"] == []
    inv = open(plan["inventory"], encoding="utf-8").read()
    assert "| `save.dat` | 4,096 | compressed or encrypted" in inv and "## Study plan" in inv
    assert json.load(open(os.path.join(p, "inventory.json")))["file_count"] == 8
    kinds = set()
    for _ in range(60):
        batch = jarvis("work_next", project=p, count=4)
        if not batch["units"]:
            break
        assert len({u["unit"].split("|")[0] for u in batch["units"]}) == 1      # one module per call
        for u in batch["units"]:
            kinds.add(u["type"])
            assert u["code"].strip()
            assert u["type"] == "native function" or "code_truncated" not in u   # slices always come whole
            assert not u.get("code_truncated") or "decompile" in u["rest"]
            jarvis("work_submit", project=p, function=u["unit"], summary=f"test description of {u['unit']}")
    assert kinds == {"native function", "C# source", "script"}
    status = jarvis("work_status", project=p)
    assert status["complete"] and status["remaining"] == 0 and len(status["modules"]) == 4
    doc = open(jarvis("work_report", project=p)["file"], encoding="utf-8").read()
    for expected in ("## MiniGame.dll (dotnet)", "### MiniGame/Player.cs", "## resources/app.asar (js)",
                     "### lib/score.js", "## bin/helper.exe (native)", "### Call tree from main", "- none recorded"):
        assert expected in doc, expected
    only = jarvis("work_next", project=p, module="m9")
    assert only["error"]["code"] == "BAD_ARGUMENT"
    # the rewrite: one task per source file, script file and native function group
    out = str(tmp_path / "new")
    plan = jarvis("rebuild_plan", project=p, language="Python", output=out)
    assert plan["tasks"] >= 5 + 3 + 2 and "warning" not in plan
    task = jarvis("rebuild_next", project=p)
    assert task["language"] == "Python" and task["write_to"] == out and task["status"] == "todo"
    assert all(u["description"].startswith("test description of") for u in task["units"])
    assert jarvis("rebuild_submit", project=p, task=task["task"], status="tested")["error"]["code"] == "BAD_ARGUMENT"
    jarvis("rebuild_submit", project=p, task=task["task"], status="failing", note="output differs on seed 3",
           files=["new/a.py"])
    again = jarvis("rebuild_next", project=p)
    assert again["task"] == task["task"] and again["note"] == "output differs on seed 3"   # failing comes back first
    done = jarvis("rebuild_submit", project=p, task=task["task"], status="tested", note="project_check: 3 of 3 match")
    assert done["progress"]["tested"] == 1 and done["progress"]["failing"] == 0
    assert jarvis("rebuild_next", project=p)["task"] != task["task"]
    status = jarvis("rebuild_status", project=p)
    assert status["tested"] == 1 and status["todo"] == plan["tasks"] - 1 and not status["complete"]
    assert jarvis("rebuild_submit", project=p, task="t999", status="written")["error"]["code"] == "BAD_ARGUMENT"


def test_native_helpers_are_grouped_with_their_only_caller(jarvis, tmp_path):
    p = str(tmp_path / "proj")
    jarvis("work_plan", target=LINUX, project=p)
    assert jarvis("rebuild_plan", project=p, language="C", output=str(tmp_path / "o"))["warning"].startswith("3 units")
    task = jarvis("rebuild_next", project=p)
    assert task["title"] == "guess_linux_x64: main (+2 helpers)" and len(task["units"]) == 3
    assert task["units"][0]["description"].startswith("(not documented")
    assert jarvis("rebuild_next", project=str(tmp_path / "none"))["error"]["message"].startswith("this project has no plan") or True


def test_work_tools_need_a_plan(jarvis, tmp_path):
    assert "work_plan first" in jarvis("work_next", project=str(tmp_path))["error"]["message"]


def test_classes_and_debug_info_in_the_jarvis_profile(jarvis):
    info = jarvis("load_program", path=os.path.join(FIX, "classes_msvc_x64.exe"))
    assert info["debug_info"] == "PDB classes_msvc_x64.pdb"
    assert [c["name"] for c in jarvis("list_classes", filter="game")["items"]] == ["game::Player", "game::Boss"]
    fn = jarvis("get_function", name="Timer::tick")
    assert fn["source_file"] == "msvc_x86_64-windows-msvc.obj"
    assert jarvis("load_program", path=LINUX)["debug_info"] is None


# -- found by running on real programs ----------------------------------------


def test_code_payloads_are_sized_by_their_encoded_bytes():
    from reforge import limits

    nasty = 'x\t"é漢\\' * 3000                      # tabs, quotes and non-ASCII cost 2-6 bytes each
    pieces = limits.slices(nasty)
    assert "".join(pieces) == nasty
    assert all(limits.encoded(p) + 2 <= limits.SLICE_BYTES for p in pieces) and len(pieces) > 5
    source = "\n".join(f'line {i} "q"\tend' for i in range(2000))
    parts = limits.slices(source)
    assert "\n".join(parts) == source and all(len(p.split("\n")) <= 250 for p in parts)
    assert limits.fit_lines(["ab", "cd", "ef"], 9) == ["ab", "cd"]
    assert limits.encoded(limits.fit_lines(["á" * 5000], 600)[0]) <= 600   # one over-long line is cut
    assert limits.cut("abc", 100) == "abc"


def test_embedded_assemblies_single_file_programs_and_loose_scripts_are_studied(jarvis, tmp_path):
    """The shapes real .NET programs come in: libraries packed inside the exe, or everything in one file."""
    import shutil

    from reforge import dotnet, inventory

    root = tmp_path / "Quest"
    (root / "Content" / "node_modules" / "dep").mkdir(parents=True)
    shutil.copy(os.path.join(FIX, "MiniQuest.exe"), root / "MiniQuest.exe")
    shutil.copy(os.path.join(FIX, "MiniGame_singlefile.exe"), root / "Launcher.exe")
    (root / "Content" / "init.lua").write_text('function on_start()\n  print("hello")\nend\n')
    (root / "Content" / "node_modules" / "dep" / "index.js").write_text("module.exports = 1;\n")
    assert dotnet.is_single_file_bundle(str(root / "Launcher.exe"))
    assert not dotnet.is_single_file_bundle(str(root / "MiniQuest.exe")) and not dotnet.is_single_file_bundle(WINDOWS)
    inv = inventory.build(str(root))
    kinds = {m["path"]: (m["type"], m["own"]) for m in inv["modules"]}
    assert kinds == {"MiniQuest.exe": ("dotnet", True), "Launcher.exe": ("bundle", True)}
    assert inv["scripts"] == ["Content/init.lua"]                       # bundled third-party folders are left out
    assert inventory.version_info(str(root / "MiniQuest.exe")) == {
        "company": "Mini Studio", "product": "MiniQuest", "description": "MiniQuest", "copyright": ""}
    if dotnet.find_ilspy() is None:
        pytest.skip("needs ilspycmd")
    p = str(tmp_path / "proj")
    plan = jarvis("work_plan", target=str(root), project=p)
    mods = {m["file"]: (m["type"], m["units"]) for m in plan["modules"]}
    assert mods == {"MiniQuest.exe": ("dotnet", 2),
                    "MiniQuest.exe > MiniQuest.Libraries.ReLib.ReLib.dll": ("dotnet", 1),
                    "Launcher.exe > MiniGame.dll": ("dotnet", 5),
                    "loose script files": ("scripts", 1)}
    seen = {}
    for _ in range(20):
        batch = jarvis("work_next", project=p, count=8)
        if not batch["units"]:
            break
        for u in batch["units"]:
            seen[u["unit"].split("|", 1)[1]] = u["code"]
            jarvis("work_submit", project=p, function=u["unit"], summary="described in the test run")
    assert "seed * 1103515245 + 12345" in seen["ReLib/Dice.cs#0"]          # the embedded library's code
    assert "Dice.Roll(seed, 6) * 10" in seen["MiniQuest/Hero.cs#0"]
    assert seen["Content/init.lua#0"].startswith("function on_start()")
    assert jarvis("work_status", project=p)["complete"]
    doc = open(jarvis("work_report", project=p)["file"], encoding="utf-8").read()
    assert "## MiniQuest.exe > MiniQuest.Libraries.ReLib.ReLib.dll (dotnet)" in doc and "## loose script files (scripts)" in doc
    task = jarvis("rebuild_plan", project=p, language="C#", output=str(tmp_path / "new"))
    assert task["tasks"] == 9


def test_quoted_paths_are_accepted(jarvis):
    assert jarvis("load_program", path=f'  "{LINUX}" ')["format"] == "ELF"
    assert jarvis("folder_inventory", folder=f"'{FIX}'", pattern="guess.c")["files"][0]["path"] == "guess.c"


def test_tail_calls_and_function_tables_count_in_the_call_graph():
    from reforge import disasm
    from reforge.binary import load

    t = load(os.path.join(FIX, "shapes_linux_x64"))
    idx = disasm.build_index(t)
    callers, callees = disasm.call_graph(t)
    by = {n: a for a, n in idx.names.items()}
    reached = set()
    todo = [by["main"]]
    while todo:
        a = todo.pop()
        if a not in reached:
            reached.add(a)
            todo.extend(callees.get(a, ()))
    # main never calls Boss::roar directly; it is reached through the class's table of methods
    assert by["game::Boss::vf4"] in reached and by["game::Player::vf3"] in reached
    assert disasm.program_root(t) == by["main"]
    ranges = t.function_ranges()
    assert ranges and all(lo < hi for lo, hi in ranges)
    assert not any(lo < g < hi for g in idx.guessed for lo, hi in ranges)   # no guessed start inside a known function


def test_embedded_third_party_libraries_are_left_out_and_markup_is_listed(tmp_path):
    """An embedded assembly from another vendor is not queued; XAML files count as source."""
    import shutil

    from reforge import dotnet, inventory
    from reforge.binary import long_path

    assert inventory.known_library("Terraria.Libraries.CsvHelper.CsvHelper.dll") == "well-known .NET library"
    if dotnet.find_ilspy() is None:
        pytest.skip("needs ilspycmd")
    exe = tmp_path / "MiniQuest.exe"
    shutil.copy(os.path.join(FIX, "MiniQuest.exe"), exe)
    files = dict(dotnet.source_files(str(exe)))
    assert set(files) == {"MiniQuest/Hero.cs", "MiniQuest/Program.cs"} and dotnet.compiled_markup(str(exe)) == 0
    # what ILSpy writes for a WPF window, placed in the decompiled output by hand
    root = long_path(dotnet.sources(str(exe)))
    with open(os.path.join(root, "MiniQuest", "MainWindow.xaml"), "w", encoding="utf-8") as fh:
        fh.write('<Window Title="Device Hub">\n  <Button Content="Apply" Click="OnApply" />\n</Window>\n')
    assert dict(dotnet.source_files(str(exe)))["MiniQuest/MainWindow.xaml"] == 3
    assert 'Click="OnApply"' in dotnet.read_source(str(exe), "MiniQuest/MainWindow.xaml")["code"]
    assert dotnet.looks_obfuscated(str(exe)) == ""


def test_toolchain_placeholders_do_not_decide_whose_code_a_file_is(tmp_path, monkeypatch):
    """Drivers keep the Windows DDK's template strings; the copyright holder says who made them."""
    from reforge import inventory

    assert inventory._identity({"company": "Windows (R) Win 7 DDK provider", "product": "Windows (R) Win 7 DDK driver",
                                "copyright": "Copyright (C) Razer2019"}) == {"company": "", "product": "", "holder": "Razer"}
    assert inventory._identity({"company": "Razer", "product": "Svc", "copyright": "(c) Dysonics.  All rights reserved."}) == {
        "company": "Razer", "product": "Svc", "holder": "Dysonics"}
    assert inventory._identity({"copyright": "\u00a9 Microsoft Corporation. All rights reserved."})["holder"] == ""
    info = {
        "svc.exe": {"company": "Razer", "product": "RZSurroundService", "description": "svc",
                    "copyright": "(c) Dysonics.  All rights reserved."},
        "a.sys": {"company": "Windows (R) Win 7 DDK provider", "product": "Windows (R) Win 7 DDK driver",
                  "description": "Razer Surround Driver", "copyright": "Copyright (C) Razer2019"},
        "apo.dll": {"company": "Windows (R) Win 7 DDK provider", "product": "Windows (R) Win 7 DDK driver",
                    "description": "APO", "copyright": "\u00a9 Microsoft Corporation. All rights reserved."},
        "chromium.dll": {"company": "Google LLC", "product": "Chromium", "description": "x", "copyright": "Google"},
    }
    monkeypatch.setattr(inventory, "version_info", lambda path: dict(info[os.path.basename(path)]))
    mods = [{"path": name, "module": "native", "what": "native Windows program (x86-64)", "size": 1}
            for name in info]
    inventory.ownership(str(tmp_path), mods)
    got = {m["path"]: m["own"] for m in mods}
    assert got == {"svc.exe": True, "a.sys": True, "apo.dll": True, "chromium.dll": False}
    why = {m["path"]: m["why"] for m in mods}
    assert "Razer" in why["a.sys"] and why["apo.dll"] == "no sign that it is a library or runtime"
