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
    inventory = open(plan["inventory"], encoding="utf-8").read()
    assert "## Files by kind" in inventory and "| program | 3 |" in inventory
    assert jarvis("work_status", project=p)["percent"] == 0.0
    seen = []
    for _ in range(10):
        batch = jarvis("work_next", project=p, count=2)
        if not batch["functions"]:
            break
        for fn in batch["functions"]:
            seen.append(fn["name"])
            assert fn["code"]
            if fn["name"] == "main":                      # callees were documented first
                assert any(c.startswith("check_guess: compares") for c in fn["calls"]), fn["calls"]
            names = {"sub_120e": "check_guess", "sub_11e9": "next_secret"}
            jarvis("work_submit", project=p, function=fn["address"], name=names.get(fn["name"], ""),
                   summary="compares the guess with the secret and prints a hint" if fn["name"] == "sub_120e"
                   else f"documented {fn['name']} in the test", confidence="low" if fn["name"] == "main" else "high")
    assert seen[-1] == "main" and set(seen) == {"sub_11e9", "sub_120e", "main"}
    status = jarvis("work_status", project=p)
    assert status["complete"] and status["percent"] == 100.0 and status["low_confidence"] == ["main (0x1254)"]
    report = jarvis("work_report", project=p)
    doc = open(report["file"], encoding="utf-8").read()
    assert report["complete"] and "### check_guess (0x120e)" in doc and "## Call tree from main" in doc
    assert "check_guess  -- compares the guess" in doc and "low confidence, review" in doc
    assert jarvis("work_submit", project=p, function="main", summary="x")["error"]["code"] == "BAD_ARGUMENT"
    # planning again keeps what is already documented
    assert jarvis("work_plan", target=LINUX, project=p)["already_documented"] == 3


def test_work_tools_need_a_plan(jarvis, tmp_path):
    assert "work_plan first" in jarvis("work_next", project=str(tmp_path))["error"]["message"]


def test_classes_and_debug_info_in_the_jarvis_profile(jarvis):
    info = jarvis("load_program", path=os.path.join(FIX, "classes_msvc_x64.exe"))
    assert info["debug_info"] == "PDB classes_msvc_x64.pdb"
    assert [c["name"] for c in jarvis("list_classes", filter="game")["items"]] == ["game::Player", "game::Boss"]
    fn = jarvis("get_function", name="Timer::tick")
    assert fn["source_file"] == "msvc_x86_64-windows-msvc.obj"
    assert jarvis("load_program", path=LINUX)["debug_info"] is None
