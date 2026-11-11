"""End-to-end tests against two small programs built from tests/fixtures/guess.c."""

import json
import os
import struct
import subprocess
import sys
import zlib

import pytest

from reforge import assets, project
from reforge.binary import load
from reforge.tools import TOOLS, call

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
LINUX = os.path.join(FIX, "guess_linux_x64")
WINDOWS = os.path.join(FIX, "guess_windows_x64.exe")


def run(tool_name, **args):
    text, is_error = call(tool_name, args)
    assert not is_error, text
    try:
        return json.loads(text)
    except ValueError:
        return text


@pytest.mark.parametrize("path,fmt", [(LINUX, "elf"), (WINDOWS, "pe")])
def test_triage(path, fmt):
    info = run("binary_triage", path=path)
    assert info["format"] == fmt and info["arch"] == "x86_64" and info["bits"] == 64
    assert not info["packing"]["likely_packed"]
    assert "console" in info["capabilities"]


def test_stripped_linux_main_is_found():
    summary = run("binary_function", path=LINUX, function="main")
    assert "Guess the number (1-100), seed %u\n" in summary["strings"]
    assert {"atoi@stub", "fgets@stub", "strncmp@stub"} <= set(summary["calls"])


@pytest.mark.parametrize("path", [LINUX, WINDOWS])
def test_string_leads_to_the_function_that_uses_it(path):
    refs = run("binary_xrefs", path=path, target="Too low")
    assert len(refs["references"]) == 1
    fn = refs["references"][0]["in_function"]
    summary = run("binary_function", path=path, function=fn)
    assert set(summary["strings"]) == {"Too low!", "Too high!", "Correct! You win."}
    assert any("puts" in c for c in summary["calls"])
    assert len(summary["called_by"]) == 1


def test_import_xrefs_are_not_duplicated():
    refs = run("binary_xrefs", path=LINUX, target="puts")
    sites = [r["from"] for r in refs["references"]]
    assert len(sites) == len(set(sites)) == 5


def test_disassembly_names_calls_and_strings():
    text = run("binary_disassemble", path=LINUX, function="main")
    assert "'Guess the number" in text and "fgets@stub" in text
    paged = run("binary_disassemble", path=LINUX, function="main", limit=5)
    assert "showing 1-5 of" in paged and len(paged.splitlines()) == 6


def test_strings_filter_and_referenced_only():
    out = run("binary_strings", path=WINDOWS, pattern="score", referenced_only=True)
    assert [s["text"] for s in out["strings"]] == ["Score: %d tries\n"]


def test_functions_sorted_by_strings_puts_program_logic_first():
    out = run("binary_functions", path=WINDOWS, sort="strings", limit=2)
    assert out["functions"][0]["strings"] >= out["functions"][1]["strings"] >= 3


def test_bytes_and_bad_input_are_reported_not_raised():
    assert "7f 45 4c 46" not in run("binary_bytes", path=LINUX, address="0x2004", length=16)
    assert "Too low!" in run("binary_bytes", path=LINUX, address="0x2004", length=16)
    for name, args in (
        ("binary_triage", {"path": "/no/such/file"}),
        ("binary_triage", {"path": os.path.join(FIX, "guess.c")}),
        ("binary_function", {"path": LINUX, "function": "nope"}),
        ("binary_xrefs", {"path": LINUX}),
        ("no_such_tool", {}),
    ):
        text, is_error = call(name, args)
        assert is_error and text


def test_decompile_when_a_backend_is_installed():
    from reforge import decompile

    if not any(decompile.backends().values()):
        text, is_error = call("binary_decompile", {"path": LINUX, "function": "main"})
        assert is_error and "pip install angr" in text
        return
    code = run("binary_decompile", path=LINUX, function="main")
    assert "fgets(" in code and '"quit"' in code


def _png():
    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\0\0")) + chunk(b"IEND", b"")


def test_carve_finds_and_extracts_embedded_files(tmp_path):
    png = _png()
    blob = tmp_path / "data.bin"
    blob.write_bytes(b"A" * 100 + png + b"B" * 50 + b"SQLite format 3\x00" + b"C" * 20 + b"\x89PNG\r\n\x1a\njunk")
    out = assets.carve(str(blob), extract_to=str(tmp_path / "out"))
    assert out["found"] == {"png": 1, "sqlite": 1}  # the second PNG signature is not a real file
    assert out["extracted"] == ["00000064.png"]
    assert (tmp_path / "out" / "00000064.png").read_bytes() == png


def test_scan_recognises_engines(tmp_path):
    (tmp_path / "Game_Data" / "Managed").mkdir(parents=True)
    (tmp_path / "Game_Data" / "Managed" / "Assembly-CSharp.dll").write_bytes(b"MZ\x90\x00")
    (tmp_path / "Game.exe").write_bytes(open(WINDOWS, "rb").read())
    out = assets.scan(str(tmp_path))
    assert [e["engine"] for e in out["engines"]] == ["Unity (Mono)"]
    assert out["executables"][0]["file"] == "Game.exe"
    assert assets.scan(FIX)["engines"][0]["engine"].startswith("none recognised")


def test_study_writes_a_dossier(tmp_path):
    out = run("project_study", target=WINDOWS, project=str(tmp_path))
    dossier = open(out["dossier"], encoding="utf-8").read()
    assert "Guess the number" in dossier and "Too high!" in dossier
    assert out["summary"]["format"] == "pe x86_64"
    assert json.load(open(out["study_json"]))["function_count"] == out["summary"]["functions"]


def test_evidence_round_trip(tmp_path):
    p = str(tmp_path)
    run("evidence_add", project=p, claim="Secret is an LCG of the seed", evidence="sub_11e9", confidence="high")
    run("evidence_add", project=p, claim="quit exits with code 2", evidence="main 0x131d", topic="exit codes")
    assert run("evidence_list", project=p)["count"] == 2
    assert run("evidence_list", project=p, query="LCG")["notes"][0]["id"] == 1
    text, is_error = call("evidence_add", {"project": p, "claim": "x", "evidence": " "})
    assert is_error


GOOD = """import sys
seed = int(sys.argv[1]) if len(sys.argv) > 1 else 7
secret = ((seed * 1103515245 + 12345) & 0xFFFFFFFF) >> 16
secret = secret % 100 + 1
print(f"Guess the number (1-100), seed {seed}")
score = 0
for line in sys.stdin:
    if line.startswith("quit"):
        print("Bye."); sys.exit(2)
    score += 1
    try: g = int(line.split()[0])
    except (ValueError, IndexError): g = 0
    if g < secret: print("Too low!")
    elif g > secret: print("Too high!")
    else:
        print("Correct! You win."); print(f"Score: {score} tries"); sys.exit(0)
print("No more input."); sys.exit(1)
"""


def test_check_reports_matches_and_differences(tmp_path):
    good = tmp_path / "good.py"
    good.write_text(GOOD)
    bad = tmp_path / "bad.py"
    bad.write_text(GOOD.replace("Too low!", "Too small!"))
    cases = [{"name": "quit", "stdin": "quit\n"}, {"name": "low", "args": ["3"], "stdin": "0\n"}]
    same = project.check([sys.executable, str(good)], [sys.executable, str(good)], cases, project=str(tmp_path))
    assert same["all_match"] and same["passed"] == 2 and (tmp_path / "check.json").exists()
    diff = project.check([sys.executable, str(good)], [sys.executable, str(bad)], cases)
    assert diff["passed"] == 1
    failed = diff["results"][1]
    assert not failed["match"] and "+Too small!" in failed["output_diff"]
    broken = project.check([sys.executable, str(good)], ["/no/such/program"], cases[:1])
    assert "could not start" in broken["results"][0]["rebuild_error"]


@pytest.mark.skipif(sys.platform != "linux" or os.uname().machine != "x86_64", reason="runs the Linux fixture")
def test_check_against_the_real_original(tmp_path):
    """The full loop: a rebuild written from the study matches the compiled original."""
    rebuild = tmp_path / "rebuild.py"
    rebuild.write_text(GOOD)
    cases = [
        {"args": [], "stdin": "50\n25\n"},
        {"args": ["3"], "stdin": "quit\n"},
        {"args": ["12345"], "stdin": "".join(f"{n}\n" for n in range(1, 101))},
    ]
    out = project.check([LINUX], [sys.executable, str(rebuild)], cases)
    assert out["all_match"], out


def test_server_speaks_mcp_over_stdio():
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "binary_triage", "arguments": {"path": LINUX}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "binary_triage", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "nope"},
    ]
    payload = "".join(json.dumps(m) + "\n" for m in msgs) + "not json\n"
    proc = subprocess.run([sys.executable, "-m", "reforge", "mcp"], input=payload.encode(),
                          capture_output=True, timeout=120)
    replies = [json.loads(line) for line in proc.stdout.decode("ascii").splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3, 4, 5, None]
    assert replies[0]["result"]["protocolVersion"] == "2025-03-26"
    names = [t["name"] for t in replies[1]["result"]["tools"]]
    assert names == list(TOOLS) and len(names) == 32
    assert all(t["inputSchema"]["type"] == "object" and t["description"] for t in replies[1]["result"]["tools"])
    assert json.loads(replies[2]["result"]["content"][0]["text"])["format"] == "elf"
    assert replies[3]["result"]["isError"] is True
    assert replies[4]["error"]["code"] == -32601 and replies[5]["error"]["code"] == -32700


def test_target_cache_reloads_when_the_file_changes(tmp_path):
    copy = tmp_path / "prog"
    copy.write_bytes(open(LINUX, "rb").read())
    first = load(str(copy))
    assert load(str(copy)) is first
    os.utime(copy, (1, 1))
    assert load(str(copy)) is not first


# -- 0.2: naming, brief, screenshots, tracing, Ghidra -------------------------


def test_windows_main_is_found_from_the_startup_code():
    summary = run("binary_function", path=WINDOWS, function="main")
    assert "Guess the number (1-100), seed %u\n" in summary["strings"]


def test_rename_is_saved_and_used_everywhere():
    out = run("binary_rename", path=LINUX, function="sub_120e", name="check_guess", note="prints the hint")
    assert out == {"address": "0x120e", "was": "sub_120e", "now": "check_guess", "named_so_far": 1}
    assert "check_guess" in run("binary_function", path=LINUX, function="main")["calls"]
    assert "; check_guess" in run("binary_disassemble", path=LINUX, function="main")
    assert run("binary_function", path=LINUX, function="check_guess")["address"] == "0x120e"
    from reforge import binary

    binary._CACHE.clear()  # a new session reads the name back from disk
    assert run("binary_functions", path=LINUX, pattern="check")["functions"][0]["name"] == "check_guess"
    for bad in ("has space", "sub_1234", "main"):
        text, is_error = call("binary_rename", {"path": LINUX, "function": "sub_11e9", "name": bad})
        assert is_error, bad
    assert run("binary_rename", path=LINUX, function="check_guess", name="")["now"] == "sub_120e"
    assert "sub_120e" in run("binary_function", path=LINUX, function="main")["calls"]


def test_brief_writes_a_draft_specification(tmp_path):
    run("binary_rename", path=LINUX, function="sub_11e9", name="next_secret")
    text = run("project_brief", target=LINUX, project=str(tmp_path))
    assert (tmp_path / "brief.md").read_text(encoding="utf-8") in text
    for expected in ("## Call map from main", "### main (0x1254", "### next_secret (0x11e9",
                     "### sub_120e (0x120e", "'Too low!'", "## Still unknown",
                     "unnamed functions: sub_120e", "## Specification (fill this in)"):
        assert expected in text, expected
    assert "3 of 17 functions" in text


def test_brief_focus_selects_by_string_and_rejects_no_match(tmp_path):
    text = run("project_brief", target=WINDOWS, project=str(tmp_path), focus="too low", max_functions=2)
    assert "'Too low!'" in text and "### main (0x140001000" in text
    out, is_error = call("project_brief", {"target": WINDOWS, "project": str(tmp_path), "focus": "zzzz"})
    assert is_error and "binary_strings" in out


def test_visual_check_scores_and_locates_differences(tmp_path):
    Image = pytest.importorskip("PIL.Image")
    a = Image.new("RGB", (200, 100), (0, 0, 128))
    a.save(tmp_path / "a.png")
    same = run("visual_check", original=str(tmp_path / "a.png"), rebuild=str(tmp_path / "a.png"))
    assert same["match"] and same["verdict"] == "identical" and same["worst_regions"] == []
    b = a.copy()
    b.paste((255, 0, 0), (150, 50, 200, 100))  # bottom-right quarter of the right half
    b.save(tmp_path / "b.png")
    diff = run("visual_check", original=str(tmp_path / "a.png"), rebuild=str(tmp_path / "b.png"),
               out=str(tmp_path / "sheet"), grid=2)
    assert not diff["match"] and diff["pixels_different"] == 0.125
    assert diff["changed_area"] == [150, 50, 200, 100]
    worst = diff["worst_regions"][0]
    assert (worst["row"], worst["column"], worst["different"]) == (2, 2, 0.5)
    assert worst["average_colour"]["original"] == "#000080"
    assert Image.open(diff["diff_image"]).size == (620, 100)
    a.resize((100, 50)).save(tmp_path / "small.png")
    sized = run("visual_check", original=str(tmp_path / "a.png"), rebuild=str(tmp_path / "small.png"))
    assert not sized["match"] and "sizes differ" in sized["size_note"]
    text, is_error = call("visual_check", {"original": str(tmp_path / "a.png"), "rebuild": "/no/file.png"})
    assert is_error and "rebuild image" in text


@pytest.mark.skipif(sys.platform != "linux" or os.uname().machine != "x86_64", reason="runs the Linux fixture")
def test_trace_records_calls_arguments_and_results():
    pytest.importorskip("frida")
    out = run("trace_run", command=f"{LINUX} 3", functions=["sub_120e", "sub_11e9"],
              imports=["strncmp", "fopen"], stdin="50\n10\nquit\n", duration=5, nargs=2)
    assert out["calls"] == {"sub_120e": 2, "sub_11e9": 1, "strncmp": 3, "fopen": 0}
    assert out["never_called"] == ["fopen"]
    events = [(e["fn"], e["args"], e["ret"]) for e in out["events"]]
    assert ("sub_11e9", ["0x3", "0x3"], "0x10") in events          # secret for seed 3 is 16
    assert ("sub_120e", ["0x10", "0x32"], "0x1") in events         # guess 50 is too high
    assert ("strncmp", ['"quit\\n"', '"quit"'], "0x0") in events
    assert out["program_output"].endswith("Bye.\n")


def test_trace_rejects_bad_requests_without_starting_anything():
    pytest.importorskip("frida")
    for args in ({"command": LINUX}, {"functions": ["main"]}, {"command": LINUX, "functions": ["nope"]}):
        text, is_error = call("trace_run", args)
        assert is_error and text


@pytest.mark.skipif(not os.environ.get("GHIDRA_INSTALL_DIR"), reason="needs Ghidra")
def test_ghidra_backend_uses_reforge_names():
    run("binary_rename", path=LINUX, function="sub_120e", name="check_guess")
    code = run("binary_decompile", path=LINUX, function="main", backend="ghidra")
    assert "decompiled by ghidra" in code and "check_guess(" in code
    assert "sub_11e9(" in code and "FUN_" not in code and "g_401c" in code


# -- 0.3: classification, C++ classes, debug information ----------------------

SHAPES = os.path.join(FIX, "shapes_linux_x64")
MSVC = os.path.join(FIX, "classes_msvc_x64.exe")


def test_overview_separates_program_code_from_runtime():
    out = run("binary_overview", path=LINUX)
    assert out["by_kind"]["program"]["functions"] == 3
    assert out["by_kind"]["runtime"]["functions"] >= 10 and "C runtime" in out["libraries"]
    own = run("binary_functions", path=LINUX, kind="program")["functions"]
    assert {f["name"] for f in own} == {"main", "sub_11e9", "sub_120e"}
    win = run("binary_overview", path=WINDOWS)
    assert win["by_kind"]["program"]["functions"] <= 6 and win["functions"] > 100


def test_cpp_classes_itanium_abi():
    out = run("binary_classes", path=SHAPES, pattern="game|Timer")
    classes = {c["name"]: c for c in out["classes"]}
    assert list(classes) == ["Timer", "game::Entity", "game::Player", "game::Boss"]  # bases first
    assert classes["game::Player"]["bases"] == ["game::Entity"]
    assert classes["game::Boss"]["bases"] == ["game::Player"]
    boss = [m.split(" (")[0] for m in classes["game::Boss"]["vtables"][0]["methods"]]
    player = [m.split(" (")[0] for m in classes["game::Player"]["vtables"][0]["methods"]]
    assert len(boss) == 5 and len(player) == 4
    assert boss[3] == player[3] == "3: game::Player::vf3"        # damage() is inherited, not overridden
    assert boss[2] == "2: game::Boss::vf2" and boss[4] == "4: game::Boss::vf4"
    assert len(classes["Timer"]["vtables"][0]["methods"]) == 1    # the table ends where the next object begins
    # virtual methods are functions even though nothing calls them directly
    assert run("binary_function", path=SHAPES, function="game::Boss::vf4")["strings"] == ["ROAR"]


def test_cpp_classes_microsoft_abi_and_pdb_names():
    out = run("binary_classes", path=MSVC)
    classes = {c["name"]: c for c in out["classes"]}
    assert classes["game::Boss"]["bases"] == ["game::Player", "game::Entity"]
    methods = [m.split(" (")[0] for m in classes["game::Boss"]["vtables"][0]["methods"]]
    assert methods == ["0: game::Boss::update", "1: game::Player::damage", "2: game::Boss::roar"]  # names from the PDB
    names = {f["name"] for f in run("binary_functions", path=MSVC)["functions"]}
    assert {"mainCRTStartup", "Timer::tick", "game::Player::update"} <= names


def test_pdb_is_ignored_when_missing_or_damaged(tmp_path):
    import shutil

    shutil.copy(MSVC, tmp_path / "a.exe")
    assert "Timer::vf0" in json.dumps(run("binary_classes", path=str(tmp_path / "a.exe")))
    shutil.copy(MSVC, tmp_path / "b.exe")
    (tmp_path / "b.pdb").write_bytes(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00" + b"\xff" * 200)
    assert "Timer::vf0" in json.dumps(run("binary_classes", path=str(tmp_path / "b.exe")))


def test_no_classes_in_a_c_program():
    out = run("binary_classes", path=LINUX)
    assert out["classes"] == [] and "no classes found" in out["note"]
