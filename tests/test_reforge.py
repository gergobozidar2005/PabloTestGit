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


def run(name, **args):
    text, is_error = call(name, args)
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
    assert names == list(TOOLS) and len(names) == 15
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
