"""Watch a program while it runs: which functions fire, with what arguments.

Uses Frida (``pip install reforge[trace]``). This starts or attaches to a real
process, so use it only on software you are allowed to run and instrument.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

from .binary import Target, TargetError, load
from .disasm import build_index, function_bounds, resolve
from .project import _argv

AGENT = r"""
'use strict';
const cfg = %s;
function mainModule() {
  if (cfg.module) {
    const wanted = cfg.module.toLowerCase();
    const hit = Process.enumerateModules().find(m => m.name.toLowerCase() === wanted);
    if (hit) return hit;
  }
  return Process.mainModule || Process.enumerateModules()[0];
}
function findExport(name) {
  try { if (Module.getGlobalExportByName) return Module.getGlobalExportByName(name); } catch (e) {}
  try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
  return null;
}
function show(p) {
  // an argument is a number, or a pointer to text: try the text, fall back to the number
  try {
    if (p.compare(ptr(0x10000)) > 0) {
      const s = p.readUtf8String();
      if (s !== null && s.length >= 3 && /^[\x20-\x7e\t\r\n]+$/.test(s)) return JSON.stringify(s.slice(0, 80));
      const w = p.readUtf16String();
      if (w !== null && w.length >= 3 && /^[\x20-\x7e\t\r\n]+$/.test(w)) return "L" + JSON.stringify(w.slice(0, 80));
    }
  } catch (e) {}
  return p.toString();
}
const mod = mainModule();
const counts = {};
// totals are reported twice a second and again when the program exits, so a
// short-lived process still leaves an accurate count behind
setInterval(() => send({counts: counts}), 500);
function hook(label, address) {
  counts[label] = 0;
  try {
    Interceptor.attach(address, {
      onEnter(args) {
        counts[label]++;
        if (counts[label] > cfg.maxEvents) { this.skip = true; return; }
        this.a = [];
        for (let i = 0; i < cfg.nargs; i++) this.a.push(show(args[i]));
      },
      onLeave(ret) {
        if (this.skip) return;
        send({events: [{fn: label, args: this.a, ret: show(ret)}]});
      }
    });
    return null;
  } catch (e) { return String(e); }
}
const failed = [];
for (const f of cfg.functions) {
  const err = hook(f.name, mod.base.add(ptr(f.offset)));
  if (err) failed.push(f.name + ': ' + err);
}
for (const name of cfg.imports) {
  const p = findExport(name);
  const err = p ? hook(name, p) : 'not exported by any loaded library';
  if (err) failed.push(name + ': ' + err);
}
for (const name of ['exit', '_exit', '_Exit', 'ExitProcess', 'quick_exit']) {
  const p = findExport(name);
  if (!p) continue;
  try {
    Interceptor.attach(p, { onEnter() { send({counts: counts}); Thread.sleep(0.05); } });
  } catch (e) {}
}
send({ready: true, module: mod.name, base: mod.base.toString(), failed: failed});
rpc.exports = { counts() { return counts; } };
"""


def trace(command: str | list[str] = "", path: str = "", functions: list[str] | None = None,
          imports: list[str] | None = None, stdin: str = "", duration: float = 5.0,
          max_events: int = 40, nargs: int = 4, pid: int = 0) -> dict[str, Any]:
    try:
        import frida
    except ImportError as exc:
        raise TargetError("live tracing needs Frida: pip install frida") from exc
    import json

    functions = [str(f) for f in (functions or [])]
    imports = [str(i) for i in (imports or [])]
    if not functions and not imports:
        raise TargetError("name at least one function (from binary_functions) or import (e.g. fopen) to watch")
    if not command and not pid:
        raise TargetError("give command (a program to start) or pid (a running process to attach to)")
    argv = _argv(command) if command else []
    exe = path or (argv[0] if argv else "")
    hooks = []
    module = ""
    if functions:
        if not exe:
            raise TargetError("path is needed to look up function addresses when attaching by pid")
        t: Target = load(exe)
        idx = build_index(t)
        for ref in functions:
            start = function_bounds(t, resolve(t, ref))[0]
            hooks.append({"name": idx.names.get(start, f"sub_{start:x}"), "offset": hex(start - t.imagebase)})
        if pid or (argv and os.path.abspath(argv[0]) != t.path):
            module = os.path.basename(t.path)  # functions live in a DLL / shared library
    cfg = {"functions": hooks, "imports": imports, "module": module,
           "maxEvents": max(1, min(int(max_events), 500)), "nargs": max(0, min(int(nargs), 8))}
    device = frida.get_local_device()
    output: list[bytes] = []
    events: list[dict] = []
    info: dict[str, Any] = {}
    ready = threading.Event()
    gone = threading.Event()

    def on_output(opid, fd, data):
        if data:
            output.append(data)

    def on_message(msg, _data):
        if msg.get("type") == "send":
            payload = msg["payload"]
            if payload.get("ready"):
                info.update(payload)
                ready.set()
            events.extend(payload.get("events", []))
            if "counts" in payload:
                info["counts"] = payload["counts"]
        elif msg.get("type") == "error":
            info.setdefault("script_errors", []).append(msg.get("description", "error"))
            ready.set()

    device.on("output", on_output)
    spawned = None
    try:
        if pid:
            target_pid = int(pid)
        else:
            try:
                spawned = target_pid = device.spawn(argv, stdio="pipe")
            except Exception as exc:
                raise TargetError(f"could not start {argv[0]!r}: {exc}") from exc
        try:
            session = device.attach(target_pid)
        except Exception as exc:
            raise TargetError(
                f"could not attach to process {target_pid}: {exc}. Attaching can need administrator "
                "rights, and protected processes refuse it."
            ) from exc
        session.on("detached", lambda *a: gone.set())
        script = session.create_script(AGENT % json.dumps(cfg))
        script.on("message", on_message)
        script.load()
        ready.wait(10)
        if spawned is not None:
            device.resume(spawned)
            if stdin:
                time.sleep(0.2)
                device.input(spawned, stdin.encode())
        gone.wait(max(0.2, min(float(duration), 600.0)))
        if not gone.is_set():
            try:
                info["counts"] = script.exports_sync.counts()
            except Exception:
                pass
        time.sleep(0.2)  # let the last messages arrive
    finally:
        try:
            device.off("output", on_output)
        except Exception:
            pass
        if spawned is not None:
            try:
                device.kill(spawned)
            except Exception:
                pass  # already exited
        elif pid:
            try:
                session.detach()
            except Exception:
                pass
    counts: dict[str, int] = dict(info.get("counts") or {})
    seen: dict[str, int] = {}
    for e in events:
        seen[e["fn"]] = seen.get(e["fn"], 0) + 1
    for name, n in seen.items():  # a recorded call certainly happened
        counts[name] = max(counts.get(name, 0), n)
    for h in hooks:
        counts.setdefault(h["name"], 0)
    for name in imports:
        counts.setdefault(name, 0)
    text = b"".join(output).decode("utf-8", "replace")
    result: dict[str, Any] = {
        "process": "attached to running process" if pid else
                   ("exited during the trace" if gone.is_set() else f"stopped after {duration}s"),
        "module": info.get("module"),
        "calls": counts,
        "never_called": sorted(k for k, v in counts.items() if not v),
        "events": events[:400],
        "events_note": f"first {cfg['maxEvents']} calls per function are recorded in full; "
                       "arguments are the first %d machine words, shown as text when they point to text"
                       % cfg["nargs"],
    }
    if info.get("failed"):
        result["could_not_hook"] = info["failed"]
    if info.get("script_errors"):
        result["script_errors"] = info["script_errors"]
    if text:
        result["program_output"] = text[-1500:]
    return result
