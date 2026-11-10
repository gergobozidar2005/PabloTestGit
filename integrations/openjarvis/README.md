# OpenJarvis setup

1. Run `reforge jarvis-config` and save its output as `mcp-servers.json` in the
   same folder as your OpenJarvis `config.toml` (`~/.openjarvis/`). That output
   contains the full path of your Python, which is safer than the plain
   `"python"` in the sample file here.
2. Add to `config.toml`:

   ```toml
   [tools.mcp]
   enabled = true
   servers = "mcp-servers.json"
   ```

3. Restart Jarvis.

To use Ghidra, set `GHIDRA_INSTALL_DIR` in the environment Jarvis starts from
(on Windows: System Properties, Environment Variables), then restart Jarvis.

`mcp-servers.with-rea-and-craft.example.json` shows how to add REA and Craft
Anything beside reforge. Replace the paths and the `include_tools` lists with
real values first: list each server's tool names with its own CLI, pick the few
you need, and put them in `include_tools`. Loading all of their tools at once
gives a local model too many choices. Those two entries have not been tested
here.

If the tools do not appear, run `python -m reforge mcp` in a terminal: it
should start and wait silently. An import error there means reforge is not
installed in that Python.
