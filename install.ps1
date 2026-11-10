# Set up reforge in a private environment and print the OpenJarvis entry.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = if ($env:PYTHON) { $env:PYTHON } else { "python" }
& $py -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.10 or newer is required. Install it from python.org and tick 'Add to PATH'." }
if (-not (Test-Path .venv)) { & $py -m venv .venv }
$venv = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $venv -m pip install --quiet --upgrade pip
& $venv -m pip install --quiet -e ".[all]"
if ($LASTEXITCODE -ne 0) { throw "Installation failed. See the messages above." }
Write-Host ""
& $venv -m reforge doctor
Write-Host ""
Write-Host "Save the following as mcp-servers.json next to your OpenJarvis config.toml"
Write-Host "(usually $env:USERPROFILE\.openjarvis\):"
& $venv -m reforge jarvis-config
