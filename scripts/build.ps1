$ErrorActionPreference = "Stop"
function Run { & $args[0] $args[1..($args.Count-1)]; if ($LASTEXITCODE) { throw "failed: $args" } }
Set-Location "$PSScriptRoot\.."
if (-not (Test-Path .venv)) { Run py -3.12 -m venv .venv }
$py = ".\.venv\Scripts\python.exe"
Run $py -m pip install -r requirements-dev.txt
Run $py -m ruff check app tests main.py
Run $py -m mypy
Run $py -m pytest
Run $py spec\check_spec.py
Run $py -m PyInstaller --noconfirm --onedir --windowed --name SelwyGuard --add-data "rules;rules" --add-data "app\ui\assets;app\ui\assets" --add-data "app\database\migrations;app\database\migrations" main.py
$env:SELWY_GUARD_DATA = "$env:TEMP\sg-smoke"
$p = Start-Process .\dist\SelwyGuard\SelwyGuard.exe -ArgumentList "--smoke" -Wait -PassThru
if ($p.ExitCode) { throw "smoke test failed" }
