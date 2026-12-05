# Reviewer-path check: the suite must run from a bare interpreter with pytest, no editable install.
# Usage: powershell -NoProfile -File scripts/run_pythonpath_check.ps1
#   Optional: -Python <path to any python 3.11+>  (default: python on PATH)
# This creates a throwaway venv under the system temp dir, installs only the pinned runtime + test
# dependencies from PyPI, and runs the suite with PYTHONPATH set to the repository root. The transcript
# lands in docs/checks/pytest-pythonpath.log.
param([string]$Python = "python")

$ErrorActionPreference = "Continue"
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$log = Join-Path $root "docs/checks/pytest-pythonpath.log"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $log) | Out-Null
Set-Content -Path $log -Value "" -Encoding utf8

$venv = Join-Path ([System.IO.Path]::GetTempPath()) ("audit-catalog-review-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
& $Python -m venv $venv 2>&1 | Add-Content -Path $log -Encoding utf8
$venvPy = Join-Path $venv "Scripts/python.exe"
if (-not (Test-Path $venvPy)) { $venvPy = Join-Path $venv "bin/python" }

Add-Content -Path $log -Value ("PS> python -m venv " + $venv) -Encoding utf8
Add-Content -Path $log -Value "PS> pip install fastapi sqlalchemy pyyaml pytest alembic cryptography httpx hypothesis" -Encoding utf8
$deps = @("fastapi", "sqlalchemy", "pyyaml", "pytest", "alembic", "cryptography", "httpx", "hypothesis")
$out = & $venvPy -m pip install --disable-pip-version-check -q @deps 2>&1
$out | Add-Content -Path $log -Encoding utf8
Add-Content -Path $log -Value ("PIPEXITCODE=" + $LASTEXITCODE) -Encoding utf8

Add-Content -Path $log -Value "PS> PYTHONPATH=. python -m pytest -q" -Encoding utf8
$savedPath = $env:PYTHONPATH
$env:AUDIT_TEST_DATABASE_URL = $null
$env:AUDIT_DATABASE_URL = $null
$env:PYTHONPATH = "."
$testOut = & $venvPy -m pytest -q 2>&1
$code = $LASTEXITCODE
$env:PYTHONPATH = $savedPath
$testOut | Add-Content -Path $log -Encoding utf8
Add-Content -Path $log -Value ("EXITCODE=" + $code) -Encoding utf8
Write-Host ("PYTHONPATH run: EXITCODE=" + $code + "  log=" + $log)

Remove-Item -Recurse -Force $venv -ErrorAction SilentlyContinue
exit $code
