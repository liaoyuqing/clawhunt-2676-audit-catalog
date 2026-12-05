# Real check runner: every command below is executed and its real output captured.
# Usage:
#   powershell -NoProfile -File scripts/run_checks.ps1 -Sqlite
#   powershell -NoProfile -File scripts/run_checks.ps1 -Pg      (needs scripts/.env.local, see README)
param([switch]$Sqlite, [switch]$Pg)

$ErrorActionPreference = "Continue"
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$here = Split-Path -Parent $PSScriptRoot
Set-Location $here
$checks = Join-Path $here "docs/checks"
New-Item -ItemType Directory -Force -Path $checks | Out-Null

# Local secrets live in scripts/.env.local (git-ignored) so no credential is ever written to the repo or the logs.
$envFile = Join-Path $PSScriptRoot ".env.local"
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match "^\s*([A-Z_]+)\s*=\s*(.+?)\s*$") {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], "Process")
        }
    }
}

function Step([string]$log, [string]$label, [string[]]$argv) {
    $out = @("PS> python " + ($argv -join " "))
    $out += & python @argv 2>&1
    $code = $LASTEXITCODE
    $out += ("EXITCODE=" + $code)
    Add-Content -Path $log -Value $out -Encoding utf8
    Write-Host ("EXITCODE=" + $code + "  <- " + $label)
}

if ($Sqlite) {
    if (-not $Pg) { [Environment]::SetEnvironmentVariable("AUDIT_TEST_DATABASE_URL", $null, "Process") }
    $log = Join-Path $checks "pytest-sqlite.log"
    Set-Content -Path $log -Value "" -Encoding utf8
    Step $log "pytest on SQLite" @("-m", "pytest", "-v", "--no-header", "-p", "no:warnings")

    # The upsert question, isolated: the conflict target on SQLite, the unique index, and a real
    # two-session overlap -- all on SQLite, nothing skipped.
    $upsertLog = Join-Path $checks "pytest-sqlite-upsert.log"
    Set-Content -Path $upsertLog -Value "" -Encoding utf8
    Step $upsertLog "upsert + overlap on SQLite" @("-m", "pytest", "tests/test_upsert_dialect.py", "tests/test_concurrency.py", "-v", "--no-header", "-p", "no:warnings")

    # Data at rest, isolated: the same suite runs on SQLite and on PostgreSQL, nothing skipped.
    $privacyLog = Join-Path $checks "pytest-privacy-at-rest.log"
    Set-Content -Path $privacyLog -Value "" -Encoding utf8
    Step $privacyLog "encryption at rest on SQLite" @("-m", "pytest", "tests/test_privacy_at_rest.py", "-v", "--no-header", "-p", "no:warnings")

    # Catalog sync safety, isolated: default keeps rows, opt-in soft-delete reports first, all-or-nothing.
    $syncLog = Join-Path $checks "pytest-catalog-sync.log"
    Set-Content -Path $syncLog -Value "" -Encoding utf8
    Step $syncLog "catalog sync safety on SQLite" @("-m", "pytest", "tests/test_catalog_sync_safety.py", "tests/test_catalog_yaml.py", "-v", "--no-header", "-p", "no:warnings")

}

if ($Pg) {
    if (-not $env:AUDIT_TEST_DATABASE_URL) { Write-Host "AUDIT_TEST_DATABASE_URL is not set (scripts/.env.local)"; exit 3 }
    if (-not $env:AUDIT_DATABASE_URL) { Write-Host "AUDIT_DATABASE_URL is not set (scripts/.env.local)"; exit 3 }

    $log = Join-Path $checks "pytest-pg16.log"
    Set-Content -Path $log -Value "" -Encoding utf8
    Step $log "pytest on PostgreSQL 16" @("-m", "pytest", "-v", "--no-header", "-p", "no:warnings")

    $dbLog = Join-Path $checks "alembic-pg16.log"
    Set-Content -Path $dbLog -Value "" -Encoding utf8
    Step $dbLog "alembic upgrade head" @("-m", "alembic", "upgrade", "head")
    Step $dbLog "alembic downgrade base" @("-m", "alembic", "downgrade", "base")
    Step $dbLog "alembic upgrade head (again)" @("-m", "alembic", "upgrade", "head")
    Step $dbLog "alembic current" @("-m", "alembic", "current")
    Step $dbLog "alembic check (schema drift)" @("-m", "alembic", "check")

    $cliLog = Join-Path $checks "cli-load-pg16.log"
    Set-Content -Path $cliLog -Value "" -Encoding utf8
    Step $cliLog "cli check" @("-m", "audit_catalog.cli", "check")
    Step $cliLog "cli load" @("-m", "audit_catalog.cli", "load",
        "--org", "11111111-1111-4111-8111-111111111111",
        "--site", "22222222-2222-4222-8222-222222222222",
        "--actor", "33333333-3333-4333-8333-333333333333")
    Step $cliLog "cli load (idempotent rerun)" @("-m", "audit_catalog.cli", "load",
        "--org", "11111111-1111-4111-8111-111111111111",
        "--site", "22222222-2222-4222-8222-222222222222",
        "--actor", "33333333-3333-4333-8333-333333333333")
}

$demoLog = Join-Path $checks "ac-runtime.log"
Set-Content -Path $demoLog -Value "" -Encoding utf8
Step $demoLog "AC evidence" @("scripts/demo_ac.py")
