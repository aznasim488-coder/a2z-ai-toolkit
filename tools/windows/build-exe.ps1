#Requires -Version 5.1
<#
.SYNOPSIS
  Package A2Z Ai Toolkit Desktop GUI into a standalone Windows .exe bundle.
.DESCRIPTION
  Validates config.local.json (ensuring ONLY the public Supabase anon key is included
  and refusing any service_role secret key), then builds dist\A2Z-Ai-Toolkit\A2Z-Ai-Toolkit.exe
  using PyInstaller without bundling .env.admin, admin_users.py, logs, or local reports.
#>
[CmdletBinding()]
param(
    [switch]$Console,
    [switch]$AllowUnconfigured
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $repoRoot
try {
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        throw "Python 3.10+ is required to build A2Z-Ai-Toolkit.exe."
    }
    $python = (Get-Command python -ErrorAction Stop).Source

    $configPath = Join-Path $repoRoot "config.local.json"
    if (-not (Test-Path -LiteralPath $configPath)) {
        if (-not $AllowUnconfigured) {
            throw "config.local.json not found. Create config.local.json with supabase_url and supabase_anon_key before building the client .exe (see docs/AUTH-AND-EXE.md)."
        }
        Write-Warning "Building without config.local.json (-AllowUnconfigured). Distribute config.local.json beside A2Z-Ai-Toolkit.exe."
    } else {
        & $python -c "from pathlib import Path; import auth_service; cfg = auth_service.load_client_config(Path('.')); assert cfg is not None, 'Missing supabase_url or supabase_anon_key'"
        if ($LASTEXITCODE -ne 0) {
            throw "config.local.json validation failed. Ensure it contains only supabase_url and your public supabase_anon_key (never service_role)."
        }
    }

    $hasPyWebview = & $python -c "import importlib.util; print('1' if importlib.util.find_spec('webview') else '0')"
    if ($hasPyWebview.Trim() -ne "1") {
        Write-Host "Installing pywebview for native Windows desktop window..." -ForegroundColor Cyan
        & $python -m pip install --disable-pip-version-check "pywebview>=6.0"
        if ($LASTEXITCODE -ne 0) { throw "Failed to install pywebview." }
    }

    $hasPyInstaller = & $python -c "import importlib.util; print('1' if importlib.util.find_spec('PyInstaller') else '0')"
    if ($hasPyInstaller.Trim() -ne "1") {
        Write-Host "Installing PyInstaller..." -ForegroundColor Cyan
        & $python -m pip install --disable-pip-version-check "pyinstaller>=6.0"
        if ($LASTEXITCODE -ne 0) { throw "Failed to install PyInstaller." }
    }

    $pyiArgs = @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--name", "A2Z-Ai-Toolkit",
        "--exclude-module", "admin_users",
        "--collect-all", "webview",
        "--collect-all", "pythonnet",
        "--collect-all", "clr_loader",
        "--collect-all", "frida",
        "--hidden-import", "frida",
        "--hidden-import", "android_root",
        "--hidden-import", "ultra0",
        "--hidden-import", "multiline_ultra",
        "--hidden-import", "pro_trial_stack",
        "--hidden-import", "ultra_checkout",
        "--hidden-import", "setup_env",
        "--hidden-import", "mumu_remote",
        "--hidden-import", "plan_a_device",
        "--hidden-import", "offer_discovery",
        "--hidden-import", "pro_trials",
        "--hidden-import", "sku_catalog",
        "--hidden-import", "sku_check_core",
        "--hidden-import", "sku_check_runner",
        "--add-data", "assets;assets",
        "--add-data", "modules;modules",
        "--add-data", "scripts;scripts",
        "--add-data", "run-all.ps1;.",
        "--add-data", "setup_env.py;.",
        "--add-data", "android_root.py;.",
        "--add-data", "ultra0.py;.",
        "--add-data", "multiline_ultra.py;.",
        "--add-data", "pro_trial_stack.py;.",
        "--add-data", "ultra_checkout.py;.",
        "--add-data", "offer_discovery.py;.",
        "--add-data", "pro_trials.py;.",
        "--add-data", "sku_catalog.py;.",
        "--add-data", "sku_check_core.py;.",
        "--add-data", "sku_check_runner.py;.",
        "--add-data", "device_selector.py;.",
        "--add-data", "device_diagnostics.py;.",
        "--add-data", "mumu_remote.py;.",
        "--add-data", "stage_history.py;.",
        "--add-data", "tui_core.py;.",
        "--add-data", "CONTRIBUTORS.md;.",
        "--add-data", "THIRD_PARTY_NOTICES.md;.",
        "--add-data", "DISCLAIMER.md;.",
        "--add-data", "SECURITY.md;."
    )
    if (Test-Path -LiteralPath $configPath) {
        $pyiArgs += @("--add-data", "config.local.json;.")
    }
    if (-not $Console) {
        $pyiArgs += "--noconsole"
    }
    $pyiArgs += "desktop_ui.py"

    Write-Host "Building dist\A2Z-Ai-Toolkit\A2Z-Ai-Toolkit.exe ..." -ForegroundColor Cyan
    & $python @pyiArgs
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }

    # Safety check: verify no admin secrets or local logs leaked into dist
    $distDir = Join-Path $repoRoot "dist\A2Z-Ai-Toolkit"
    foreach ($forbidden in @(".env.admin", ".env", "accounts.txt", "admin_users.py")) {
        $found = Get-ChildItem -Path $distDir -Recurse -Filter $forbidden -ErrorAction SilentlyContinue
        if ($found) {
            throw "Security check failed: forbidden file '$forbidden' found in dist output."
        }
    }

    Write-Host ""
    $zipPath = Join-Path $repoRoot "dist\A2Z-Ai-Toolkit-Windows.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Compress-Archive -Path "$distDir\*" -DestinationPath $zipPath -Force
    Write-Host "Build complete:" -ForegroundColor Green
    Write-Host "  EXE: $distDir\A2Z-Ai-Toolkit.exe" -ForegroundColor Green
    Write-Host "  ZIP: $zipPath" -ForegroundColor Green
}
finally {
    Pop-Location
}
