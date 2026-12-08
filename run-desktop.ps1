#Requires -Version 5.1
<#
.SYNOPSIS
  Launch the A2Z Ai Toolkit Hardware-Bound Desktop GUI Window.
#>
[CmdletBinding()]
param(
    [switch]$NoBrowser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8:backslashreplace"
$env:PYTHONUTF8 = "1"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python 3.10+ is required to run A2Z Ai Toolkit."
    exit 1
}

$pythonPath = (Get-Command python -ErrorAction Stop).Source
$uiArgs = @((Join-Path $PSScriptRoot "desktop_ui.py"))
if ($NoBrowser) { $uiArgs += "--no-browser" }
& $pythonPath @uiArgs
exit $LASTEXITCODE
