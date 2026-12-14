# AgentVault installer for Windows (PowerShell 5+).
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
$ErrorActionPreference = "Stop"
$RepoUrl = "git+https://github.com/grantcharlie1000-tech/ProprietaryCode-.git"
$AppDir = if ($env:AGENTVAULT_APP_DIR) { $env:AGENTVAULT_APP_DIR } else { Join-Path $env:LOCALAPPDATA "AgentVault-app" }
$BinDir = Join-Path $AppDir "bin"

$Py = $null
foreach ($c in @("py -3", "python", "python3")) {
  try {
    & cmd /c "$c -c ""import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"" 2>nul"
    if ($LASTEXITCODE -eq 0) { $Py = $c; break }
  } catch {}
}
if (-not $Py) { Write-Error "AgentVault requires Python 3.10+"; exit 1 }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $ScriptDir
if ($env:AGENTVAULT_SOURCE) { $Src = $env:AGENTVAULT_SOURCE }
elseif ((Test-Path (Join-Path $Root "pyproject.toml")) -and (Test-Path (Join-Path $Root "SKILL.md"))) { $Src = $Root }
else { $Src = $RepoUrl }

Write-Host "==> AgentVault installer (windows) -> $AppDir"
New-Item -ItemType Directory -Force -Path $AppDir, $BinDir | Out-Null
& cmd /c "$Py -m venv ""$AppDir\venv"""
if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
$VPy = Join-Path $AppDir "venv\Scripts\python.exe"
& $VPy -m pip install --quiet --upgrade pip
& $VPy -m pip install --quiet "$Src"
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

$Exe = Join-Path $AppDir "venv\Scripts\agentvault.exe"
Set-Content -Path (Join-Path $BinDir "agentvault.cmd") -Value "@echo off`r`n""$Exe"" %*" -Encoding ASCII

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($UserPath -split ";" | Where-Object { $_ -eq $BinDir })) {
  [Environment]::SetEnvironmentVariable("Path", "$UserPath;$BinDir", "User")
  Write-Host "==> added $BinDir to your user PATH (open a new terminal to use it)"
}
$env:Path = "$env:Path;$BinDir"
& $VPy -m agentvault._auto setup-agents @args
Write-Host "Ready. Run 'agentvault protect' inside any repository."
exit $LASTEXITCODE
