# AgentVault uninstaller for Windows.
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1          keep private master maps
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1 --purge  also delete private master maps
$ErrorActionPreference = "Stop"
$AppDir = if ($env:AGENTVAULT_APP_DIR) { $env:AGENTVAULT_APP_DIR } else { Join-Path $env:LOCALAPPDATA "AgentVault-app" }
$BinDir = Join-Path $AppDir "bin"
$VPy = Join-Path $AppDir "venv\Scripts\python.exe"

if (Test-Path $VPy) {
  & $VPy -m agentvault._auto remove-agents
}

if ($args -contains "--purge") {
  $VaultDir = if ($env:AGENTVAULT_HOME) { $env:AGENTVAULT_HOME } else { Join-Path $env:LOCALAPPDATA "AgentVault" }
  if (Test-Path $VaultDir) {
    Remove-Item -Recurse -Force $VaultDir
    Write-Host "Deleted private vault at $VaultDir."
  }
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$NewPath = ($UserPath -split ";" | Where-Object { $_ -and $_ -ne $BinDir }) -join ";"
[Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
Remove-Item -Recurse -Force $AppDir -ErrorAction SilentlyContinue
Write-Host "AgentVault removed."
