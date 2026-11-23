# AgentVault uninstaller for Windows.
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1            keep vault data
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1 --purge --yes   delete vault data too
$ErrorActionPreference = "Stop"
$AppDir = if ($env:AGENTVAULT_APP_DIR) { $env:AGENTVAULT_APP_DIR } else { Join-Path $env:LOCALAPPDATA "AgentVault-app" }
$BinDir = Join-Path $AppDir "bin"
$Exe = Join-Path $AppDir "venv\Scripts\agentvault.exe"
if (Test-Path $Exe) { & $Exe uninstall @args; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$NewPath = ($UserPath -split ";" | Where-Object { $_ -and $_ -ne $BinDir }) -join ";"
[Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
Remove-Item -Recurse -Force $AppDir -ErrorAction SilentlyContinue
Write-Host "AgentVault program removed."
