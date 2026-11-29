# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temp=Join-Path ([IO.Path]::GetTempPath()) ('session-recovery-smoke-'+[Guid]::NewGuid().ToString('N'))
$old=$env:OPENCODE_CONFIG_DIR
$env:OPENCODE_CONFIG_DIR=$temp
$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$target=Join-Path $temp 'plugins\opencode-session-recovery'
try{
  & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'installer\Install.ps1')
  if($LASTEXITCODE -ne 0){throw 'Fresh install failed'}
  $p=Get-Content -LiteralPath (Join-Path $target 'package.json') -Raw | ConvertFrom-Json
  if($p.name -ne 'opencode-session-recovery' -or $p.version -ne '0.1.3'){throw 'Installed manifest mismatch'}
  foreach($file in @('dist\server.mjs','dist\gui-experimental.cjs','installer\Update.ps1','installer\Common.ps1','LICENSE-Temp-Sanitize.txt')){
    if((Get-FileHash -LiteralPath (Join-Path $target $file)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $root $file)).Hash){throw "Installed file mismatch: $file"}
  }
  $settingsDir=Join-Path $temp 'session-recovery'
  New-Item -ItemType Directory -Path $settingsDir -Force | Out-Null
  $marker=Join-Path $settingsDir 'settings-v2.json'
  Set-Content -LiteralPath $marker -Value 'preserve-me'
  & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'installer\Install.ps1')
  if($LASTEXITCODE -ne 0){throw 'Offline replacement failed'}
  if((Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve-me'){throw 'Settings changed'}
  if(@(Get-ChildItem -LiteralPath (Join-Path $temp 'session-recovery-backups') -Directory -Filter 'backup-*').Count -lt 1){throw 'Missing backup'}
  & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'installer\Uninstall.ps1')
  if($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $target) -or -not (Test-Path -LiteralPath $marker)){throw 'Uninstall failed or removed settings'}
  Write-Host 'Windows installer smoke test passed'
}finally{
  $env:OPENCODE_CONFIG_DIR=$old
  if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force}
}
