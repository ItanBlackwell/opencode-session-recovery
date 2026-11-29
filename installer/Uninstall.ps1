# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
. (Join-Path $PSScriptRoot 'Common.ps1')
$handle=$null
try {
    $handle=Lock-Installer
    Assert-SafePath $Target
    if (-not (Test-Path -LiteralPath $Target)) { Write-Host 'Plugin is not installed.'; exit 0 }
    $null=Get-Identity $Target
    $backup=Join-Path $BackupRoot ('uninstalled-'+[Guid]::NewGuid().ToString('N'))
    Set-Location -LiteralPath $ConfigRoot
    Move-Item -LiteralPath $Target -Destination $backup -ErrorAction Stop
    Write-Host "Uninstalled. Backup: $backup" -ForegroundColor Green
    Write-Host 'Settings, logs, drafts and backups preserved. Remove any manually added plugin entry and restart OpenCode.'
    exit 0
} catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
finally {if($handle){$handle.Dispose()}}
