# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
. (Join-Path $PSScriptRoot 'Common.ps1')
try {
    Assert-OwnedTarget
    if (-not (Test-Path -LiteralPath $Target)) { Write-Host 'Plugin is not installed.'; exit 0 }
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $backup = Join-Path $BackupRoot ('uninstalled-' + [Guid]::NewGuid().ToString('N'))
    Move-Item -LiteralPath $Target -Destination $backup -ErrorAction Stop
    Write-Host "Uninstalled. Backup: $backup" -ForegroundColor Green
    Write-Host 'Logs and user configuration were preserved. Remove any manually added plugin entry and restart OpenCode.'
    exit 0
} catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
