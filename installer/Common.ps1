# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PluginId = 'opencode-session-recovery'
$SourceRoot = Split-Path -Parent $PSScriptRoot
function Get-ConfigRoot {
    if ($env:OPENCODE_CONFIG_DIR) { return [IO.Path]::GetFullPath($env:OPENCODE_CONFIG_DIR) }
    if ($env:XDG_CONFIG_HOME) { return [IO.Path]::GetFullPath((Join-Path $env:XDG_CONFIG_HOME 'opencode')) }
    return (Join-Path $env:USERPROFILE '.config\opencode')
}
$ConfigRoot = Get-ConfigRoot
$PluginRoot = Join-Path $ConfigRoot 'plugins'
$Target = Join-Path $PluginRoot $PluginId
$BackupRoot = Join-Path $ConfigRoot 'session-recovery-backups'
function Assert-OwnedTarget {
    if (-not (Test-Path -LiteralPath $Target)) { return }
    $item = Get-Item -LiteralPath $Target -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Refusing to modify a non-directory or linked target.' }
    $manifest = Join-Path $Target 'package.json'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw 'Existing target has no package manifest. Move it manually first.' }
    $pkg = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($pkg.name -ne $PluginId) { throw 'Existing target is not owned by Session Recovery.' }
}
function Install-LocalPlugin {
    param([switch]$UpdateOnly)
    Assert-OwnedTarget
    if ($UpdateOnly -and -not (Test-Path -LiteralPath $Target)) { throw 'Plugin is not installed. Run Install.cmd first.' }
    $manifest = Get-Content -LiteralPath (Join-Path $SourceRoot 'package.json') -Raw | ConvertFrom-Json
    if ($manifest.name -ne $PluginId) { throw 'Package identity mismatch.' }
    $files = @('package.json', 'dist\server.mjs', 'dist\gui-experimental.cjs', 'README.md', 'LICENSE', 'LICENSE-MIT-previous.txt')
    foreach ($file in $files) { if (-not (Test-Path -LiteralPath (Join-Path $SourceRoot $file) -PathType Leaf)) { throw "Missing package file: $file" } }
    New-Item -ItemType Directory -Force -Path $PluginRoot, $BackupRoot | Out-Null
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
    $stage = Join-Path $BackupRoot ('stage-' + $stamp)
    $backup = Join-Path $BackupRoot ('backup-' + $stamp)
    New-Item -ItemType Directory -Path (Join-Path $stage 'dist') -Force | Out-Null
    $moved = $false
    try {
        foreach ($file in $files) { Copy-Item -LiteralPath (Join-Path $SourceRoot $file) -Destination (Join-Path $stage $file) -ErrorAction Stop }
        foreach ($file in $files) {
            if ((Get-FileHash -LiteralPath (Join-Path $SourceRoot $file) -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath (Join-Path $stage $file) -Algorithm SHA256).Hash) { throw "Copy integrity check failed: $file" }
        }
        if (Test-Path -LiteralPath $Target) { Move-Item -LiteralPath $Target -Destination $backup -ErrorAction Stop; $moved = $true }
        Move-Item -LiteralPath $stage -Destination $Target -ErrorAction Stop
    } catch {
        if ($moved -and -not (Test-Path -LiteralPath $Target)) { Move-Item -LiteralPath $backup -Destination $Target -ErrorAction Stop }
        throw
    } finally {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
    Write-Host "Installed $PluginId $($manifest.version) to $Target" -ForegroundColor Green
    if ($moved) { Write-Host "Previous package: $backup" }
    Write-Host 'Restart OpenCode Desktop completely. See README if the Desktop UI is not discovered.'
}
