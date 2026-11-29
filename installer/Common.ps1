# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PluginId = 'opencode-session-recovery'
$SourceRoot = Split-Path -Parent $PSScriptRoot
$PayloadFiles = @(
 'package.json','dist\server.mjs','dist\gui-experimental.cjs','README.md','LICENSE',
 'LICENSE-MIT-previous.txt','LICENSE-Temp-Sanitize.txt',
 'Install.cmd','Update.cmd','Uninstall.cmd','installer\Common.ps1','installer\Install.ps1','installer\Update.ps1','installer\Uninstall.ps1'
)
function Get-ConfigRoot {
    if ($env:OPENCODE_CONFIG_DIR) { return [IO.Path]::GetFullPath($env:OPENCODE_CONFIG_DIR) }
    if ($env:XDG_CONFIG_HOME) { return [IO.Path]::GetFullPath((Join-Path $env:XDG_CONFIG_HOME 'opencode')) }
    return (Join-Path $env:USERPROFILE '.config\opencode')
}
$ConfigRoot = Get-ConfigRoot
$PluginRoot = Join-Path $ConfigRoot 'plugins'
$Target = Join-Path $PluginRoot $PluginId
$BackupRoot = Join-Path $ConfigRoot 'session-recovery-backups'
function Assert-SafePath([string]$Path) {
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirected path: $cursor" }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -eq $cursor) { break }
        $cursor = $parent
    }
}
function Get-Identity([string]$Root) {
    Assert-SafePath $Root
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { throw 'Package directory missing' }
    $manifest = Join-Path $Root 'package.json'
    Assert-SafePath $manifest
    $pkg = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($pkg.name -ne $PluginId -or $pkg.version -notmatch '^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$') { throw 'Package identity/version mismatch' }
    return $pkg
}
function Lock-Installer {
    Assert-SafePath $BackupRoot
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $lock = Join-Path $BackupRoot 'operation.lock'
    Assert-SafePath $lock
    try { return [IO.File]::Open($lock,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
    catch { throw 'Another Session Recovery installation operation is active' }
}
function Install-LocalPlugin {
    param([string]$PayloadRoot=$SourceRoot,[string]$ExpectedCurrent='')
    $handle = Lock-Installer
    $stage = $null
    try {
        Assert-SafePath $Target
        $existing = $null
        if (Test-Path -LiteralPath $Target) { $existing = Get-Identity $Target }
        if ($ExpectedCurrent -and (-not $existing -or $existing.version -cne $ExpectedCurrent)) { throw 'Installed version changed; check again' }
        $manifest = Get-Identity $PayloadRoot
        if ($existing -and [version]$manifest.version -lt [version]$existing.version) { throw 'Downgrade refused' }
        foreach ($file in $PayloadFiles) {
            $source = Join-Path $PayloadRoot $file
            Assert-SafePath $source
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing payload file: $file" }
        }
        New-Item -ItemType Directory -Force -Path $PluginRoot | Out-Null
        $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
        $stage = Join-Path $BackupRoot ('stage-' + $stamp)
        $backup = Join-Path $BackupRoot ('backup-' + $stamp)
        New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($file in $PayloadFiles) {
            $dest = Join-Path $stage $file
            New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $PayloadRoot $file) -Destination $dest -ErrorAction Stop
            if ((Get-FileHash -LiteralPath (Join-Path $PayloadRoot $file) -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash) { throw "Copy integrity check failed: $file" }
        }
        $null = Get-Identity $stage
        $moved = $false
        try {
            Set-Location -LiteralPath $ConfigRoot
            if ($existing) { Move-Item -LiteralPath $Target -Destination $backup -ErrorAction Stop; $moved = $true }
            Move-Item -LiteralPath $stage -Destination $Target -ErrorAction Stop
        } catch {
            if ($moved -and -not (Test-Path -LiteralPath $Target)) { Move-Item -LiteralPath $backup -Destination $Target -ErrorAction Stop }
            throw
        }
        Write-Host "Installed $PluginId $($manifest.version) to $Target" -ForegroundColor Green
        if ($moved) { Write-Host "Previous package: $backup" }
        Write-Host 'Restart OpenCode Desktop and its server.'
    } finally {
        try { if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force } }
        finally { $handle.Dispose() }
    }
}
