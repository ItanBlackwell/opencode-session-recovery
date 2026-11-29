# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
param([switch]$NonInteractive,[string]$ExpectedVersion='')
. (Join-Path $PSScriptRoot 'Common.ps1')
$tmp = $null
try {
    $current = Get-Identity $Target
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $api='https://api.github.com/repos/ItanBlackwell/opencode-session-recovery/releases/latest'
    $release=Invoke-RestMethod -Uri $api -Headers @{'User-Agent'='Session-Recovery-Updater'} -TimeoutSec 25 -MaximumRedirection 0
    if($release.draft -ne $false -or $release.prerelease -ne $false -or $release.tag_name -notmatch '^v((0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8}))$'){throw 'No supported stable release'}
    $version=$Matches[1]
    if($ExpectedVersion -and $version -cne $ExpectedVersion){throw 'Release changed; check again'}
    if([version]$version -le [version]$current.version){Write-Host 'Already current';exit 0}
    $name="Session-Recovery-Portable-$version.zip"
    $base="https://github.com/ItanBlackwell/opencode-session-recovery/releases/download/v$version"
    $asset=@($release.assets | Where-Object {$_.name -ceq $name -and $_.state -eq 'uploaded' -and $_.browser_download_url -ceq "$base/$name"})
    $sumAsset=@($release.assets | Where-Object {$_.name -ceq 'SHA256SUMS.txt' -and $_.state -eq 'uploaded' -and $_.browser_download_url -ceq "$base/SHA256SUMS.txt"})
    if($asset.Count -ne 1 -or $sumAsset.Count -ne 1 -or $asset[0].size -lt 1 -or $asset[0].size -gt 100MB -or $sumAsset[0].size -lt 1 -or $sumAsset[0].size -gt 64KB){throw 'Invalid release assets'}
    if(!$NonInteractive -and (Read-Host "Install $version? [y/N]") -ne 'y'){exit 0}
    Assert-SafePath $BackupRoot
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $tmp=Join-Path $BackupRoot ('download-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $zip=Join-Path $tmp $name
    $checks=Join-Path $tmp 'SHA256SUMS.txt'
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $zip -TimeoutSec 60
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $checks -TimeoutSec 60
    if((Get-Item -LiteralPath $zip).Length -ne $asset[0].size -or (Get-Item -LiteralPath $checks).Length -ne $sumAsset[0].size){throw 'Asset size mismatch'}
    $line=@(Get-Content -LiteralPath $checks | Where-Object {$_ -match ('^[a-fA-F0-9]{64}\s+\*?'+[regex]::Escape($name)+'$')})
    $hash=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if($line.Count -ne 1 -or $hash -ine ($line[0] -split '\s+')[0]){throw 'Checksum mismatch'}
    $digest=$asset[0].PSObject.Properties['digest']
    if($digest -and $digest.Value -and $digest.Value -ine "sha256:$hash"){throw 'Release digest mismatch'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    $payload=Join-Path $tmp 'payload'
    New-Item -ItemType Directory -Path $payload | Out-Null
    try {
        $total=[long]0
        foreach($file in $PayloadFiles){
            $relative=$file.Replace('\','/')
            $entries=@($archive.Entries | Where-Object {$_.FullName -ceq "Session-Recovery/$relative"})
            if($entries.Count -ne 1){throw "Missing or duplicate payload: $file"}
            $entry=$entries[0];$total+=$entry.Length
            if($entry.Length -lt 1 -or $entry.Length -gt 100MB -or $total -gt 100MB){throw "Invalid payload: $file"}
            $dest=Join-Path $payload $file
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$dest,$false)
        }
    }finally{$archive.Dispose()}
    $p=Get-Identity $payload
    if($p.version -cne $version){throw 'Version mismatch'}
    # Only the installed, trusted updater is executed; downloaded scripts are copied as data.
    Install-LocalPlugin -PayloadRoot $payload -ExpectedCurrent $current.version
    exit 0
} catch {Write-Host $_.Exception.Message -ForegroundColor Red;exit 1}
finally {if($tmp -and (Test-Path -LiteralPath $tmp)){Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue}}
