# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
. (Join-Path $PSScriptRoot 'Common.ps1')
try { Install-LocalPlugin -UpdateOnly; exit 0 } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
