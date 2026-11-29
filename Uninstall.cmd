@echo off
:: Copyright (c) 2026 ItanBlackwell
:: SPDX-License-Identifier: MPL-2.0
:: This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
:: If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Uninstall.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo Operation failed with exit code %RESULT%.
pause
exit /b %RESULT%
