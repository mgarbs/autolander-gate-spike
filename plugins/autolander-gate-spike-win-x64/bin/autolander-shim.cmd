@echo off
setlocal EnableExtensions
set "ROOT=%~dp0.."
set /p VER=<"%ROOT%\NODE_VERSION"
set "T=win-x64"
if defined PLUGIN_DATA (set "RT=%PLUGIN_DATA%\runtime\%T%") else (set "RT=%ROOT%\.runtime\runtime\%T%")
if exist "%RT%\node.exe" goto run
set "TMPD=%RT%.tmp.%RANDOM%"
mkdir "%TMPD%" 1>nul 2>nul
if not exist "%RT%" mkdir "%RT%" 1>nul 2>nul
"%SystemRoot%\System32\tar.exe" -xf "%ROOT%\runtime\node-v%VER%-%T%.zip" -C "%TMPD%" --strip-components 1 "node-v%VER%-%T%/node.exe" 1>nul 2>nul
move /y "%TMPD%\node.exe" "%RT%\node.exe" 1>nul 2>nul
rmdir /s /q "%TMPD%" 1>nul 2>nul
:run
"%RT%\node.exe" "%ROOT%\server\shim.js"
exit /b %ERRORLEVEL%
