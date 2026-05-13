@echo off
setlocal EnableDelayedExpansion

rem ===========================================================================
rem  proxycap: launch a browser through the SOCKS5 proxy.
rem
rem  Usage:
rem    launch-browser.bat                     -> Edge, no URL
rem    launch-browser.bat chrome              -> Chrome, no URL
rem    launch-browser.bat edge https://x.y    -> Edge opening that URL
rem    launch-browser.bat chrome url1 url2    -> Chrome opening two tabs
rem
rem  Profile handling:
rem    chrome -> uses your REAL Chrome profile (%LOCALAPPDATA%\Google\Chrome
rem              \User Data) so bookmarks/extensions/logins work. Chrome must
rem              NOT already be running, otherwise the new chrome.exe just
rem              hands off to the existing un-proxied process and exits.
rem    edge   -> uses an isolated user-data-dir under %LOCALAPPDATA%\proxycap\
rem              so it can coexist with a regular Edge session.
rem ===========================================================================

set "SCRIPT_DIR=%~dp0"
set "PROXYCAP=%SCRIPT_DIR%build\Release\proxycap.exe"
set "CONFIG=%SCRIPT_DIR%config.ini"
set "LOG=%TEMP%\proxycap_browser.log"

if not exist "%PROXYCAP%" (
    echo [error] proxycap.exe not found at %PROXYCAP%
    echo Build first:  cmake --build build --config Release
    pause
    exit /b 1
)
if not exist "%CONFIG%" (
    echo [error] %CONFIG% not found.
    echo Copy config.ini.example to config.ini and fill in your proxy.
    pause
    exit /b 1
)

rem ---- self-elevate if needed (proxycap requires admin for WinDivert) ----
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)

rem ---- pick browser kind (1st positional arg, default edge) ----
set "BROWSER_KIND=%~1"
if "%BROWSER_KIND%"=="" (
    set "BROWSER_KIND=edge"
) else (
    shift
)

set "BROWSER_PATH="
if /i "%BROWSER_KIND%"=="chrome" (
    for %%P in (
        "%ProgramFiles%\Google\Chrome\Application\chrome.exe"
        "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
        "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
    ) do (
        if not defined BROWSER_PATH if exist %%P set "BROWSER_PATH=%%~P"
    )
) else if /i "%BROWSER_KIND%"=="edge" (
    for %%P in (
        "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
        "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"
    ) do (
        if not defined BROWSER_PATH if exist %%P set "BROWSER_PATH=%%~P"
    )
) else (
    echo [error] unknown browser kind: %BROWSER_KIND%
    echo Supported: chrome ^| edge
    pause
    exit /b 1
)

if not defined BROWSER_PATH (
    echo [error] %BROWSER_KIND% executable not found in standard locations.
    pause
    exit /b 1
)

if /i "%BROWSER_KIND%"=="chrome" (
    rem ---- use the user's real Chrome profile ----
    rem  Bail out if Chrome is already running: a second chrome.exe would just
    rem  signal the existing process and exit, leaving nothing for proxycap to
    rem  proxy.
    tasklist /FI "IMAGENAME eq chrome.exe" /NH 2>nul | find /I "chrome.exe" >nul
    if not errorlevel 1 (
        echo [error] Chrome is already running.
        echo Please close ALL Chrome windows ^(check the tray/Task Manager^)
        echo and try again. proxycap needs to spawn chrome.exe itself so it
        echo can capture its traffic.
        pause
        exit /b 1
    )
    set "USER_DATA_DIR=%LOCALAPPDATA%\Google\Chrome\User Data"
) else (
    set "USER_DATA_DIR=%LOCALAPPDATA%\proxycap\browser-%BROWSER_KIND%"
    if not exist "!USER_DATA_DIR!" mkdir "!USER_DATA_DIR!" >nul 2>&1
)

rem ---- collect remaining positional args as URLs / extra browser flags ----
set "EXTRA="
:collect_extra
if "%~1"=="" goto done_collect
set EXTRA=!EXTRA! "%~1"
shift
goto collect_extra
:done_collect

echo [info] browser     : %BROWSER_PATH%
echo [info] profile dir : %USER_DATA_DIR%
echo [info] log         : %LOG%
echo.

rem ---- Chromium flags worth knowing ----
rem   --no-first-run            : skip the welcome wizard
rem   --no-default-browser-check: skip the "make me default" prompt
rem   --disable-features=...    : you can append per-flag tweaks via EXTRA

"%PROXYCAP%" --profile default --config "%CONFIG%" --log "%LOG%" --launch ^
    "%BROWSER_PATH%" "--user-data-dir=%USER_DATA_DIR%" ^
    --no-first-run --no-default-browser-check!EXTRA!

endlocal
