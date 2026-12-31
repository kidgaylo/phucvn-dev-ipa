@echo off
chcp 65001 >nul
title PHUCVN 24/7 Crack Dump Dylib Monitor
cd /d "%~dp0\.."

echo ==============================================================
echo   PHUCVN 24/7 MONITOR - CRACK / DUMP / FAKE FILE / DYLIB
echo ==============================================================
echo.
echo [1] Giam sat Live 24/7 tu Host 20-10.store (Terminal + Chuong bao)
echo [2] Mo trang Web Admin Live 24/7 (https://20-10.store/admin.php?tab=logsTab)
echo [3] Bat ServerKey du phong cuc bo (127.0.0.1:8080)
echo [0] Thoat
echo.
set /p choice=Chon che do (1/2/3/0): 

if "%choice%"=="1" goto remote_monitor
if "%choice%"=="2" goto open_web
if "%choice%"=="3" goto start_local
exit /b 0

:remote_monitor
powershell -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding=(New-Object System.Text.UTF8Encoding $false); & '%~dp0watch_crack_monitor.ps1' -Mode Remote -HostUrl 'https://20-10.store'"
if errorlevel 1 pause
exit /b 0

:open_web
start "" "https://20-10.store/admin.php?tab=logsTab"
exit /b 0

:start_local
where php >nul 2>&1
if errorlevel 1 (
    echo [LOI] Khong tim thay PHP trong PATH.
    pause
    exit /b 1
)
start "" powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0watch_crack_monitor.ps1" -Mode Local
start "" "http://127.0.0.1:8080/admin.php?tab=logsTab"
php -S 0.0.0.0:8080 -t "%cd%\serverkey"
pause
exit /b 0
