@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 badge_inject.py --links %*
) else (
    where python >nul 2>nul
    if %errorlevel%==0 (
        python badge_inject.py --links %*
    ) else (
        echo.
        echo [ERROR] Python 3 not found.
        echo Install Python 3.9+ and enable "Add python.exe to PATH".
        echo Or just use the official SkyBadgeInject.exe bundle.
        echo.
    )
)
echo.
pause
