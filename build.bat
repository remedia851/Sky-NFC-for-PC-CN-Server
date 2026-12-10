@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ==========================================
echo   构建 sky_hook.dll
echo ==========================================

set "GCC=x86_64-w64-mingw32-gcc"
where %GCC% >nul 2>nul
if errorlevel 1 (
    if exist "C:\msys64\ucrt64\bin\%GCC%.exe" (
        set "PATH=C:\msys64\ucrt64\bin;%PATH%"
    ) else (
        echo [错误] 找不到 %GCC%
        echo        请先装 MSYS2 并安装 mingw-w64 工具链：
        echo        pacman -S mingw-w64-ucrt-x86_64-gcc
        pause
        exit /b 1
    )
)

if not exist build mkdir build

%GCC% -shared -s -O2 -o build\sky_hook.dll hook\common.c hook\windows.c -lws2_32
if errorlevel 1 (
    echo.
    echo [失败] 编译出错，看上面的报错。
    pause
    exit /b 1
)

echo.
echo [完成] build\sky_hook.dll
dir /b build\sky_hook.dll
echo.
echo 下一步：把 build\sky_hook.dll 和 光遇徽章助手.exe 放同一目录。
pause
