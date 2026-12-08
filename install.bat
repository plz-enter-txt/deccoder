@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion

rem ===================================================================
rem  deccoder - Windows 安装脚本
rem
rem  作用：把 deccoder.exe 安装到用户目录并加入 PATH，
rem        不需要管理员权限，不改动系统级环境变量。
rem
rem  用法：把本脚本和 deccoder.exe 放在同一目录，双击运行，
rem        或在命令行执行 install.bat
rem ===================================================================

set "APPNAME=deccoder"
set "SRC=%~dp0deccoder.exe"
set "DESTDIR=%LOCALAPPDATA%\Programs\%APPNAME%"
set "DEST=%DESTDIR%\deccoder.exe"

echo.
echo ============================================
echo   deccoder 安装程序
echo ============================================
echo.

rem ---------- 检查源文件 ----------
if not exist "%SRC%" (
    echo [错误] 找不到 deccoder.exe
    echo.
    echo 请把 install.bat 和 deccoder.exe 放在同一个目录后再运行。
    echo 如果还没有 exe，可以在 Linux 上交叉编译：
    echo     ./scripts/build-win.sh
    echo 或在 Windows 上用 MinGW 自行编译。
    echo.
    pause
    exit /b 1
)

echo 源文件: %SRC%
echo 安装到: %DEST%
echo.

rem ---------- 检查是否正在运行 ----------
tasklist /FI "IMAGENAME eq deccoder.exe" 2>nul | find /I "deccoder.exe" >nul
if not errorlevel 1 (
    echo [提示] 检测到 deccoder 正在运行，请先关闭。
    echo.
    pause
    exit /b 1
)

rem ---------- 创建目录并复制 ----------
if not exist "%DESTDIR%" (
    mkdir "%DESTDIR%" 2>nul
    if errorlevel 1 (
        echo [错误] 无法创建目录: %DESTDIR%
        pause
        exit /b 1
    )
    echo [1/3] 已创建目录
) else (
    echo [1/3] 目录已存在
)

copy /Y "%SRC%" "%DEST%" >nul
if errorlevel 1 (
    echo [错误] 复制文件失败，可能被占用或没有权限。
    pause
    exit /b 1
)
echo [2/3] 已复制 deccoder.exe

rem ---------- 加入用户 PATH ----------
rem 用 PowerShell 的 .NET API 修改，而不是 setx。
rem setx 在 PATH 超过 1024 字符时会把内容截断，属于已知的破坏性行为。
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$dir='%DESTDIR%';" ^
  "$cur=[Environment]::GetEnvironmentVariable('Path','User');" ^
  "if ($null -eq $cur) { $cur='' }" ^
  "$parts=$cur.Split(';') | Where-Object { $_ -ne '' };" ^
  "if ($parts -contains $dir) { Write-Host '[3/3] PATH 中已存在，跳过'; exit 0 }" ^
  "$new = if ($cur.Trim() -eq '') { $dir } else { $cur.TrimEnd(';') + ';' + $dir };" ^
  "[Environment]::SetEnvironmentVariable('Path', $new, 'User');" ^
  "Write-Host '[3/3] 已加入用户 PATH'"

if errorlevel 1 (
    echo [警告] 自动添加 PATH 失败，请手动把下面这行加入系统环境变量 Path：
    echo        %DESTDIR%
)

rem ---------- 验证 ----------
echo.
echo --------------------------------------------
echo 安装完成，验证版本：
echo.
"%DEST%" -V
echo --------------------------------------------
echo.
echo 安装位置: %DEST%
echo.
echo 注意：当前命令行窗口不会立即生效。
echo       请关闭并重新打开终端（或重启资源管理器），
echo       之后就可以直接输入 deccoder 使用。
echo.
echo 卸载方法：
echo   1. 删除目录 %DESTDIR%
echo   2. 从用户环境变量 Path 中移除该项
echo.

pause
endlocal
