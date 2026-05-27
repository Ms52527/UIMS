@echo off
chcp 65001 >nul
title 未成年人信息管理系统 - UIMS
echo.
echo ========================================
echo    梧州市龙圩区未成年人信息管理系统
echo ========================================
echo.

:: 启动 MySQL
echo [1/3] 正在启动 MySQL...
net start MySQL80 2>nul || (
    echo    MySQL 服务启动中，请稍候...
    start "" "C:\xampp\mysql_start.bat"
    timeout /t 3 /nobreak >nul
)

:: 启动 Flask 应用
echo [2/3] 正在启动系统服务...
cd /d "%~dp0"
start "UIMS-Server" python app.py
timeout /t 3 /nobreak >nul

:: 打开浏览器
echo [3/3] 正在打开浏览器...
start http://localhost:5000

echo.
echo 系统已启动！浏览器将自动打开。
echo 关闭此窗口不会停止系统服务。
echo 如需停止服务，请运行 stop.bat
echo.
pause
