@echo off
chcp 65001 >nul
title 停止 UIMS 系统服务
echo.
echo 正在停止系统服务...
taskkill /F /IM python.exe 2>nul
echo 系统服务已停止。
echo.
pause
