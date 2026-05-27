@echo off
title UIMS - 未成年人信息管理系统

echo.
echo  ==========================================
echo    梧州市龙圩区未成年人信息管理系统
echo  ==========================================
echo.

echo  [1] 启动 MySQL...
start /min "" "C:\xampp\xampp_start.exe"
timeout /t 5 /nobreak >nul
echo       MySQL 已启动.

echo.
echo  [2] 启动系统服务...
cd /d E:\AI\test4
start "UIMS-Server" "E:\Python\python.exe" app.py
timeout /t 5 /nobreak >nul
echo       系统服务已启动.

echo.
echo  [3] 打开浏览器...
start http://localhost:5000

echo.
echo  ==========================================
echo   系统已启动成功！
echo   浏览器将自动打开 http://localhost:5000
echo   管理员账号: admin / Admin123
echo   关闭此窗口不影响系统运行.
echo   停止系统请运行: stop.bat
echo  ==========================================
echo.
pause
