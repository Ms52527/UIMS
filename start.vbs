Set WshShell = CreateObject("WScript.Shell")

' Start MySQL
WshShell.Run "C:\xampp\xampp_start.exe", 0, False
WScript.Sleep 3000

' Start Flask app
WshShell.Run "cmd /c cd /d E:\AI\test4 && E:\Python\python.exe app.py", 0, False
WScript.Sleep 4000

' Open browser
WshShell.Run "http://localhost:5000", 1, False

MsgBox "系统已启动！" & vbCrLf & vbCrLf & "浏览器已自动打开。" & vbCrLf & "如需停止，请运行 stop.bat", 64, "UIMS 系统"
