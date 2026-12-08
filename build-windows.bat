@echo off
chcp 65001 >nul
echo ========================================================
echo  正在編譯 Windows 事件紀錄智慧分析工具 (WinEventAnalyzer)
echo  目標平台: Windows 10 / 11 / Server (win-x64, .NET 8)
echo ========================================================

dotnet publish src\WinEventAnalyzer.App\WinEventAnalyzer.App.csproj -c Release -r win-x64 --no-self-contained -o publish\WinEventAnalyzer
if %ERRORLEVEL% NEQ 0 (
    echo [錯誤] 編譯失敗，請確認已安裝 .NET 8 SDK。
    pause
    exit /b %ERRORLEVEL%
)

if exist samples (
    xcopy /E /I /Y samples publish\WinEventAnalyzer\samples >nul
)

echo.
echo [完成] 發佈檔案已輸出至: publish\WinEventAnalyzer\WinEventAnalyzer.exe
pause
