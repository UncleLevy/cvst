@echo off
REM Remove the CVST autorun created by install-autorun.bat
schtasks /Delete /TN "CVST" /F >nul 2>nul && echo Removed scheduled task "CVST".
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\CVST-autostart.bat" >nul 2>nul && echo Removed Startup folder entry.
echo Autorun removed. The app can still be started with scripts\start-cvst.bat
pause
