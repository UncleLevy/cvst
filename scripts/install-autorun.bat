@echo off
REM Make CVST start automatically when you log in to Windows.
REM Double-click this file once (no administrator rights needed).
REM Undo with scripts\uninstall-autorun.bat
setlocal
set "START=%~dp0start-cvst.bat"
set "TASK=CVST"

if not exist "%START%" (
  echo Could not find %START%
  pause
  exit /b 1
)

echo Registering scheduled task "%TASK%" to run at log on...
schtasks /Create /TN "%TASK%" /SC ONLOGON /DELAY 0000:30 /RL LIMITED /F /TR "\"%START%\""
if %ERRORLEVEL% EQU 0 (
  echo.
  echo Done. CVST will start about 30 seconds after you log in.
  echo   Start it now:   schtasks /Run /TN "%TASK%"
  echo   Stop it:        scripts\stop-cvst.bat
  echo   Remove autorun: scripts\uninstall-autorun.bat
  goto :end
)

echo.
echo Task Scheduler refused the request. Falling back to the Startup folder...
set "STARTUP=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
> "%STARTUP%\CVST-autostart.bat" (
  echo @echo off
  echo call "%START%"
)
if exist "%STARTUP%\CVST-autostart.bat" (
  echo Done. CVST will start when you log in ^(Startup folder^).
) else (
  echo Could not create the autorun entry. Try running this file as administrator.
)

:end
echo.
pause
endlocal
