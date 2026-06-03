@echo off
setlocal

set "ROOT=%~dp0.."
set "EXE=%ROOT%\Bin\Win64\PasSMB.LiveSmoke.exe"
set "HOST="
set "SHARE="
set "PATH_IN_SHARE="

if not "%~1"=="" set "HOST=%~1"
if not "%~2"=="" set "SHARE=%~2"
if not "%~3"=="" set "PATH_IN_SHARE=%~3"

if "%HOST%"=="" (
  echo Usage: Scripts\run-live-public.cmd ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if "%SHARE%"=="" (
  echo Usage: Scripts\run-live-public.cmd ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if "%PATH_IN_SHARE%"=="" (
  echo Usage: Scripts\run-live-public.cmd ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if not exist "%EXE%" (
  echo LiveSmoke executable not found: %EXE%
  echo Build it from WSL with: ./build-wsl-generic.sh Examples/00_LiveSmoke/PasSMB.LiveSmoke.dpr Win64
  exit /b 2
)

echo Running PasSMB live smoke:
echo   Host:  %HOST%
echo   Share: %SHARE%
echo   Path:  %PATH_IN_SHARE%
echo.

"%EXE%" %HOST% %SHARE% --guest "%PATH_IN_SHARE%"
exit /b %ERRORLEVEL%
