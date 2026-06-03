@echo off
setlocal

set "ROOT=%~dp0.."
set "EXE=%ROOT%\Bin\Win64\PasSMB.Integration.LargeRead.exe"

if "%~3"=="" (
  echo Usage: Scripts\run-large-integration.cmd ^<host^> ^<share^> ^<path^> [min-size]
  exit /b 2
)

if not exist "%EXE%" (
  echo Integration executable not found: %EXE%
  echo Build it from WSL with: ./build-wsl-generic.sh Tests/Integration/PasSMB.Integration.LargeRead.dpr Win64
  exit /b 2
)

"%EXE%" %1 %2 "%~3" %4
exit /b %ERRORLEVEL%
