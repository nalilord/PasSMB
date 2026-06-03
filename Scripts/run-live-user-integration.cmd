@echo off
setlocal

set "ROOT=%~dp0.."
set "EXE=%ROOT%\Bin\Win64\PasSMB.Integration.LiveUser.exe"
set "HOST="
set "SHARE="
set "PATH_IN_SHARE="
set "EXPECTED_SIZE=20"

if not "%~1"=="" set "HOST=%~1"
if not "%~2"=="" set "SHARE=%~2"
if not "%~3"=="" set "PATH_IN_SHARE=%~3"
if not "%~4"=="" set "EXPECTED_SIZE=%~4"

if "%HOST%"=="" (
  echo Usage: Scripts\run-live-user-integration.cmd ^<host^> ^<share^> ^<path^> [expected-size]
  exit /b 2
)

if "%SHARE%"=="" (
  echo Usage: Scripts\run-live-user-integration.cmd ^<host^> ^<share^> ^<path^> [expected-size]
  exit /b 2
)

if "%PATH_IN_SHARE%"=="" (
  echo Usage: Scripts\run-live-user-integration.cmd ^<host^> ^<share^> ^<path^> [expected-size]
  exit /b 2
)

if not exist "%EXE%" (
  echo Integration executable not found: %EXE%
  echo Build it from WSL with: ./build-wsl-generic.sh Tests/Integration/PasSMB.Integration.LiveUser.dpr Win64
  exit /b 2
)

"%EXE%" %HOST% %SHARE% "%PATH_IN_SHARE%" %EXPECTED_SIZE%
exit /b %ERRORLEVEL%
