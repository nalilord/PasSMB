@echo off
setlocal

set "ROOT=%~dp0.."
set "EXE=%ROOT%\Bin\Win64\PasSMB.LiveSmoke.exe"
set "HOST="
set "SHARE="
set "DOMAIN=%PASMB_TEST_DOMAIN%"
set "USERNAME=%PASMB_TEST_USERNAME%"
set "PASSWORD=%PASMB_TEST_PASSWORD%"
set "PATH_IN_SHARE="
set "DIALECT=0311"

if not "%~1"=="" set "DIALECT=%~1"
if not "%~2"=="" set "HOST=%~2"
if not "%~3"=="" set "SHARE=%~3"
if not "%~4"=="" set "PATH_IN_SHARE=%~4"

if "%HOST%"=="" (
  echo Usage: Scripts\run-live-encrypted-user.cmd ^<dialect^> ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if "%SHARE%"=="" (
  echo Usage: Scripts\run-live-encrypted-user.cmd ^<dialect^> ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if "%PATH_IN_SHARE%"=="" (
  echo Usage: Scripts\run-live-encrypted-user.cmd ^<dialect^> ^<host^> ^<share^> ^<path^>
  exit /b 2
)

if "%USERNAME%"=="" (
  echo PASMB_TEST_USERNAME is required for encrypted named-user live smoke.
  exit /b 2
)

if not exist "%EXE%" (
  echo LiveSmoke executable not found: %EXE%
  echo Build it from WSL with: ./build-wsl-generic.sh Examples/00_LiveSmoke/PasSMB.LiveSmoke.dpr Win64
  exit /b 2
)

set "PASMB_MIN_PROTOCOL=%DIALECT%"
set "PASMB_MAX_PROTOCOL=%DIALECT%"

echo Running encrypted PasSMB live smoke:
echo   Dialect: %DIALECT%
echo   Host:    %HOST%
echo   Share:   %SHARE%
echo   Path:    %PATH_IN_SHARE%
echo.

"%EXE%" %HOST% %SHARE% "%DOMAIN%" "%USERNAME%" "%PASSWORD%" "%PATH_IN_SHARE%"
exit /b %ERRORLEVEL%
