@echo off
setlocal

set "PUBLIC_SAMBA_HOST="
set "PUBLIC_WINDOWS_HOST="
set "PUBLIC_SHARE="
set "USER_HOST="
set "USER_SHARE="
set "SMALL_PATH="
set "SMALL_SIZE=20"
set "LARGE_MIN_SIZE=8388608"
set "CHECK_COUNT=0"
set "RUN_PUBLIC_SAMBA="
set "RUN_PUBLIC_WINDOWS="
set "RUN_USER="
set "RUN_ENCRYPTED="
set "RUN_LARGE="

if not "%PASMB_PUBLIC_SAMBA_HOST%"=="" set "PUBLIC_SAMBA_HOST=%PASMB_PUBLIC_SAMBA_HOST%"
if not "%PASMB_PUBLIC_WINDOWS_HOST%"=="" set "PUBLIC_WINDOWS_HOST=%PASMB_PUBLIC_WINDOWS_HOST%"
if not "%PASMB_PUBLIC_SHARE%"=="" set "PUBLIC_SHARE=%PASMB_PUBLIC_SHARE%"
if not "%PASMB_USER_HOST%"=="" set "USER_HOST=%PASMB_USER_HOST%"
if not "%PASMB_USER_SHARE%"=="" set "USER_SHARE=%PASMB_USER_SHARE%"
if not "%PASMB_SMALL_PATH%"=="" set "SMALL_PATH=%PASMB_SMALL_PATH%"
if not "%PASMB_SMALL_SIZE%"=="" set "SMALL_SIZE=%PASMB_SMALL_SIZE%"
if not "%PASMB_LARGE_MIN_SIZE%"=="" set "LARGE_MIN_SIZE=%PASMB_LARGE_MIN_SIZE%"

if "%PASMB_TEST_DOMAIN%"=="" set "PASMB_TEST_DOMAIN="

if not "%PUBLIC_SAMBA_HOST%"=="" if not "%PUBLIC_SHARE%"=="" if not "%SMALL_PATH%"=="" set "RUN_PUBLIC_SAMBA=1"
if not "%PUBLIC_WINDOWS_HOST%"=="" if not "%PUBLIC_SHARE%"=="" if not "%SMALL_PATH%"=="" set "RUN_PUBLIC_WINDOWS=1"
if not "%USER_HOST%"=="" if not "%USER_SHARE%"=="" if not "%SMALL_PATH%"=="" if not "%PASMB_TEST_USERNAME%"=="" set "RUN_USER=1"
if "%RUN_USER%"=="1" set "RUN_ENCRYPTED=1"
if not "%PASMB_LARGE_PATH%"=="" if "%RUN_USER%"=="1" set "RUN_LARGE=1"

if "%RUN_PUBLIC_SAMBA%"=="1" (
  set /a CHECK_COUNT+=1
  echo === Public Samba integration ===
  call Scripts\run-live-integration.cmd %PUBLIC_SAMBA_HOST% %PUBLIC_SHARE% "%SMALL_PATH%" %SMALL_SIZE%
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo === Public Samba integration skipped: set PASMB_PUBLIC_SAMBA_HOST, PASMB_PUBLIC_SHARE, and PASMB_SMALL_PATH.
)

echo.
if "%RUN_PUBLIC_WINDOWS%"=="1" (
  set /a CHECK_COUNT+=1
  echo === Public Windows integration ===
  call Scripts\run-live-integration.cmd %PUBLIC_WINDOWS_HOST% %PUBLIC_SHARE% "%SMALL_PATH%" %SMALL_SIZE%
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo === Public Windows integration skipped: set PASMB_PUBLIC_WINDOWS_HOST, PASMB_PUBLIC_SHARE, and PASMB_SMALL_PATH.
)

echo.
if "%RUN_USER%"=="1" (
  set /a CHECK_COUNT+=1
  echo === Named-user integration ===
  call Scripts\run-live-user-integration.cmd %USER_HOST% %USER_SHARE% "%SMALL_PATH%" %SMALL_SIZE%
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo === Named-user integration skipped: set PASMB_USER_HOST, PASMB_USER_SHARE, PASMB_SMALL_PATH, and PASMB_TEST_USERNAME.
)

echo.
if "%RUN_ENCRYPTED%"=="1" (
  set /a CHECK_COUNT+=1
  echo === Encrypted SMB 3.1.1 ===
  call Scripts\run-live-encrypted-user.cmd 0311 %USER_HOST% %USER_SHARE% "%SMALL_PATH%"
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo === Encrypted SMB 3.1.1 skipped: set PASMB_USER_HOST, PASMB_USER_SHARE, PASMB_SMALL_PATH, and PASMB_TEST_USERNAME.
)

echo.
if "%RUN_ENCRYPTED%"=="1" (
  set /a CHECK_COUNT+=1
  echo === Encrypted SMB 3.0.2 ===
  call Scripts\run-live-encrypted-user.cmd 0302 %USER_HOST% %USER_SHARE% "%SMALL_PATH%"
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo === Encrypted SMB 3.0.2 skipped: set PASMB_USER_HOST, PASMB_USER_SHARE, PASMB_SMALL_PATH, and PASMB_TEST_USERNAME.
)

if "%RUN_LARGE%"=="1" (
  echo.
  set /a CHECK_COUNT+=1
  echo === Encrypted large read SMB 3.1.1 ===
  set "PASMB_MIN_PROTOCOL=0311"
  set "PASMB_MAX_PROTOCOL=0311"
  Bin\Win64\PasSMB.Integration.LargeRead.exe %USER_HOST% %USER_SHARE% "%PASMB_LARGE_PATH%" %LARGE_MIN_SIZE%
  if errorlevel 1 exit /b %ERRORLEVEL%

  echo.
  echo === Encrypted large read SMB 3.0.2 ===
  set "PASMB_MIN_PROTOCOL=0302"
  set "PASMB_MAX_PROTOCOL=0302"
  Bin\Win64\PasSMB.Integration.LargeRead.exe %USER_HOST% %USER_SHARE% "%PASMB_LARGE_PATH%" %LARGE_MIN_SIZE%
  if errorlevel 1 exit /b %ERRORLEVEL%
) else (
  echo.
  echo Skipping encrypted large read because PASMB_LARGE_PATH or named-user settings are not set.
)

echo.
if "%CHECK_COUNT%"=="0" (
  echo No PasSMB live checks were configured. Set PASMB_* host/share/path variables to run live checks.
) else (
  echo All configured PasSMB live checks passed.
)
exit /b 0
