@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0"
"%~dp0runtime\python.exe" "%~dp0flash.py" %*
set "RA81_RESULT=%ERRORLEVEL%"
echo.
pause
popd
exit /b %RA81_RESULT%
