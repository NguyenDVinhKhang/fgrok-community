@echo off
setlocal
node "%~dp0bin\xgrok.js" %*
exit /b %ERRORLEVEL%
