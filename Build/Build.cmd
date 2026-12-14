@ECHO OFF
SETLOCAL
SET COPYCMD=/Y
SET PSMODULEPATH=
POWERSHELL -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Build.ps1" -Installer %*
EXIT /B %ERRORLEVEL%
