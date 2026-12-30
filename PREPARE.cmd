@echo off
setlocal DisableDelayedExpansion
where wsl.exe >nul 2>&1 || exit /b 2
wsl.exe --cd "%~dp0." --exec python3 -B -m bmkit prepare %*
exit /b %errorlevel%
