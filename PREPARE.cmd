@echo off
setlocal DisableDelayedExpansion
set "BM_WSL=%SystemRoot%\System32\wsl.exe"
if not exist "%BM_WSL%" exit /b 2
"%BM_WSL%" --cd "%~dp0." --exec python3 -B -m bmkit prepare %*
exit /b %errorlevel%
