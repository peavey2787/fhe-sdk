@echo off
setlocal EnableExtensions
cd /d "%~dp0"
rem usage: run-all-windows.cmd [fast|full|bench]   (default: full)
where cargo >nul 2>nul || (echo FAIL: Cargo toolchain not installed & exit /b 1)
where python >nul 2>nul || (echo FAIL: Python 3.11+ not installed & exit /b 1)
set MODE=%~1
if "%MODE%"=="" set MODE=full
python scripts\run_all.py %MODE%
exit /b %errorlevel%
