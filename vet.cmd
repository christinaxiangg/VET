@echo off
setlocal
set "VET_ROOT=%~dp0"
set "VET_EXE=%VET_ROOT%.venv\Scripts\vet.exe"
if not exist "%VET_EXE%" (
  >&2 echo Error: vet is not set up yet ^(missing .venv\Scripts\vet.exe^).
  >&2 echo Run the one-time setup script from the repository root:
  >&2 echo   powershell -NoProfile -ExecutionPolicy Bypass -File "%VET_ROOT%scripts\setup.ps1"
  exit /b 3
)
"%VET_EXE%" %*
exit /b %ERRORLEVEL%
