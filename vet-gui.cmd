@echo off
setlocal
set "VET_ROOT=%~dp0"
cd /d "%VET_ROOT%"
set "VET_GUI_EXE=%VET_ROOT%.venv\Scripts\vet-gui.exe"
set "VET_PYTHONW=%VET_ROOT%.venv\Scripts\pythonw.exe"
if exist "%VET_GUI_EXE%" (
  start "" /D "%VET_ROOT%" "%VET_GUI_EXE%" %*
  exit /b 0
)
if exist "%VET_PYTHONW%" (
  start "" /D "%VET_ROOT%" "%VET_PYTHONW%" -m vet.gui %*
  exit /b 0
)
>&2 echo Error: the vet GUI is not set up yet ^(missing .venv\Scripts\vet-gui.exe^).
>&2 echo Run the one-time setup script from the repository root:
>&2 echo   powershell -NoProfile -ExecutionPolicy Bypass -File "%VET_ROOT%scripts\setup.ps1"
exit /b 3
