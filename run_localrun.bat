@echo off
rem Starts LocalRun. Windows asks for Administrator rights (UAC) if needed.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -m localrun
) else (
  echo The .venv folder is missing. Follow README step 4 first.
  pause
)
