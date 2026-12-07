@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Project Python environment was not found.
    echo Follow the installation instructions in README.md first.
    pause
    exit /b 1
)
echo Starting PhishShield+...
echo Open the Local URL printed below in your browser.
echo Keep this window open while using the app. Press Ctrl+C to stop.
".venv\Scripts\python.exe" -m streamlit run app.py %*
if errorlevel 1 (
    echo.
    echo Startup failed. Copy the error above when asking for help.
    pause
    exit /b 1
)
