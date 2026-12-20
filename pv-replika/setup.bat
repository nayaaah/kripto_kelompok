@echo off
REM Setup sekali saja: buat lingkungan virtual dan pasang library
python -m venv .venv
call .venv\Scripts\activate
python -m pip install -r requirements.txt
echo.
echo Selesai. Sekarang jalankan: demo.bat
pause
