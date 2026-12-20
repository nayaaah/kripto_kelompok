@echo off
REM Membuka terminal dengan lingkungan virtual aktif, siap untuk demo
call .venv\Scripts\activate
echo.
echo Contoh perintah:
echo   python pv.py init
echo   python pv.py add github
echo   python pv.py list
echo   python pv.py get github
echo   python pv.py gen 24
echo.
cmd /k
