@echo off
rem Menjalankan panel Gerbangku Lite secara lokal dengan DATA CONTOH (mode demo).
rem Data uji disimpan di folder gerbangku-lite-demo di sebelah folder proyek.

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js belum terpasang. Pasang dengan:  winget install OpenJS.NodeJS.LTS
  echo lalu tutup dan jalankan file ini lagi.
  pause
  exit /b 1
)

set "GERBANGKU_FSROOT=%~dp0..\gerbangku-lite-demo"
set "GERBANGKU_DEV=1"
set "GERBANGKU_DEMO=1"
if not exist "%GERBANGKU_FSROOT%" mkdir "%GERBANGKU_FSROOT%"

echo Panel DEMO: buka http://localhost:8088  (password: demo1234)
echo Hapus folder gerbangku-lite-demo untuk mengembalikan data contoh awal.
echo Tekan Ctrl+C untuk berhenti.
echo.
cd /d "%~dp0panel"
node server.js
pause
