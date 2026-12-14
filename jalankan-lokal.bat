@echo off
rem Menjalankan panel Gerbangku Lite secara lokal (mode uji) di Windows.
rem Data uji disimpan di folder gerbangku-lite-data di sebelah folder proyek.

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js belum terpasang. Pasang dengan:  winget install OpenJS.NodeJS.LTS
  echo lalu tutup dan jalankan file ini lagi.
  pause
  exit /b 1
)

set "GERBANGKU_FSROOT=%~dp0..\gerbangku-lite-data"
set "GERBANGKU_DEV=1"
if not exist "%GERBANGKU_FSROOT%" mkdir "%GERBANGKU_FSROOT%"

echo Panel Gerbangku Lite: buka http://localhost:8088 di browser
echo Tekan Ctrl+C untuk berhenti.
echo.
cd /d "%~dp0panel"
node server.js
pause
