@echo off
REM ============================================================
REM  Gera o executavel unico BloqueioUSB.exe (portatil, sem
REM  console, com manifesto que ja pede Administrador no UAC).
REM  Rode este .bat uma vez; o resultado fica em  dist\BloqueioUSB.exe
REM ============================================================

echo Instalando dependencias...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller

echo.
echo Compilando...
python -m PyInstaller ^
  --noconfirm ^
  --onefile ^
  --windowed ^
  --uac-admin ^
  --name BloqueioUSB ^
  bloqueio_usb.py

echo.
echo Pronto. O executavel esta em:  dist\BloqueioUSB.exe
pause
