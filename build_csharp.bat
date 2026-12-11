@echo off
REM ============================================================
REM  Compila o USblock nativo (.NET Framework 4.8) usando o
REM  compilador C# que JA vem no Windows. Nao precisa instalar nada.
REM  Resultado:  dist_cs\USblock.exe  (~200 KB)
REM  Basta dar duplo-clique neste arquivo.
REM ============================================================
setlocal
cd /d "%~dp0"

set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo ERRO: csc.exe nao encontrado. Seu Windows tem .NET Framework 4.x?
  pause
  exit /b 1
)

if not exist dist_cs mkdir dist_cs

"%CSC%" /nologo /target:winexe /platform:anycpu ^
  /out:dist_cs\USblock.exe ^
  /win32icon:logo.ico ^
  /win32manifest:src\app.manifest ^
  /resource:logo.ico,USblock.logo.ico ^
  /resource:logo.png,USblock.logo.png ^
  /reference:System.dll ^
  /reference:System.ServiceProcess.dll ^
  /reference:System.Windows.Forms.dll ^
  /reference:System.Drawing.dll ^
  src\USblock.cs

if errorlevel 1 (
  echo.
  echo FALHA na compilacao.
) else (
  echo.
  echo OK! Gerado: dist_cs\USblock.exe
)
pause
