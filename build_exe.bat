@echo off
setlocal
cd /d "%~dp0"

set "PYINSTALLER_CMD=py -3 -m PyInstaller"
%PYINSTALLER_CMD% --version >nul 2>nul
if errorlevel 1 (
  set "PYINSTALLER_CMD=python -m PyInstaller"
  %PYINSTALLER_CMD% --version >nul 2>nul
  if errorlevel 1 (
    echo PyInstaller nao encontrado.
    echo Instale no Python usado para gerar o exe:
    echo py -3 -m pip install pyinstaller pyodbc
    exit /b 1
  )
)

%PYINSTALLER_CMD% --clean --noconfirm --distpath output --workpath build "Gerenciador de Senhas.spec"
if errorlevel 1 exit /b %errorlevel%

echo.
echo EXE gerado em: output\Gerenciador de Senhas.exe
echo O executavel usa o .env da pasta base do projeto.
