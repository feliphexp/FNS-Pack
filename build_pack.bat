@echo off
setlocal
cd /d "%~dp0"

echo ================================================================
echo   FNS-Pack - Construtor Oficial (Atmosphere + Hekate + FNS)
echo ================================================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo [ERRO] Python 3 nao encontrado no PATH.
    pause
    exit /b 1
)

python scripts\build_pack.py --profile completo --keep-staging %*
if errorlevel 1 (
    echo.
    echo [FALHA] Ocorreu um erro durante a construcao ou auditoria do pacote.
    pause
    exit /b 1
)

echo.
echo [CONCLUIDO] Verifique os arquivos gerados na pasta dist\
pause
