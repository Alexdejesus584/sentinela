# ==============================================================================
# INSTALADOR OFICIAL DO SENTINELA CLI (WINDOWS - POWERSHELL)
# ==============================================================================
$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $RepoDir

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  INSTALANDO MOTOR SENTINELA CLI (SAST + Ferramentas + Regras)   " -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green

if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "[1/2] Instalando executavel global 'sentinela' via uv..." -ForegroundColor Cyan
    uv tool install --force -e $RepoDir

    Write-Host "[2/2] Preparando ambiente local (.venv) na pasta sentinela..." -ForegroundColor Cyan
    uv sync
} elseif (Get-Command pipx -ErrorAction SilentlyContinue) {
    Write-Host "[1/1] Instalando executavel global 'sentinela' via pipx..." -ForegroundColor Cyan
    pipx install --force -e $RepoDir
} else {
    Write-Host "[1/2] Criando ambiente isolado (.venv) com Python..." -ForegroundColor Cyan
    python -m venv "$RepoDir\.venv"
    & "$RepoDir\.venv\Scripts\pip.exe" install --upgrade pip
    & "$RepoDir\.venv\Scripts\pip.exe" install -e $RepoDir
}

# Copia um atalho do executavel sentinela.exe para a pasta raiz se existir no .venv (ignorado no git, util local)
if (Test-Path "$RepoDir\.venv\Scripts\sentinela.exe") {
    Write-Host "Executavel local pronto em: $RepoDir\.venv\Scripts\sentinela.exe (use .\sentinela.cmd ou 'sentinela' global)" -ForegroundColor Green
}

Write-Host ""
Write-Host "INSTALACAO CONCLUIDA COM SUCESSO!" -ForegroundColor Green
Write-Host "Teste agora rodando: sentinela --version" -ForegroundColor Yellow
Write-Host "Para escanear qualquer pasta: sentinela scan <caminho-da-pasta>" -ForegroundColor Yellow
