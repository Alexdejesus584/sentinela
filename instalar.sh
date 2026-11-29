#!/usr/bin/env bash
# ==============================================================================
# INSTALADOR OFICIAL DO SENTINELA CLI (LINUX / MACOS / WSL)
# ==============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_DIR"

echo "================================================================="
echo "  INSTALANDO MOTOR SENTINELA CLI (SAST + Ferramentas + Regras)   "
echo "================================================================="

if command -v uv >/dev/null 2>&1; then
    echo "[1/1] Instalando executável global 'sentinela' via uv..."
    uv tool install --force -e "$REPO_DIR"
elif command -v pipx >/dev/null 2>&1; then
    echo "[1/1] Instalando executável global 'sentinela' via pipx..."
    pipx install --force -e "$REPO_DIR"
else
    echo "[1/2] Criando ambiente isolado (.venv) com python3..."
    python3 -m venv "$REPO_DIR/.venv"
    "$REPO_DIR/.venv/bin/pip" install --upgrade pip
    "$REPO_DIR/.venv/bin/pip" install -e "$REPO_DIR"
    mkdir -p "$HOME/.local/bin"
    ln -sf "$REPO_DIR/.venv/bin/sentinela" "$HOME/.local/bin/sentinela"
    echo "[2/2] Link simbólico criado em ~/.local/bin/sentinela"
fi

echo ""
echo "✅ INSTALAÇÃO CONCLUÍDA COM SUCESSO!"
echo "👉 Teste agora: sentinela --version"
echo "👉 Escanear uma pasta: sentinela scan <caminho-da-pasta>"
