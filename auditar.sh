#!/usr/bin/env bash
# Roda o Semgrep com foco em segurança numa pasta.
# Uso: ./auditar.sh <pasta>   (sem argumento, usa a pasta atual)
set -euo pipefail
ALVO="${1:-.}"
exec ~/.local/bin/semgrep scan --config=auto "$ALVO"
