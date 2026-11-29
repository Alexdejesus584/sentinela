#!/usr/bin/env bash
# Atalho legado compatível — agora chama o CLI oficial 'sentinela'.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALVO="${1:-.}"
exec "$SCRIPT_DIR/sentinela" scan "$ALVO"
