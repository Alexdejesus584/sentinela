"""
Módulo Sentinela: Auditoria de Exposição de Segredos, Storage e Higiene Git.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

TOOL_META = {
    "id": "exposicao-git",
    "nome": "Sentinela Exposição & Higiene Git",
    "descricao": "Verifica arquivos sensíveis rastreados no Git (.env, .key, .pem, .db, vault), brechas no .gitignore e exposição de backups/storage.",
    "versao": "1.0.0",
}

SENSITIVE_PATTERNS = [
    re.compile(r"(^|/)\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"\.(pem|key|pfx|p12|sqlite|sqlite3|db|vault|bak|sql)$", re.IGNORECASE),
    re.compile(r"(^|/)(vault\.json|tentativas\.json|credentials\.json|id_rsa|id_ed25519)$", re.IGNORECASE),
]

ALLOWED_EXAMPLES = re.compile(r"\.(example|sample|template)\.", re.IGNORECASE)


def executar(alvo: Path, opcoes: list[str] | None = None) -> int:
    alvo = alvo.resolve()
    print(f"🔎 [exposicao-git] Verificando higiene de repositório e exposição em: {alvo}")
    alertas: list[str] = []

    git_dir = alvo / ".git"
    if git_dir.exists():
        res = subprocess.run(
            ["git", "-C", str(alvo), "ls-files"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode == 0:
            tracked = [line.strip() for line in res.stdout.splitlines() if line.strip()]
            for rel in tracked:
                if ALLOWED_EXAMPLES.search(rel):
                    continue
                for pat in SENSITIVE_PATTERNS:
                    if pat.search(rel):
                        alertas.append(
                            f"[CRÍTICO] Arquivo sensível rastreado no Git: {rel}"
                        )
                        break

        gitignore = alvo / ".gitignore"
        if not gitignore.is_file():
            alertas.append("[AVISO] Repositório Git não possui arquivo .gitignore na raiz.")
    else:
        print("   ℹ️  Alvo não possui pasta .git (checagem de arquivos locais ativa).")

    # Verifica se há arquivos sensíveis dentro de pastas públicas servidas na web
    for public_folder in ("public_html", "public", "www", "htdocs", "static"):
        pub_path = alvo / public_folder
        if pub_path.is_dir():
            for f in pub_path.rglob("*"):
                if not f.is_file():
                    continue
                rel = f.relative_to(alvo).as_posix()
                if ALLOWED_EXAMPLES.search(rel):
                    continue
                for pat in SENSITIVE_PATTERNS:
                    if pat.search(rel):
                        alertas.append(
                            f"[ALTO] Arquivo sensível dentro da pasta pública web ({public_folder}): {rel}"
                        )
                        break

    if not alertas:
        print("   ✅ Nenhum arquivo sensível exposto no Git ou na raiz pública web.")
        return 0

    for a in alertas:
        print(f"   ⚠️  {a}")
    return 0
