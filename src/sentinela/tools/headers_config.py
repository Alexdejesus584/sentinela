"""
Módulo Sentinela: Auditoria de Cabeçalhos HTTP, CSP, CORS e Superfície Web.
"""

from __future__ import annotations

import re
from pathlib import Path

TOOL_META = {
    "id": "headers-web",
    "nome": "Sentinela Headers & Superfície Web",
    "descricao": "Analisa servidores web (.htaccess, PHP, Node.js, HTML) buscando ausência de CSP, links target=_blank sem rel=noopener e CORS permissivo.",
    "versao": "1.0.0",
}

EXCLUDED_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build"}


def _iter_files(alvo: Path, suffixes: set[str]) -> list[Path]:
    out: list[Path] = []
    for p in alvo.rglob("*"):
        if any(part in EXCLUDED_DIRS for part in p.parts):
            continue
        if p.is_file() and (p.suffix.lower() in suffixes or p.name == ".htaccess"):
            out.append(p)
    return out


def executar(alvo: Path, opcoes: list[str] | None = None) -> int:
    alvo = alvo.resolve()
    print(f"🌐 [headers-web] Analisando cabeçalhos de segurança e superfície web em: {alvo}")
    achados: list[str] = []

    web_files = _iter_files(alvo, {".php", ".js", ".ts", ".html", ".htaccess"})
    if not web_files:
        print("   ℹ️  Nenhum arquivo web encontrado no alvo.")
        return 0

    has_csp = False
    for wf in web_files:
        text = wf.read_text(encoding="utf-8", errors="replace")
        rel = wf.relative_to(alvo).as_posix()

        if "Content-Security-Policy" in text:
            has_csp = True

        for idx, line in enumerate(text.splitlines(), start=1):
            if "Access-Control-Allow-Origin" in line and "*" in line:
                achados.append(f"[MÉDIO] {rel}:{idx} — CORS permissivo (Access-Control-Allow-Origin: *).")
            if 'target="_blank"' in line and "noopener" not in line:
                achados.append(
                    f"[BAIXO/MÉDIO] {rel}:{idx} — Link com target=\"_blank\" sem rel=\"noopener noreferrer\" (risco de Reverse Tabnabbing)."
                )

    if not has_csp:
        achados.append(
            "[MÉDIO] Ausência de Content-Security-Policy (CSP) nos arquivos de servidor/HTML — aumenta severidade de qualquer DOM XSS."
        )

    if not achados:
        print("   ✅ Cabeçalhos web e atributos de links verificados sem alertas.")
    else:
        for item in achados:
            print(f"   ⚠️  {item}")

    return 0
