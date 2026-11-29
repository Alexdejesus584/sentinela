"""
Sistema Plug-and-Play de Ferramentas e Habilidades do Motor Sentinela.

Para adicionar uma nova ferramenta ao Sentinela no futuro, basta criar um arquivo
`<nome>.py` dentro desta pasta (`src/sentinela/tools/`) contendo:

    TOOL_META = {
        "id": "minha-ferramenta",
        "nome": "Nome Legível da Ferramenta",
        "descricao": "O que ela faz dentro do ecossistema Sentinela",
        "versao": "1.0.0",
    }

    def executar(alvo: Path, opcoes: list[str] | None = None) -> int:
        ...
        return 0

O CLI do Sentinela descobre e registra automaticamente qualquer módulo adicionado aqui!
"""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from types import ModuleType
from typing import Any


def descobrir_ferramentas() -> dict[str, dict[str, Any]]:
    """Descobre dinamicamente todos os módulos de ferramentas em src/sentinela/tools/."""
    ferramentas: dict[str, dict[str, Any]] = {}
    pkg_dir = Path(__file__).resolve().parent

    for info in sorted(pkgutil.iter_modules([str(pkg_dir)]), key=lambda m: m.name):
        if info.name.startswith("_"):
            continue
        mod: ModuleType = importlib.import_module(f"sentinela.tools.{info.name}")
        meta = getattr(mod, "TOOL_META", None)
        executar_fn = getattr(mod, "executar", None)
        if isinstance(meta, dict) and callable(executar_fn):
            tool_id = meta.get("id", info.name)
            ferramentas[tool_id] = {
                **meta,
                "id": tool_id,
                "modulo": mod,
                "executar": executar_fn,
            }

    return ferramentas
