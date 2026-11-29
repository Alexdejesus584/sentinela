"""
Armazenamento persistente do Motor Sentinela (~/.sentinela/central_state.json).
Gerencia:
- Chaves de API do Sentinela (snt_... com escopo leitura/escrita) para acesso local ou remoto
- Configuração de Chave API de IA (OpenRouter, Google Gemini ou OpenAI)
- Pastas/Projetos cadastrados para gerenciamento em qualquer diretório da máquina
- Histórico de Relatórios de Auditoria (automáticos do motor e revisados por Agentes MCP)
- Log de Auditoria de chamadas MCP / REST / UI
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_token(plain: str) -> str:
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


class SentinelaStore:
    def __init__(self, state_path: Path | None = None) -> None:
        base_dir = Path.home() / ".sentinela"
        base_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = state_path or (base_dir / "central_state.json")
        self.reports_dir = base_dir / "relatorios"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.bootstrap_token: str | None = None
        self._data: dict[str, Any] = self._load_or_init()

    def _load_or_init(self) -> dict[str, Any]:
        if self.state_path.is_file():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("tokens"):
                    data.setdefault("folders", [])
                    data.setdefault("reports", [])
                    data.setdefault("audit", [])
                    data.setdefault("ai_config", {
                        "provider": "openrouter",
                        "api_key": "",
                        "model": "openai/gpt-4o-mini",
                        "base_url": "https://openrouter.ai/api/v1",
                    })
                    return data
            except Exception:
                pass

        # Cria chave API administrativa inicial (salva também em ~/.sentinela/local_admin_key.txt para uso local rápido)
        plain_admin = "snt_" + secrets.token_hex(20)
        self.bootstrap_token = plain_admin
        try:
            key_file = self.state_path.parent / "local_admin_key.txt"
            key_file.write_text(plain_admin, encoding="utf-8")
        except Exception:
            pass

        initial_folders: list[dict[str, Any]] = []
        area_codar = Path(r"C:\AREA-DE CODAR")
        if area_codar.is_dir():
            for child in sorted(area_codar.iterdir()):
                if child.is_dir() and not child.name.startswith("."):
                    initial_folders.append({
                        "id": child.name.lower().replace(" ", "-")[:32],
                        "name": child.name,
                        "path": str(child.resolve()),
                        "added_at": _utc_now(),
                    })

        data = {
            "tokens": [
                {
                    "id": "tok_admin_default",
                    "name": "Chave Admin Principal",
                    "prefix": plain_admin[:12] + "...",
                    "scope": "escrita",
                    "hash": _hash_token(plain_admin),
                    "created_at": _utc_now(),
                }
            ],
            "folders": initial_folders,
            "reports": [],
            "audit": [],
            "ai_config": {
                "provider": "openrouter",
                "api_key": "",
                "model": "openai/gpt-4o-mini",
                "base_url": "https://openrouter.ai/api/v1",
            },
        }
        self._save_unlocked(data)
        return data

    def _save_unlocked(self, data: dict[str, Any] | None = None) -> None:
        target = data if data is not None else self._data
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(target, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_path)

    def get_local_admin_key(self) -> str:
        """Retorna a chave local salva em ~/.sentinela/local_admin_key.txt (apenas para bootstrap em 127.0.0.1)."""
        key_file = self.state_path.parent / "local_admin_key.txt"
        if key_file.is_file():
            return key_file.read_text(encoding="utf-8").strip()
        return ""

    # ─── TOKENS / CHAVES DE API DO SENTINELA ─────────────────────────────────
    def authenticate_token(self, plain: str) -> dict[str, Any] | None:
        if not plain:
            return None
        digest = _hash_token(plain.strip())
        with self._lock:
            for t in self._data.get("tokens", []):
                if secrets.compare_digest(t.get("hash", ""), digest):
                    return dict(t)
        return None

    def list_tokens(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {k: v for k, v in t.items() if k != "hash"}
                for t in self._data.get("tokens", [])
            ]

    def create_token(self, name: str, scope: str = "escrita") -> tuple[dict[str, Any], str]:
        if scope not in {"leitura", "escrita"}:
            scope = "escrita"
        plain = "snt_" + secrets.token_hex(20)
        tok = {
            "id": "tok_" + secrets.token_hex(4),
            "name": name.strip() or "Chave API",
            "prefix": plain[:12] + "...",
            "scope": scope,
            "hash": _hash_token(plain),
            "created_at": _utc_now(),
        }
        with self._lock:
            self._data["tokens"].append(tok)
            self._save_unlocked()
        return {k: v for k, v in tok.items() if k != "hash"}, plain

    def revoke_token(self, token_id: str) -> bool:
        with self._lock:
            tokens = self._data.get("tokens", [])
            if len(tokens) <= 1:
                return False  # Impede apagar a última chave de acesso
            new_tokens = [t for t in tokens if t.get("id") != token_id]
            if len(new_tokens) == len(tokens):
                return False
            self._data["tokens"] = new_tokens
            self._save_unlocked()
            return True

    # ─── PASTAS GERENCIADAS ──────────────────────────────────────────────────
    def list_folders(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._data.get("folders", []))

    def add_folder(self, path_str: str, name: str = "") -> dict[str, Any]:
        p = Path(path_str).expanduser().resolve()
        if not p.exists() or not p.is_dir():
            raise ValueError(f"Diretório não encontrado na máquina: {p}")

        folder_name = name.strip() or p.name or str(p)
        folder_id = (folder_name.lower().replace(" ", "-")[:24] + "-" + secrets.token_hex(2)).strip("-")

        with self._lock:
            for existing in self._data["folders"]:
                if Path(existing["path"]).resolve() == p:
                    existing["name"] = folder_name
                    self._save_unlocked()
                    return dict(existing)

            entry = {
                "id": folder_id,
                "name": folder_name,
                "path": str(p),
                "added_at": _utc_now(),
            }
            self._data["folders"].insert(0, entry)
            self._save_unlocked()
            return dict(entry)

    def remove_folder(self, path_or_id: str) -> bool:
        with self._lock:
            before = len(self._data["folders"])
            self._data["folders"] = [
                f for f in self._data["folders"]
                if f.get("id") != path_or_id and f.get("path") != path_or_id
            ]
            changed = len(self._data["folders"]) != before
            if changed:
                self._save_unlocked()
            return changed

    # ─── CHAVE API DE IA (OPENROUTER / GEMINI / OPENAI) ──────────────────────
    def get_ai_masked(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._data.get("ai_config", {})
            key = cfg.get("api_key", "")
            return {
                "configured": bool(key),
                "provider": cfg.get("provider", "openrouter"),
                "model": cfg.get("model", "openai/gpt-4o-mini"),
                "base_url": cfg.get("base_url", "https://openrouter.ai/api/v1"),
                "key_prefix": (key[:8] + "..." + key[-4:]) if len(key) > 12 else ("configurada" if key else ""),
            }

    def get_ai_raw(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data.get("ai_config", {}))

    def set_ai_config(self, provider: str, api_key: str, model: str, base_url: str = "") -> dict[str, Any]:
        provider = (provider or "openrouter").lower().strip()
        default_urls = {
            "openrouter": "https://openrouter.ai/api/v1",
            "openai": "https://api.openai.com/v1",
            "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
        }
        with self._lock:
            curr = self._data.get("ai_config", {})
            new_key = api_key.strip() if api_key.strip() else curr.get("api_key", "")
            resolved_url = base_url.strip() or default_urls.get(provider, curr.get("base_url", "https://openrouter.ai/api/v1"))
            self._data["ai_config"] = {
                "provider": provider,
                "api_key": new_key,
                "model": model.strip() or curr.get("model", "openai/gpt-4o-mini"),
                "base_url": resolved_url,
            }
            self._save_unlocked()
        return self.get_ai_masked()

    # ─── RELATÓRIOS SALVOS ───────────────────────────────────────────────────
    def save_report(self, report: dict[str, Any]) -> dict[str, Any]:
        rep_id = report.get("id") or ("rel_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(2))
        report["id"] = rep_id
        report.setdefault("created_at", _utc_now())

        # Grava arquivo completo em ~/.sentinela/relatorios/<id>.json e .md
        json_file = self.reports_dir / f"{rep_id}.json"
        json_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        if report.get("markdown"):
            md_file = self.reports_dir / f"{rep_id}.md"
            md_file.write_text(report["markdown"], encoding="utf-8")

        summary = {
            "id": rep_id,
            "target_name": report.get("target_name", ""),
            "target_path": report.get("target_path", ""),
            "created_at": report["created_at"],
            "author": report.get("author", "Motor Sentinela"),
            "grade": report.get("grade", "—"),
            "status": report.get("status", "concluido"),
            "files_count": report.get("files_count", 0),
            "findings_count": report.get("findings_count", 0),
            "tests_passed": report.get("tests_passed", 0),
            "tests_failed": report.get("tests_failed", 0),
        }
        with self._lock:
            # Substitui se mesmo ID ou insere no topo
            self._data["reports"] = [r for r in self._data.get("reports", []) if r.get("id") != rep_id]
            self._data["reports"].insert(0, summary)
            self._data["reports"] = self._data["reports"][:50]
            self._save_unlocked()
        return report

    def get_report(self, rep_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if not rep_id:
                if not self._data.get("reports"):
                    return None
                rep_id = self._data["reports"][0]["id"]
        json_file = self.reports_dir / f"{rep_id}.json"
        if json_file.is_file():
            try:
                return json.loads(json_file.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def list_reports(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._data.get("reports", [])[:limit])

    # ─── AUDITORIA DE CHAMADAS (MCP / REST / UI) ─────────────────────────────
    def add_audit(self, actor: str, channel: str, tool: str, ok: bool, detail: str = "") -> None:
        entry = {
            "timestamp": _utc_now(),
            "actor": actor,
            "channel": channel,
            "tool": tool,
            "ok": ok,
            "detail": detail[:240],
        }
        with self._lock:
            self._data.setdefault("audit", []).insert(0, entry)
            self._data["audit"] = self._data["audit"][:100]
            self._save_unlocked()

    def list_audit(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._data.get("audit", [])[:limit])
