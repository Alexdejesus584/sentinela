"""
Armazenamento persistente do Motor Sentinela (~/.sentinela/central_state.json).
REGRA DE OURO DE PRIVACIDADE E ESCOPO:
- PROIBIDO vasculhar ou listar pastas do computador automaticamente.
- Apenas a(s) pasta(s) que o próprio usuário informar explicitamente entram no escopo autorizado.
- Chaves API (snt_...) podem inclusive ficar restritas a uma única pasta específica (allowed_path).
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
                    # Garante que nenhuma pasta auto-descoberta sem flag user_explicit permaneça
                    data["folders"] = [
                        f for f in data.get("folders", [])
                        if f.get("user_explicit") is True
                    ]
                    data.setdefault("domains", [])
                    data.setdefault("reports", [])
                    data.setdefault("audit", [])
                    data.setdefault("ai_config", {
                        "provider": "openrouter",
                        "api_key": "",
                        "model": "openai/gpt-4o-mini",
                        "base_url": "https://openrouter.ai/api/v1",
                    })
                    self._save_unlocked(data)
                    return data
            except Exception:
                pass

        plain_admin = "snt_" + secrets.token_hex(20)
        self.bootstrap_token = plain_admin
        try:
            key_file = self.state_path.parent / "local_admin_key.txt"
            key_file.write_text(plain_admin, encoding="utf-8")
        except Exception:
            pass

        # Inicia com lista de pastas VAZIA (nenhuma pasta do computador é vasculhada sem o usuário colocar!)
        data = {
            "tokens": [
                {
                    "id": "tok_admin_default",
                    "name": "Chave Admin Principal",
                    "prefix": plain_admin[:12] + "...",
                    "scope": "escrita",
                    "allowed_path": "",
                    "hash": _hash_token(plain_admin),
                    "created_at": _utc_now(),
                }
            ],
            "folders": [],
            "domains": [],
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

    def create_token(self, name: str, scope: str = "escrita", allowed_path: str = "") -> tuple[dict[str, Any], str]:
        if scope not in {"leitura", "escrita"}:
            scope = "escrita"
        resolved_allowed = ""
        if allowed_path.strip():
            p = Path(allowed_path).expanduser().resolve()
            if not p.is_dir():
                raise ValueError(f"A pasta informada para vincular à chave não existe: {p}")
            resolved_allowed = str(p)

        plain = "snt_" + secrets.token_hex(20)
        tok = {
            "id": "tok_" + secrets.token_hex(4),
            "name": name.strip() or "Chave API",
            "prefix": plain[:12] + "...",
            "scope": scope,
            "allowed_path": resolved_allowed,
            "hash": _hash_token(plain),
            "created_at": _utc_now(),
        }
        with self._lock:
            self._data["tokens"].append(tok)
            self._save_unlocked()
        return {k: v for k, v in tok.items() if k != "hash"}, plain

    # ─── ESCOPO ESTRITO: APENAS PASTAS DEFINIDAS EXPLICITAMENTE PELO USUÁRIO ─
    def list_folders(self, token_allowed_path: str = "") -> list[dict[str, Any]]:
        with self._lock:
            folders = list(self._data.get("folders", []))
            if token_allowed_path:
                norm = str(Path(token_allowed_path).resolve())
                return [f for f in folders if str(Path(f["path"]).resolve()) == norm]
            return folders

    def is_path_authorized(self, target: Path, token_allowed_path: str = "") -> bool:
        """Garante que o caminho alvo foi explicitamente autorizado pelo usuário (sem vasculhar outras pastas)."""
        resolved = target.resolve()
        if token_allowed_path:
            allowed_p = Path(token_allowed_path).resolve()
            return resolved == allowed_p

        with self._lock:
            for f in self._data.get("folders", []):
                if Path(f["path"]).resolve() == resolved:
                    return True
        return False

    def add_folder(self, path_str: str, name: str = "") -> dict[str, Any]:
        p = Path(path_str).expanduser().resolve()
        if not p.exists() or not p.is_dir():
            raise ValueError(f"Pasta informada não encontrada: {p}")

        folder_name = name.strip() or p.name or str(p)
        folder_id = (folder_name.lower().replace(" ", "-")[:24] + "-" + secrets.token_hex(2)).strip("-")

        with self._lock:
            for existing in self._data["folders"]:
                if Path(existing["path"]).resolve() == p:
                    existing["name"] = folder_name
                    existing["user_explicit"] = True
                    self._save_unlocked()
                    return dict(existing)

            entry = {
                "id": folder_id,
                "name": folder_name,
                "path": str(p),
                "user_explicit": True,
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

    # ─── POSSE DE DOMÍNIO (DNS TXT / .well-known / META TAG) ────────────────
    def get_or_create_domain_challenge(self, hostname: str, root_domain: str = "") -> dict[str, Any]:
        host = hostname.strip().lower().rstrip(".")
        root = (root_domain or host).strip().lower().rstrip(".")
        with self._lock:
            domains = self._data.setdefault("domains", [])
            for d in domains:
                if d.get("hostname") == host:
                    if not d.get("root_domain"):
                        d["root_domain"] = root
                        self._save_unlocked()
                    return dict(d)
            token = "snt_verify_" + secrets.token_hex(16)
            entry = {
                "hostname": host,
                "root_domain": root,
                "token": token,
                "verified": False,
                "verified_method": "",
                "verified_at": "",
                "verified_detail": "",
                "created_at": _utc_now(),
            }
            domains.insert(0, entry)
            self._save_unlocked()
            return dict(entry)

    def get_domain_record(self, hostname: str) -> dict[str, Any] | None:
        host = hostname.strip().lower().rstrip(".")
        with self._lock:
            for d in self._data.get("domains", []):
                if d.get("hostname") == host:
                    return dict(d)
        return None

    def mark_domain_verified(self, hostname: str, method: str, detail: str = "") -> dict[str, Any]:
        host = hostname.strip().lower().rstrip(".")
        with self._lock:
            domains = self._data.setdefault("domains", [])
            for d in domains:
                if d.get("hostname") == host:
                    d["verified"] = True
                    d["verified_method"] = method
                    d["verified_at"] = _utc_now()
                    d["verified_detail"] = detail[:240]
                    self._save_unlocked()
                    return dict(d)
        raise ValueError(f"Domínio '{host}' não possui token de verificação gerado.")

    def list_domains(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(d) for d in self._data.get("domains", [])]

    def remove_domain(self, hostname: str) -> bool:
        host = hostname.strip().lower().rstrip(".")
        with self._lock:
            before = len(self._data.get("domains", []))
            self._data["domains"] = [d for d in self._data.get("domains", []) if d.get("hostname") != host]
            changed = len(self._data["domains"]) != before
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
