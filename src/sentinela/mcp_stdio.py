"""
Servidor MCP via STDIO (`sentinela mcp`) — protocolo oficial Model Context Protocol (JSON-RPC 2.0).
Permite que qualquer cliente MCP local (Antigravity, Claude Desktop, Claude Code, Cursor) chame
diretamente o catálogo do Motor Sentinela sem precisar de porta HTTP aberta, ou sincronizando em ~/.sentinela/.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable

from sentinela import __version__
from sentinela.engine_core import LiveEventBus, SentinelaCatalog
from sentinela.storage_state import SentinelaStore


def run_mcp_stdio(
    custom_rule_files_fn: Callable[[], list[Path]],
    core_runner_fn: Callable[[], list[str]],
) -> int:
    store = SentinelaStore()
    bus = LiveEventBus()
    catalog = SentinelaCatalog(store, bus, custom_rule_files_fn, core_runner_fn)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rpc = json.loads(line)
        except Exception:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        method = rpc.get("method", "")
        msg_id = rpc.get("id")
        params = rpc.get("params") or {}

        if method.startswith("notifications/") or msg_id is None:
            continue

        if method == "initialize":
            out = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sentinela-mcp", "version": __version__},
                    "instructions": (
                        "Motor Sentinela MCP: use 'auditar_pasta' para executar testes + SAST + exposição, "
                        "faça a revisão das 19 classes e publique o relatório final revisado com 'publicar_relatorio_agente'."
                    ),
                },
            }
        elif method == "tools/list":
            out = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": catalog.tools_schema("escrita")},
            }
        elif method == "tools/call":
            tname = str(params.get("name", ""))
            targs = params.get("arguments") or {}
            try:
                res = catalog.execute(tname, targs, actor="Agente-MCP-Stdio", scope="escrita", channel="mcp-stdio")
                txt = json.dumps(res, indent=2, ensure_ascii=False)
                out = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": txt}]},
                }
            except Exception as exc:
                out = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
                }
        else:
            out = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    return 0
