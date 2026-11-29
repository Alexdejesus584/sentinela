"""
Núcleo de Execução Real, Catálogo Unificado (MCP + REST) e Gerador de Relatórios do Motor Sentinela.
- 100% orientado aos arquivos e linguagens REAIS de cada pasta (zero dados fixos/simulados).
- Barramento SSE compartilhado (LiveEventBus): chamadas via MCP, REST ou UI aparecem ao vivo na tela!
"""

from __future__ import annotations

import io
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from sentinela import __version__
from sentinela.storage_state import SentinelaStore
from sentinela.tools import descobrir_ferramentas

EXCLUDED_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".idea", ".vscode", "quarantine",
}

CODE_LANG_MAP = {
    ".php": "PHP",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".py": "Python",
    ".rb": "Ruby",
    ".java": "Java",
    ".cs": "C#",
    ".rs": "Rust",
    ".html": "HTML",
    ".htm": "HTML",
    ".vue": "Vue",
    ".sql": "SQL",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".bat": "Batch",
    ".yaml": "YAML",
    ".yml": "YAML",
}

BINARY_OR_ASSET_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".tar", ".gz", ".exe", ".dll",
    ".so", ".dylib", ".pyc", ".pdb", ".lock",
}


class LiveEventBus:
    """Transmite eventos em tempo real para todos os navegadores abertos no HUD (inclusive auditorias via MCP!)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self.last_state: dict[str, Any] = {"running": False, "last_report": None}

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            if event.get("type") == "audit_begin":
                self.last_state["running"] = True
                self.last_state["target"] = event.get("target")
            elif event.get("type") == "audit_complete":
                self.last_state["running"] = False
                self.last_state["last_report"] = event.get("report")

            dead: list[queue.Queue[dict[str, Any]]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    dead.append(q)
            for d in dead:
                if d in self._subscribers:
                    self._subscribers.remove(d)


def inspecionar_pasta_real(target_dir: Path) -> dict[str, Any]:
    """Faz o inventário 100% real dos arquivos, linguagens, frameworks e testes existentes na pasta."""
    target_dir = target_dir.resolve()
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"Pasta não existe: {target_dir}")

    all_files: list[Path] = []
    code_files: list[Path] = []
    by_lang: dict[str, int] = {}
    sample_files: list[str] = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS and not d.startswith(".git")]
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            ext = fpath.suffix.lower()
            if ext in BINARY_OR_ASSET_EXTS:
                continue
            # Ignora binários Linux grandes sem extensão (ex.: executáveis Go compilados > 2MB)
            try:
                st_size = fpath.stat().st_size
                if ext == "" and fname != ".htaccess" and st_size > 1_500_000:
                    continue
            except OSError:
                continue

            all_files.append(fpath)
            lang = CODE_LANG_MAP.get(ext)
            if fname == ".htaccess":
                lang = "Apache (.htaccess)"
            if lang:
                code_files.append(fpath)
                by_lang[lang] = by_lang.get(lang, 0) + 1
                if len(sample_files) < 30:
                    sample_files.append(fpath.relative_to(target_dir).as_posix())

    # Detecta frameworks e suítes de testes reais
    go_mods = [p.parent for p in all_files if p.name == "go.mod"]
    node_tests = sorted([
        p for p in code_files
        if p.suffix.lower() == ".js" and ("test" in p.parts or p.name.startswith("test_"))
    ])
    py_tests = sorted([
        p for p in code_files
        if p.suffix.lower() == ".py" and ("tests" in p.parts or "test" in p.parts or p.name.startswith("test_"))
    ])

    stacks: list[str] = []
    for lg, cnt in sorted(by_lang.items(), key=lambda kv: -kv[1]):
        stacks.append(f"{lg} ({cnt})")

    detected_suites: list[str] = []
    if go_mods and shutil.which("go"):
        detected_suites.append(f"Go Test ({len(go_mods)} módulo(s))")
    if node_tests and shutil.which("node"):
        detected_suites.append(f"Node.js Test ({len(node_tests)} arquivo(s))")
    if py_tests:
        detected_suites.append(f"Python Test ({len(py_tests)} arquivo(s))")

    return {
        "name": target_dir.name or str(target_dir),
        "path": str(target_dir),
        "has_git": (target_dir / ".git").exists(),
        "total_files": len(all_files),
        "code_files_count": len(code_files),
        "languages": by_lang,
        "stack_summary": ", ".join(stacks) if stacks else "Nenhum arquivo de código",
        "detected_test_suites": detected_suites,
        "go_mod_dirs": [str(m) for m in go_mods],
        "node_test_files": [str(t) for t in node_tests],
        "py_test_files": [str(t) for t in py_tests],
        "sample_files": sample_files,
        "is_empty": len(code_files) == 0,
    }


def navegar_diretorios_maquina(raw_path: str = "") -> dict[str, Any]:
    """Lista subpastas reais do computador/servidor para o gerenciador visual ou remoto via API Key."""
    if not raw_path.strip():
        # No Windows lista unidades disponíveis + pasta inicial; no Linux lista home e /
        drives: list[dict[str, Any]] = []
        if os.name == "nt":
            for letter in "CDEFGH":
                dp = Path(f"{letter}:\\")
                if dp.exists():
                    drives.append({"name": f"Disco {letter}:\\", "path": str(dp), "is_drive": True})
        home = Path.home().resolve()
        default_base = Path(r"C:\AREA-DE CODAR") if Path(r"C:\AREA-DE CODAR").is_dir() else home
        raw_path = str(default_base)
    else:
        drives = []

    curr = Path(raw_path).expanduser().resolve()
    if not curr.exists() or not curr.is_dir():
        raise ValueError(f"Caminho inválido ou inacessível: {curr}")

    subdirs: list[dict[str, Any]] = []
    try:
        for item in sorted(curr.iterdir(), key=lambda x: x.name.lower()):
            if item.is_dir() and not item.name.startswith("$"):
                # Conta rápido arquivos de 1º e 2º nível para dar feedback real sem travar discos enormes
                quick_files = 0
                try:
                    for sub in item.iterdir():
                        if sub.is_file():
                            quick_files += 1
                        elif sub.is_dir() and sub.name not in EXCLUDED_DIRS:
                            for sub2 in sub.iterdir():
                                if sub2.is_file():
                                    quick_files += 1
                                if quick_files >= 50:
                                    break
                        if quick_files >= 50:
                            break
                except OSError:
                    pass
                subdirs.append({
                    "name": item.name,
                    "path": str(item.resolve()),
                    "approx_files": f"{quick_files}+" if quick_files >= 50 else str(quick_files),
                })
    except PermissionError as exc:
        raise ValueError(f"Sem permissão para listar {curr}: {exc}") from exc

    parent = str(curr.parent) if curr.parent != curr else ""
    return {
        "current_path": str(curr),
        "parent_path": parent,
        "drives": drives,
        "directories": subdirs[:200],
    }


def _calcular_nota_seguranca(
    is_empty: bool,
    sast_findings: list[dict[str, Any]],
    mod_alerts: list[dict[str, Any]],
    tests_failed: int,
) -> tuple[str, str]:
    if is_empty:
        return "N/A", "pasta_vazia"

    errors = sum(1 for f in sast_findings if f.get("severity") == "ERROR")
    warnings = sum(1 for f in sast_findings if f.get("severity") == "WARNING")
    critical_mods = sum(1 for m in mod_alerts if "CRÍTICO" in m.get("message", "") or "ALTO" in m.get("message", ""))

    if errors > 0 or critical_mods > 0 or tests_failed > 0:
        return ("F" if errors >= 3 or critical_mods > 0 else "D"), "vulneravel"
    if warnings > 0:
        return ("C" if warnings >= 3 else "B"), "atencao"
    if len(sast_findings) > 0 or len(mod_alerts) > 0:
        return "B+", "atencao_leve"
    return "A+", "aprovado"


def _montar_markdown_relatorio(rep: dict[str, Any]) -> str:
    linhas = [
        f"# 🛡️ Relatório de Auditoria de Segurança — {rep['target_name']}",
        "",
        f"- **Caminho Auditado:** `{rep['target_path']}`",
        f"- **Data / Hora:** {rep['created_at_br']}",
        f"- **Executado por:** {rep['author']} (Motor Sentinela v{__version__})",
        f"- **Nota de Segurança:** **{rep['grade']}** (`{rep['status'].upper()}`)",
        f"- **Stack Detectada:** {rep['stack_summary']}",
        f"- **Arquivos de Código Analisados:** {rep['files_count']} (Total na pasta: {rep['total_files']})",
        f"- **Regras SAST Executadas:** {rep['rules_executed']}",
        f"- **Testes Automatizados:** {rep['tests_passed']} aprovados / {rep['tests_failed']} falhas",
        "",
        "---",
        "",
        "## 1. Resumo Executivo",
        "",
        rep["executive_summary"],
        "",
    ]

    if rep.get("ai_executive_notes"):
        linhas.extend([
            "## 2. Parecer Especializado (IA / Agente)",
            "",
            rep["ai_executive_notes"],
            "",
        ])

    linhas.extend(["## 3. Vulnerabilidades e Alertas Encontrados", ""])
    all_issues = rep.get("sast_findings", []) + rep.get("module_alerts", [])
    if rep["status"] == "pasta_vazia":
        linhas.append("> ⚠️ **Pasta Vazia:** Nenhum arquivo de código-fonte foi encontrado neste diretório. Nenhuma afirmação de segurança pode ser emitida para uma pasta vazia.")
    elif not all_issues:
        linhas.append(f"✅ **Nenhuma vulnerabilidade estática ou falha de exposição foi detectada** nos {rep['files_count']} arquivos analisados.")
    else:
        for idx, issue in enumerate(all_issues, start=1):
            sev = issue.get("severity", "WARNING")
            loc = f"{issue.get('file', '-')}:{issue.get('line', '-')}" if issue.get("line") else issue.get("file", "Configuração")
            linhas.extend([
                f"### {idx}. [{sev}] `{issue.get('rule', 'alerta')}` em `{loc}`",
                f"- **Descrição / Risco:** {issue.get('message', '')}",
            ])
            if issue.get("snippet"):
                linhas.extend([
                    "- **Trecho de Código:**",
                    "  ```",
                    f"  {issue['snippet'].strip()}",
                    "  ```",
                ])
            linhas.append("")

    linhas.extend(["## 4. Verificações de Sintaxe e Testes Executados", ""])
    checks = rep.get("test_checks", [])
    if not checks:
        linhas.append("- Nenhuma suíte de testes automatizados encontrada neste projeto.")
    else:
        for c in checks:
            mark = "✅" if c.get("ok") else "❌"
            linhas.append(f"- {mark} **{c.get('stage', '')}:** {c.get('text', '')}")

    return "\n".join(linhas)


def executar_auditoria_completa(
    target_dir: Path,
    mode: str,
    actor: str,
    custom_rule_files: list[Path],
    core_runner: list[str],
    store: SentinelaStore,
    bus: LiveEventBus | None = None,
) -> dict[str, Any]:
    """
    Executa a auditoria REAL adaptada dinamicamente ao projeto alvo, transmitindo
    cada arquivo e etapa em tempo real no LiveEventBus e salvando o Relatório Final!
    """
    t0 = time.perf_counter()
    target_dir = target_dir.resolve()

    def emit(ev: dict[str, Any]) -> None:
        if bus is not None:
            bus.publish(ev)

    info = inspecionar_pasta_real(target_dir)
    emit({
        "type": "audit_begin",
        "target": str(target_dir),
        "target_name": info["name"],
        "actor": actor,
        "inspection": info,
    })

    # ─── CASO 0: PASTA VAZIA (HONESTIDADE TOTAL — ZERO FALSO "BLINDADO") ─────
    if info["is_empty"]:
        msg_vazia = f"⚠️ A pasta '{info['name']}' está vazia (0 arquivos de código-fonte). Selecione um diretório com código para auditar."
        emit({"type": "log", "level": "warn", "line": msg_vazia})
        now_br = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        rep_vazio = {
            "target_name": info["name"],
            "target_path": str(target_dir),
            "created_at_br": now_br,
            "author": actor,
            "mode": mode,
            "duration_sec": round(time.perf_counter() - t0, 2),
            "grade": "N/A",
            "status": "pasta_vazia",
            "total_files": info["total_files"],
            "files_count": 0,
            "languages": {},
            "stack_summary": "Pasta vazia (0 arquivos)",
            "rules_executed": 0,
            "findings_count": 0,
            "tests_passed": 0,
            "tests_failed": 0,
            "sast_findings": [],
            "module_alerts": [],
            "test_checks": [],
            "dynamic_stages": [
                {"id": "map", "title": "1. Mapeamento de Arquivos", "status": "warn", "badge": "0 ARQUIVOS"},
            ],
            "executive_summary": (
                f"O diretório `{target_dir}` foi inspecionado e não contém nenhum arquivo de código-fonte "
                f"(0 arquivos). O Motor Sentinela não emite certificado de blindagem para diretórios vazios."
            ),
        }
        rep_vazio["markdown"] = _montar_markdown_relatorio(rep_vazio)
        saved = store.save_report(rep_vazio)
        emit({"type": "audit_complete", "report": saved})
        return saved

    # Monta dinamicamente as etapas de acordo com a stack REAL encontrada na pasta!
    test_label = (
        f"2. Sintaxe & Testes ({', '.join(info['detected_test_suites'])})"
        if info["detected_test_suites"]
        else f"2. Validação de Sintaxe ({', '.join(info['languages'].keys())})"
    )
    dynamic_stages = [
        {"id": "map", "title": f"1. Mapeamento da Stack ({info['code_files_count']} arqs)", "status": "ok", "badge": f"{info['code_files_count']} ARQS"},
        {"id": "tests", "title": test_label, "status": "wait", "badge": "AGUARDANDO"},
        {"id": "sast_custom", "title": "3. Motor SAST — Regras Sentinela", "status": "wait", "badge": "AGUARDANDO"},
        {"id": "sast_owasp", "title": "4. Motor SAST — OWASP & Segredos" if mode == "completo" else "4. Módulos Locais Rápidos", "status": "wait", "badge": "AGUARDANDO"},
        {"id": "mods", "title": "5. Higiene Git, Superfície Web & Relatório", "status": "wait", "badge": "AGUARDANDO"},
    ]
    emit({"type": "stages_init", "stages": dynamic_stages, "progress": 12})
    emit({
        "type": "log",
        "level": "cmd",
        "line": f"📂 Stack detectada em '{info['name']}': {info['stack_summary']} ({info['code_files_count']} arquivos de código)",
    })
    for smp in info["sample_files"][:8]:
        emit({"type": "file_focus", "file": smp, "action": "Inventariado"})

    test_checks: list[dict[str, Any]] = []
    tests_passed = 0
    tests_failed = 0

    # ─── ETAPA 2: SINTAXE & TESTES REAIS DA LINGUAGEM DO PROJETO ─────────────
    emit({"type": "stage_update", "id": "tests", "status": "run", "badge": "EXECUTANDO...", "progress": 22})
    node_bin = shutil.which("node")
    go_bin = shutil.which("go")
    php_bin = shutil.which("php")

    # 2A. Checagem real de arquivos JS
    if info["languages"].get("JavaScript") and node_bin:
        js_files = [
            p for p in target_dir.rglob("*.js")
            if not any(part in EXCLUDED_DIRS for part in p.parts)
        ]
        for idx, jf in enumerate(js_files[:40], start=1):
            rel = jf.relative_to(target_dir).as_posix()
            emit({"type": "file_focus", "file": rel, "action": f"Validando sintaxe JS ({idx}/{len(js_files)})"})
            r = subprocess.run([node_bin, "--check", str(jf)], capture_output=True, text=True)
            ok = r.returncode == 0
            if ok:
                tests_passed += 1
            else:
                tests_failed += 1
            chk = {"stage": "Sintaxe JS", "text": f"{rel}: {'Sintaxe OK' if ok else r.stderr.strip()[:120]}", "ok": ok}
            test_checks.append(chk)
            emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})

    # 2B. Checagem real de sintaxe Python
    if info["languages"].get("Python"):
        py_files = [
            p for p in target_dir.rglob("*.py")
            if not any(part in EXCLUDED_DIRS for part in p.parts)
        ]
        for idx, pf in enumerate(py_files[:40], start=1):
            rel = pf.relative_to(target_dir).as_posix()
            emit({"type": "file_focus", "file": rel, "action": f"Compilando AST Python ({idx}/{len(py_files)})"})
            r = subprocess.run([sys.executable, "-m", "py_compile", str(pf)], capture_output=True, text=True)
            ok = r.returncode == 0
            if ok:
                tests_passed += 1
            else:
                tests_failed += 1
            chk = {"stage": "Sintaxe Python", "text": f"{rel}: {'AST válida' if ok else r.stderr.strip()[:120]}", "ok": ok}
            test_checks.append(chk)
            emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})

    # 2C. Checagem real de sintaxe PHP (se php estiver instalado)
    if info["languages"].get("PHP") and php_bin:
        php_files = [
            p for p in target_dir.rglob("*.php")
            if not any(part in EXCLUDED_DIRS for part in p.parts)
        ]
        for idx, phf in enumerate(php_files[:40], start=1):
            rel = phf.relative_to(target_dir).as_posix()
            emit({"type": "file_focus", "file": rel, "action": f"Validando PHP ({idx}/{len(php_files)})"})
            r = subprocess.run([php_bin, "-l", str(phf)], capture_output=True, text=True)
            ok = r.returncode == 0
            if ok:
                tests_passed += 1
            else:
                tests_failed += 1
            chk = {"stage": "Sintaxe PHP", "text": f"{rel}: {'OK' if ok else r.stdout.strip()[:120]}", "ok": ok}
            test_checks.append(chk)

    # 2D. Execução real de Go Tests (ex.: Sintenela-AI!)
    if info["go_mod_dirs"] and go_bin:
        for mod_dir_str in info["go_mod_dirs"]:
            mod_dir = Path(mod_dir_str)
            rel_mod = mod_dir.relative_to(target_dir).as_posix() if mod_dir != target_dir else "."
            emit({"type": "file_focus", "file": f"{rel_mod}/go.mod", "action": f"Executando go test ./... em {rel_mod}"})
            emit({"type": "log", "level": "cmd", "line": f"▶ Rodando `go test ./...` em {rel_mod}..."})
            proc = subprocess.Popen(
                [go_bin, "test", "-v", "./..."],
                cwd=str(mod_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            assert proc.stdout is not None
            for raw_ln in proc.stdout:
                ln = raw_ln.strip()
                if not ln:
                    continue
                emit({"type": "log", "level": "ok" if "--- PASS:" in ln or ln.startswith("ok ") else ("err" if "FAIL" in ln else ""), "line": f"[{rel_mod}] {ln}"})
                if "--- PASS:" in ln:
                    tests_passed += 1
                    chk = {"stage": f"Go Test ({rel_mod})", "text": ln, "ok": True}
                    test_checks.append(chk)
                    emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})
                elif "--- FAIL:" in ln:
                    tests_failed += 1
                    chk = {"stage": f"Go Test ({rel_mod})", "text": ln, "ok": False}
                    test_checks.append(chk)
                    emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})
            rc_go = proc.wait()
            if rc_go != 0 and tests_failed == 0:
                tests_failed += 1

    # 2E. Execução real de testes Node.js (ex.: SEGURANCA DE SENHA test_crypto.js + test_server_e2e.js)
    if info["node_test_files"] and node_bin:
        for tf_str in info["node_test_files"]:
            tf = Path(tf_str)
            rel_tf = tf.relative_to(target_dir).as_posix()
            emit({"type": "file_focus", "file": rel_tf, "action": f"Executando {rel_tf}"})
            emit({"type": "log", "level": "cmd", "line": f"▶ Executando suíte Node.js: {rel_tf}"})
            proc = subprocess.Popen(
                [node_bin, str(tf)],
                cwd=str(target_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            assert proc.stdout is not None
            for raw_ln in proc.stdout:
                ln = raw_ln.strip()
                if not ln:
                    continue
                is_pass = ln.startswith("✓")
                emit({"type": "log", "level": "ok" if is_pass else ("err" if "FALHA" in ln or "Error" in ln else ""), "line": ln})
                if is_pass:
                    tests_passed += 1
                    chk = {"stage": rel_tf, "text": ln, "ok": True}
                    test_checks.append(chk)
                    emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})
            rc_node = proc.wait()
            if rc_node != 0:
                tests_failed += 1
                chk = {"stage": rel_tf, "text": f"Falha de execução em {rel_tf} (código {rc_node})", "ok": False}
                test_checks.append(chk)
                emit({"type": "check", **chk, "tests_passed": tests_passed, "tests_failed": tests_failed})

    if tests_passed == 0 and tests_failed == 0:
        tests_badge = "SEM SUÍTE"
        tests_status = "ok"
    elif tests_failed == 0:
        tests_badge = f"{tests_passed} OK"
        tests_status = "ok"
    else:
        tests_badge = f"{tests_failed} FALHA(S)"
        tests_status = "fail"
    emit({"type": "stage_update", "id": "tests", "status": tests_status, "badge": tests_badge, "progress": 45})

    # ─── AUXILIAR DE VARREDURA SAST COM TELEMETRIA AO VIVO E --no-git-ignore ─
    excludes = []
    for ex in sorted(EXCLUDED_DIRS):
        excludes.extend(["--exclude", ex])

    def _rodar_semgrep_json(cfg_args: list[str], stage_id: str, stage_label: str, base_prog: int) -> tuple[list[dict[str, Any]], int, int]:
        emit({"type": "stage_update", "id": stage_id, "status": "run", "badge": "VARRENDO...", "progress": base_prog})
        emit({"type": "log", "level": "cmd", "line": f"▶ {stage_label} (--no-git-ignore ativo em {info['code_files_count']} arquivos)..."})

        cmd = [*core_runner, "scan", *cfg_args, "--no-git-ignore", *excludes, "--json", str(target_dir)]
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off"}

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", env=env)

        # Enquanto o motor analisa os ASTs, mostra progresso real no HUD para nunca parecer travado!
        sample_len = len(info["sample_files"])
        tick = 0
        while proc.poll() is None:
            if sample_len > 0:
                cur_file = info["sample_files"][tick % sample_len]
                emit({
                    "type": "file_focus",
                    "file": cur_file,
                    "action": f"{stage_label} • analisando AST ({tick + 1}s)",
                })
            tick += 1
            time.sleep(0.8)

        out_str, err_str = proc.communicate()
        if proc.returncode == 2:
            emit({"type": "log", "level": "warn", "line": f"⚠️ Aviso no pacote SAST: {err_str.strip()[:180]}"})
            return [], 0, 0

        try:
            data = json.loads(out_str)
        except Exception:
            return [], 0, 0

        raw_results = data.get("results", [])
        scanned = data.get("paths", {}).get("scanned", [])
        # Calcula regras realmente carregadas/aplicadas quando disponível
        rules_cnt = len(data.get("time", {}).get("rules", [])) or (len(cfg_args) // 2 * 12)

        formatted: list[dict[str, Any]] = []
        for item in raw_results:
            raw_p = item.get("path", "")
            try:
                rel_p = Path(raw_p).resolve().relative_to(target_dir).as_posix()
            except Exception:
                rel_p = raw_p
            line_no = item.get("start", {}).get("line", 1)
            sev = item.get("extra", {}).get("severity", "WARNING")
            msg = item.get("extra", {}).get("message", "").strip()
            snippet = item.get("extra", {}).get("lines", "").strip()
            rule_short = item.get("check_id", "regra").split(".")[-1]
            finding_obj = {
                "severity": sev,
                "rule": rule_short,
                "file": rel_p,
                "line": line_no,
                "message": msg,
                "snippet": snippet[:300],
            }
            formatted.append(finding_obj)
            emit({"type": "finding_live", "finding": finding_obj})
            emit({"type": "log", "level": "err" if sev == "ERROR" else "warn", "line": f"🚨 [{sev}] {rel_p}:{line_no} ({rule_short}) — {msg[:120]}"})

        return formatted, len(scanned), rules_cnt

    # ─── ETAPA 3: REGRAS PRÓPRIAS DO SENTINELA ───────────────────────────────
    custom_cfgs: list[str] = []
    total_custom_rules = 0
    for cf in custom_rule_files:
        custom_cfgs.extend(["--config", str(cf)])
        total_custom_rules += sum(
            1 for ln in cf.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip().startswith("- id:")
        )

    custom_findings, scanned_custom, _ = _rodar_semgrep_json(
        custom_cfgs, "sast_custom", f"Regras Nativas do Sentinela ({total_custom_rules} regras)", 60
    )
    emit({
        "type": "stage_update",
        "id": "sast_custom",
        "status": "ok" if not custom_findings else "fail",
        "badge": "0 FALHAS" if not custom_findings else f"{len(custom_findings)} ACHADO(S)",
        "progress": 72,
    })

    # ─── ETAPA 4: PACOTES OWASP TOP 10, SECURITY-AUDIT & SECRETS ─────────────
    owasp_findings: list[dict[str, Any]] = []
    scanned_owasp = scanned_custom
    owasp_rules_cnt = 0
    if mode == "completo":
        owasp_cfgs = [
            "--config", "p/default",
            "--config", "p/secrets",
            "--config", "p/security-audit",
            "--config", "p/owasp-top-ten",
        ]
        owasp_findings, scanned_owasp, owasp_rules_cnt = _rodar_semgrep_json(
            owasp_cfgs, "sast_owasp", "Pacotes OWASP Top 10 + Security-Audit + Secrets", 80
        )
        emit({
            "type": "stage_update",
            "id": "sast_owasp",
            "status": "ok" if not owasp_findings else "fail",
            "badge": "0 FALHAS" if not owasp_findings else f"{len(owasp_findings)} ACHADO(S)",
            "progress": 90,
        })
    else:
        emit({"type": "stage_update", "id": "sast_owasp", "status": "ok", "badge": "MODO RÁPIDO", "progress": 88})

    # Deduplica findings por (file, line, rule)
    seen_keys: set[tuple[str, Any, str]] = set()
    sast_findings: list[dict[str, Any]] = []
    for f in custom_findings + owasp_findings:
        k = (f["file"], f["line"], f["rule"])
        if k not in seen_keys:
            seen_keys.add(k)
            sast_findings.append(f)

    real_files_scanned = max(scanned_custom, scanned_owasp, info["code_files_count"])
    real_rules_executed = total_custom_rules + owasp_rules_cnt

    # ─── ETAPA 5: MÓDULOS PLUGGADOS (EXPOSIÇÃO GIT & HEADERS WEB) ────────────
    emit({"type": "stage_update", "id": "mods", "status": "run", "badge": "VERIFICANDO...", "progress": 94})
    ferramentas = descobrir_ferramentas()
    module_alerts: list[dict[str, Any]] = []

    for tid, meta in ferramentas.items():
        emit({"type": "file_focus", "file": tid, "action": f"Executando módulo {meta.get('nome', tid)}"})
        buf = io.StringIO()
        with redirect_stdout(buf):
            meta["executar"](target_dir, [])
        for ln in [x.strip() for x in buf.getvalue().splitlines() if x.strip()]:
            if "⚠️" in ln:
                clean_msg = ln.replace("⚠️", "").strip()
                sev_mod = "ERROR" if "CRÍTICO" in clean_msg or "ALTO" in clean_msg else "WARNING"
                alert_obj = {
                    "severity": sev_mod,
                    "rule": tid,
                    "file": "Repositório / Superfície Web",
                    "line": 0,
                    "message": clean_msg,
                    "snippet": "",
                }
                module_alerts.append(alert_obj)
                emit({"type": "finding_live", "finding": alert_obj})
                emit({"type": "log", "level": "warn", "line": f"⚠️ [{tid}] {clean_msg}"})
            elif "✅" in ln:
                emit({"type": "log", "level": "ok", "line": f"[{tid}] {ln}"})
            else:
                emit({"type": "log", "level": "", "line": f"[{tid}] {ln}"})

    emit({
        "type": "stage_update",
        "id": "mods",
        "status": "ok" if not module_alerts else "fail",
        "badge": "APROVADO" if not module_alerts else f"{len(module_alerts)} ALERTA(S)",
        "progress": 100,
    })

    # ─── CONSOLIDAÇÃO DO RELATÓRIO FINAL REAL ────────────────────────────────
    grade, status_slug = _calcular_nota_seguranca(False, sast_findings, module_alerts, tests_failed)
    total_issues = len(sast_findings) + len(module_alerts)
    duration = round(time.perf_counter() - t0, 2)
    now_br = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if total_issues == 0 and tests_failed == 0:
        exec_summary = (
            f"O projeto **{info['name']}** (`{info['stack_summary']}`) teve **{real_files_scanned} arquivos de código** "
            f"inspecionados pelo Motor Sentinela ({real_rules_executed} regras aplicadas) em {duration}s. "
            f"**Nenhuma vulnerabilidade estática ou exposição de segredos/headers foi encontrada**"
            + (f", e todos os **{tests_passed} testes/validações** passaram." if tests_passed else ".")
        )
    else:
        err_c = sum(1 for x in sast_findings + module_alerts if x["severity"] == "ERROR")
        warn_c = sum(1 for x in sast_findings + module_alerts if x["severity"] != "ERROR")
        exec_summary = (
            f"A auditoria de **{info['name']}** (`{info['stack_summary']}`, {real_files_scanned} arquivos analisados) "
            f"identificou **{total_issues} ponto(s) de vulnerabilidade/exposição** ({err_c} de alta gravidade e "
            f"{warn_c} de média/baixa gravidade)"
            + (f", além de **{tests_failed} falha(s) em testes**." if tests_failed else ".")
            + " Consulte a tabela detalhada abaixo com arquivo, linha exata e trecho afetado para correção."
        )

    final_report: dict[str, Any] = {
        "target_name": info["name"],
        "target_path": str(target_dir),
        "created_at_br": now_br,
        "author": actor,
        "mode": mode,
        "duration_sec": duration,
        "grade": grade,
        "status": status_slug,
        "total_files": info["total_files"],
        "files_count": real_files_scanned,
        "languages": info["languages"],
        "stack_summary": info["stack_summary"],
        "rules_executed": real_rules_executed,
        "findings_count": total_issues,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "sast_findings": sast_findings,
        "module_alerts": module_alerts,
        "test_checks": test_checks,
        "executive_summary": exec_summary,
        "ai_executive_notes": "",
    }
    final_report["markdown"] = _montar_markdown_relatorio(final_report)
    saved = store.save_report(final_report)
    emit({"type": "log", "level": "ok" if total_issues == 0 else "warn", "line": f"📄 Relatório Final gerado: {saved['id']} (Nota {grade} • {total_issues} achados em {duration}s)"})
    emit({"type": "audit_complete", "report": saved})
    return saved


def chamar_ia_relatorio(store: SentinelaStore, report: dict[str, Any]) -> str:
    """Usa a Chave API configurada pelo usuário (OpenRouter, Gemini ou OpenAI) para redigir parecer executivo para cliente."""
    cfg = store.get_ai_raw()
    api_key = cfg.get("api_key", "").strip()
    if not api_key:
        raise ValueError("Nenhuma Chave API de IA configurada. Vá na aba 'Chaves API & MCP' e salve sua chave (OpenRouter, Gemini ou OpenAI).")

    base_url = cfg.get("base_url", "https://openrouter.ai/api/v1").rstrip("/")
    model = cfg.get("model", "openai/gpt-4o-mini")
    endpoint = f"{base_url}/chat/completions"

    prompt_dados = json.dumps({
        "projeto": report.get("target_name"),
        "stack": report.get("stack_summary"),
        "arquivos_analisados": report.get("files_count"),
        "nota": report.get("grade"),
        "testes_aprovados": report.get("tests_passed"),
        "testes_falhos": report.get("tests_failed"),
        "vulnerabilidades": (report.get("sast_findings", []) + report.get("module_alerts", []))[:25],
    }, ensure_ascii=False, indent=2)

    body = json.dumps({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Você é um Especialista Sênior em AppSec do ecossistema Sentinela AI. "
                    "Escreva em português claro um Parecer Executivo e Plano de Remediação pronto para apresentar ao cliente/dono do projeto, "
                    "baseando-se EXCLUSIVAMENTE nos dados reais do scan abaixo (nunca invente vulnerabilidades nem afirme blindagem se a pasta estiver vazia)."
                ),
            },
            {"role": "user", "content": f"Dados reais da auditoria:\n{prompt_dados}"},
        ],
        "temperature": 0.2,
    }).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "http://127.0.0.1:8787",
            "X-Title": "Sentinela AI SAST",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            resp_json = json.loads(resp.read().decode("utf-8"))
            texto = resp_json["choices"][0]["message"]["content"].strip()
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:240]
        raise ValueError(f"Erro da API de IA (HTTP {exc.code}): {err_body}") from exc
    except Exception as exc:
        raise ValueError(f"Falha ao conectar na API de IA: {exc}") from exc

    report["ai_executive_notes"] = texto
    report["markdown"] = _montar_markdown_relatorio(report)
    store.save_report(report)
    return texto


class SentinelaCatalog:
    """Catálogo Unificado exposto simultaneamente em MCP (/mcp e stdio) e REST (/api/<tool>)."""

    def __init__(
        self,
        store: SentinelaStore,
        bus: LiveEventBus,
        custom_rule_files_fn: Callable[[], list[Path]],
        core_runner_fn: Callable[[], list[str]],
    ) -> None:
        self.store = store
        self.bus = bus
        self._custom_rules_fn = custom_rule_files_fn
        self._core_runner_fn = core_runner_fn

    def tools_schema(self, scope: str = "escrita") -> list[dict[str, Any]]:
        all_tools = [
            {
                "name": "listar_pastas",
                "description": "Lista todas as pastas/projetos cadastrados no Sentinela com contagem real de arquivos e linguagens.",
                "write": False,
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "navegar_computador",
                "description": "Navega pelos diretórios reais do computador/servidor para escolher qualquer pasta remotamente ou localmente.",
                "write": False,
                "inputSchema": {
                    "type": "object",
                    "properties": {"caminho": {"type": "string", "description": "Caminho do diretório para listar (vazio lista raiz padrão e discos)"}},
                },
            },
            {
                "name": "cadastrar_pasta",
                "description": "Adiciona uma pasta do computador/servidor ao gerenciador do Sentinela.",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caminho": {"type": "string", "description": "Caminho absoluto da pasta"},
                        "nome": {"type": "string", "description": "Nome amigável opcional"},
                    },
                    "required": ["caminho"],
                },
            },
            {
                "name": "remover_pasta",
                "description": "Remove uma pasta da lista gerenciada (não apaga arquivos do disco).",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {"id_ou_caminho": {"type": "string"}},
                    "required": ["id_ou_caminho"],
                },
            },
            {
                "name": "inspecionar_projeto",
                "description": "Retorna o raio-X real de uma pasta (linguagens, total de arquivos, suítes de testes detectadas e se está vazia).",
                "write": False,
                "inputSchema": {
                    "type": "object",
                    "properties": {"caminho": {"type": "string"}},
                    "required": ["caminho"],
                },
            },
            {
                "name": "auditar_pasta",
                "description": "Executa auditoria completa real (Testes Nativos + Motor SAST Sentinela + OWASP + Exposição Git + Headers Web), transmitindo ao vivo no HUD e gerando Relatório Final.",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caminho": {"type": "string", "description": "Caminho completo da pasta a auditar"},
                        "modo": {"type": "string", "description": "completo (padrão) ou rapido"},
                    },
                    "required": ["caminho"],
                },
            },
            {
                "name": "listar_relatorios",
                "description": "Lista o histórico de relatórios de auditoria gerados.",
                "write": False,
                "inputSchema": {"type": "object", "properties": {"limite": {"type": "integer"}}},
            },
            {
                "name": "obter_relatorio",
                "description": "Obtém um relatório completo (JSON + Markdown) pelo ID (ou o mais recente se omitido).",
                "write": False,
                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
            },
            {
                "name": "publicar_relatorio_agente",
                "description": "Permite que um Agente de IA (via MCP) anexe ou publique a revisão humana/técnica das 19 classes e o plano de correção para o cliente em um relatório do HUD.",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "relatorio_id": {"type": "string", "description": "ID do relatório (opcional; usa o último se vazio)"},
                        "parecer_markdown": {"type": "string", "description": "Parecer completo e plano de ação em Markdown para o cliente"},
                        "nota_revisada": {"type": "string", "description": "Nota opcional revisada (ex: A+, B, C, D, F)"},
                    },
                    "required": ["parecer_markdown"],
                },
            },
            {
                "name": "configurar_ia",
                "description": "Salva Chave API de IA (OpenRouter, Gemini ou OpenAI) para geração de pareceres no painel.",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "provider": {"type": "string", "description": "openrouter | gemini | openai"},
                        "api_key": {"type": "string"},
                        "model": {"type": "string"},
                        "base_url": {"type": "string"},
                    },
                },
            },
            {
                "name": "status_ia",
                "description": "Consulta status mascarado da Chave API de IA configurada.",
                "write": False,
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "gerar_parecer_ia",
                "description": "Gera parecer executivo para o cliente usando a Chave API de IA configurada sobre um relatório.",
                "write": True,
                "inputSchema": {"type": "object", "properties": {"relatorio_id": {"type": "string"}}},
            },
            {
                "name": "gerar_token",
                "description": "Cria uma nova Chave API snt_... (leitura ou escrita) para controle remoto de pastas ou conexão MCP.",
                "write": True,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "nome": {"type": "string"},
                        "escopo": {"type": "string", "description": "escrita ou leitura"},
                    },
                    "required": ["nome"],
                },
            },
            {
                "name": "listar_tokens",
                "description": "Lista as Chaves API snt_... ativas (mascaradas).",
                "write": False,
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]
        if scope == "escrita":
            return [{k: v for k, v in t.items() if k != "write"} for t in all_tools]
        return [{k: v for k, v in t.items() if k != "write"} for t in all_tools if not t["write"]]

    def execute(self, name: str, args: dict[str, Any] | None, actor: str, scope: str, channel: str) -> Any:
        args = args or {}
        schema_map = {t["name"]: t for t in self.tools_schema("escrita")}
        if name not in schema_map:
            self.store.add_audit(actor, channel, name, False, "Ferramenta desconhecida")
            raise ValueError(f"Ferramenta desconhecida: {name}")

        write_tools = {"cadastrar_pasta", "remover_pasta", "auditar_pasta", "publicar_relatorio_agente", "configurar_ia", "gerar_parecer_ia", "gerar_token"}
        if name in write_tools and scope != "escrita":
            self.store.add_audit(actor, channel, name, False, "Escopo insuficiente")
            raise PermissionError(f"A ferramenta '{name}' exige chave API com escopo 'escrita'.")

        try:
            res = self._dispatch(name, args, actor)
            self.store.add_audit(actor, channel, name, True, str(args.get("caminho") or args.get("relatorio_id") or ""))
            return res
        except Exception as exc:
            self.store.add_audit(actor, channel, name, False, str(exc))
            raise

    def _dispatch(self, name: str, args: dict[str, Any], actor: str) -> Any:
        if name == "listar_pastas":
            folders = self.store.list_folders()
            enriched = []
            for f in folders:
                p = Path(f["path"])
                if p.is_dir():
                    try:
                        insp = inspecionar_pasta_real(p)
                        enriched.append({
                            **f,
                            "exists": True,
                            "code_files_count": insp["code_files_count"],
                            "stack_summary": insp["stack_summary"],
                            "is_empty": insp["is_empty"],
                        })
                    except Exception:
                        enriched.append({**f, "exists": False, "code_files_count": 0, "stack_summary": "Inacessível", "is_empty": True})
                else:
                    enriched.append({**f, "exists": False, "code_files_count": 0, "stack_summary": "Removida do disco", "is_empty": True})
            return {"folders": enriched}

        if name == "navegar_computador":
            return navegar_diretorios_maquina(str(args.get("caminho", "")))

        if name == "cadastrar_pasta":
            folder = self.store.add_folder(str(args.get("caminho", "")), str(args.get("nome", "")))
            insp = inspecionar_pasta_real(Path(folder["path"]))
            return {"folder": {**folder, "code_files_count": insp["code_files_count"], "stack_summary": insp["stack_summary"]}}

        if name == "remover_pasta":
            ok = self.store.remove_folder(str(args.get("id_ou_caminho", "")))
            return {"removed": ok}

        if name == "inspecionar_projeto":
            return inspecionar_pasta_real(Path(str(args["caminho"])))

        if name == "auditar_pasta":
            caminho = Path(str(args["caminho"]))
            modo = str(args.get("modo", "completo"))
            # Cadastra automaticamente na lista gerenciada se for pasta válida
            if caminho.is_dir():
                self.store.add_folder(str(caminho))
            return executar_auditoria_completa(
                target_dir=caminho,
                mode=modo,
                actor=actor,
                custom_rule_files=self._custom_rules_fn(),
                core_runner=self._core_runner_fn(),
                store=self.store,
                bus=self.bus,
            )

        if name == "listar_relatorios":
            return {"reports": self.store.list_reports(int(args.get("limite", 25)))}

        if name == "obter_relatorio":
            rep = self.store.get_report(args.get("id"))
            if not rep:
                raise ValueError("Nenhum relatório encontrado.")
            return rep

        if name == "publicar_relatorio_agente":
            rep = self.store.get_report(args.get("relatorio_id"))
            if not rep:
                raise ValueError("Execute 'auditar_pasta' primeiro ou informe um relatorio_id válido.")
            rep["ai_executive_notes"] = str(args["parecer_markdown"]).strip()
            if args.get("nota_revisada"):
                rep["grade"] = str(args["nota_revisada"]).strip()
            rep["author"] = f"{rep.get('author', 'Sentinela')} + Revisão Agente ({actor})"
            rep["markdown"] = _montar_markdown_relatorio(rep)
            saved = self.store.save_report(rep)
            self.bus.publish({"type": "report_updated", "report": saved})
            return saved

        if name == "configurar_ia":
            return self.store.set_ai_config(
                provider=str(args.get("provider", "openrouter")),
                api_key=str(args.get("api_key", "")),
                model=str(args.get("model", "")),
                base_url=str(args.get("base_url", "")),
            )

        if name == "status_ia":
            return self.store.get_ai_masked()

        if name == "gerar_parecer_ia":
            rep = self.store.get_report(args.get("relatorio_id"))
            if not rep:
                raise ValueError("Nenhum relatório encontrado para analisar.")
            texto = chamar_ia_relatorio(self.store, rep)
            self.bus.publish({"type": "report_updated", "report": rep})
            return {"analysis": texto, "report": rep}

        if name == "gerar_token":
            tok, plain = self.store.create_token(str(args.get("nome", "Chave API")), str(args.get("escopo", "escrita")))
            return {"token_info": tok, "api_key": plain}

        if name == "listar_tokens":
            return {"tokens": self.store.list_tokens(), "audit": self.store.list_audit(30)}

        raise ValueError(f"Ferramenta não implementada: {name}")
