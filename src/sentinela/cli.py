"""
CLI Oficial do Motor Sentinela — Plataforma Modular e Extensível de Auditoria Defensiva (SAST + Módulos + Skills).
Autor: Alex de Jesus
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from sentinela import __version__
from sentinela.tools import descobrir_ferramentas


def _configure_utf8_environment() -> None:
    """Garante UTF-8 no Windows/Linux e desativa telemetria externa."""
    os.environ["PYTHONUTF8"] = "1"
    os.environ["PYTHONIOENCODING"] = "utf-8"
    os.environ.setdefault("SEMGREP_SEND_METRICS", "off")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _find_core_runner() -> list[str]:
    """Localiza o binário de análise estática empacotado no ambiente do Sentinela."""
    exe_dir = Path(sys.executable).resolve().parent
    candidates = [
        exe_dir / "semgrep.exe",
        exe_dir / "semgrep",
        exe_dir / "pysemgrep.exe",
        exe_dir / "pysemgrep",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate)]

    which_bin = shutil.which("semgrep")
    if which_bin:
        return [which_bin]

    return [sys.executable, "-m", "semgrep"]


def _package_dir() -> Path:
    return Path(__file__).resolve().parent


def _repo_root() -> Path | None:
    """Se estiver rodando a partir de um clone editável, retorna a raiz do repositório."""
    candidate = _package_dir().parent.parent
    if (candidate / "pyproject.toml").is_file():
        return candidate
    return None


def _collect_custom_rule_files() -> list[Path]:
    """Coleta todos os arquivos .yaml/.yml de regras do Sentinela sem duplicar IDs."""
    rules_dir = _package_dir() / "rules"
    rule_map: dict[str, Path] = {}

    if rules_dir.is_dir():
        for p in sorted(rules_dir.glob("*.y*ml")):
            if p.suffix.lower() in {".yaml", ".yml"}:
                rule_map[p.name] = p

    repo = _repo_root()
    if repo:
        root_custom = repo / "regras-custom.yaml"
        if root_custom.is_file():
            rule_map["regras-custom.yaml"] = root_custom

    return list(rule_map.values())


def _print_banner() -> None:
    print("=" * 72)
    print(f"🛡️  MOTOR SENTINELA v{__version__} — Plataforma Modular de Auditoria SAST")
    print("=" * 72)


def _print_help() -> None:
    _print_banner()
    print(
        """
Comandos Principais:
  sentinela painel [PASTA_ALVO] [OPÇÕES]   (Abre o HUD Gráfico + Gerenciador de Pastas + Servidor MCP HTTP /mcp)
  sentinela mcp                            (Inicia Servidor MCP via STDIO para Claude, Antigravity, Cursor)
  sentinela auditar [PASTA_ALVO] [OPÇÕES]  (Roda Pipeline Completo: Motor SAST + Todas as Ferramentas Pluggadas)
  sentinela dominio token <URL>            (Gera token de posse para o cliente: DNS TXT, .well-known ou Meta Tag)
  sentinela dominio verificar <URL>        (Valida a posse do domínio via DNS TXT, /.well-known ou Meta Tag)
  sentinela dominio <URL> [--autorizado]   (Auditoria externa NÃO-INTRUSIVA do site: TLS, Headers, Cookies, CORS, SPF/DMARC, SAST em JS público)
  sentinela scan [PASTA_ALVO] [OPÇÕES]     (Roda o Motor SAST com Regras do Sentinela + todas as flags padrão)
  sentinela <PASTA_ALVO>                   (Atalho direto para scan)

Gestão de Regras, Ferramentas Pluggáveis e Skills:
  sentinela ferramentas                    (Lista todas as ferramentas/módulos plugados em src/sentinela/tools/)
  sentinela modulo <ID> [PASTA_ALVO]       (Executa um módulo específico, ex.: exposicao-git, headers-web)
  sentinela regras                         (Lista todas as regras SAST próprias do Sentinela em src/sentinela/rules/)
  sentinela validar                        (Valida a sintaxe YAML de todas as regras do Sentinela)
  sentinela skills                         (Lista todas as skills de agentes disponíveis em skills/)
  sentinela checklist                      (Exibe o checklist completo das 19 classes de vulnerabilidade)
  sentinela testar                         (Autoteste na pasta projeto-teste-sentinela)
  sentinela --version                      (Exibe versão do Motor Sentinela)

Opções do 'scan' / 'auditar':
  --config=<PACK/ARQ>   Adiciona pacotes extras (ex.: auto, p/security-audit, p/secrets, p/owasp-top-ten, p/php)
                        * As regras próprias do Sentinela SEMPRE rodam junto automaticamente!
  --apenas-custom       Roda SOMENTE as regras próprias do Sentinela (100% offline e instantâneo)
  --completo            Carrega Regras Sentinela + auto + p/secrets + p/security-audit + p/owasp-top-ten
  --severity NIVEL      Filtra por INFO, WARNING ou ERROR (também aceita --severidade)
  --json                Saída estruturada em JSON
  -o ARQUIVO            Salva o resultado no arquivo indicado
""".strip()
    )


def _cmd_version() -> int:
    runner = _find_core_runner()
    res = subprocess.run([*runner, "--version"], capture_output=True, text=True)
    core_ver = res.stdout.strip() if res.returncode == 0 else "integrado"
    ferramentas = descobrir_ferramentas()
    regras = _collect_custom_rule_files()
    print(
        f"sentinela {__version__} (Motor Sentinela • AST core {core_ver} • "
        f"{len(regras)} pacotes de regras • {len(ferramentas) + 1} ferramentas ativas)"
    )
    return 0


def _cmd_ferramentas() -> int:
    _print_banner()
    ferramentas = descobrir_ferramentas()
    print("\n🧰 Ferramentas Integradas no Motor Sentinela:\n")
    print(f"  1. [sast-core] Motor SAST Sentinela (v{__version__})")
    print("     Análise estática multi-linguagem com regras customizadas evolutivas.\n")

    for idx, (tid, meta) in enumerate(ferramentas.items(), start=2):
        print(f"  {idx}. [{tid}] {meta.get('nome', tid)} (v{meta.get('versao', '1.0.0')})")
        print(f"     {meta.get('descricao', '')}\n")

    print("💡 Para plugar uma nova ferramenta no Sentinela:")
    print("   Crie um arquivo .py em 'src/sentinela/tools/' com TOOL_META e def executar(alvo, opcoes).")
    return 0


def _cmd_modulo(args: list[str]) -> int:
    ferramentas = descobrir_ferramentas()
    if not args:
        print("Uso: sentinela modulo <ID_DA_FERRAMENTA> [PASTA_ALVO]", file=sys.stderr)
        print(f"Disponíveis: {', '.join(ferramentas.keys())}", file=sys.stderr)
        return 1

    tool_id = args[0]
    if tool_id not in ferramentas:
        print(f"[ERRO] Módulo '{tool_id}' não encontrado.", file=sys.stderr)
        print(f"Disponíveis: {', '.join(ferramentas.keys())}", file=sys.stderr)
        return 1

    target = Path(args[1] if len(args) > 1 else ".").resolve()
    extra = args[2:] if len(args) > 2 else []
    _print_banner()
    return ferramentas[tool_id]["executar"](target, extra)


def _cmd_skills() -> int:
    _print_banner()
    repo = _repo_root()
    skills_dirs = []
    if repo and (repo / "skills").is_dir():
        skills_dirs = sorted([d for d in (repo / "skills").iterdir() if d.is_dir() and (d / "SKILL.md").is_file()])

    print("\n🧠 Skills de Agentes Embarcadas no Sentinela:\n")
    if not skills_dirs:
        print("  • sentinela (Skill principal instalada)")
    else:
        for d in skills_dirs:
            print(f"  • {d.name} -> {d / 'SKILL.md'}")

    print("\n💡 Para adicionar novas habilidades/skills de IA:")
    print("   Crie uma subpasta em 'skills/<nome-da-skill>/SKILL.md'.")
    return 0


def _cmd_regras() -> int:
    _print_banner()
    files = _collect_custom_rule_files()
    if not files:
        print("Nenhum arquivo de regras encontrado no motor Sentinela.")
        return 1

    print(f"\n📋 Pacotes de regras nativas do Sentinela ({len(files)}):")
    total_rules = 0
    for f in files:
        print(f"\n📄 {f}")
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped.startswith("- id:"):
                rule_id = stripped.split(":", 1)[1].strip()
                print(f"   • {rule_id}")
                total_rules += 1
    print(f"\nTotal de regras próprias ativas no Sentinela: {total_rules}")
    print("💡 Para adicionar novas regras: crie ou edite arquivos .yaml em 'src/sentinela/rules/'.")
    return 0


def _cmd_checklist() -> int:
    repo = _repo_root()
    candidates = []
    if repo:
        candidates.append(repo / "checklist-vulnerabilidades-completo.md")
    candidates.append(_package_dir() / "checklist-vulnerabilidades-completo.md")

    for c in candidates:
        if c.is_file():
            print(c.read_text(encoding="utf-8", errors="replace"))
            return 0

    print("Checklist não encontrado na instalação.")
    return 1


def _cmd_validar() -> int:
    _print_banner()
    runner = _find_core_runner()
    files = _collect_custom_rule_files()
    cmd = [*runner, "scan", "--validate"]
    for f in files:
        cmd.extend(["--config", str(f)])
    print("Validando regras YAML do motor Sentinela...")
    sys.stdout.flush()
    return subprocess.call(cmd)


def _extract_target_from_args(args: list[str]) -> Path:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"-o", "--output", "--severidade", "--severity", "-f", "--config"} and i + 1 < len(args):
            i += 2
            continue
        if not arg.startswith("-"):
            return Path(arg).resolve()
        i += 1
    return Path(".").resolve()


def _cmd_scan(args: list[str], show_banner: bool = True) -> int:
    apenas_custom = False
    completo = False
    sem_regras_sentinela = False
    json_out = False
    output_file: str | None = None
    severidade: str | None = None
    explicit_configs: list[str] = []
    extra_args: list[str] = []
    target: str | None = None

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"--apenas-custom", "--offline-custom"}:
            apenas_custom = True
        elif arg == "--completo":
            completo = True
        elif arg == "--sem-regras-sentinela":
            sem_regras_sentinela = True
        elif arg == "--json":
            json_out = True
        elif arg in {"-o", "--output"} and i + 1 < len(args):
            output_file = args[i + 1]
            i += 1
        elif arg.startswith("--output="):
            output_file = arg.split("=", 1)[1]
        elif arg in {"--severidade", "--severity"} and i + 1 < len(args):
            severidade = args[i + 1].upper()
            i += 1
        elif arg.startswith("--severity=") or arg.startswith("--severidade="):
            severidade = arg.split("=", 1)[1].upper()
        elif arg in {"-f", "--config"} and i + 1 < len(args):
            explicit_configs.append(args[i + 1])
            i += 1
        elif arg.startswith("--config="):
            explicit_configs.append(arg.split("=", 1)[1])
        elif arg.startswith("-"):
            extra_args.append(arg)
        elif target is None:
            target = arg
        else:
            extra_args.append(arg)
        i += 1

    if target is None:
        target = "."

    target_path = Path(target).resolve()
    if not target_path.exists():
        print(f"[SENTINELA ERRO] Caminho alvo não encontrado: {target_path}", file=sys.stderr)
        return 2

    quiet_flag = any(a in {"-q", "--quiet"} for a in extra_args)
    if show_banner and not json_out and not quiet_flag:
        _print_banner()
        print(f"🎯 Alvo: {target_path}")

    runner = _find_core_runner()
    custom_files = [] if sem_regras_sentinela else _collect_custom_rule_files()

    configs: list[str] = []
    for cf in custom_files:
        configs.extend(["--config", str(cf)])

    if not apenas_custom:
        if explicit_configs:
            for ec in explicit_configs:
                configs.extend(["--config", "p/default" if ec == "auto" else ec])
        else:
            configs.extend(["--config", "p/default", "--config", "p/secrets"])
            if completo:
                configs.extend(["--config", "p/security-audit", "--config", "p/owasp-top-ten"])

    default_excludes = [
        "--exclude", "node_modules",
        "--exclude", "vendor",
        "--exclude", ".git",
        "--exclude", ".venv",
        "--exclude", "venv",
        "--exclude", "dist",
        "--exclude", "build",
    ]

    cmd = [*runner, "scan", *configs, *default_excludes]
    if severidade:
        cmd.extend(["--severity", severidade])
    if json_out:
        cmd.append("--json")
    if output_file:
        cmd.extend(["-o", output_file])
    cmd.extend(extra_args)
    cmd.append(str(target_path))

    if not json_out and not quiet_flag:
        if apenas_custom:
            modo_str = "Regras Nativas do Sentinela (100% Offline)"
        elif explicit_configs:
            modo_str = f"Regras Sentinela + {', '.join(explicit_configs)}"
        elif completo:
            modo_str = "Completo (Regras Sentinela + auto + p/secrets + p/security-audit + p/owasp-top-ten)"
        else:
            modo_str = "Padrão (Regras Sentinela + auto + p/secrets)"
        print(f"⚙️  Configuração SAST: {modo_str}")
        print(f"📋 Pacotes próprios do Sentinela ativos: {len(custom_files)}\n")

    sys.stdout.flush()
    rc = subprocess.call(cmd)

    # Fallback automático offline caso não haja internet
    if rc == 2 and not apenas_custom and custom_files:
        if not json_out:
            print(
                "\n⚠️  [SENTINELA] Pacotes remotos indisponíveis no momento. "
                "Executando automaticamente com as regras locais embutidas do Sentinela...\n",
                file=sys.stderr,
            )
        offline_configs: list[str] = []
        for cf in custom_files:
            offline_configs.extend(["--config", str(cf)])
        offline_cmd = [*runner, "scan", *offline_configs, *default_excludes]
        if severidade:
            offline_cmd.extend(["--severity", severidade])
        if json_out:
            offline_cmd.append("--json")
        if output_file:
            offline_cmd.extend(["-o", output_file])
        offline_cmd.extend(extra_args)
        offline_cmd.append(str(target_path))
        rc = subprocess.call(offline_cmd)

    return rc


def _cmd_auditar(args: list[str]) -> int:
    """Roda o pipeline completo do Sentinela: Motor SAST + todas as ferramentas plugadas."""
    target_path = _extract_target_from_args(args)
    if not target_path.exists():
        print(f"[SENTINELA ERRO] Caminho alvo não encontrado: {target_path}", file=sys.stderr)
        return 2

    _print_banner()
    print(f"🎯 Pipeline Completo de Auditoria Sentinela em: {target_path}\n")

    print("─── [ETAPA 1] Motor SAST Sentinela ───────────────────────────────────────")
    rc = _cmd_scan(args, show_banner=False)

    ferramentas = descobrir_ferramentas()
    for idx, (tid, meta) in enumerate(ferramentas.items(), start=2):
        print(f"\n─── [ETAPA {idx}] {meta.get('nome', tid)} ({tid}) " + "─" * max(5, 48 - len(meta.get('nome', tid))))
        ferramentas[tid]["executar"](target_path, [])

    print("\n─── [PRÓXIMA ETAPA OBRIGATÓRIA] Leitura Manual das 19 Classes ────────────")
    print("👉 Rode 'sentinela checklist' e audite manualmente Controle de Acesso/IDOR,")
    print("   Bypass de Rate-Limit em rotas-irmãs, Lógica de Negócio e Estado/Sessão.")
    print("=" * 72)
    return rc


def _cmd_testar() -> int:
    repo = _repo_root()
    if repo:
        for folder_name in ("projeto-teste-sentinela", "projeto-teste-semgrep"):
            test_dir = repo / folder_name
            if test_dir.is_dir():
                return _cmd_auditar([str(test_dir), "--apenas-custom"])
    print("Pasta 'projeto-teste-sentinela' disponível apenas no clone do repositório.")
    return 1


def _cmd_painel(args: list[str]) -> int:
    from sentinela.painel import iniciar_painel

    port = 8787
    host = "127.0.0.1"
    abrir_nav = True
    auto_start = False
    target: str | None = None

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"-p", "--port", "--porta"} and i + 1 < len(args):
            port = int(args[i + 1])
            i += 1
        elif arg == "--host" and i + 1 < len(args):
            host = args[i + 1]
            i += 1
        elif arg in {"--no-open", "--sem-abrir"}:
            abrir_nav = False
        elif arg == "--auto":
            auto_start = True
        elif arg == "--sem-auto":
            auto_start = False
        elif not arg.startswith("-") and target is None:
            target = arg
        i += 1

    target_path = Path(target).resolve() if target else None
    return iniciar_painel(
        default_target=target_path,
        port=port,
        abrir_navegador=abrir_nav,
        auto_start=auto_start,
        custom_rule_files=_collect_custom_rule_files(),
        core_runner=_find_core_runner(),
        host=host,
    )


def _cmd_dominio(args: list[str]) -> int:
    """Auditoria externa não-intrusiva + verificação de posse por domínio/URL (DNS TXT, .well-known, Meta Tag)."""
    from sentinela.domain_auditor import (
        executar_auditoria_dominio,
        gerar_desafio_dominio,
        normalizar_e_validar_dominio,
        verificar_posse_dominio,
    )
    from sentinela.storage_state import SentinelaStore

    _print_banner()
    store = SentinelaStore()

    if not args:
        print(
            "Uso:\n"
            "  sentinela dominio token <https://site.com.br>              (Gera token e instruções dos 3 métodos)\n"
            "  sentinela dominio verificar <https://site.com.br>          (Valida posse: DNS TXT / .well-known / Meta Tag)\n"
            "  sentinela dominio <https://site.com.br> [--autorizado]     (Executa auditoria não-intrusiva)",
            file=sys.stderr,
        )
        return 1

    sub = args[0].lower()
    if sub in {"token", "desafio", "gerar-token"}:
        if len(args) < 2:
            print("Uso: sentinela dominio token <https://site.com.br>", file=sys.stderr)
            return 1
        try:
            res = gerar_desafio_dominio(args[1], store)
        except (ValueError, PermissionError) as exc:
            print(f"[SENTINELA ERRO] {exc}", file=sys.stderr)
            return 2
        inst = res["instructions"]
        rec = res["record"]
        print(f"🔐 Domínio: {res['hostname']}  |  Status: {'✅ COMPROVADO (' + rec['verified_method'] + ')' if rec.get('verified') else '⏳ AGUARDANDO CLIENTE'}")
        print(f"🔑 Token:   {rec['token']}\n")
        print("Envie UMA das 3 opções abaixo para o dono do domínio comprovar autorização:\n")
        print(f"  {inst['dns_txt']['titulo']}")
        print(f"    Tipo:  TXT")
        print(f"    Host:  {inst['dns_txt']['host']}  (ou {inst['dns_txt']['host_alternativo']})")
        print(f"    Valor: {inst['dns_txt']['valor']}\n")
        print(f"  {inst['well_known']['titulo']}")
        print(f"    URL:      {inst['well_known']['url']}")
        print(f"    Conteúdo: {inst['well_known']['conteudo']}\n")
        print(f"  {inst['meta_tag']['titulo']}")
        print(f"    Página: {inst['meta_tag']['url']}")
        print(f"    Tag:    {inst['meta_tag']['tag']}\n")
        print(f"👉 Depois que o cliente publicar, valide com: sentinela dominio verificar {res['hostname']}")
        return 0

    if sub in {"verificar", "validar", "verify"}:
        if len(args) < 2:
            print("Uso: sentinela dominio verificar <https://site.com.br> [--metodo auto|dns_txt|well_known|meta_tag]", file=sys.stderr)
            return 1
        target_url = args[1]
        metodo = "auto"
        for idx, a in enumerate(args[2:], start=2):
            if a in {"--metodo", "-m"} and idx + 1 < len(args):
                metodo = args[idx + 1]
            elif a.startswith("--metodo="):
                metodo = a.split("=", 1)[1]
        try:
            res = verificar_posse_dominio(target_url, store, metodo=metodo)
        except (ValueError, PermissionError) as exc:
            print(f"[SENTINELA ERRO] {exc}", file=sys.stderr)
            return 2
        for chk in res.get("checked_methods", []):
            icon = "✅" if chk.get("ok") else "❌"
            print(f"  {icon} [{chk.get('metodo')}] {chk.get('detalhe')}")
        if res.get("verified"):
            print(f"\n✅ POSSE COMPROVADA via {res['method']}! Agora você pode rodar: sentinela dominio {target_url}")
            return 0
        print("\n⏳ Posse ainda não detectada. Gere/revise as instruções com: sentinela dominio token " + target_url)
        return 1

    url = ""
    autorizado = False
    exigir_comprovacao = False
    modo = "completo"
    output_file: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in {"--autorizado", "--autorizo", "-y"}:
            autorizado = True
        elif a in {"--exigir-comprovacao", "--strict"}:
            exigir_comprovacao = True
        elif a == "--rapido":
            modo = "rapido"
        elif a in {"-o", "--output"} and i + 1 < len(args):
            output_file = args[i + 1]
            i += 1
        elif not a.startswith("-") and not url:
            url = a
        i += 1

    if not url:
        print("Uso: sentinela dominio <https://site.com.br> [--autorizado] [--exigir-comprovacao] [--rapido] [-o relatorio.md]", file=sys.stderr)
        return 1

    # Verifica se já há posse comprovada tecnicamente para não exigir --autorizado manual
    try:
        norm = normalizar_e_validar_dominio(url)
        rec_exist = store.get_domain_record(norm["hostname"])
        ja_verificado = bool(rec_exist and rec_exist.get("verified"))
    except (ValueError, PermissionError) as exc:
        print(f"[SENTINELA ERRO] {exc}", file=sys.stderr)
        return 2

    if not autorizado and not ja_verificado:
        print(
            "[SENTINELA] Este domínio ainda não teve a posse validada (DNS TXT / .well-known / Meta Tag).\n"
            f"👉 Para gerar o token de autorização para o cliente: sentinela dominio token {norm['hostname']}\n"
            "👉 Ou confirme declaração manual passando a flag: --autorizado",
            file=sys.stderr,
        )
        return 2

    class _ConsoleBus:
        def publish(self, ev: dict) -> None:
            t = ev.get("type")
            if t == "log":
                print(ev.get("line", ""))
            elif t == "stage_update" and ev.get("status") != "run":
                print(f"   ↳ [{ev.get('id')}] {ev.get('badge')}")
            sys.stdout.flush()

    try:
        rep = executar_auditoria_dominio(
            raw_url=url,
            autorizado=autorizado or ja_verificado,
            mode=modo,
            actor="CLI",
            custom_rule_files=_collect_custom_rule_files(),
            core_runner=_find_core_runner(),
            store=store,
            bus=_ConsoleBus(),
            exigir_comprovacao=exigir_comprovacao,
        )
    except (ValueError, PermissionError) as exc:
        print(f"[SENTINELA ERRO] {exc}", file=sys.stderr)
        return 2

    print("\n" + "=" * 72)
    print(f"🌐 {rep['target_path']} → Nota {rep['grade']} • {rep['findings_count']} achado(s) • {rep['tests_passed']} controles OK")
    if rep.get("verification_status") == "comprovada":
        print(f"🔐 Posse Comprovada: {rep.get('verification_method')} ({rep.get('verification_token_prefix')})")
    if output_file:
        Path(output_file).write_text(rep["markdown"], encoding="utf-8")
        print(f"📄 Relatório salvo em: {Path(output_file).resolve()}")
    return 0 if rep["findings_count"] == 0 else 1


def _cmd_mcp() -> int:
    from sentinela.mcp_stdio import run_mcp_stdio

    return run_mcp_stdio(
        custom_rule_files_fn=_collect_custom_rule_files,
        core_runner_fn=_find_core_runner,
    )


def main() -> None:
    _configure_utf8_environment()
    argv = sys.argv[1:]

    if not argv or argv[0] in {"-h", "--help", "help", "ajuda"}:
        _print_help()
        sys.exit(0)

    cmd = argv[0]
    if cmd in {"-v", "--version", "version", "versao"}:
        sys.exit(_cmd_version())
    if cmd == "mcp":
        sys.exit(_cmd_mcp())
    if cmd in {"painel", "hud", "gui", "dashboard"}:
        sys.exit(_cmd_painel(argv[1:]))
    if cmd in {"ferramentas", "tools", "modulos"}:
        sys.exit(_cmd_ferramentas())
    if cmd in {"modulo", "ferramenta", "tool"}:
        sys.exit(_cmd_modulo(argv[1:]))
    if cmd == "skills":
        sys.exit(_cmd_skills())
    if cmd == "regras":
        sys.exit(_cmd_regras())
    if cmd == "checklist":
        sys.exit(_cmd_checklist())
    if cmd == "validar":
        sys.exit(_cmd_validar())
    if cmd == "testar":
        sys.exit(_cmd_testar())
    if cmd == "auditar":
        sys.exit(_cmd_auditar(argv[1:]))
    if cmd in {"dominio", "domain", "site", "url"}:
        sys.exit(_cmd_dominio(argv[1:]))
    if cmd == "scan":
        sys.exit(_cmd_scan(argv[1:]))

    # Se passar flags (ex.: `sentinela --config=auto .`) ou pasta direto (`sentinela .`), roda scan!
    sys.exit(_cmd_scan(argv))


if __name__ == "__main__":
    main()
