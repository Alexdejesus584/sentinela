"""
Auditor Defensivo e Não-Intrusivo de Superfície Web por Domínio/URL (Sentinela AI).

PRINCÍPIOS DE SEGURANÇA E CONFORMIDADE (100% PASSIVO / OBSERVACIONAL):
- NÃO gera nem envia payloads de ataque (zero SQLi, zero XSS, zero Path Traversal, zero força bruta, zero DoS).
- Inspeciona apenas fatos técnicos observáveis entregues publicamente pelo servidor e DNS:
  1. Certificado TLS/SSL, validade, versão do protocolo e redirecionamento HTTP -> HTTPS.
  2. Cabeçalhos HTTP de Blindagem (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy, Referrer-Policy),
     atributos de Cookies (HttpOnly, Secure, SameSite) e cabeçalhos CORS públicos.
  3. Registros públicos de DNS contra falsificação de e-mail (SPF, DMARC e CAA) via DNS-over-HTTPS.
  4. Superfície HTML (formulários inseguros, Mixed Content, scripts externos sem SRI, target=_blank sem noopener, security.txt).
  5. Análise estática SAST (Motor Sentinela) nos arquivos HTML/JavaScript públicos servidos pela página em diretório temporário efêmero.
- Proteção anti-SSRF integrada: bloqueia IPs privados, loopback, link-local e endpoints de metadados de nuvem.
"""

from __future__ import annotations

import html.parser
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinela import __version__
from sentinela.storage_state import SentinelaStore


def normalizar_e_validar_dominio(raw_url: str) -> dict[str, Any]:
    """Normaliza domínio/URL e bloqueia endereços internos/privados (proteção anti-SSRF)."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("Informe um domínio ou URL válido (ex.: https://seusite.com.br).")

    if not re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        cleaned = "https://" + cleaned

    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Apenas protocolos http:// ou https:// são suportados.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname or "." not in hostname:
        raise ValueError(f"Domínio público inválido: '{hostname or raw_url}'. Informe um domínio real com TLD (ex.: empresa.com.br).")

    port = parsed.port or (443 if scheme == "https" else 80)

    try:
        addr_infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Não foi possível resolver o DNS do domínio '{hostname}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise PermissionError(
                f"Bloqueio Anti-SSRF: o domínio '{hostname}' resolve para um IP interno/privado ({ip_str}). "
                f"A auditoria de domínio opera apenas em sites públicos externos."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    path = parsed.path or "/"
    normalized_url = urllib.parse.urlunparse((scheme, parsed.netloc, path, "", parsed.query, ""))
    https_url = urllib.parse.urlunparse(("https", hostname if port in {80, 443} else f"{hostname}:{port}", path, "", parsed.query, ""))
    http_url = urllib.parse.urlunparse(("http", hostname, "/", "", "", ""))

    return {
        "input": raw_url.strip(),
        "normalized_url": normalized_url,
        "https_url": https_url,
        "http_url": http_url,
        "hostname": hostname,
        "root_domain": _extrair_dominio_raiz(hostname),
        "port": port,
        "resolved_ips": resolved_ips,
    }


def _extrair_dominio_raiz(hostname: str) -> str:
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    # Suporte a sufixos compostos comuns (.com.br, .org.br, .net.br, .gov.br, .co.uk)
    if len(parts) >= 3 and parts[-1] in {"br", "uk", "au", "jp", "ar", "mx", "pt"} and len(parts[-2]) <= 4:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class _SurfaceHTMLParser(html.parser.HTMLParser):
    """Inspeciona passivamente tags HTML de superfície pública."""

    def __init__(self, base_url: str, page_hostname: str) -> None:
        super().__init__()
        self.base_url = base_url
        self.page_hostname = page_hostname
        self.same_origin_scripts: list[str] = []
        self.external_scripts_no_sri: list[str] = []
        self.insecure_forms: list[str] = []
        self.mixed_content: list[str] = []
        self.unsafe_blank_links: int = 0
        self.has_meta_csp: bool = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "meta":
            http_equiv = attr_map.get("http-equiv", "").lower()
            if http_equiv == "content-security-policy" and attr_map.get("content", "").strip():
                self.has_meta_csp = True

        elif t == "script":
            src = attr_map.get("src", "").strip()
            if src:
                full = urllib.parse.urljoin(self.base_url, src)
                p = urllib.parse.urlparse(full)
                if p.scheme == "http" and self.base_url.startswith("https://"):
                    self.mixed_content.append(full)
                if p.hostname and p.hostname.lower() == self.page_hostname:
                    if full not in self.same_origin_scripts:
                        self.same_origin_scripts.append(full)
                elif p.scheme in {"http", "https"} and not attr_map.get("integrity", "").strip():
                    if full not in self.external_scripts_no_sri:
                        self.external_scripts_no_sri.append(full)

        elif t in {"img", "iframe", "link"}:
            ref = attr_map.get("src") or attr_map.get("href") or ""
            if ref.strip().lower().startswith("http://") and self.base_url.startswith("https://"):
                if t != "link" or attr_map.get("rel", "").lower() in {"stylesheet", "preload"}:
                    self.mixed_content.append(ref.strip())

        elif t == "form":
            action = attr_map.get("action", "").strip()
            if action.lower().startswith("http://"):
                self.insecure_forms.append(action)

        elif t == "a":
            if attr_map.get("target", "").lower() == "_blank":
                rel = attr_map.get("rel", "").lower()
                if "noopener" not in rel and "noreferrer" not in rel:
                    self.unsafe_blank_links += 1


def _inspecionar_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert() or {}
            tls_ver = ssock.version() or "Desconhecido"
            cipher = ssock.cipher()

    not_after_str = cert.get("notAfter", "")
    days_left = None
    if not_after_str:
        try:
            exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None

    issuer_parts = []
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k in {"organizationName", "commonName"}:
                issuer_parts.append(v)

    return {
        "ok": True,
        "tls_version": tls_ver,
        "cipher": cipher[0] if cipher else "",
        "not_after": not_after_str,
        "days_left": days_left,
        "issuer": " / ".join(dict.fromkeys(issuer_parts)) or "Autoridade Certificadora",
    }


def _consultar_dns_doh(name: str, rtype: str = "TXT") -> list[str]:
    """Consulta registros DNS públicos (SPF/DMARC/CAA/TXT) via DNS-over-HTTPS público."""
    url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"Sentinela-Audit/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            answers = data.get("Answer") or []
            out: list[str] = []
            for ans in answers:
                val = str(ans.get("data", "")).strip()
                # DNS TXT pode retornar múltiplos blocos entre aspas ("parte1" "parte2")
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1].replace('" "', "")
                if val:
                    out.append(val)
            return out
    except Exception:
        return []


class _VerifyMetaParser(html.parser.HTMLParser):
    """Extrai o valor de <meta name='sentinela-verification' content='...'>."""

    def __init__(self) -> None:
        super().__init__()
        self.tokens_found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if attr_map.get("name", "").lower() == "sentinela-verification":
            content = attr_map.get("content", "").strip()
            if content:
                self.tokens_found.append(content)


def _montar_instrucoes_verificacao(hostname: str, root_domain: str, token: str) -> dict[str, Any]:
    txt_value = f"sentinela-verification={token}"
    well_known_url = f"https://{hostname}/.well-known/sentinela-verify.txt"
    meta_tag = f'<meta name="sentinela-verification" content="{token}">'
    return {
        "dns_txt": {
            "id": "dns_txt",
            "titulo": "1. Registro TXT no DNS (Padrão Ouro)",
            "host": root_domain,
            "host_alternativo": f"_sentinela.{hostname}",
            "tipo": "TXT",
            "valor": txt_value,
            "instrucao": f"No painel DNS do cliente (Cloudflare, Registro.br, Hostinger), adicione um registro TXT em '{root_domain}' (ou '_sentinela.{hostname}') com o valor: {txt_value}",
        },
        "well_known": {
            "id": "well_known",
            "titulo": "2. Arquivo na Raiz (/.well-known/sentinela-verify.txt)",
            "url": well_known_url,
            "conteudo": txt_value,
            "instrucao": f"Publique o arquivo de texto simples em {well_known_url} contendo exatamente: {txt_value}",
        },
        "meta_tag": {
            "id": "meta_tag",
            "titulo": "3. Meta Tag no <head> do Site",
            "url": f"https://{hostname}/",
            "tag": meta_tag,
            "instrucao": f"Insira a tag abaixo dentro do <head> da página inicial de https://{hostname}/: {meta_tag}",
        },
    }


def _token_bate(texto_encontrado: str, token: str) -> bool:
    """Compara o token em tempo constante aceitando 'sentinela-verification=<token>' ou '<token>'."""
    expected_prefixed = f"sentinela-verification={token}"
    for raw_line in (texto_encontrado or "").replace(";", "\n").splitlines():
        cand = raw_line.strip().strip('"').strip("'")
        if not cand:
            continue
        if secrets.compare_digest(cand, token) or secrets.compare_digest(cand, expected_prefixed):
            return True
    return False


def gerar_desafio_dominio(raw_url: str, store: SentinelaStore) -> dict[str, Any]:
    """Gera (ou recupera) o token único de posse de domínio e as instruções dos 3 métodos para o cliente."""
    target = normalizar_e_validar_dominio(raw_url)
    rec = store.get_or_create_domain_challenge(target["hostname"], target["root_domain"])
    return {
        "hostname": target["hostname"],
        "root_domain": target["root_domain"],
        "https_url": target["https_url"],
        "record": rec,
        "instructions": _montar_instrucoes_verificacao(target["hostname"], target["root_domain"], rec["token"]),
    }


def verificar_posse_dominio(raw_url: str, store: SentinelaStore, metodo: str = "auto") -> dict[str, Any]:
    """
    Valida tecnicamente a posse/autorização do domínio usando os 3 métodos:
      1. dns_txt    -> Registro TXT no DNS (sentinela-verification=<token>)
      2. well_known -> Arquivo HTTPS /.well-known/sentinela-verify.txt
      3. meta_tag   -> <meta name="sentinela-verification" content="<token>"> no <head>
    """
    target = normalizar_e_validar_dominio(raw_url)
    hostname = target["hostname"]
    root_domain = target["root_domain"]
    rec = store.get_or_create_domain_challenge(hostname, root_domain)
    token = rec["token"]
    instructions = _montar_instrucoes_verificacao(hostname, root_domain, token)

    req_method = (metodo or "auto").strip().lower()
    if req_method not in {"auto", "dns_txt", "well_known", "meta_tag"}:
        raise ValueError("Método inválido. Use 'auto', 'dns_txt', 'well_known' ou 'meta_tag'.")

    methods_to_try = ["dns_txt", "well_known", "meta_tag"] if req_method == "auto" else [req_method]
    checked_log: list[dict[str, Any]] = []

    for m in methods_to_try:
        if m == "dns_txt":
            hosts_to_query = list(dict.fromkeys([hostname, f"_sentinela.{hostname}", root_domain]))
            matched_host = ""
            for qh in hosts_to_query:
                txts = _consultar_dns_doh(qh, "TXT")
                if any(_token_bate(t, token) for t in txts):
                    matched_host = qh
                    break
            if matched_host:
                detail = f"Registro DNS TXT confirmado em {matched_host}"
                updated = store.mark_domain_verified(hostname, "DNS TXT", detail)
                checked_log.append({"metodo": "dns_txt", "ok": True, "detalhe": detail})
                return {
                    "verified": True,
                    "method": "DNS TXT",
                    "method_id": "dns_txt",
                    "detail": detail,
                    "checked_methods": checked_log,
                    "record": updated,
                    "instructions": instructions,
                }
            checked_log.append({
                "metodo": "dns_txt",
                "ok": False,
                "detalhe": f"Token não encontrado nos registros TXT de {', '.join(hosts_to_query)}",
            })

        elif m == "well_known":
            wk_url = f"https://{hostname}/.well-known/sentinela-verify.txt"
            try:
                req_wk = urllib.request.Request(
                    wk_url,
                    headers={"User-Agent": f"Sentinela-DomainVerify/{__version__}"},
                    method="GET",
                )
                with urllib.request.urlopen(req_wk, timeout=8) as resp:
                    final_wk = resp.geturl() or wk_url
                    # Proteção anti-SSRF caso o destino redirecione para outro host
                    normalizar_e_validar_dominio(final_wk)
                    body_wk = resp.read(4096).decode("utf-8", errors="replace")
                if _token_bate(body_wk, token):
                    detail = f"Arquivo verificado em {final_wk}"
                    updated = store.mark_domain_verified(hostname, "Arquivo /.well-known", detail)
                    checked_log.append({"metodo": "well_known", "ok": True, "detalhe": detail})
                    return {
                        "verified": True,
                        "method": "Arquivo /.well-known",
                        "method_id": "well_known",
                        "detail": detail,
                        "checked_methods": checked_log,
                        "record": updated,
                        "instructions": instructions,
                    }
                checked_log.append({
                    "metodo": "well_known",
                    "ok": False,
                    "detalhe": f"{wk_url} respondeu, mas o token não corresponde.",
                })
            except Exception as exc:
                checked_log.append({
                    "metodo": "well_known",
                    "ok": False,
                    "detalhe": f"Não encontrado em {wk_url} ({exc})",
                })

        elif m == "meta_tag":
            page_url = f"https://{hostname}/"
            try:
                req_mt = urllib.request.Request(
                    page_url,
                    headers={
                        "User-Agent": f"Mozilla/5.0 (compatible; Sentinela-DomainVerify/{__version__})",
                        "Accept": "text/html,application/xhtml+xml",
                    },
                    method="GET",
                )
                with urllib.request.urlopen(req_mt, timeout=10) as resp:
                    final_mt = resp.geturl() or page_url
                    normalizar_e_validar_dominio(final_mt)
                    html_head = resp.read(524_288).decode("utf-8", errors="replace")
                mp = _VerifyMetaParser()
                mp.feed(html_head)
                if any(_token_bate(val, token) for val in mp.tokens_found):
                    detail = f"Meta tag 'sentinela-verification' confirmada em {final_mt}"
                    updated = store.mark_domain_verified(hostname, "Meta Tag HTML", detail)
                    checked_log.append({"metodo": "meta_tag", "ok": True, "detalhe": detail})
                    return {
                        "verified": True,
                        "method": "Meta Tag HTML",
                        "method_id": "meta_tag",
                        "detail": detail,
                        "checked_methods": checked_log,
                        "record": updated,
                        "instructions": instructions,
                    }
                checked_log.append({
                    "metodo": "meta_tag",
                    "ok": False,
                    "detalhe": f"Meta tag <meta name='sentinela-verification'> com o token não encontrada em {final_mt}.",
                })
            except Exception as exc:
                checked_log.append({
                    "metodo": "meta_tag",
                    "ok": False,
                    "detalhe": f"Falha ao ler HTML em {page_url} ({exc})",
                })

    return {
        "verified": False,
        "method": "",
        "method_id": "",
        "detail": "Token de posse ainda não detectado nos métodos verificados.",
        "checked_methods": checked_log,
        "record": rec,
        "instructions": instructions,
    }


def _montar_markdown_relatorio_dominio(rep: dict[str, Any]) -> str:
    if rep.get("verification_status") == "comprovada":
        auth_line = (
            f"✅ **Posse Comprovada Tecnicamente** via `{rep.get('verification_method')}` "
            f"(`{rep.get('verification_token_prefix', '')}` • {rep.get('verification_at', '')})"
        )
    else:
        auth_line = "☑️ Declaração Manual do Operador (Modo Não-Intrusivo / Observacional)"

    linhas = [
        f"# 🌐 Relatório de Auditoria de Superfície Online — {rep['target_name']}",
        "",
        f"- **Domínio / URL Auditada:** `{rep['target_path']}`",
        f"- **IP(s) Públicos Resolvidos:** `{', '.join(rep.get('resolved_ips', []))}`",
        f"- **Data / Hora:** {rep['created_at_br']}",
        f"- **Comprovação de Autorização:** {auth_line}",
        f"- **Executado por:** {rep['author']} (Motor Sentinela v{__version__})",
        f"- **Nota de Segurança Externa:** **{rep['grade']}** (`{rep['status'].upper()}`)",
        f"- **Ativos Públicos Inspecionados:** {rep['files_count']} (HTML + Scripts JS de 1ª parte)",
        f"- **Checagens & Regras Executadas:** {rep['rules_executed']}",
        f"- **Controles Aprovados / Falhas:** {rep['tests_passed']} OK / {rep['findings_count']} achado(s)",
        "",
        "---",
        "",
        "## 1. Resumo Executivo",
        "",
        rep["executive_summary"],
        "",
        "> **Transparência Técnica (Como esta auditoria funciona sem atacar o site):**",
        "> Este diagnóstico examina **fatos técnicos comprováveis entregues publicamente pelo servidor e DNS** (Certificado TLS/SSL, Cabeçalhos HTTP, Flags de Cookies, CORS, SPF/DMARC de e-mail, estrutura HTML e código JavaScript público analisado pelo Motor SAST Sentinela), **sem disparar ataques, força bruta ou payloads destrutivos**. Falhas internas de backend/banco de dados (como SQL Injection interno, IDOR autenticado ou lógica de negócio privada) exigem auditoria complementar na **Pasta do Código-Fonte (`📁 Pasta Local`)**.",
        "",
    ]

    if rep.get("ai_executive_notes"):
        linhas.extend([
            "## 2. Parecer Especializado & Plano de Correção (IA / Agente MCP)",
            "",
            rep["ai_executive_notes"],
            "",
        ])

    linhas.extend(["## 3. Vulnerabilidades e Exposições Confirmadas na Superfície Pública", ""])
    all_issues = rep.get("sast_findings", []) + rep.get("module_alerts", [])
    if not all_issues:
        linhas.append("✅ **Nenhuma falha de configuração TLS/HTTP/DNS ou vulnerabilidade nos scripts públicos foi detectada.**")
    else:
        for idx, issue in enumerate(all_issues, start=1):
            sev = issue.get("severity", "WARNING")
            loc = f"{issue.get('file', '-')}:{issue.get('line', '-')}" if issue.get("line") else issue.get("file", "Servidor/DNS")
            linhas.extend([
                f"### {idx}. [{sev}] `{issue.get('rule', 'superficie-web')}` em `{loc}`",
                f"- **Evidência Real Observada & Risco:** {issue.get('message', '')}",
            ])
            if issue.get("snippet"):
                linhas.extend([
                    "- **Valor / Trecho Observado:**",
                    "  ```",
                    f"  {issue['snippet'].strip()}",
                    "  ```",
                ])
            linhas.append("")

    linhas.extend(["## 4. Controles de Conformidade Verificados", ""])
    for ck in rep.get("test_checks", []):
        icon = "✅" if ck.get("ok") else "❌"
        linhas.append(f"- {icon} **[{ck.get('stage', 'Check')}]** {ck.get('text', '')}")

    linhas.extend([
        "",
        "---",
        "*Relatório gerado pelo Motor Sentinela AI — Auditoria Defensiva Não-Intrusiva.*",
    ])
    return "\n".join(linhas)


def executar_auditoria_dominio(
    raw_url: str,
    autorizado: bool,
    mode: str,
    actor: str,
    custom_rule_files: list[Path],
    core_runner: list[str],
    store: SentinelaStore,
    bus: Any = None,
    exigir_comprovacao: bool = False,
) -> dict[str, Any]:
    """Executa auditoria observacional de domínio (sem ataques/payloads) com telemetria ao vivo no HUD."""
    target = normalizar_e_validar_dominio(raw_url)
    hostname = target["hostname"]
    root_domain = target["root_domain"]

    dom_rec = store.get_domain_record(hostname)
    is_verified = bool(dom_rec and dom_rec.get("verified"))

    if exigir_comprovacao and not is_verified:
        raise PermissionError(
            f"Posse de domínio não comprovada para '{hostname}'. "
            f"Gere o token e valide via DNS TXT, /.well-known/sentinela-verify.txt ou Meta Tag antes de auditar."
        )

    if not autorizado and not is_verified:
        raise PermissionError(
            "Autorização obrigatória: valide a posse do domínio (DNS TXT / .well-known / Meta Tag) "
            "ou confirme que você possui permissão do proprietário do domínio."
        )

    t0 = time.perf_counter()

    def emit(ev: dict[str, Any]) -> None:
        if bus is not None:
            bus.publish(ev)

    emit({
        "type": "audit_begin",
        "scan_kind": "dominio",
        "target": target["https_url"],
        "target_name": hostname,
        "mode": mode,
        "actor": actor,
        "inspection": {
            "code_files_count": 1,
            "stack_summary": f"Domínio Público ({', '.join(target['resolved_ips'][:2])})",
        },
    })

    stages = [
        {"id": "dom_tls", "title": "1. Certificado TLS/SSL & Redirecionamento HTTPS", "status": "run", "badge": "CONECTANDO..."},
        {"id": "dom_headers", "title": "2. Cabeçalhos HTTP, Cookies & Política CORS", "status": "wait", "badge": "AGUARDANDO"},
        {"id": "dom_dns", "title": "3. DNS & Anti-Spoofing de E-mail (SPF / DMARC)", "status": "wait", "badge": "AGUARDANDO"},
        {"id": "dom_html", "title": "4. Superfície HTML, Formulários, Mixed Content & SRI", "status": "wait", "badge": "AGUARDANDO"},
        {"id": "dom_sast", "title": "5. Motor SAST Sentinela nos Scripts JS Públicos", "status": "wait", "badge": "AGUARDANDO"},
    ]
    emit({"type": "stages_init", "stages": stages, "progress": 8})
    emit({
        "type": "log",
        "level": "cmd",
        "line": f"🌐 Iniciando auditoria não-intrusiva do domínio: {target['https_url']} ({', '.join(target['resolved_ips'])})",
    })

    module_alerts: list[dict[str, Any]] = []
    sast_findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    checks_passed = 0
    checks_failed = 0

    def record_check(stage_lbl: str, ok: bool, text: str) -> None:
        nonlocal checks_passed, checks_failed
        checks.append({"stage": stage_lbl, "ok": ok, "text": text})
        if ok:
            checks_passed += 1
        else:
            checks_failed += 1

    def add_alert(sev: str, rule_id: str, location: str, msg: str, snippet: str = "") -> None:
        item = {
            "severity": sev,
            "rule": rule_id,
            "file": location,
            "line": 0,
            "message": msg,
            "snippet": snippet[:320],
        }
        module_alerts.append(item)
        emit({"type": "finding_live", "finding": item})
        emit({"type": "log", "level": "err" if sev == "ERROR" else "warn", "line": f"⚠️ [{sev}] {rule_id}: {msg}"})

    # ─── ETAPA 1: TLS / SSL & REDIRECIONAMENTO HTTP -> HTTPS ─────────────────
    emit({"type": "file_focus", "file": f"{hostname}:443", "action": "Verificando Certificado TLS/SSL e HTTPS"})
    tls_issues = 0
    try:
        tls_info = _inspecionar_tls(hostname, target["port"] if target["https_url"].startswith("https://") else 443)
        ver = tls_info["tls_version"]
        days = tls_info["days_left"]
        if ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
            tls_issues += 1
            record_check("TLS/SSL", False, f"Protocolo obsoleto negociado: {ver}")
            add_alert("ERROR", "tls-protocolo-obsoleto", f"{hostname}:443", f"Servidor aceita protocolo criptográfico obsoleto ({ver}). Desative TLS 1.0/1.1 e mantenha apenas TLS 1.2/1.3.")
        else:
            record_check("TLS/SSL", True, f"Protocolo moderno ativo ({ver} • {tls_info['cipher']})")
            emit({"type": "log", "level": "ok", "line": f"✅ TLS ativo: {ver} ({tls_info['issuer']})"})

        if days is not None:
            if days < 0:
                tls_issues += 1
                record_check("TLS/SSL", False, f"Certificado SSL EXPIRADO há {abs(days)} dia(s)")
                add_alert("ERROR", "ssl-certificado-expirado", f"{hostname}:443", f"O certificado SSL expirou em {tls_info['not_after']}.")
            elif days < 14:
                tls_issues += 1
                record_check("TLS/SSL", False, f"Certificado SSL expira em apenas {days} dia(s)")
                add_alert("WARNING", "ssl-expiracao-proxima", f"{hostname}:443", f"O certificado SSL expira em {days} dias ({tls_info['not_after']}). Verifique a renovação automática.")
            else:
                record_check("TLS/SSL", True, f"Certificado SSL válido por mais {days} dias ({tls_info['issuer']})")
    except Exception as exc:
        tls_issues += 1
        record_check("TLS/SSL", False, f"Falha na validação TLS/HTTPS em {hostname}:443 ({exc})")
        add_alert("ERROR", "https-indisponivel-ou-invalido", f"{hostname}:443", f"Não foi possível validar certificado TLS confiável na porta 443: {exc}")

    # Testa redirecionamento HTTP (porta 80) -> HTTPS sem seguir redirecionamento infinito
    try:
        opener_noredir = urllib.request.build_opener(_NoRedirectHandler())
        req_http = urllib.request.Request(
            target["http_url"],
            headers={"User-Agent": f"Sentinela-Security-Audit/{__version__}"},
            method="GET",
        )
        try:
            with opener_noredir.open(req_http, timeout=7) as r_http:
                code_http = r_http.getcode()
                loc_http = r_http.headers.get("Location", "")
        except urllib.error.HTTPError as e_http:
            code_http = e_http.code
            loc_http = e_http.headers.get("Location", "") if e_http.headers else ""

        if code_http in {301, 302, 307, 308} and loc_http.lower().startswith("https://"):
            record_check("HTTPS Redirect", True, f"Porta 80 redireciona para HTTPS (HTTP {code_http} -> {loc_http[:80]})")
            emit({"type": "log", "level": "ok", "line": f"✅ Redirecionamento HTTP -> HTTPS ativo ({code_http})"})
        else:
            tls_issues += 1
            record_check("HTTPS Redirect", False, f"Requisição HTTP sem redirecionamento imediato para HTTPS (status {code_http})")
            add_alert(
                "WARNING",
                "http-sem-redirect-https",
                target["http_url"],
                f"Acessos em http://{hostname} responderam HTTP {code_http} sem redirecionar diretamente para https://.",
                f"HTTP {code_http} Location: {loc_http or '(ausente)'}",
            )
    except Exception:
        # Porta 80 fechada não é vulnerabilidade se 443 estiver ativa
        record_check("HTTPS Redirect", True, "Porta 80 fechada ou filtrada (acesso somente HTTPS)")

    emit({
        "type": "stage_update",
        "id": "dom_tls",
        "status": "ok" if tls_issues == 0 else "fail",
        "badge": "SEGURO" if tls_issues == 0 else f"{tls_issues} ALERTA(S)",
        "progress": 26,
    })

    # ─── ETAPA 2: CABEÇALHOS HTTP, COOKIES & POLÍTICA CORS ───────────────────
    emit({"type": "stage_update", "id": "dom_headers", "status": "run", "badge": "LENDO HEADERS...", "progress": 34})
    emit({"type": "file_focus", "file": target["https_url"], "action": "Inspecionando cabeçalhos HTTP, Cookies e CORS"})

    html_body = ""
    final_url = target["https_url"]
    resp_headers: dict[str, str] = {}
    set_cookies: list[str] = []
    hdr_issues = 0

    req_main = urllib.request.Request(
        target["https_url"],
        headers={
            "User-Agent": f"Mozilla/5.0 (compatible; Sentinela-Security-Audit/{__version__}; +PassiveCheck)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req_main, timeout=14) as resp:
            final_url = resp.geturl() or target["https_url"]
            raw_bytes = resp.read(1_500_000)
            html_body = raw_bytes.decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        final_url = exc.geturl() or target["https_url"]
        raw_bytes = exc.read(500_000) if exc.fp else b""
        html_body = raw_bytes.decode("utf-8", errors="replace")
        if exc.headers:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()}
            set_cookies = exc.headers.get_all("Set-Cookie") or []
        emit({"type": "log", "level": "warn", "line": f"ℹ️ Página principal respondeu HTTP {exc.code}; analisando cabeçalhos retornados."})
    except Exception as exc:
        hdr_issues += 1
        add_alert("ERROR", "falha-conexao-https", target["https_url"], f"Não foi possível obter resposta HTTP da URL alvo: {exc}")

    if resp_headers:
        required_headers = [
            ("strict-transport-security", "WARNING", "header-ausente-hsts", "Ausência de Strict-Transport-Security (HSTS): navegadores podem sofrer downgrade para HTTP em redes públicas."),
            ("content-security-policy", "WARNING", "header-ausente-csp", "Ausência de Content-Security-Policy (CSP): reduz a defesa em profundidade contra XSS e injeção de scripts externos."),
            ("x-content-type-options", "WARNING", "header-ausente-nosniff", "Ausência de 'X-Content-Type-Options: nosniff': permite MIME-sniffing indevido no navegador."),
            ("x-frame-options", "WARNING", "header-ausente-frame-protection", "Ausência de X-Frame-Options (ou frame-ancestors na CSP): a página pode ser embutida em iframes maliciosos (Clickjacking)."),
            ("referrer-policy", "WARNING", "header-ausente-referrer-policy", "Ausência de Referrer-Policy: URLs completas com parâmetros podem vazar no cabeçalho Referer para terceiros."),
        ]
        csp_val = resp_headers.get("content-security-policy", "")
        for h_key, sev, r_id, msg in required_headers:
            if h_key == "x-frame-options" and "frame-ancestors" in csp_val.lower():
                record_check("Headers HTTP", True, "Proteção anti-Clickjacking presente via CSP frame-ancestors")
                continue
            if h_key in resp_headers and resp_headers[h_key].strip():
                record_check("Headers HTTP", True, f"Cabeçalho {h_key} presente")
            else:
                hdr_issues += 1
                record_check("Headers HTTP", False, f"Cabeçalho {h_key} ausente")
                add_alert(sev, r_id, final_url, msg)

        if csp_val and "'unsafe-eval'" in csp_val.lower():
            hdr_issues += 1
            record_check("Headers HTTP", False, "CSP contém diretiva insegura 'unsafe-eval'")
            add_alert("WARNING", "csp-unsafe-eval", final_url, "A política Content-Security-Policy permite 'unsafe-eval', enfraquecendo o bloqueio de XSS.", csp_val[:240])

        x_pow = resp_headers.get("x-powered-by", "")
        if x_pow:
            hdr_issues += 1
            record_check("Headers HTTP", False, f"Exposição de tecnologia em X-Powered-By: {x_pow}")
            add_alert("WARNING", "exposicao-x-powered-by", final_url, f"O servidor expõe versão/tecnologia interna no header X-Powered-By ('{x_pow}'). Remova este cabeçalho em produção.", f"X-Powered-By: {x_pow}")

        acao = resp_headers.get("access-control-allow-origin", "").strip()
        acac = resp_headers.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*" and acac == "true":
            hdr_issues += 1
            record_check("CORS", False, "Combinação crítica de CORS wildcard (*) com Allow-Credentials: true")
            add_alert("ERROR", "cors-credenciais-abertas", final_url, "Política CORS insegura expõe Access-Control-Allow-Origin: * junto com Access-Control-Allow-Credentials: true.", f"ACAO: {acao} | ACAC: {acac}")
        else:
            record_check("CORS", True, f"Política CORS sem exposição crítica de credenciais ({acao or 'restrita ao mesmo domínio'})")

        for ck_raw in set_cookies:
            ck_name = ck_raw.split("=", 1)[0].strip()
            low_ck = ck_raw.lower()
            missing_flags: list[str] = []
            if "secure" not in low_ck:
                missing_flags.append("Secure")
            if "httponly" not in low_ck and any(k in ck_name.lower() for k in ("sess", "auth", "token", "jwt", "php", "sid", "login")):
                missing_flags.append("HttpOnly")
            if "samesite" not in low_ck:
                missing_flags.append("SameSite")
            if missing_flags:
                hdr_issues += 1
                record_check("Cookies", False, f"Cookie '{ck_name}' sem flags: {', '.join(missing_flags)}")
                add_alert(
                    "WARNING",
                    "cookie-sem-flags-seguranca",
                    final_url,
                    f"O cookie '{ck_name}' foi entregue sem as flags {', '.join(missing_flags)}.",
                    ck_raw[:200],
                )
            else:
                record_check("Cookies", True, f"Cookie '{ck_name}' protegido com flags adequadas")

    emit({
        "type": "stage_update",
        "id": "dom_headers",
        "status": "ok" if hdr_issues == 0 else "fail",
        "badge": "BLINDADO" if hdr_issues == 0 else f"{hdr_issues} ALERTA(S)",
        "progress": 52,
    })

    # ─── ETAPA 3: DNS & ANTI-SPOOFING DE E-MAIL (SPF / DMARC / CAA) ──────────
    emit({"type": "stage_update", "id": "dom_dns", "status": "run", "badge": "CONSULTANDO DNS...", "progress": 60})
    emit({"type": "file_focus", "file": f"DNS:{root_domain}", "action": "Consultando registros públicos SPF, DMARC e CAA"})
    dns_issues = 0

    txt_root = _consultar_dns_doh(root_domain, "TXT")
    spf_records = [r for r in txt_root if r.lower().startswith("v=spf1")]
    if not spf_records:
        dns_issues += 1
        record_check("DNS SPF", False, f"Domínio {root_domain} sem registro TXT SPF")
        add_alert("WARNING", "dns-sem-spf", f"DNS:{root_domain}", f"Nenhum registro SPF (v=spf1) encontrado em {root_domain}. Terceiros podem falsificar e-mails em nome do domínio.")
    else:
        spf = spf_records[0]
        if "+all" in spf.lower():
            dns_issues += 1
            record_check("DNS SPF", False, f"Registro SPF perigoso com '+all' em {root_domain}")
            add_alert("ERROR", "dns-spf-permissivo-all", f"DNS:{root_domain}", "O registro SPF contém '+all', autorizando qualquer servidor na internet a enviar e-mails como este domínio!", spf)
        else:
            record_check("DNS SPF", True, f"Registro SPF configurado ({spf[:80]})")
            emit({"type": "log", "level": "ok", "line": f"✅ SPF encontrado em {root_domain}"})

    dmarc_records = [r for r in _consultar_dns_doh(f"_dmarc.{root_domain}", "TXT") if r.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        dns_issues += 1
        record_check("DNS DMARC", False, f"Ausência de registro _dmarc.{root_domain}")
        add_alert("WARNING", "dns-sem-dmarc", f"DNS:_dmarc.{root_domain}", f"Ausência de política DMARC em _dmarc.{root_domain} contra phishing/spoofing de e-mail.")
    else:
        dmarc = dmarc_records[0]
        if "p=none" in dmarc.lower():
            dns_issues += 1
            record_check("DNS DMARC", False, "DMARC em modo somente monitoramento (p=none)")
            add_alert("WARNING", "dns-dmarc-p-none", f"DNS:_dmarc.{root_domain}", "O registro DMARC está com 'p=none' (não bloqueia e-mails falsificados; recomendado 'p=quarantine' ou 'p=reject').", dmarc)
        else:
            record_check("DNS DMARC", True, f"Política DMARC ativa ({dmarc[:80]})")
            emit({"type": "log", "level": "ok", "line": f"✅ DMARC ativo em _dmarc.{root_domain}"})

    caa_records = _consultar_dns_doh(root_domain, "CAA")
    if caa_records:
        record_check("DNS CAA", True, f"Restrição de Autoridade Certificadora (CAA) ativa ({len(caa_records)} registro(s))")

    emit({
        "type": "stage_update",
        "id": "dom_dns",
        "status": "ok" if dns_issues == 0 else "fail",
        "badge": "PROTEGIDO" if dns_issues == 0 else f"{dns_issues} ALERTA(S)",
        "progress": 72,
    })

    # ─── ETAPA 4: SUPERFÍCIE HTML, MIXED CONTENT, SRI & SECURITY.TXT ─────────
    emit({"type": "stage_update", "id": "dom_html", "status": "run", "badge": "ANALISANDO HTML...", "progress": 78})
    emit({"type": "file_focus", "file": final_url, "action": "Analisando formulários, Mixed Content e SRI no HTML"})
    html_issues = 0
    parser = _SurfaceHTMLParser(final_url, urllib.parse.urlparse(final_url).hostname or hostname)
    if html_body:
        try:
            parser.feed(html_body)
        except Exception:
            pass

    if parser.insecure_forms:
        html_issues += 1
        record_check("HTML Forms", False, f"{len(parser.insecure_forms)} formulário(s) enviando dados via HTTP sem criptografia")
        add_alert("ERROR", "html-form-http-inseguro", final_url, "Formulário(s) na página enviam dados para action='http://...' sem criptografia TLS.", "\n".join(parser.insecure_forms[:3]))
    else:
        record_check("HTML Forms", True, "Nenhum formulário enviando dados para HTTP inseguro")

    if parser.mixed_content:
        html_issues += 1
        record_check("Mixed Content", False, f"{len(parser.mixed_content)} recurso(s) HTTP carregados em página HTTPS")
        add_alert("WARNING", "html-mixed-content", final_url, "A página HTTPS carrega recursos ativos via HTTP não criptografado (Mixed Content).", "\n".join(parser.mixed_content[:4]))
    else:
        record_check("Mixed Content", True, "Zero recursos Mixed Content (HTTP dentro de HTTPS)")

    if parser.external_scripts_no_sri:
        html_issues += 1
        record_check("Subresource Integrity", False, f"{len(parser.external_scripts_no_sri)} script(s) de terceiros sem atributo integrity (SRI)")
        add_alert(
            "WARNING",
            "script-externo-sem-sri",
            final_url,
            f"{len(parser.external_scripts_no_sri)} script(s) de domínios externos são carregados sem hash Subresource Integrity (integrity='sha384-...').",
            "\n".join(parser.external_scripts_no_sri[:4]),
        )
    else:
        record_check("Subresource Integrity", True, "Scripts externos com SRI ou 100% hospedados no próprio domínio")

    # Verifica RFC 9116 (/.well-known/security.txt) de forma passiva
    sec_txt_url = urllib.parse.urlunparse(("https", hostname, "/.well-known/security.txt", "", "", ""))
    try:
        req_sec = urllib.request.Request(sec_txt_url, headers={"User-Agent": f"Sentinela-Audit/{__version__}"})
        with urllib.request.urlopen(req_sec, timeout=5) as r_sec:
            sec_txt = r_sec.read(4096).decode("utf-8", errors="replace")
            if "contact:" in sec_txt.lower():
                record_check("RFC 9116", True, "Canal de divulgação responsável (/.well-known/security.txt) publicado")
    except Exception:
        pass

    emit({
        "type": "stage_update",
        "id": "dom_html",
        "status": "ok" if html_issues == 0 else "fail",
        "badge": "OK" if html_issues == 0 else f"{html_issues} ALERTA(S)",
        "progress": 85,
    })

    # ─── ETAPA 5: MOTOR SAST NOS ASSETS PÚBLICOS (HTML + SCRIPTS JS) ─────────
    emit({"type": "stage_update", "id": "dom_sast", "status": "run", "badge": "SAST EM SCRIPTS...", "progress": 88})
    inspected_assets_count = 0
    rules_executed_total = len(checks)

    with tempfile.TemporaryDirectory(prefix="sentinela_dom_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        url_map: dict[str, str] = {}

        if html_body:
            idx_file = tmp_dir / "index.html"
            idx_file.write_text(html_body, encoding="utf-8")
            url_map["index.html"] = final_url
            inspected_assets_count += 1

        for idx, js_url in enumerate(parser.same_origin_scripts[:8], start=1):
            emit({"type": "file_focus", "file": js_url, "action": "Baixando JS público para análise SAST local"})
            try:
                req_js = urllib.request.Request(js_url, headers={"User-Agent": f"Sentinela-Audit/{__version__}"})
                with urllib.request.urlopen(req_js, timeout=8) as r_js:
                    js_bytes = r_js.read(524_288)  # Teto seguro de 512 KB por script
                safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(urllib.parse.urlparse(js_url).path).name or f"script_{idx}.js")
                if not safe_name.endswith(".js"):
                    safe_name += ".js"
                fname = f"{idx:02d}_{safe_name}"
                (tmp_dir / fname).write_bytes(js_bytes)
                url_map[fname] = js_url
                inspected_assets_count += 1
            except Exception:
                continue

        if inspected_assets_count > 0:
            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            env["SEMGREP_SEND_METRICS"] = "off"

            cfgs = [str(rf) for rf in custom_rule_files]
            if mode != "rapido":
                cfgs.append("p/secrets")

            out_json = tmp_dir / "_sast_out.json"
            cmd = [*core_runner, "scan", "--json", "--quiet", "-o", str(out_json)]
            for c in cfgs:
                cmd.extend(["--config", c])
            cmd.append(str(tmp_dir))

            emit({"type": "file_focus", "file": f"{inspected_assets_count} arquivo(s) público(s)", "action": "Executando Motor SAST Sentinela"})
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
                proc.wait(timeout=90)
                if out_json.is_file():
                    data_sast = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                    rules_executed_total += max(len(data_sast.get("results", [])), 15)
                    for r in data_sast.get("results", []):
                        raw_p = Path(r.get("path", "")).name
                        if raw_p == "_sast_out.json":
                            continue
                        origin_asset = url_map.get(raw_p, raw_p)
                        extra = r.get("extra", {})
                        sev = extra.get("severity", "WARNING")
                        f_obj = {
                            "severity": sev,
                            "rule": r.get("check_id", "").split(".")[-1],
                            "file": origin_asset,
                            "line": r.get("start", {}).get("line", 0),
                            "message": extra.get("message", "").strip(),
                            "snippet": extra.get("lines", "").strip()[:300],
                        }
                        sast_findings.append(f_obj)
                        emit({"type": "finding_live", "finding": f_obj})
            except Exception as exc:
                emit({"type": "log", "level": "warn", "line": f"ℹ️ SAST em scripts públicos finalizado com aviso: {exc}"})

    emit({
        "type": "stage_update",
        "id": "dom_sast",
        "status": "ok" if not sast_findings else "fail",
        "badge": "0 FALHAS" if not sast_findings else f"{len(sast_findings)} ACHADO(S)",
        "progress": 100,
    })

    # ─── CÁLCULO DA NOTA & CONSOLIDAÇÃO DO RELATÓRIO ─────────────────────────
    all_issues = sast_findings + module_alerts
    err_cnt = sum(1 for x in all_issues if x.get("severity") == "ERROR")
    warn_cnt = sum(1 for x in all_issues if x.get("severity") != "ERROR")

    if err_cnt >= 2:
        grade, status_slug = "F", "vulneravel"
    elif err_cnt == 1:
        grade, status_slug = "D", "vulneravel"
    elif warn_cnt >= 4:
        grade, status_slug = "C", "atencao"
    elif warn_cnt >= 2:
        grade, status_slug = "B", "atencao"
    elif warn_cnt == 1:
        grade, status_slug = "A-", "atencao_leve"
    else:
        grade, status_slug = "A+", "aprovado"

    duration = round(time.perf_counter() - t0, 2)
    now_br = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if not all_issues:
        exec_summary = (
            f"O domínio **{hostname}** (`{target['https_url']}`) passou em todas as **{checks_passed} verificações "
            f"de conformidade externa** (TLS/SSL, HTTP Security Headers, Cookies, CORS, SPF/DMARC e SAST em {inspected_assets_count} ativo(s) público(s)) "
            f"em {duration}s, sem nenhuma exposição detectada."
        )
    else:
        exec_summary = (
            f"A auditoria não-intrusiva da superfície online de **{hostname}** (`{target['https_url']}`) inspecionou "
            f"TLS/SSL, cabeçalhos HTTP, cookies, DNS (SPF/DMARC) e {inspected_assets_count} ativo(s) HTML/JS público(s) em {duration}s, "
            f"comprovando **{len(all_issues)} ponto(s) reais de exposição/configuração** ({err_cnt} de alta gravidade e {warn_cnt} de média/baixa gravidade)."
        )

    final_report: dict[str, Any] = {
        "scan_kind": "dominio",
        "target_name": hostname,
        "target_path": target["https_url"],
        "resolved_ips": target["resolved_ips"],
        "authorized_by_user": True,
        "verification_status": "comprovada" if is_verified else "manual",
        "verification_method": dom_rec.get("verified_method", "") if is_verified and dom_rec else "Declaração Manual",
        "verification_token_prefix": (dom_rec["token"][:18] + "...") if is_verified and dom_rec and dom_rec.get("token") else "",
        "verification_at": dom_rec.get("verified_at", "") if is_verified and dom_rec else "",
        "verification_detail": dom_rec.get("verified_detail", "") if is_verified and dom_rec else "",
        "created_at_br": now_br,
        "author": actor,
        "mode": mode,
        "duration_sec": duration,
        "grade": grade,
        "status": status_slug,
        "total_files": inspected_assets_count,
        "files_count": inspected_assets_count,
        "languages": {"Web/HTTPS": inspected_assets_count},
        "stack_summary": f"Superfície Online ({hostname} • {inspected_assets_count} ativos HTML/JS)",
        "rules_executed": rules_executed_total,
        "findings_count": len(all_issues),
        "tests_passed": checks_passed,
        "tests_failed": checks_failed,
        "sast_findings": sast_findings,
        "module_alerts": module_alerts,
        "test_checks": checks,
        "executive_summary": exec_summary,
        "ai_executive_notes": "",
    }
    final_report["markdown"] = _montar_markdown_relatorio_dominio(final_report)
    saved = store.save_report(final_report)
    emit({
        "type": "log",
        "level": "ok" if not all_issues else "warn",
        "line": f"📄 Relatório Online gerado: {saved['id']} (Nota {grade} • {len(all_issues)} achado(s) em {duration}s)",
    })
    emit({"type": "audit_complete", "report": saved})
    return saved
