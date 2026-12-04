"""
Servidor Central Gráfico & MCP do Motor Sentinela (Cyber Defense HUD — Escopo Estrito na Pasta Escolhida).
- PROIBIDO vasculhar pastas do computador: opera exclusivamente na pasta que o usuário colocar para scan.
- Visibilidade real arquivo por arquivo em tempo real (SSE) + Relatório Final (PDF/Impressão, Markdown, JSON e IA).
- Chaves API (snt_... com opção de travar em uma única pasta + Chave IA OpenRouter/Gemini/OpenAI) + Servidor MCP (/mcp).
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sentinela import __version__
from sentinela.engine_core import LiveEventBus, SentinelaCatalog
from sentinela.storage_state import SentinelaStore
from sentinela.tools import descobrir_ferramentas

CLASSES_19 = [
    (1, "SQL / NoSQL Injection", "SAST", "Queries concatenadas/interpoladas, $where/$regex sem escape, raw queries."),
    (2, "XSS (Refletido / Armazenado / DOM)", "SAST + Manual", "innerHTML, onclick inline com dados, href javascript:, falta de escape."),
    (3, "SSRF", "Parcial", "fetch/curl/http.Get com URL controlada pelo usuário sem allowlist."),
    (4, "Command / Code Injection", "SAST", "exec/system/shell_exec/subprocess(shell=True)/eval com input externo."),
    (5, "Controle de Acesso / IDOR / BOLA", "Manual (#1)", "Objeto buscado por ID sem escopo do dono/tenant; rotas públicas alterando estado."),
    (6, "Mass Assignment / BOPLA", "Manual", "PUT/PATCH aceitando role, is_admin, plan, price, verified."),
    (7, "Autenticação / Rotas-Irmãs / Rate-Limit", "Regras + Manual", "Comparar login vs salvar/reset/verify; pré-tomada C1; limpeza de sessão/DOM."),
    (8, "Lógica de Negócio & Race Condition", "Regras + Manual", "Preço no cliente, pular etapa, TOCTOU em contadores sem flock(LOCK_EX)."),
    (9, "Deserialização Insegura", "SAST", "unserialize / pickle.loads / yaml.load em dados não confiáveis."),
    (10, "Segredo Embutido / localStorage", "SAST + Git", "Chaves hardcoded, tokens em localStorage, .env rastreado no Git."),
    (11, "Path Traversal & Dotfiles", "SAST", "startsWith sem path.sep, %5c..%5c, exposição de /.htaccess."),
    (12, "Upload de Arquivo", "Manual", "Extensão/MIME real, nome sanitizado, bloqueio de execução na pasta pública."),
    (13, "Exaustão de Recurso / DoS (CWE-400)", "SAST", "Body HTTP sem limite de bytes, conexões abertas sem close/defer."),
    (14, "Criptografia & Timing Side-Channel", "SAST", "Hashing forte, timingSafeEqual / hash_equals, CSPRNG sem viés."),
    (15, "CSRF & Validação de Origem", "Manual", "Exigir POST + token/header anti-CSRF + checagem de Origin."),
    (16, "Webhook sem Assinatura HMAC", "Manual", "Validar assinatura criptográfica antes de processar eventos externos."),
    (17, "Open Redirect", "SAST", "Redirecionamento usando parâmetro externo sem allowlist de host."),
    (18, "Prompt Injection em Agente IA", "Manual", "Tratar dados externos/logs como não confiáveis; separar permissão do modelo."),
    (19, "Exposição, CSP & Headers Web", "Módulos", "Content-Security-Policy, Cache-Control: no-store, rel=noopener noreferrer."),
]

HUD_SCOPED_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinela AI — Cyber Defense HUD & Motor SAST</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#02060b; --panel:rgba(3,15,24,.90); --panel-2:rgba(5,24,38,.92);
  --line:rgba(31,213,255,.42); --line-soft:rgba(31,213,255,.16);
  --cyan:#1fd5ff; --cyan-2:#7beaff; --green:#22e67b;
  --red:#ff3b3b; --orange:#ff7a1a; --yellow:#ffc928;
  --text:#eaf7ff; --muted:#a7c3d3;
  --font:'Rajdhani','Barlow Condensed',system-ui,sans-serif;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);font-weight:500;-webkit-font-smoothing:antialiased}
.hud{
  min-height:100vh;padding:14px;
  background:
    radial-gradient(900px 500px at 50% 30%,rgba(31,213,255,.10),transparent 70%),
    radial-gradient(600px 400px at 85% 75%,rgba(34,230,123,.06),transparent 70%),
    repeating-linear-gradient(0deg,rgba(31,213,255,.035) 0 1px,transparent 1px 42px),
    repeating-linear-gradient(90deg,rgba(31,213,255,.035) 0 1px,transparent 1px 42px),
    var(--bg);
}
.hud-wrap{width:1644px;margin:0 auto;zoom:var(--hud-zoom,1);display:grid;grid-template-columns:122px minmax(0,1fr);gap:14px}
.hud svg{display:block}
.hidden{display:none!important}

.panel{position:relative;background:linear-gradient(180deg,var(--panel-2),var(--panel));border:1px solid var(--line);border-radius:6px;
  box-shadow:0 0 18px rgba(31,213,255,.16),inset 0 0 32px rgba(31,213,255,.06);padding:16px 20px;min-width:0}
.panel::before,.panel::after{content:"";position:absolute;width:20px;height:20px;pointer-events:none}
.panel::before{top:-2px;left:-2px;border-top:3px solid var(--cyan);border-left:3px solid var(--cyan);border-top-left-radius:6px}
.panel::after{bottom:-2px;right:-2px;border-bottom:3px solid var(--cyan);border-right:3px solid var(--cyan);border-bottom-right-radius:6px}
.panel--green{border-color:rgba(34,230,123,.45);box-shadow:0 0 18px rgba(34,230,123,.14),inset 0 0 32px rgba(34,230,123,.05)}
.panel-title{display:flex;align-items:center;gap:10px;margin:0 0 10px;font-size:21px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;color:var(--text)}
.badge{margin-left:4px;padding:2px 10px;border:1.5px solid var(--cyan);border-radius:999px;color:var(--cyan-2);font-size:13px;font-weight:700}

/* Header */
.top{grid-column:1/-1;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:14px}
.brand{display:flex;align-items:center;gap:14px}
.brand h1{margin:0;font-size:40px;line-height:1;font-weight:700;letter-spacing:1px}
.brand h1 span{color:var(--cyan);text-shadow:0 0 14px rgba(31,213,255,.6)}
.brand p{margin:4px 0 0;font-size:16px;color:var(--cyan-2);letter-spacing:.6px}

.target-bar{display:flex;gap:8px;align-items:center;background:rgba(3,15,24,.88);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
.target-input{flex:1;min-width:260px;height:36px;padding:0 12px;background:rgba(1,8,14,.95);border:1px solid var(--line-soft);border-radius:4px;color:var(--text);font:600 16px ui-monospace,Consolas,monospace;outline:none}
.target-input:focus{border-color:var(--cyan)}

.top-right{display:flex;gap:8px;align-items:center}
.chip{display:flex;align-items:center;gap:8px;height:46px;padding:0 15px;background:var(--panel);border:1px solid var(--line);border-radius:6px;
  color:var(--text);font:700 16px var(--font);white-space:nowrap}
button.chip{cursor:pointer;transition:all .15s}
button.chip:hover:not(:disabled){border-color:var(--cyan);box-shadow:0 0 14px rgba(31,213,255,.28)}
.chip--run{border-color:var(--green);background:linear-gradient(180deg,rgba(34,230,123,.32),rgba(34,230,123,.10));color:var(--green);text-transform:uppercase}
.chip--run:disabled{opacity:.5;cursor:not-allowed}
.chip--conn.is-off{border-color:var(--orange);color:var(--orange)}

/* Live Progress Bar */
.live-bar{
  grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;gap:16px;
  padding:10px 18px;background:rgba(4,20,34,.92);border:1px solid var(--line);border-radius:6px;
}
.live-bar-left{display:flex;align-items:center;gap:12px;min-width:0;flex:1}
.live-file{font:600 15px ui-monospace,Consolas,monospace;color:var(--cyan-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.live-prog-wrap{width:280px;height:10px;background:rgba(2,8,14,.9);border:1px solid var(--line-soft);border-radius:999px;overflow:hidden;flex:none}
.live-prog-fill{height:100%;width:0%;background:linear-gradient(90deg,var(--cyan),var(--green));transition:width .25s ease}
.live-timer{font:700 17px ui-monospace,Consolas,monospace;color:var(--green);min-width:74px;text-align:right}

/* Sidebar */
.side{display:flex;flex-direction:column;gap:6px;padding:12px 0;background:var(--panel);border:1px solid var(--line-soft);border-radius:6px;align-self:start}
.side a{display:flex;flex-direction:column;align-items:center;gap:5px;padding:12px 4px;color:var(--text);text-decoration:none;font-size:15px;font-weight:700;border-radius:4px;text-align:center;cursor:pointer;border:1px solid transparent;text-transform:uppercase;position:relative}
.side a:hover{background:rgba(31,213,255,.08)}
.side a[aria-current="page"]{background:linear-gradient(180deg,rgba(31,213,255,.35),rgba(31,213,255,.12));border:1px solid var(--cyan);box-shadow:0 0 18px rgba(31,213,255,.35)}
.nav-notif{position:absolute;top:6px;right:10px;background:var(--green);color:#02180b;font-size:11px;font-weight:800;padding:1px 6px;border-radius:999px}

/* Grid Principal */
.main{display:grid;gap:14px;min-width:0}
.row-top{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.28fr) minmax(0,1fr);gap:14px}
.row-bottom{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.05fr) minmax(0,1.65fr);gap:14px}
.stack{display:grid;gap:14px;align-content:start}

.big{font-size:74px;line-height:.92;font-weight:700;font-variant-numeric:tabular-nums}
.big--red{color:var(--red);text-shadow:0 0 20px rgba(255,59,59,.45)}
.big--green{color:var(--green);text-shadow:0 0 20px rgba(34,230,123,.45)}
.big--yellow{color:var(--yellow);text-shadow:0 0 20px rgba(255,201,40,.45)}
.big--cyan{color:var(--cyan)}
.sub{font-size:18px;color:var(--muted)}
.kpi{display:flex;align-items:baseline;gap:16px}

.list{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.list li{display:flex;align-items:center;gap:10px;font-size:17px;padding:4px 0;border-bottom:1px solid rgba(31,213,255,.07)}
.list time{margin-left:auto;color:var(--cyan-2);font-size:14px;font-weight:700}
.dot{width:11px;height:11px;border-radius:50%;flex:none;background:currentColor;box-shadow:0 0 8px currentColor}
.c-red{color:var(--red)}.c-green{color:var(--green)}.c-blue{color:var(--cyan)}.c-yellow{color:var(--yellow)}
.list .lbl{color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

/* Hero */
.hero{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;min-height:420px;gap:10px}
.hero-img{position:absolute;top:0;left:0;width:100%;height:calc(100% - 60px);object-fit:contain;object-position:50% 100%;
  -webkit-mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%);mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%)}
@keyframes spin{to{transform:rotate(360deg)}}
.hero-fx{position:absolute;top:0;left:0;width:100%;height:calc(100% - 60px);pointer-events:none;mix-blend-mode:screen}
.hero-fx g,.hero-fx circle{transform-origin:295px 155px}
.fx-a{animation:spin 14s linear infinite}
.fx-b{animation:spin 30s linear infinite reverse}
.fx-c{animation:spin 22s linear infinite}
.fx-sweep{animation:spin 5s linear infinite}
.hero.is-scanning .fx-sweep{animation-duration:1.3s}
.hero.is-scanning .fx-a{animation-duration:3.2s}
.fx-pulse{animation:fxPulse 3.2s ease-in-out infinite}
.pulse{animation:pulse 1.6s ease-in-out infinite}
@keyframes fxPulse{0%,100%{opacity:.35;transform:scale(.96)}50%{opacity:1;transform:scale(1.03)}}
@keyframes pulse{50%{opacity:.35}}

.banner{position:relative;z-index:2;width:min(530px,100%);padding:12px 52px;text-align:center;
  border:2px solid var(--cyan);clip-path:polygon(22px 0,calc(100% - 22px) 0,100% 50%,calc(100% - 22px) 100%,22px 100%,0 50%);
  background:linear-gradient(180deg,rgba(6,28,44,.96),rgba(2,10,18,.96))}
.banner strong{display:block;font-size:32px;line-height:1.05;color:var(--cyan-2);letter-spacing:.8px}
.banner small{font-size:16px;color:var(--text)}
.banner.is-ok{border-color:var(--green);background:linear-gradient(180deg,rgba(6,34,24,.96),rgba(2,14,10,.96))}
.banner.is-ok strong{color:var(--green)}
.banner.is-warn{border-color:var(--yellow);background:linear-gradient(180deg,rgba(44,34,6,.96),rgba(18,14,2,.96))}
.banner.is-warn strong{color:var(--yellow)}
.banner.is-err{border-color:var(--red);background:linear-gradient(180deg,rgba(44,8,8,.96),rgba(18,2,2,.96))}
.banner.is-err strong{color:var(--red)}

.console-hud{
  height:230px;overflow-y:auto;padding:12px 14px;border-radius:6px;
  background:rgba(1,8,14,.94);border:1px solid var(--line-soft);
  font:500 13.5px/1.55 ui-monospace,Consolas,monospace;color:#c9ecff;
}
.log-ln{white-space:pre-wrap;word-break:break-word;margin-bottom:3px}
.log-ln.cmd{color:var(--cyan);font-weight:700}
.log-ln.ok{color:var(--green)}
.log-ln.err{color:var(--red)}
.log-ln.warn{color:var(--yellow)}

.view-stack{display:grid;gap:14px}
.hud-form{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.hud-field{display:flex;flex-direction:column;gap:4px;min-width:160px}
.hud-field label{font-size:13px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;color:var(--cyan-2)}
.hud-input,.hud-select{height:42px;padding:0 12px;background:rgba(2,10,18,.92);border:1px solid var(--line);border-radius:6px;color:var(--text);font:600 16px var(--font);outline:none}
.hud-btn{height:42px;padding:0 18px;border-radius:6px;border:1px solid var(--cyan);background:linear-gradient(180deg,rgba(31,213,255,.32),rgba(31,213,255,.12));
  color:var(--text);font:700 16px var(--font);letter-spacing:.5px;text-transform:uppercase;cursor:pointer;white-space:nowrap}
.hud-btn:hover:not(:disabled){box-shadow:0 0 14px rgba(31,213,255,.35);filter:brightness(1.1)}
.hud-btn:disabled{opacity:.5;cursor:not-allowed}
.hud-btn--ok{border-color:var(--green);background:linear-gradient(180deg,rgba(34,230,123,.28),rgba(34,230,123,.1));color:var(--green)}
.hud-btn--ghost{border-color:var(--line);background:rgba(3,15,24,.75);color:var(--cyan-2)}
.hud-btn--danger{border-color:var(--red);background:rgba(255,59,59,.14);color:var(--red)}
.hud-btn--sm{height:34px;padding:0 12px;font-size:14px}

.table-wrap{overflow-x:auto;margin-top:8px}
.hud-table{width:100%;border-collapse:collapse;font-size:16px}
.hud-table th,.hud-table td{padding:10px 12px;border-bottom:1px solid rgba(31,213,255,.12);text-align:left;vertical-align:top}
.hud-table th{color:var(--cyan-2);font-size:14px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;background:rgba(31,213,255,.06)}
.hud-table code{font-family:ui-monospace,Consolas,monospace;font-size:13.5px;color:var(--cyan-2);background:rgba(31,213,255,.08);padding:2px 6px;border-radius:4px;word-break:break-all}
.tag{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:13px;font-weight:700;text-transform:uppercase}
.tag--ok{color:var(--green);border:1px solid rgba(34,230,123,.5);background:rgba(34,230,123,.12)}
.tag--warn{color:var(--yellow);border:1px solid rgba(255,201,40,.5);background:rgba(255,201,40,.12)}
.tag--danger{color:var(--red);border:1px solid rgba(255,59,59,.5);background:rgba(255,59,59,.14)}
.tag--info{color:var(--cyan-2);border:1px solid rgba(31,213,255,.45);background:rgba(31,213,255,.1)}
.empty-row{color:var(--muted);text-align:center;padding:24px!important;font-size:17px}

.kpi-strip{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}
.kpi-card{padding:12px 16px;border:1px solid var(--line-soft);border-radius:6px;background:rgba(3,15,24,.7)}
.kpi-card small{display:block;font-size:13px;text-transform:uppercase;color:var(--muted)}
.kpi-card strong{font-size:34px;line-height:1.1;color:var(--cyan)}
.code-box{margin:10px 0 0;padding:14px;background:rgba(1,8,14,.95);border:1px solid var(--line-soft);border-radius:6px;color:#bff2ff;font:500 13.5px/1.5 ui-monospace,Consolas,monospace;overflow-x:auto;white-space:pre-wrap}
.secret-box{margin-top:12px;padding:12px 16px;background:rgba(34,230,123,.12);border:1.5px solid var(--green);border-radius:6px;font-family:ui-monospace,Consolas,monospace;font-size:14px;color:var(--text);word-break:break-all;display:none}
.about-p{margin:0 0 10px;font-size:17px;line-height:1.5;color:var(--muted)}

.modal-backdrop{position:fixed;inset:0;z-index:200;background:rgba(2,6,11,.84);backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;padding:16px}
.modal-card{width:min(580px,100%)}
.foot{grid-column:1/-1;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:14px}
.toast{position:fixed;right:20px;bottom:20px;z-index:240;padding:12px 18px;border-radius:6px;border:1px solid var(--cyan);background:rgba(4,20,32,.96);color:var(--text);font:600 16px var(--font);display:none}
.toast.is-ok{border-color:var(--green);color:var(--green)}
.toast.is-err{border-color:var(--red);color:var(--red)}

@media print {
  body{background:#fff!important;color:#111!important;font-family:Segoe UI,Arial,sans-serif}
  .hud{background:#fff!important;padding:0!important}
  .hud-wrap{width:100%!important;zoom:1!important;display:block!important}
  .top,.live-bar,.side,.foot,.no-print{display:none!important}
  .panel{background:#fff!important;border:1px solid #ccc!important;box-shadow:none!important;color:#111!important;margin-bottom:14px}
  .panel::before,.panel::after{display:none!important}
  .panel-title,.hud-table th,.hud-table td,.kpi-card strong{color:#111!important}
  .code-box{background:#f5f5f5!important;color:#111!important;border:1px solid #ddd!important}
}
</style>
</head>
<body>
<div class="hud">
<div class="hud-wrap">

  <!-- ===== HEADER: CAMPO DIRETO DA PASTA ESCOLHIDA PELO USUÁRIO (SEM VASCULHAR PC!) ===== -->
  <header class="top">
    <div class="brand">
      <svg width="64" height="70" viewBox="0 0 76 84"><defs><filter id="lgGlow"><feGaussianBlur stdDeviation="2.5" result="b"></feGaussianBlur><feMerge><feMergeNode in="b"></feMergeNode><feMergeNode in="SourceGraphic"></feMergeNode></feMerge></filter></defs><g filter="url(#lgGlow)" fill="none" stroke="#1fd5ff" stroke-width="4"><path d="M38 4 L70 16 V40 C70 60 56 74 38 80 C20 74 6 60 6 40 V16 Z"></path></g><rect x="25" y="38" width="26" height="22" rx="3" fill="#1fd5ff"></rect><path d="M30 38 V31 a8 8 0 0 1 16 0 V38" fill="none" stroke="#1fd5ff" stroke-width="4"></path><circle cx="38" cy="47" r="3" fill="#02060b"></circle><rect x="36.5" y="48" width="3" height="7" fill="#02060b"></rect></svg>
      <div>
        <h1>SENTINELA <span>AI</span></h1>
        <p>ESCOPO ISOLADO • MOTOR SAST • MCP SERVER</p>
      </div>
    </div>

    <div class="target-bar" title="Informe a pasta local OU o domínio do site autorizado (o Sentinela nunca vasculha outras pastas nem ataca sites)">
      <select class="hud-select" id="targetKindSelect" style="height:36px;min-width:158px;flex:none;white-space:nowrap">
        <option value="pasta">📁 Pasta Local</option>
        <option value="dominio">🌐 Domínio Online</option>
      </select>
      <span style="color:var(--cyan-2);font-weight:700;padding-left:4px" id="targetKindLabel">🎯 PASTA ALVO:</span>
      <input type="text" id="targetPathInput" class="target-input" placeholder="Cole aqui o caminho exato da pasta para escanear...">
      <button type="button" class="hud-btn hud-btn--ghost hud-btn--sm" id="btnApplyTarget">Definir Pasta</button>
      <button type="button" class="hud-btn hud-btn--ghost hud-btn--sm hidden" id="btnOpenDomainVerify" title="Gerar token ou validar posse via DNS TXT, /.well-known ou Meta Tag">🔐 Posse (3 Métodos)</button>
      <label id="domainAuthWrap" class="hidden" style="display:flex;align-items:center;gap:6px;font-size:14px;color:var(--yellow);white-space:nowrap">
        <input type="checkbox" id="domainAuthCheck"> Autorizado
      </label>
    </div>

    <div class="top-right">
      <select class="hud-select" id="scanModeSelect" style="height:46px">
        <option value="completo">Completo (Sentinela + OWASP + Secrets)</option>
        <option value="rapido">Rápido (Apenas Regras Sentinela)</option>
      </select>

      <button class="chip chip--run" id="btnRunAudit" type="button">
        ▶ Escanear Pasta
      </button>

      <button class="chip chip--conn" id="connBtn" type="button">
        🔑 <span id="connLabel">Chave API</span>
      </button>
    </div>
  </header>

  <!-- ===== BARRA VISÍVEL DE EXECUÇÃO EM TEMPO REAL ===== -->
  <div class="live-bar">
    <div class="live-bar-left">
      <span class="tag tag--info" id="liveActionBadge">AGUARDANDO</span>
      <span class="live-file" id="liveFileText">Defina a pasta alvo acima e clique em "▶ Escanear Pasta" (ou acione via MCP).</span>
    </div>
    <div class="live-prog-wrap"><div class="live-prog-fill" id="liveProgFill"></div></div>
    <div class="live-timer" id="liveTimer">00.0s</div>
  </div>

  <!-- ===== SIDEBAR ===== -->
  <nav class="side">
    <a href="#painel" data-tab="live" aria-current="page">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="#eaf7ff"><path d="M12 3l9 8h-3v9h-4v-6h-4v6H6v-9H3z"></path></svg>
      Painel
    </a>
    <a href="#relatorio" data-tab="report">
      <span class="nav-notif hidden" id="repNotifBadge">NOVO</span>
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line></svg>
      Relatório
    </a>
    <a href="#escopo" data-tab="scope">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
      Escopo
    </a>
    <a href="#validacao" data-tab="validation">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="M9 12l2 2 4-4"></path></svg>
      Validação
    </a>
    <a href="#config" data-tab="config">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"></path></svg>
      API &amp; MCP
    </a>
    <a href="#modulos" data-tab="modules">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="#d6ecf7"><rect x="3" y="13" width="4" height="8"></rect><rect x="10" y="8" width="4" height="13"></rect><rect x="17" y="3" width="4" height="18"></rect></svg>
      Módulos
    </a>
    <a href="#checklist" data-tab="checklist">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M9 11l3 3L22 4"></path><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path></svg>
      19 Classes
    </a>
  </nav>

  <!-- ===== MAIN ===== -->
  <main class="main">

    <!-- ==================== ABA 1: PAINEL EM TEMPO REAL ==================== -->
    <div id="tab-live" class="main">
      <section class="row-top">

        <!-- Card Esquerdo: Vulnerabilidades Reais -->
        <article class="panel">
          <h2 class="panel-title">Vulnerabilidades &amp; Alertas <span class="badge">PASTA ATUAL</span></h2>
          <div class="kpi">
            <span class="big big--cyan" id="hudFindingsCount">—</span>
            <span class="tag tag--info" id="hudGradeBadge">NOTA: —</span>
          </div>
          <div class="sub" id="hudScanStatsSub">Aguardando execução na pasta escolhida</div>
          <ul class="list" id="hudSeverityBreakdown" style="margin-top:14px;border-top:1px solid var(--line-soft);padding-top:10px">
            <li><span class="dot c-blue"></span><span class="lbl">Clique em Escanear Pasta para gerar diagnóstico</span><time>—</time></li>
          </ul>
        </article>

        <!-- Hero Central + Acesso Rápido ao Relatório Final -->
        <div class="hero" id="heroBox">
          <img class="hero-img" src="/assets/hero.webp" alt="Sentinela AI">
          <svg class="hero-fx" viewBox="0 0 580 364" preserveAspectRatio="xMidYMax meet">
            <defs>
              <radialGradient id="gPulse" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#1fd5ff" stop-opacity=".0"></stop><stop offset=".55" stop-color="#1fd5ff" stop-opacity=".22"></stop><stop offset="1" stop-color="#1fd5ff" stop-opacity="0"></stop></radialGradient>
              <linearGradient id="gSweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#1fd5ff" stop-opacity="0"></stop><stop offset="1" stop-color="#7beaff" stop-opacity=".45"></stop></linearGradient>
            </defs>
            <circle class="fx-pulse" cx="295" cy="155" r="215" fill="url(#gPulse)"></circle>
            <g class="fx-sweep"><path d="M295 155 L295 -55 A210 210 0 0 1 400 -27 Z" fill="url(#gSweep)"></path></g>
            <g fill="none" stroke="#5ce6ff">
              <g class="fx-a"><circle cx="295" cy="155" r="205" stroke-width="4" stroke-dasharray="110 300 40 838"></circle></g>
              <g class="fx-b"><circle cx="295" cy="155" r="180" stroke-width="2" stroke-dasharray="2 9" stroke-opacity=".85"></circle></g>
              <g class="fx-c"><circle cx="295" cy="155" r="232" stroke-width="1.5" stroke-dasharray="70 40 20 260" stroke-opacity=".65"></circle></g>
            </g>
          </svg>
          <div class="banner" id="heroBanner">
            <strong id="heroBannerTitle">ESCOPO ISOLADO ATIVO</strong>
            <small id="heroBannerSub">Opera estritamente na pasta que você informar</small>
          </div>
          <button type="button" class="hud-btn hud-btn--ok hidden" id="btnOpenReportHero" style="position:relative;z-index:3">
            📄 Abrir Relatório Final do Cliente →
          </button>
        </div>

        <!-- Coluna Direita: Raio-X Real da Pasta Escolhida + MCP -->
        <div class="stack">
          <article class="panel">
            <h2 class="panel-title">Raio-X da Pasta Escolhida</h2>
            <div class="kpi" style="justify-content:space-between">
              <span class="big big--cyan" id="hudRealFilesCount">0</span>
              <span class="tag tag--info" id="hudGitBadge">GIT: —</span>
            </div>
            <div class="sub" id="hudRealStackText" style="margin-top:4px;color:var(--cyan-2)">Nenhuma pasta selecionada</div>
            <ul class="list" id="hudRealTestsInfo" style="margin-top:10px;border-top:1px solid var(--line-soft);padding-top:8px"></ul>
          </article>

          <article class="panel" style="cursor:pointer" id="mcpStatusCard">
            <h2 class="panel-title" style="margin-bottom:6px">Integração MCP &amp; API Key</h2>
            <ul class="list">
              <li><span class="dot c-green"></span><span class="lbl">MCP HTTP (<code>POST /mcp</code>)</span><time>ONLINE</time></li>
              <li><span class="dot c-green"></span><span class="lbl">Proteção de Escopo (Sem Vasculhar PC)</span><time>ATIVA</time></li>
              <li><span class="dot c-blue" id="aiDotHud"></span><span class="lbl">Chave API IA p/ Relatório</span><time id="aiStatusHud">—</time></li>
            </ul>
          </article>
        </div>
      </section>

      <section class="row-bottom">
        <article class="panel">
          <h2 class="panel-title" style="font-size:19px">Etapas Reais da Auditoria</h2>
          <ul class="list" id="dynamicStagesList">
            <li><span class="dot c-blue"></span><span class="lbl">Adaptadas automaticamente à linguagem da pasta</span><time>—</time></li>
          </ul>
        </article>

        <article class="panel">
          <h2 class="panel-title" style="font-size:19px">Achados em Tempo Real</h2>
          <ul class="list" id="liveFindingsList">
            <li><span class="dot c-blue"></span><span class="lbl">Aguardando início do scan...</span></li>
          </ul>
        </article>

        <article class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <h2 class="panel-title" style="font-size:19px;margin:0">Execução Passo a Passo Ao Vivo</h2>
            <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnClearLog">Limpar</button>
          </div>
          <div class="console-hud" id="consoleHud"></div>
        </article>
      </section>
    </div>

    <!-- ==================== ABA 2: RELATÓRIO FINAL (PRONTO PARA O CLIENTE) ==================== -->
    <div id="tab-report" class="view-stack hidden">
      <article class="panel no-print">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
          <div class="hud-form">
            <div class="hud-field">
              <label>Relatórios Gerados</label>
              <select class="hud-select" id="reportHistorySelect" style="min-width:340px"></select>
            </div>
            <button class="hud-btn hud-btn--ok" type="button" id="btnGenerateAiReport">✨ Gerar Parecer Executivo c/ Chave API IA</button>
          </div>
          <div class="hud-form">
            <button class="hud-btn hud-btn--ok" type="button" id="btnPrintPdf">🖨️ Imprimir / Salvar PDF Cliente</button>
            <button class="hud-btn hud-btn--ghost" type="button" id="btnDownloadMd">⬇️ Baixar Markdown (.md)</button>
            <button class="hud-btn hud-btn--ghost" type="button" id="btnDownloadJson">⬇️ Baixar JSON</button>
          </div>
        </div>
      </article>

      <div id="reportRenderArea" class="view-stack">
        <article class="panel"><p class="empty-row">Execute o scan na pasta escolhida para visualizar e exportar o Relatório Final aqui.</p></article>
      </div>
    </div>

    <!-- ==================== ABA 3: ESCOPO AUTORIZADO PELO USUÁRIO (SEM EXPLORADOR DO PC!) ==================== -->
    <div id="tab-scope" class="view-stack hidden">
      <article class="panel panel--green">
        <h2 class="panel-title">🔒 Escopo Isolado — Colocar Pasta para Scanner</h2>
        <p class="about-p">O Motor Sentinela <strong>nunca vasculha pastas do computador</strong>. Tanto o painel quanto agentes via MCP/API Key só conseguem escanear exatamente a pasta que você informar abaixo:</p>
        <div class="hud-form">
          <div class="hud-field" style="flex:1;min-width:340px">
            <label>Caminho Exato da Pasta Escolhida</label>
            <input class="hud-input" id="newFolderPath" placeholder="Cole aqui o caminho exato da pasta do cliente/projeto...">
          </div>
          <div class="hud-field">
            <label>Nome do Projeto (opcional)</label>
            <input class="hud-input" id="newFolderName" placeholder="Ex: Sistema Cliente">
          </div>
          <button class="hud-btn hud-btn--ok" type="button" id="btnAddAndAudit">▶ Definir e Escanear Agora</button>
        </div>
      </article>

      <article class="panel">
        <h2 class="panel-title">Pastas Autorizadas por Você Neste Escopo</h2>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>Projeto</th><th>Caminho Autorizado</th><th>Arquivos de Código</th><th>Stack Detectada</th><th>Ações</th></tr></thead>
            <tbody id="tblManagedFolders"></tbody>
          </table>
        </div>
      </article>

      <article class="panel panel--green">
        <h2 class="panel-title">🌐 Comprovação de Posse de Domínio (3 Métodos: DNS TXT • .well-known • Meta Tag)</h2>
        <p class="about-p">Para comprovar tecnicamente que o cliente autorizou a auditoria do site (padrão Google Search Console / Let's Encrypt), gere o token abaixo e peça para ele publicar em <strong>qualquer um dos 3 métodos</strong>:</p>
        <div class="hud-form">
          <div class="hud-field" style="flex:1;min-width:280px">
            <label>Domínio / URL do Cliente</label>
            <input class="hud-input" id="domVerifyInput" placeholder="https://sitedocliente.com.br">
          </div>
          <div class="hud-field">
            <label>Método de Validação</label>
            <select class="hud-select" id="domVerifyMethod">
              <option value="auto">Automático (Testar os 3)</option>
              <option value="dns_txt">1. Registro DNS TXT</option>
              <option value="well_known">2. Arquivo /.well-known</option>
              <option value="meta_tag">3. Meta Tag HTML</option>
            </select>
          </div>
          <button class="hud-btn hud-btn--ghost" type="button" id="btnGenDomChallenge">🔑 Gerar Token &amp; Instruções</button>
          <button class="hud-btn hud-btn--ok" type="button" id="btnCheckDomVerify">✅ Validar Posse Agora</button>
        </div>

        <div id="domInstructionsBox" class="hidden" style="margin-top:14px;display:grid;gap:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
            <div class="sub" id="domChallengeHeader">—</div>
            <span class="tag tag--info" id="domChallengeBadge">AGUARDANDO</span>
          </div>
          <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px" id="domThreeCards"></div>
          <div id="domCheckResultLog" class="code-box hidden"></div>
        </div>
      </article>

      <article class="panel">
        <h2 class="panel-title">Domínios Registrados &amp; Status de Comprovação</h2>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>Domínio</th><th>Token</th><th>Status / Método</th><th>Validado em</th><th>Ações</th></tr></thead>
            <tbody id="tblVerifiedDomains"></tbody>
          </table>
        </div>
      </article>
    </div>

    <!-- ==================== ABA 3B: DOCUMENTAÇÃO DE VALIDAÇÃO (AGENTES & CABEÇALHO DO SITE) ==================== -->
    <div id="tab-validation" class="view-stack hidden">
      <article class="panel panel--green">
        <h2 class="panel-title">📘 Documentação de Validação — Guia para Agentes de IA &amp; Cabeçalho do Site</h2>
        <p class="about-p">Qualquer agente de IA (Antigravity, Claude, Cursor, Codex) ou desenvolvedor pode usar este guia para <strong>instalar o Sentinela localmente</strong> (não precisa hospedar em servidor) e configurar <strong>uma das 3 opções de comprovação de posse</strong> no site do cliente. Arquivo fonte no repositório: <code>src/sentinela/docs/VALIDACAO-DOMINIO-AGENTES.md</code>.</p>
        <div class="hud-form">
          <div class="hud-field" style="flex:1;min-width:260px">
            <label>Domínio do Site (preenche todos os exemplos abaixo)</label>
            <input class="hud-input" id="docDomInput" placeholder="https://sitedocliente.com.br">
          </div>
          <div class="hud-field" style="flex:1;min-width:260px">
            <label>Token Sentinela (opcional — ou clique em Gerar)</label>
            <input class="hud-input" id="docTokInput" placeholder="snt_verify_...">
          </div>
          <button class="hud-btn hud-btn--ok" type="button" id="btnDocGenToken">🔑 Gerar / Carregar Token</button>
          <button class="hud-btn hud-btn--ghost" type="button" id="btnDocDownloadMd">⬇️ Baixar Doc (.md)</button>
        </div>
      </article>

      <article class="panel">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
          <h2 class="panel-title" style="margin:0">1. Prompt Pronto para Enviar a Outro Agente de IA</h2>
          <button class="hud-btn hud-btn--ok hud-btn--sm" type="button" id="btnCopyAgentPrompt">📋 Copiar Prompt para Outro Agente</button>
        </div>
        <p class="about-p" style="margin-top:8px">Envie o bloco abaixo para o agente que está editando o site do cliente. Ele já inclui o cabeçalho HTML (<code>&lt;meta&gt;</code>), o arquivo <code>/.well-known</code> e os comandos finais de validação:</p>
        <pre class="code-box" id="docAgentPromptBox"></pre>
      </article>

      <article class="panel">
        <h2 class="panel-title">2. Como Aplicar as 3 Opções no Site (Snippets por Tecnologia)</h2>
        <div id="docThreeOptionsGrid" style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px"></div>
      </article>

      <article class="panel">
        <h2 class="panel-title">3. Instalação &amp; Validação Automática para Agentes (CLI + MCP Local)</h2>
        <p class="about-p">O Sentinela roda <strong>100% local</strong> (sem precisar hospedar) e sem gerar executáveis <code>.exe</code> barrados pelo Windows Defender:</p>
        <pre class="code-box" id="docCliMcpBox"></pre>
        <div style="margin-top:10px;display:flex;gap:10px;flex-wrap:wrap">
          <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnCopyCliMcp">📋 Copiar Comandos CLI &amp; MCP</button>
          <button class="hud-btn hud-btn--ok hud-btn--sm" type="button" id="btnDocGoVerify">✅ Ir para Validação ao Vivo (Escopo)</button>
        </div>
      </article>
    </div>

    <!-- ==================== ABA 4: CHAVES API & SERVIDOR MCP ==================== -->
    <div id="tab-config" class="view-stack hidden">
      <article class="panel panel--green">
        <h2 class="panel-title">1. Chave API de IA (OpenRouter / Gemini / OpenAI)</h2>
        <p class="about-p">Opcional: adicione sua chave API para gerar parecer executivo automático no Relatório Final:</p>
        <div class="hud-form">
          <div class="hud-field">
            <label>Provedor</label>
            <select class="hud-select" id="cfgAiProvider">
              <option value="openrouter">OpenRouter (sk-or-v1-...)</option>
              <option value="gemini">Google Gemini API (AIza...)</option>
              <option value="openai">OpenAI (sk-...)</option>
            </select>
          </div>
          <div class="hud-field" style="flex:1;min-width:260px">
            <label>Chave API</label>
            <input class="hud-input" type="password" id="cfgAiKey" placeholder="Cole sua chave API...">
          </div>
          <div class="hud-field" style="min-width:220px">
            <label>Modelo</label>
            <input class="hud-input" id="cfgAiModel" value="openai/gpt-4o-mini">
          </div>
          <button class="hud-btn hud-btn--ok" type="button" id="btnSaveAiKey">Salvar Chave IA</button>
        </div>
        <p class="sub" id="cfgAiStatusText" style="margin-top:10px">—</p>
      </article>

      <article class="panel">
        <h2 class="panel-title">2. Gerar Chave API do Sentinela (<code>snt_...</code>) Travada na Pasta Escolhida</h2>
        <p class="about-p">Você pode gerar uma chave API travada exclusivamente em <strong>uma única pasta</strong> para gerenciar/escanear apenas aquela pasta (localmente, em outro computador ou via MCP):</p>
        <div class="hud-form">
          <div class="hud-field" style="min-width:200px"><label>Identificação</label><input class="hud-input" id="newTokName" placeholder="ex: Agente-MCP-ProjetoX"></div>
          <div class="hud-field"><label>Permissão</label><select class="hud-select" id="newTokScope"><option value="escrita">escrita (Escanear &amp; Relatório)</option><option value="leitura">leitura (Só Ler Relatório)</option></select></div>
          <div class="hud-field" style="flex:1;min-width:280px"><label>Travar Apenas Nesta Pasta (Recomendado)</label><input class="hud-input" id="newTokAllowedPath" placeholder="Caminho da pasta autorizada (vazio = escopo geral autorizado)"></div>
          <button class="hud-btn hud-btn--ok" type="button" id="btnCreateSntToken">🔑 Gerar Chave API</button>
        </div>
        <div class="secret-box" id="newTokSecretBox"></div>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>ID</th><th>Nome</th><th>Prefixo</th><th>Escopo</th><th>Pasta Travada</th></tr></thead>
            <tbody id="tblTokensList"></tbody>
          </table>
        </div>
      </article>

      <article class="panel">
        <h2 class="panel-title">3. Configuração do Servidor MCP (Agentes de IA)</h2>
        <pre class="code-box" id="mcpConfigSnippet"></pre>
      </article>

      <article class="panel">
        <h2 class="panel-title">4. Auditoria de Chamadas MCP / API</h2>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>Hora</th><th>Ator</th><th>Canal</th><th>Ferramenta</th><th>OK</th><th>Alvo</th></tr></thead>
            <tbody id="tblAuditCalls"></tbody>
          </table>
        </div>
      </article>
    </div>

    <!-- ==================== ABA 5: MÓDULOS & REGRAS ==================== -->
    <div id="tab-modules" class="view-stack hidden">
      <article class="panel panel--green">
        <h2 class="panel-title">Módulos Ativos do Motor Sentinela</h2>
        <div class="table-wrap"><table class="hud-table"><thead><tr><th>ID</th><th>Nome</th><th>Versão</th><th>Descrição</th></tr></thead><tbody id="tblToolsList"></tbody></table></div>
      </article>
      <article class="panel">
        <h2 class="panel-title">Regras SAST Customizadas Ativas</h2>
        <div class="table-wrap"><table class="hud-table"><thead><tr><th>Regra</th><th>Arquivo</th></tr></thead><tbody id="tblRulesList"></tbody></table></div>
      </article>
    </div>

    <!-- ==================== ABA 6: CHECKLIST 19 CLASSES ==================== -->
    <div id="tab-checklist" class="view-stack hidden">
      <article class="panel">
        <h2 class="panel-title">Checklist Reverso das 19 Classes</h2>
        <div class="table-wrap"><table class="hud-table"><thead><tr><th>OK</th><th>#</th><th>Classe</th><th>Cobertura</th><th>Verificação</th></tr></thead><tbody id="tblChk19"></tbody></table></div>
      </article>
    </div>

  </main>

  <footer class="foot">
    <div class="chip"><span id="footPathText">—</span></div>
    <div class="updated">Sentinela v<span id="footVer">1.0.0</span> • <span id="hudClock">--:--:--</span></div>
    <div class="chip chip--ok"><span id="footRightText">Escopo Isolado &amp; MCP Ativos</span></div>
  </footer>

</div>
</div>

<!-- MODAL DE CHAVE API -->
<div class="modal-backdrop hidden" id="authModal">
  <div class="panel modal-card">
    <h2 class="panel-title">🔑 Autenticação por Chave API Sentinela</h2>
    <div class="hud-form">
      <div class="hud-field" style="flex:1">
        <label>Chave API (snt_...)</label>
        <input class="hud-input" id="modalApiKeyInput" placeholder="snt_...">
      </div>
      <button class="hud-btn hud-btn--ok" type="button" id="btnSaveModalKey">Conectar</button>
    </div>
    <div style="display:flex;justify-content:space-between;margin-top:14px">
      <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnCopyMyKey">Copiar Chave Atual</button>
      <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnCloseModal">Fechar</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
(function(){
  function fit(){
    var w = window.innerWidth;
    document.documentElement.style.setProperty('--hud-zoom', w > 640 ? Math.min(1, (w - 28) / 1644) : 1);
  }
  fit(); window.addEventListener('resize', fit);
  setInterval(() => { document.getElementById('hudClock').textContent = new Date().toLocaleTimeString('pt-BR'); }, 1000);
})();

let apiKey = sessionStorage.getItem('snt_api_key') || '';
let selectedPath = '';
let currentReport = null;
let timerInt = null;
let startMs = 0;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = String(text);
  return n;
}

function showToast(msg, kind = 'ok') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast is-' + kind;
  t.style.display = 'block';
  setTimeout(() => { t.style.display = 'none'; }, 3600);
}

async function callApi(tool, body = {}) {
  const res = await fetch('/api/' + tool, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + apiKey },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (!res.ok || data.ok === false) throw new Error(data.erro || ('Erro HTTP ' + res.status));
  return data.dados;
}

function showTab(tabId) {
  ['live', 'report', 'scope', 'validation', 'config', 'modules', 'checklist'].forEach(id => {
    document.getElementById('tab-' + id).classList.toggle('hidden', id !== tabId);
  });
  document.querySelectorAll('.side a[data-tab]').forEach(a => {
    if (a.dataset.tab === tabId) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  if (tabId === 'report') document.getElementById('repNotifBadge').classList.add('hidden');
  if (tabId === 'scope') { refreshAuthorizedScope(); refreshVerifiedDomains(); }
  if (tabId === 'validation') { renderValidationDocs(); }
  if (tabId === 'config') refreshTokensAndAi();
}
document.querySelectorAll('.side a[data-tab]').forEach(a => {
  a.addEventListener('click', e => { e.preventDefault(); showTab(a.dataset.tab); });
});
document.getElementById('mcpStatusCard').addEventListener('click', () => showTab('config'));
document.getElementById('btnOpenReportHero').addEventListener('click', () => showTab('report'));

function logConsole(line, cls = '') {
  const box = document.getElementById('consoleHud');
  box.appendChild(el('div', 'log-ln ' + cls, line));
  box.scrollTop = box.scrollHeight;
}
document.getElementById('btnClearLog').addEventListener('click', () => document.getElementById('consoleHud').replaceChildren());

async function applyTargetFolder(pathStr, nameStr = '') {
  if (!pathStr.trim()) return;
  try {
    const res = await callApi('definir_pasta_alvo', { caminho: pathStr.trim(), nome: nameStr.trim() });
    selectedPath = res.folder.path;
    document.getElementById('targetPathInput').value = selectedPath;
    document.getElementById('newTokAllowedPath').value = selectedPath;
    document.getElementById('footPathText').textContent = selectedPath;

    const insp = await callApi('inspecionar_projeto', { caminho: selectedPath });
    document.getElementById('hudRealFilesCount').textContent = String(insp.code_files_count);
    document.getElementById('hudGitBadge').textContent = insp.has_git ? 'GIT: ATIVO' : 'SEM .GIT';
    document.getElementById('hudRealStackText').textContent = insp.stack_summary;

    const ulTests = document.getElementById('hudRealTestsInfo');
    ulTests.replaceChildren();
    if (insp.is_empty) {
      const li = el('li'); li.append(el('span', 'dot c-yellow'), el('span', 'lbl', '⚠️ Pasta vazia (0 arquivos de código)'));
      ulTests.appendChild(li);
      document.getElementById('heroBanner').className = 'banner is-warn';
      document.getElementById('heroBannerTitle').textContent = 'PASTA VAZIA (0 ARQUIVOS)';
      document.getElementById('heroBannerSub').textContent = 'Informe uma pasta com código-fonte para auditar';
    } else {
      const suitesTxt = insp.detected_test_suites.length
        ? ('Testes detectados: ' + insp.detected_test_suites.join(', '))
        : 'Validação de Sintaxe + Motor SAST + Módulos';
      const li1 = el('li'); li1.append(el('span', 'dot c-blue'), el('span', 'lbl', suitesTxt));
      ulTests.appendChild(li1);
      document.getElementById('heroBanner').className = 'banner';
      document.getElementById('heroBannerTitle').textContent = insp.code_files_count + ' ARQUIVOS NA PASTA';
      document.getElementById('heroBannerSub').textContent = res.folder.name + ' pronta para escaneamento';
    }
    await refreshAuthorizedScope();
  } catch (err) {
    showToast(err.message, 'err');
  }
}

document.getElementById('btnApplyTarget').addEventListener('click', () => {
  applyTargetFolder(document.getElementById('targetPathInput').value);
});

async function refreshAuthorizedScope() {
  const data = await callApi('listar_pastas_autorizadas');
  const tbody = document.getElementById('tblManagedFolders');
  tbody.replaceChildren();
  if (!(data.folders || []).length) {
    const tr = el('tr');
    const td = el('td', 'empty-row', 'Nenhuma pasta colocada ainda. Cole o caminho da pasta acima.');
    td.colSpan = 5; tr.appendChild(td); tbody.appendChild(tr);
    return;
  }
  data.folders.forEach(f => {
    const tr = el('tr');
    tr.appendChild(el('td', '', f.name));
    const tdP = el('td'); tdP.appendChild(el('code', '', f.path)); tr.appendChild(tdP);
    tr.appendChild(el('td', '', String(f.code_files_count)));
    tr.appendChild(el('td', '', f.stack_summary));
    const tdAct = el('td');
    const bRun = el('button', 'hud-btn hud-btn--ok hud-btn--sm', '▶ Usar & Escanear');
    bRun.type = 'button'; bRun.style.marginRight = '6px';
    bRun.addEventListener('click', async () => {
      selectedPath = f.path;
      document.getElementById('targetPathInput').value = f.path;
      showTab('live');
      await triggerAudit();
    });
    const bRem = el('button', 'hud-btn hud-btn--danger hud-btn--sm', 'Remover');
    bRem.type = 'button';
    bRem.addEventListener('click', async () => {
      await callApi('remover_pasta_alvo', { id_ou_caminho: f.id });
      refreshAuthorizedScope();
    });
    tdAct.append(bRun, bRem);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

document.getElementById('btnAddAndAudit').addEventListener('click', async () => {
  const p = document.getElementById('newFolderPath').value.trim();
  const n = document.getElementById('newFolderName').value.trim();
  if (!p) return;
  await applyTargetFolder(p, n);
  document.getElementById('newFolderPath').value = '';
  document.getElementById('newFolderName').value = '';
  showTab('live');
  await triggerAudit();
});

async function triggerAudit() {
  const kind = document.getElementById('targetKindSelect').value;
  const mode = document.getElementById('scanModeSelect').value;
  if (kind === 'dominio') {
    const url = document.getElementById('targetPathInput').value.trim();
    if (!url) { showToast('Informe o domínio/URL do site.', 'err'); return; }
    const manualChecked = document.getElementById('domainAuthCheck').checked;
    document.getElementById('btnRunAudit').disabled = true;
    try {
      const res = await fetch('/api/start_async_domain_audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + apiKey },
        body: JSON.stringify({ url, autorizado: manualChecked, modo: mode })
      });
      const j = await res.json();
      if (!res.ok || j.ok === false) throw new Error(j.erro || 'Falha ao iniciar');
    } catch (err) {
      document.getElementById('btnRunAudit').disabled = false;
      showToast(err.message, 'err');
    }
    return;
  }
  const inputVal = document.getElementById('targetPathInput').value.trim();
  if (inputVal && inputVal !== selectedPath) {
    await applyTargetFolder(inputVal);
  }
  if (!selectedPath) { showToast('Informe o caminho da pasta alvo primeiro.', 'err'); return; }
  document.getElementById('btnRunAudit').disabled = true;
  try {
    const res = await fetch('/api/start_async_audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + apiKey },
      body: JSON.stringify({ caminho: selectedPath, modo: mode })
    });
    const j = await res.json();
    if (!res.ok || j.ok === false) throw new Error(j.erro || 'Falha ao iniciar');
  } catch (err) {
    document.getElementById('btnRunAudit').disabled = false;
    showToast(err.message, 'err');
  }
}
document.getElementById('btnRunAudit').addEventListener('click', triggerAudit);

function applyKindUi() {
  const kind = document.getElementById('targetKindSelect').value;
  const isDom = kind === 'dominio';
  document.getElementById('targetKindLabel').textContent = isDom ? '🌐 DOMÍNIO:' : '🎯 PASTA ALVO:';
  document.getElementById('targetPathInput').placeholder = isDom
    ? 'https://sitedocliente.com.br (auditoria passiva, sem ataques)'
    : 'Cole aqui o caminho exato da pasta para escanear...';
  document.getElementById('btnApplyTarget').classList.toggle('hidden', isDom);
  document.getElementById('btnOpenDomainVerify').classList.toggle('hidden', !isDom);
  document.getElementById('domainAuthWrap').classList.toggle('hidden', !isDom);
  document.getElementById('btnRunAudit').textContent = isDom ? '▶ Auditar Site' : '▶ Escanear Pasta';
  document.getElementById('targetPathInput').value = isDom ? '' : (selectedPath || '');
}
document.getElementById('targetKindSelect').addEventListener('change', applyKindUi);
document.getElementById('btnOpenDomainVerify').addEventListener('click', () => {
  const typed = document.getElementById('targetPathInput').value.trim();
  if (typed) document.getElementById('domVerifyInput').value = typed;
  showTab('scope');
});

function renderDomainInstructions(data) {
  const box = document.getElementById('domInstructionsBox');
  box.classList.remove('hidden');
  const rec = data.record || {};
  const inst = data.instructions || {};
  if (rec.hostname) {
    const dIn = document.getElementById('docDomInput');
    const tIn = document.getElementById('docTokInput');
    if (dIn) dIn.value = 'https://' + rec.hostname;
    if (tIn && rec.token) tIn.value = rec.token;
  }
  document.getElementById('domChallengeHeader').textContent =
    `Domínio: ${rec.hostname || data.hostname} • Token: ${rec.token || ''}`;
  const badge = document.getElementById('domChallengeBadge');
  badge.textContent = rec.verified ? ('✅ COMPROVADO VIA ' + rec.verified_method) : '⏳ AGUARDANDO PUBLICAÇÃO';
  badge.className = 'tag ' + (rec.verified ? 'tag--ok' : 'tag--warn');

  const cards = document.getElementById('domThreeCards');
  cards.replaceChildren();
  const defs = [
    {
      title: inst.dns_txt.titulo,
      meta: `Tipo TXT em ${inst.dns_txt.host} (ou ${inst.dns_txt.host_alternativo})`,
      copyVal: inst.dns_txt.valor
    },
    {
      title: inst.well_known.titulo,
      meta: `Publicar em ${inst.well_known.url}`,
      copyVal: inst.well_known.conteudo
    },
    {
      title: inst.meta_tag.titulo,
      meta: `Colar no <head> de ${inst.meta_tag.url}`,
      copyVal: inst.meta_tag.tag
    }
  ];
  defs.forEach(d => {
    const card = el('div', 'kpi-card');
    card.style.display = 'flex';
    card.style.flexDirection = 'column';
    card.style.gap = '6px';
    const h = el('strong', '', d.title);
    h.style.fontSize = '17px';
    const m = el('small', '', d.meta);
    const pre = el('pre', 'code-box', d.copyVal);
    pre.style.margin = '0';
    pre.style.padding = '8px';
    pre.style.fontSize = '12.5px';
    const btnC = el('button', 'hud-btn hud-btn--ghost hud-btn--sm', '📋 Copiar');
    btnC.type = 'button';
    btnC.addEventListener('click', () => {
      navigator.clipboard.writeText(d.copyVal);
      showToast('Valor copiado para enviar ao cliente!');
    });
    card.append(h, m, pre, btnC);
    cards.appendChild(card);
  });
}

async function refreshVerifiedDomains() {
  try {
    const data = await callApi('listar_dominios_verificados');
    const tbody = document.getElementById('tblVerifiedDomains');
    tbody.replaceChildren();
    const list = data.domains || [];
    if (!list.length) {
      const tr = el('tr');
      const td = el('td', 'empty-row', 'Nenhum domínio registrado ainda. Gere um token acima para enviar ao cliente.');
      td.colSpan = 5; tr.appendChild(td); tbody.appendChild(tr);
      return;
    }
    list.forEach(d => {
      const tr = el('tr');
      const tdH = el('td'); tdH.appendChild(el('code', '', d.hostname));
      const tdT = el('td'); tdT.appendChild(el('code', '', (d.token || '').slice(0, 18) + '...'));
      const tdS = el('td');
      tdS.appendChild(el('span', 'tag ' + (d.verified ? 'tag--ok' : 'tag--warn'), d.verified ? ('✅ ' + d.verified_method) : '⏳ Pendente'));
      const tdAt = el('td', '', d.verified_at ? d.verified_at.slice(0, 19).replace('T', ' ') : '—');
      const tdA = el('td');
      const bIns = el('button', 'hud-btn hud-btn--ghost hud-btn--sm', '🔑 Instruções');
      bIns.type = 'button'; bIns.style.marginRight = '6px';
      bIns.addEventListener('click', async () => {
        document.getElementById('domVerifyInput').value = 'https://' + d.hostname;
        const r = await callApi('gerar_verificacao_dominio', { url: 'https://' + d.hostname });
        renderDomainInstructions(r);
      });
      const bVal = el('button', 'hud-btn hud-btn--ghost hud-btn--sm', '✅ Validar');
      bVal.type = 'button'; bVal.style.marginRight = '6px';
      bVal.addEventListener('click', async () => {
        document.getElementById('domVerifyInput').value = 'https://' + d.hostname;
        await runDomainVerifyCheck();
      });
      const bAud = el('button', 'hud-btn hud-btn--ok hud-btn--sm', '▶ Auditar');
      bAud.type = 'button'; bAud.style.marginRight = '6px';
      bAud.addEventListener('click', async () => {
        document.getElementById('targetKindSelect').value = 'dominio';
        applyKindUi();
        document.getElementById('targetPathInput').value = 'https://' + d.hostname;
        if (d.verified) document.getElementById('domainAuthCheck').checked = true;
        showTab('live');
        await triggerAudit();
      });
      const bDel = el('button', 'hud-btn hud-btn--danger hud-btn--sm', 'Remover');
      bDel.type = 'button';
      bDel.addEventListener('click', async () => {
        await callApi('remover_dominio', { hostname: d.hostname });
        refreshVerifiedDomains();
      });
      tdA.append(bIns, bVal, bAud, bDel);
      tr.append(tdH, tdT, tdS, tdAt, tdA);
      tbody.appendChild(tr);
    });
  } catch (_) {}
}

document.getElementById('btnGenDomChallenge').addEventListener('click', async () => {
  const url = document.getElementById('domVerifyInput').value.trim();
  if (!url) { showToast('Informe o domínio do cliente.', 'err'); return; }
  try {
    const res = await callApi('gerar_verificacao_dominio', { url });
    renderDomainInstructions(res);
    document.getElementById('domCheckResultLog').classList.add('hidden');
    await refreshVerifiedDomains();
    showToast('Token gerado! Envie um dos 3 métodos ao cliente.');
  } catch (err) { showToast(err.message, 'err'); }
});

async function runDomainVerifyCheck() {
  const url = document.getElementById('domVerifyInput').value.trim();
  const metodo = document.getElementById('domVerifyMethod').value;
  if (!url) { showToast('Informe o domínio para validar.', 'err'); return; }
  const btn = document.getElementById('btnCheckDomVerify');
  btn.disabled = true; btn.textContent = '⏳ Verificando...';
  try {
    const res = await callApi('verificar_posse_dominio', { url, metodo });
    renderDomainInstructions(res);
    const logEl = document.getElementById('domCheckResultLog');
    logEl.classList.remove('hidden');
    logEl.textContent = (res.checked_methods || []).map(c => `${c.ok ? '✅' : '❌'} [${c.metodo}] ${c.detalhe}`).join('\n');
    await refreshVerifiedDomains();
    if (res.verified) showToast('Posse comprovada via ' + res.method + '!');
    else showToast('Token ainda não detectado nos 3 métodos.', 'err');
  } catch (err) { showToast(err.message, 'err'); }
  finally { btn.disabled = false; btn.textContent = '✅ Validar Posse Agora'; }
}
document.getElementById('btnCheckDomVerify').addEventListener('click', runDomainVerifyCheck);

function renderValidationDocs() {
  const rawDom = (document.getElementById('docDomInput').value || '').trim() || 'https://sitedocliente.com.br';
  const cleanHost = rawDom.replace(/^https?:\/\//i, '').replace(/\/.*$/, '') || 'sitedocliente.com.br';
  const fullUrl = /^https?:\/\//i.test(rawDom) ? rawDom : ('https://' + cleanHost);
  const tok = (document.getElementById('docTokInput').value || '').trim() || 'snt_verify_SEU_TOKEN_AQUI';

  const promptText =
`Configure a validação de posse do Motor Sentinela no site abaixo usando UMA das 3 opções (preferencialmente a Meta Tag no <head> ou o arquivo /.well-known/sentinela-verify.txt):

- Domínio alvo: ${fullUrl}
- Token Sentinela: ${tok}

Opção 1 — Meta Tag no Cabeçalho (<head> da página inicial HTML entregue pelo servidor):
<meta name="sentinela-verification" content="${tok}">

Opção 2 — Arquivo Estático Público em ${fullUrl.replace(/\/$/, '')}/.well-known/sentinela-verify.txt:
sentinela-verification=${tok}

Opção 3 — Registro DNS TXT (no domínio ${cleanHost} ou _sentinela.${cleanHost}):
sentinela-verification=${tok}

Após publicar em produção, confirme HTTP 200 e valide rodando localmente:
sentinela dominio verificar ${fullUrl}`;

  document.getElementById('docAgentPromptBox').textContent = promptText;

  const grid = document.getElementById('docThreeOptionsGrid');
  grid.replaceChildren();
  const blocks = [
    {
      title: 'Opção 1 — Meta Tag no <head> (HTML / PHP / Next.js / React / WP)',
      sub: 'Cole no <head> do HTML inicial (SSR ou index.html)',
      code:
`<!-- HTML / PHP / React (index.html) -->
<meta name="sentinela-verification" content="${tok}">

// Next.js App Router (app/layout.tsx)
export const metadata = {
  other: { "sentinela-verification": "${tok}" }
};

// WordPress (functions.php)
add_action('wp_head', function () {
  echo '<meta name="sentinela-verification" content="${tok}">';
}, 1);`
    },
    {
      title: 'Opção 2 — Arquivo /.well-known/sentinela-verify.txt',
      sub: `Publicar em ${fullUrl.replace(/\/$/, '')}/.well-known/sentinela-verify.txt`,
      code:
`# Conteúdo exato do arquivo (UTF-8):
sentinela-verification=${tok}

# Onde salvar no projeto:
# Hostinger / PHP / Apache: public_html/.well-known/sentinela-verify.txt
# Next.js / React / Vite / Laravel: public/.well-known/sentinela-verify.txt

# Apache (.htaccess) se dotfiles forem bloqueados:
<Files "sentinela-verify.txt">
  Require all granted
</Files>`
    },
    {
      title: 'Opção 3 — Registro DNS TXT (Padrão Ouro)',
      sub: 'Sem alterar o código do site (Cloudflare, Hostinger, Registro.br)',
      code:
`Tipo:  TXT
Host:  @ (${cleanHost})  ou  _sentinela
Valor: sentinela-verification=${tok}
TTL:   Automático (300s)

# O Sentinela consulta automaticamente via DNS-over-HTTPS:
# 1) ${cleanHost}
# 2) _sentinela.${cleanHost}`
    }
  ];
  blocks.forEach(b => {
    const card = el('div', 'kpi-card');
    card.style.display = 'flex';
    card.style.flexDirection = 'column';
    card.style.gap = '8px';
    const h = el('strong', '', b.title);
    h.style.fontSize = '17px';
    const sm = el('small', '', b.sub);
    const pre = el('pre', 'code-box', b.code);
    pre.style.margin = '0';
    pre.style.flex = '1';
    pre.style.fontSize = '12.5px';
    const btn = el('button', 'hud-btn hud-btn--ghost hud-btn--sm', '📋 Copiar Snippet');
    btn.type = 'button';
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(b.code);
      showToast('Snippet copiado!');
    });
    card.append(h, sm, pre, btn);
    grid.appendChild(card);
  });

  document.getElementById('docCliMcpBox').textContent =
`# 1. Instalar o Motor Sentinela (via uv/pipx — sem .exe bloqueado pelo Windows):
uv tool install --force git+https://github.com/Alexdejesus584/sentinela.git

# 2. Gerar token e instruções para o domínio:
sentinela dominio token ${fullUrl}

# 3. Validar automaticamente pelos 3 métodos (DNS TXT, /.well-known e Meta Tag):
sentinela dominio verificar ${fullUrl}

# 4. Rodar auditoria não-intrusiva com selo técnico no Relatório Final:
sentinela dominio ${fullUrl} -o relatorio-${cleanHost}.md

# 5. Via Servidor MCP (${window.location.origin}/mcp):
#    gerar_verificacao_dominio -> verificar_posse_dominio -> auditar_dominio -> publicar_relatorio_agente`;
}

document.getElementById('docDomInput').addEventListener('input', renderValidationDocs);
document.getElementById('docTokInput').addEventListener('input', renderValidationDocs);
document.getElementById('btnDocGenToken').addEventListener('click', async () => {
  const url = document.getElementById('docDomInput').value.trim();
  if (!url) { showToast('Informe o domínio do site primeiro.', 'err'); return; }
  try {
    const res = await callApi('gerar_verificacao_dominio', { url });
    document.getElementById('docDomInput').value = res.https_url;
    document.getElementById('docTokInput').value = res.record.token;
    document.getElementById('domVerifyInput').value = res.https_url;
    renderDomainInstructions(res);
    renderValidationDocs();
    await refreshVerifiedDomains();
    showToast('Token gerado e preenchido em todos os guias!');
  } catch (err) { showToast(err.message, 'err'); }
});
document.getElementById('btnCopyAgentPrompt').addEventListener('click', () => {
  navigator.clipboard.writeText(document.getElementById('docAgentPromptBox').textContent || '');
  showToast('Prompt copiado para enviar a outro agente!');
});
document.getElementById('btnCopyCliMcp').addEventListener('click', () => {
  navigator.clipboard.writeText(document.getElementById('docCliMcpBox').textContent || '');
  showToast('Comandos CLI & MCP copiados!');
});
document.getElementById('btnDocDownloadMd').addEventListener('click', () => {
  window.location.href = '/docs/validacao?download=1';
});
document.getElementById('btnDocGoVerify').addEventListener('click', () => {
  const dom = document.getElementById('docDomInput').value.trim();
  if (dom) document.getElementById('domVerifyInput').value = dom;
  showTab('scope');
});

function renderReportView(rep) {
  if (!rep) return;
  currentReport = rep;
  const area = document.getElementById('reportRenderArea');
  area.replaceChildren();

  const strip = el('div', 'kpi-strip');
  const addKpi = (lbl, val, color = '') => {
    const c = el('div', 'kpi-card');
    const st = el('strong', '', String(val));
    if (color) st.style.color = color;
    c.append(el('small', '', lbl), st);
    strip.appendChild(c);
  };
  const isDomRep = rep.scan_kind === 'dominio';
  addKpi('Nota de Segurança', rep.grade);
  addKpi(isDomRep ? 'Ativos Públicos (HTML/JS)' : 'Arquivos Analisados', rep.files_count);
  addKpi(isDomRep ? 'Checagens Executadas' : 'Regras Executadas', rep.rules_executed);
  addKpi('Vulnerabilidades', rep.findings_count, rep.findings_count === 0 && rep.status !== 'pasta_vazia' ? 'var(--green)' : 'var(--red)');
  addKpi(isDomRep ? 'Controles Aprovados' : 'Testes / Sintaxe', rep.tests_passed + ' OK');
  area.appendChild(strip);

  const pExec = el('article', 'panel');
  pExec.appendChild(el('h2', 'panel-title', 'Relatório Final — ' + rep.target_name + ' (' + rep.created_at_br + ')'));
  pExec.appendChild(el('p', 'about-p', (isDomRep ? 'Domínio Auditado: ' : 'Pasta Escolhida: ') + rep.target_path + ' • Stack: ' + rep.stack_summary + ' • Executado por: ' + rep.author));
  pExec.appendChild(el('p', 'about-p', rep.executive_summary));
  if (isDomRep) {
    const verTxt = rep.verification_status === 'comprovada'
      ? `✅ Comprovação Técnica de Posse: VALIDADA via ${rep.verification_method} (${rep.verification_token_prefix || ''} • ${rep.verification_at || ''})`
      : '☑️ Autorização: Declaração Manual do Operador (para selo técnico no PDF, valide DNS TXT, /.well-known ou Meta Tag na aba Escopo).';
    pExec.appendChild(el('p', 'about-p', verTxt));
    pExec.appendChild(el('p', 'about-p', '🛡️ Modo Não-Intrusivo: este diagnóstico comprova fatos públicos entregues pelo servidor e DNS (TLS, cabeçalhos, cookies, CORS, SPF/DMARC, HTML e JavaScript público analisado pelo Motor SAST) sem disparar ataques ou payloads. Falhas internas de backend (SQLi, IDOR autenticado, lógica de negócio) exigem a auditoria complementar da Pasta do Código-Fonte.'));
  }
  if (rep.ai_executive_notes) {
    pExec.appendChild(el('h3', 'panel-title', 'Parecer Técnico & Plano de Ação (Agente MCP / IA)'));
    pExec.appendChild(el('pre', 'code-box', rep.ai_executive_notes));
  }
  area.appendChild(pExec);

  const pVulns = el('article', 'panel');
  const allIssues = [...(rep.sast_findings || []), ...(rep.module_alerts || [])];
  pVulns.appendChild(el('h2', 'panel-title', 'Vulnerabilidades e Alertas Encontrados (' + allIssues.length + ')'));
  if (rep.status === 'pasta_vazia') {
    pVulns.appendChild(el('p', 'empty-row', '⚠️ Pasta vazia (0 arquivos de código).'));
  } else if (allIssues.length === 0) {
    pVulns.appendChild(el('p', 'empty-row', '✅ Nenhuma vulnerabilidade detectada nos ' + rep.files_count + ' arquivos analisados.'));
  } else {
    const wrap = el('div', 'table-wrap');
    const tbl = el('table', 'hud-table');
    const thead = el('thead'); const trh = el('tr');
    ['Severidade', 'Regra / Módulo', 'Arquivo : Linha', 'Risco & Código'].forEach(h => trh.appendChild(el('th', '', h)));
    thead.appendChild(trh);
    const tbody = el('tbody');
    allIssues.forEach(it => {
      const tr = el('tr');
      const tdS = el('td'); tdS.appendChild(el('span', 'tag ' + (it.severity === 'ERROR' ? 'tag--danger' : 'tag--warn'), it.severity));
      const tdR = el('td'); tdR.appendChild(el('code', '', it.rule));
      const tdL = el('td'); tdL.appendChild(el('code', '', it.line ? (it.file + ':' + it.line) : it.file));
      const tdM = el('td'); tdM.appendChild(el('div', '', it.message));
      if (it.snippet) tdM.appendChild(el('pre', 'code-box', it.snippet));
      tr.append(tdS, tdR, tdL, tdM);
      tbody.appendChild(tr);
    });
    tbl.append(thead, tbody); wrap.appendChild(tbl); pVulns.appendChild(wrap);
  }
  area.appendChild(pVulns);

  const pTests = el('article', 'panel');
  const checks = rep.test_checks || [];
  pTests.appendChild(el('h2', 'panel-title', 'Verificações de Sintaxe e Testes (' + checks.length + ')'));
  if (!checks.length) {
    pTests.appendChild(el('p', 'about-p', 'Nenhuma suíte de testes automatizados encontrada nesta pasta.'));
  } else {
    const ul = el('ul', 'list');
    checks.forEach(c => {
      const li = el('li');
      li.append(el('span', 'dot ' + (c.ok ? 'c-green' : 'c-red')), el('span', 'lbl', '[' + c.stage + '] ' + c.text), el('time', '', c.ok ? 'OK' : 'FALHA'));
      ul.appendChild(li);
    });
    pTests.appendChild(ul);
  }
  area.appendChild(pTests);
}

async function refreshReportsHistory(selectId = '') {
  const data = await callApi('listar_relatorios', { limite: 30 });
  const sel = document.getElementById('reportHistorySelect');
  sel.replaceChildren();
  (data.reports || []).forEach(r => {
    const opt = el('option', '', `[Nota ${r.grade}] ${r.target_name} — ${r.findings_count} achado(s) (${r.files_count} arqs)`);
    opt.value = r.id;
    if (r.id === selectId) opt.selected = true;
    sel.appendChild(opt);
  });
  const chosen = selectId || (data.reports && data.reports[0] && data.reports[0].id);
  if (chosen) {
    const full = await callApi('obter_relatorio', { id: chosen });
    renderReportView(full);
  }
}
document.getElementById('reportHistorySelect').addEventListener('change', async (e) => {
  if (e.target.value) renderReportView(await callApi('obter_relatorio', { id: e.target.value }));
});
document.getElementById('btnPrintPdf').addEventListener('click', () => window.print());
document.getElementById('btnDownloadMd').addEventListener('click', () => {
  if (!currentReport) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([currentReport.markdown || ''], { type: 'text/markdown;charset=utf-8' }));
  a.download = `relatorio-${currentReport.target_name}-${currentReport.id}.md`;
  a.click();
});
document.getElementById('btnDownloadJson').addEventListener('click', () => {
  if (!currentReport) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' }));
  a.download = `relatorio-${currentReport.target_name}-${currentReport.id}.json`;
  a.click();
});
document.getElementById('btnGenerateAiReport').addEventListener('click', async () => {
  if (!currentReport) { showToast('Execute um scan primeiro.', 'err'); return; }
  const btn = document.getElementById('btnGenerateAiReport');
  btn.disabled = true; btn.textContent = '⏳ Gerando...';
  try {
    const res = await callApi('gerar_parecer_ia', { relatorio_id: currentReport.id });
    renderReportView(res.report);
    showToast('Parecer executivo gerado!');
  } catch (err) { showToast(err.message, 'err'); }
  finally { btn.disabled = false; btn.textContent = '✨ Gerar Parecer Executivo c/ Chave API IA'; }
});

function connectGlobalEventStream() {
  const es = new EventSource('/api/events?key=' + encodeURIComponent(apiKey));
  let liveFindingsCount = 0;

  es.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);

    if (msg.type === 'audit_begin') {
      liveFindingsCount = 0;
      const isDomScan = msg.scan_kind === 'dominio';
      if (isDomScan) {
        document.getElementById('targetKindSelect').value = 'dominio';
        applyKindUi();
      } else {
        selectedPath = msg.target;
        document.getElementById('targetKindSelect').value = 'pasta';
        applyKindUi();
      }
      document.getElementById('targetPathInput').value = msg.target;
      document.getElementById('footPathText').textContent = msg.target;
      document.getElementById('btnOpenReportHero').classList.add('hidden');
      document.getElementById('consoleHud').replaceChildren();
      document.getElementById('liveFindingsList').replaceChildren();
      const liInit = el('li'); liInit.append(el('span', 'dot c-blue pulse'), el('span', 'lbl', 'Analisando código da pasta escolhida...'));
      document.getElementById('liveFindingsList').appendChild(liInit);

      document.getElementById('heroBox').classList.add('is-scanning');
      document.getElementById('heroBanner').className = 'banner';
      document.getElementById('heroBannerTitle').textContent = isDomScan ? 'AUDITANDO SITE' : 'ESCANEANDO PASTA';
      document.getElementById('heroBannerSub').textContent = `${msg.target_name} (por ${msg.actor})`;
      document.getElementById('hudRealFilesCount').textContent = String(msg.inspection.code_files_count);
      document.getElementById('hudRealStackText').textContent = msg.inspection.stack_summary;
      document.getElementById('hudFindingsCount').textContent = '0';
      document.getElementById('hudFindingsCount').className = 'big big--cyan';
      document.getElementById('liveActionBadge').textContent = 'INICIANDO';
      document.getElementById('liveProgFill').style.width = '8%';

      startMs = performance.now();
      clearInterval(timerInt);
      timerInt = setInterval(() => {
        document.getElementById('liveTimer').textContent = ((performance.now() - startMs) / 1000).toFixed(1) + 's';
      }, 100);
    }
    else if (msg.type === 'stages_init') {
      const ul = document.getElementById('dynamicStagesList');
      ul.replaceChildren();
      msg.stages.forEach(s => {
        const li = el('li');
        const dot = el('span', 'dot ' + (s.status === 'ok' ? 'c-green' : 'c-blue')); dot.id = 'dyn-dot-' + s.id;
        const tm = el('time', '', s.badge); tm.id = 'dyn-tm-' + s.id;
        li.append(dot, el('span', 'lbl', s.title), tm);
        ul.appendChild(li);
      });
      document.getElementById('liveProgFill').style.width = msg.progress + '%';
    }
    else if (msg.type === 'stage_update') {
      const dot = document.getElementById('dyn-dot-' + msg.id);
      const tm = document.getElementById('dyn-tm-' + msg.id);
      if (dot && tm) {
        dot.className = 'dot ' + (msg.status === 'run' ? 'c-blue pulse' : msg.status === 'ok' ? 'c-green' : 'c-red');
        tm.textContent = msg.badge;
      }
      if (msg.progress) document.getElementById('liveProgFill').style.width = msg.progress + '%';
    }
    else if (msg.type === 'file_focus') {
      document.getElementById('liveActionBadge').textContent = 'ANALISANDO';
      document.getElementById('liveFileText').textContent = `${msg.action} → ${msg.file}`;
    }
    else if (msg.type === 'finding_live') {
      liveFindingsCount++;
      const f = msg.finding;
      const ul = document.getElementById('liveFindingsList');
      if (liveFindingsCount === 1) ul.replaceChildren();
      if (liveFindingsCount <= 6) {
        const li = el('li');
        li.append(el('span', 'dot ' + (f.severity === 'ERROR' ? 'c-red' : 'c-yellow')), el('span', 'lbl', `[${f.severity}] ${f.file}${f.line ? ':' + f.line : ''} — ${f.rule}`));
        ul.appendChild(li);
      }
      const fc = document.getElementById('hudFindingsCount');
      fc.textContent = String(liveFindingsCount);
      fc.className = 'big big--red';
    }
    else if (msg.type === 'log') {
      logConsole(msg.line, msg.level || '');
    }
    else if (msg.type === 'audit_complete') {
      clearInterval(timerInt);
      document.getElementById('btnRunAudit').disabled = false;
      document.getElementById('heroBox').classList.remove('is-scanning');
      document.getElementById('liveProgFill').style.width = '100%';

      const rep = msg.report;
      document.getElementById('hudGradeBadge').textContent = 'NOTA: ' + rep.grade;
      document.getElementById('hudScanStatsSub').textContent = `${rep.files_count} arqs escaneados • ${rep.rules_executed} regras • ${rep.duration_sec}s`;

      const allIss = [...(rep.sast_findings || []), ...(rep.module_alerts || [])];
      const errC = allIss.filter(x => x.severity === 'ERROR').length;
      const warnC = allIss.filter(x => x.severity !== 'ERROR').length;
      const bList = document.getElementById('hudSeverityBreakdown');
      bList.replaceChildren();
      if (rep.status === 'pasta_vazia') {
        const li = el('li'); li.append(el('span', 'dot c-yellow'), el('span', 'lbl', 'Pasta vazia (0 arquivos)'), el('time', '', 'N/A'));
        bList.appendChild(li);
      } else {
        const l1 = el('li'); l1.append(el('span', 'dot ' + (errC ? 'c-red' : 'c-green')), el('span', 'lbl', 'Alta / Crítica (ERROR)'), el('time', '', String(errC)));
        const l2 = el('li'); l2.append(el('span', 'dot ' + (warnC ? 'c-yellow' : 'c-green')), el('span', 'lbl', 'Média / Aviso (WARNING)'), el('time', '', String(warnC)));
        const l3 = el('li'); l3.append(el('span', 'dot ' + (rep.tests_failed ? 'c-red' : 'c-green')), el('span', 'lbl', 'Testes & Sintaxe'), el('time', '', `${rep.tests_passed} OK / ${rep.tests_failed} Falhas`));
        bList.append(l1, l2, l3);
      }

      if (rep.status === 'pasta_vazia') {
        document.getElementById('hudFindingsCount').textContent = '—';
        document.getElementById('hudFindingsCount').className = 'big big--yellow';
        document.getElementById('heroBanner').className = 'banner is-warn';
        document.getElementById('heroBannerTitle').textContent = 'PASTA VAZIA (0 ARQUIVOS)';
        document.getElementById('heroBannerSub').textContent = 'Nenhum código encontrado nesta pasta';
        document.getElementById('liveActionBadge').textContent = 'VAZIA';
        document.getElementById('liveFileText').textContent = rep.executive_summary;
      } else if (rep.findings_count === 0 && rep.tests_failed === 0) {
        document.getElementById('hudFindingsCount').textContent = '0';
        document.getElementById('hudFindingsCount').className = 'big big--green';
        document.getElementById('heroBanner').className = 'banner is-ok';
        document.getElementById('heroBannerTitle').textContent = `APROVADO (${rep.files_count} ARQS)`;
        document.getElementById('heroBannerSub').textContent = `Nota ${rep.grade} • 0 vulnerabilidades em ${rep.target_name}`;
        document.getElementById('liveActionBadge').textContent = 'RELATÓRIO PRONTO';
        document.getElementById('liveFileText').textContent = `Concluído em ${rep.duration_sec}s: ${rep.files_count} arquivos analisados com 0 falhas. Clique em Relatório!`;
        document.getElementById('liveFindingsList').replaceChildren();
        const liOk = el('li'); liOk.append(el('span', 'dot c-green'), el('span', 'lbl', `✅ 0 falhas nos ${rep.files_count} arquivos (${rep.stack_summary})`));
        document.getElementById('liveFindingsList').appendChild(liOk);
      } else {
        document.getElementById('hudFindingsCount').textContent = String(rep.findings_count);
        document.getElementById('hudFindingsCount').className = 'big big--red';
        document.getElementById('heroBanner').className = 'banner is-err';
        document.getElementById('heroBannerTitle').textContent = `${rep.findings_count} FALHA(S) DETECTADA(S)`;
        document.getElementById('heroBannerSub').textContent = `Nota ${rep.grade} • Veja o Relatório Final completo`;
        document.getElementById('liveActionBadge').textContent = 'RELATÓRIO PRONTO';
        document.getElementById('liveFileText').textContent = `${rep.findings_count} achado(s) em ${rep.target_name}. Abra a aba Relatório!`;
      }

      document.getElementById('btnOpenReportHero').classList.remove('hidden');
      document.getElementById('repNotifBadge').classList.remove('hidden');
      refreshReportsHistory(rep.id);
      refreshAuthorizedScope();
    }
    else if (msg.type === 'audit_failed') {
      clearInterval(timerInt);
      document.getElementById('btnRunAudit').disabled = false;
      document.getElementById('heroBox').classList.remove('is-scanning');
      showToast(msg.erro || 'Falha durante a auditoria.', 'err');
    }
    else if (msg.type === 'report_updated') {
      renderReportView(msg.report);
      document.getElementById('repNotifBadge').classList.remove('hidden');
      showToast('Relatório enriquecido pelo Agente MCP / IA!');
    }
  };
}

async function refreshTokensAndAi() {
  const ai = await callApi('status_ia');
  document.getElementById('cfgAiProvider').value = ai.provider || 'openrouter';
  document.getElementById('cfgAiModel').value = ai.model || 'openai/gpt-4o-mini';
  document.getElementById('cfgAiStatusText').textContent = ai.configured
    ? `✅ Ativa (${ai.provider.toUpperCase()} • ${ai.key_prefix} • Modelo: ${ai.model})`
    : 'Nenhuma Chave API de IA configurada ainda.';
  document.getElementById('aiStatusHud').textContent = ai.configured ? ai.provider.toUpperCase() : 'OPCIONAL';
  document.getElementById('aiDotHud').className = 'dot ' + (ai.configured ? 'c-green' : 'c-yellow');

  const tk = await callApi('listar_tokens');
  const tb = document.getElementById('tblTokensList'); tb.replaceChildren();
  (tk.tokens || []).forEach(t => {
    const tr = el('tr');
    const tdI = el('td'); tdI.appendChild(el('code', '', t.id));
    tr.append(tdI, el('td', '', t.name), el('td', '', t.prefix), el('td', '', t.scope), el('td', '', t.allowed_path || 'Pastas Autorizadas'));
    tb.appendChild(tr);
  });

  const tbAu = document.getElementById('tblAuditCalls'); tbAu.replaceChildren();
  (tk.audit || []).forEach(a => {
    const tr = el('tr');
    tr.append(el('td', '', a.timestamp.slice(11, 19)), el('td', '', a.actor), el('td', '', a.channel), el('td', '', a.tool), el('td', '', a.ok ? '✅' : '❌'), el('td', '', a.detail || ''));
    tbAu.appendChild(tr);
  });

  document.getElementById('mcpConfigSnippet').textContent = JSON.stringify({
    mcpServers: {
      "sentinela-http": {
        url: window.location.origin + "/mcp",
        headers: { Authorization: "Bearer " + (apiKey || "SUA_CHAVE_SNT_AQUI") }
      },
      "sentinela-stdio": {
        command: "sentinela",
        args: ["mcp"]
      }
    }
  }, null, 2);
}

document.getElementById('cfgAiProvider').addEventListener('change', (e) => {
  const m = document.getElementById('cfgAiModel');
  if (e.target.value === 'gemini') m.value = 'gemini-2.5-flash';
  else if (e.target.value === 'openai') m.value = 'gpt-4o-mini';
  else m.value = 'openai/gpt-4o-mini';
});
document.getElementById('btnSaveAiKey').addEventListener('click', async () => {
  try {
    await callApi('configurar_ia', {
      provider: document.getElementById('cfgAiProvider').value,
      api_key: document.getElementById('cfgAiKey').value,
      model: document.getElementById('cfgAiModel').value
    });
    document.getElementById('cfgAiKey').value = '';
    await refreshTokensAndAi();
    showToast('Chave API IA salva!');
  } catch (err) { showToast(err.message, 'err'); }
});
document.getElementById('btnCreateSntToken').addEventListener('click', async () => {
  try {
    const res = await callApi('gerar_token', {
      nome: document.getElementById('newTokName').value.trim() || 'Chave Escopo',
      escopo: document.getElementById('newTokScope').value,
      pasta_permitida: document.getElementById('newTokAllowedPath').value.trim()
    });
    const box = document.getElementById('newTokSecretBox');
    box.style.display = 'block';
    box.textContent = 'COPIE AGORA SUA CHAVE API: ' + res.api_key;
    await refreshTokensAndAi();
    showToast('Chave API gerada!');
  } catch (err) { showToast(err.message, 'err'); }
});

document.getElementById('connBtn').addEventListener('click', () => {
  document.getElementById('modalApiKeyInput').value = apiKey;
  document.getElementById('authModal').classList.remove('hidden');
});
document.getElementById('btnCloseModal').addEventListener('click', () => document.getElementById('authModal').classList.add('hidden'));
document.getElementById('btnSaveModalKey').addEventListener('click', async () => {
  apiKey = document.getElementById('modalApiKeyInput').value.trim();
  sessionStorage.setItem('snt_api_key', apiKey);
  document.getElementById('authModal').classList.add('hidden');
  await bootApp();
});
document.getElementById('btnCopyMyKey').addEventListener('click', () => {
  navigator.clipboard.writeText(apiKey);
  showToast('Chave API copiada!');
});

async function bootApp() {
  const boot = await fetch('/api/bootstrap').then(r => r.json());
  document.getElementById('footVer').textContent = boot.version;
  if (!apiKey && boot.localKey) {
    apiKey = boot.localKey;
    sessionStorage.setItem('snt_api_key', apiKey);
  }

  const tbT = document.getElementById('tblToolsList'); tbT.replaceChildren();
  boot.tools.forEach(t => {
    const tr = el('tr'); const tdI = el('td'); tdI.appendChild(el('code', '', t.id));
    tr.append(tdI, el('td', '', t.name), el('td', '', 'v' + t.version), el('td', '', t.description));
    tbT.appendChild(tr);
  });

  const tbR = document.getElementById('tblRulesList'); tbR.replaceChildren();
  boot.rules.forEach(r => {
    const tr = el('tr'); const tdI = el('td'); tdI.appendChild(el('code', '', r.id));
    tr.append(tdI, el('td', '', r.file));
    tbR.appendChild(tr);
  });

  const tbC = document.getElementById('tblChk19'); tbC.replaceChildren();
  const savedChk = JSON.parse(localStorage.getItem('snt_chk19_v3') || '{}');
  boot.classes19.forEach(c => {
    const tr = el('tr'); const tdCb = el('td');
    const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = !!savedChk[c.num];
    cb.addEventListener('change', () => { savedChk[c.num] = cb.checked; localStorage.setItem('snt_chk19_v3', JSON.stringify(savedChk)); });
    tdCb.appendChild(cb);
    tr.append(tdCb, el('td', '', String(c.num)), el('td', '', c.title), el('td', '', c.auto), el('td', '', c.desc));
    tbC.appendChild(tr);
  });

  try {
    if (boot.defaultTarget) {
      await applyTargetFolder(boot.defaultTarget);
    } else {
      await refreshAuthorizedScope();
    }
    await refreshReportsHistory();
    await refreshTokensAndAi();
    renderValidationDocs();
    if (window.location.hash === '#validacao') showTab('validation');
    document.getElementById('connBtn').classList.remove('is-off');
    document.getElementById('connLabel').textContent = 'API Ativa';
    connectGlobalEventStream();
    if (boot.autoStart && boot.defaultTarget) triggerAudit();
  } catch (err) {
    document.getElementById('connBtn').classList.add('is-off');
    document.getElementById('connLabel').textContent = 'Conectar API';
    document.getElementById('authModal').classList.remove('hidden');
  }
}

bootApp();
</script>
</body>
</html>
"""


def iniciar_painel(
    default_target: Path | None,
    port: int,
    abrir_navegador: bool,
    auto_start: bool,
    custom_rule_files: list[Path],
    core_runner: list[str],
    host: str = "127.0.0.1",
) -> int:
    store = SentinelaStore()
    resolved_default = ""
    if default_target is not None and default_target.is_dir():
        resolved_default = str(default_target.resolve())
        store.add_folder(resolved_default)

    bus = LiveEventBus()
    catalog = SentinelaCatalog(
        store=store,
        bus=bus,
        custom_rule_files_fn=lambda: custom_rule_files,
        core_runner_fn=lambda: core_runner,
    )

    hero_path = Path(__file__).resolve().parent / "assets" / "hero.webp"
    hero_bytes = hero_path.read_bytes() if hero_path.is_file() else b""
    val_doc_path = Path(__file__).resolve().parent / "docs" / "VALIDACAO-DOMINIO-AGENTES.md"

    rules_info: list[dict[str, str]] = []
    for f in custom_rule_files:
        for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s.startswith("- id:"):
                rules_info.append({"id": s.split(":", 1)[1].strip(), "file": f.name})

    ferramentas = descobrir_ferramentas()
    tools_info = [
        {"id": "sast-core", "name": "Motor SAST Sentinela", "version": __version__, "description": "Scanner AST multi-linguagem com regras evolutivas + OWASP."}
    ]
    for tid, meta in ferramentas.items():
        tools_info.append({
            "id": tid,
            "name": meta.get("nome", tid),
            "version": meta.get("versao", "1.0.0"),
            "description": meta.get("descricao", ""),
        })
    classes_list = [{"num": n, "title": t, "auto": a, "desc": d} for (n, t, a, d) in CLASSES_19]

    class CentralHudHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _write_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2 * 1024 * 1024))
            return json.loads(raw.decode("utf-8", errors="replace"))

        def _auth_bearer(self, query_key: str = "") -> dict[str, Any] | None:
            auth = self.headers.get("Authorization", "")
            plain = ""
            if auth.startswith("Bearer "):
                plain = auth[7:].strip()
            elif query_key:
                plain = query_key.strip()
            return store.authenticate_token(plain)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                body = HUD_SCOPED_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/health":
                self._write_json(200, {"ok": True, "service": "sentinela-hud-mcp", "version": __version__})
                return

            if parsed.path == "/assets/hero.webp" and hero_bytes:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/webp")
                self.send_header("Content-Length", str(len(hero_bytes)))
                self.end_headers()
                self.wfile.write(hero_bytes)
                return

            if parsed.path == "/docs/validacao" and val_doc_path.is_file():
                doc_bytes = val_doc_path.read_bytes()
                qs = urllib.parse.parse_qs(parsed.query)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                if qs.get("download", [""])[0] == "1":
                    self.send_header("Content-Disposition", 'attachment; filename="VALIDACAO-DOMINIO-AGENTES.md"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(doc_bytes)))
                self.end_headers()
                self.wfile.write(doc_bytes)
                return

            if parsed.path == "/api/bootstrap":
                client_ip = self.client_address[0]
                is_loopback = client_ip in {"127.0.0.1", "::1"}
                self._write_json(200, {
                    "version": __version__,
                    "defaultTarget": resolved_default,
                    "localKey": store.get_local_admin_key() if is_loopback else "",
                    "rules": rules_info,
                    "tools": tools_info,
                    "classes19": classes_list,
                    "autoStart": auto_start,
                })
                return

            if parsed.path == "/api/events":
                qs = urllib.parse.parse_qs(parsed.query)
                tok = self._auth_bearer(qs.get("key", [""])[0])
                if not tok:
                    self._write_json(401, {"ok": False, "erro": "Chave API snt_ inválida."})
                    return

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                sub_q = bus.subscribe()
                try:
                    while True:
                        try:
                            ev = sub_q.get(timeout=15.0)
                            pkt = f"data: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8")
                            self.wfile.write(pkt)
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    bus.unsubscribe(sub_q)
                return

            self._write_json(404, {"ok": False, "erro": "Rota não encontrada."})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)

            # ─── PORTA 1: SERVIDOR MCP OFICIAL (JSON-RPC 2.0 OVER HTTP) ──────
            if parsed.path == "/mcp":
                tok = self._auth_bearer()
                if not tok:
                    self._write_json(401, {"error": "Chave API Bearer snt_... inválida ou ausente"})
                    return
                try:
                    rpc = self._read_json_body()
                except Exception:
                    self._write_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    return

                method = rpc.get("method", "")
                msg_id = rpc.get("id")
                params = rpc.get("params") or {}

                if method.startswith("notifications/") or msg_id is None:
                    self.send_response(HTTPStatus.ACCEPTED)
                    self.end_headers()
                    return

                if method == "initialize":
                    self._write_json(200, {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "sentinela-hud-mcp", "version": __version__},
                            "instructions": (
                                "Motor Sentinela MCP (Escopo Isolado): é PROIBIDO vasculhar pastas do computador. "
                                "Opere exclusivamente na pasta autorizada pelo usuário via 'listar_pastas_autorizadas' -> 'auditar_pasta' -> 'publicar_relatorio_agente'."
                            ),
                        },
                    })
                    return

                if method == "tools/list":
                    self._write_json(200, {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"tools": catalog.tools_schema(tok["scope"])},
                    })
                    return

                if method == "tools/call":
                    tname = str(params.get("name", ""))
                    targs = params.get("arguments") or {}
                    try:
                        res = catalog.execute(
                            tname,
                            targs,
                            actor=tok["name"],
                            scope=tok["scope"],
                            channel="mcp-http",
                            token_allowed_path=tok.get("allowed_path", ""),
                        )
                        txt = json.dumps(res, indent=2, ensure_ascii=False)
                        self._write_json(200, {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {"content": [{"type": "text", "text": txt}]},
                        })
                    except Exception as exc:
                        self._write_json(200, {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
                        })
                    return

                self._write_json(200, {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "Method not found"}})
                return

            # ─── DISPARO ASSÍNCRONO DE AUDITORIA DE DOMÍNIO (NÃO-INTRUSIVA) ──
            if parsed.path == "/api/start_async_domain_audit":
                tok = self._auth_bearer()
                if not tok or tok["scope"] != "escrita":
                    self._write_json(401, {"ok": False, "erro": "Chave API sem permissão de escrita."})
                    return
                if tok.get("allowed_path"):
                    self._write_json(403, {"ok": False, "erro": "Esta chave API está travada a uma pasta local."})
                    return
                body = self._read_json_body()
                url_alvo = str(body.get("url", "")).strip()
                try:
                    from sentinela.domain_auditor import normalizar_e_validar_dominio
                    norm_dom = normalizar_e_validar_dominio(url_alvo)
                except (ValueError, PermissionError) as exc:
                    self._write_json(400, {"ok": False, "erro": str(exc)})
                    return
                dom_rec = store.get_domain_record(norm_dom["hostname"])
                ja_verificado = bool(dom_rec and dom_rec.get("verified"))
                autorizado_manual = bool(body.get("autorizado"))
                if not autorizado_manual and not ja_verificado:
                    self._write_json(403, {"ok": False, "erro": "Valide a posse do domínio (DNS TXT / .well-known / Meta Tag em '🔐 Posse') ou marque a caixa Autorizado."})
                    return
                modo_d = str(body.get("modo", "completo"))

                def _bg_dom() -> None:
                    try:
                        catalog.execute(
                            "auditar_dominio",
                            {"url": url_alvo, "autorizado": autorizado_manual or ja_verificado, "modo": modo_d},
                            actor="Painel HUD",
                            scope="escrita",
                            channel="hud-ui",
                        )
                    except Exception as exc:
                        bus.publish({"type": "log", "level": "err", "line": f"Erro na auditoria do domínio: {exc}"})
                        bus.publish({"type": "audit_failed", "erro": str(exc)})

                threading.Thread(target=_bg_dom, daemon=True).start()
                self._write_json(202, {"ok": True, "started": True})
                return

            # ─── DISPARO ASSÍNCRONO DA UI PARA STREAMING AO VIVO ─────────────
            if parsed.path == "/api/start_async_audit":
                tok = self._auth_bearer()
                if not tok or tok["scope"] != "escrita":
                    self._write_json(401, {"ok": False, "erro": "Chave API sem permissão de escrita."})
                    return
                body = self._read_json_body()
                caminho = str(body.get("caminho", "")).strip()
                modo = str(body.get("modo", "completo"))
                allowed_p = tok.get("allowed_path", "")

                if not caminho or not store.is_path_authorized(Path(caminho), allowed_p):
                    self._write_json(403, {"ok": False, "erro": "Escopo Negado: defina/autorize a pasta antes de escanear."})
                    return

                def _bg() -> None:
                    try:
                        catalog.execute(
                            "auditar_pasta",
                            {"caminho": caminho, "modo": modo},
                            actor="Painel HUD",
                            scope="escrita",
                            channel="hud-ui",
                            token_allowed_path=allowed_p,
                        )
                    except Exception as exc:
                        bus.publish({"type": "log", "level": "err", "line": f"Erro na auditoria: {exc}"})

                threading.Thread(target=_bg, daemon=True).start()
                self._write_json(202, {"ok": True, "started": True})
                return

            # ─── PORTA 2: REST UNIFICADO (/api/<ferramenta>) ─────────────────
            if parsed.path.startswith("/api/"):
                tok = self._auth_bearer()
                if not tok:
                    self._write_json(401, {"ok": False, "erro": "Chave API snt_... inválida ou ausente."})
                    return
                tname = parsed.path[len("/api/"):].strip("/")
                try:
                    args = self._read_json_body()
                    res = catalog.execute(
                        tname,
                        args,
                        actor=tok["name"],
                        scope=tok["scope"],
                        channel="rest",
                        token_allowed_path=tok.get("allowed_path", ""),
                    )
                    self._write_json(200, {"ok": True, "dados": res})
                except PermissionError as exc:
                    self._write_json(403, {"ok": False, "erro": str(exc)})
                except Exception as exc:
                    self._write_json(400, {"ok": False, "erro": str(exc)})
                return

            self._write_json(404, {"ok": False, "erro": "Endpoint desconhecido."})

    server = ThreadingHTTPServer((host, port), CentralHudHandler)
    url = f"http://{host if host != '0.0.0.0' else '127.0.0.1'}:{port}"
    admin_key = store.get_local_admin_key()
    print("=" * 76)
    print(f"🛡️  SENTINELA AI — ESCOPO ISOLADO + HUD AO VIVO + MCP v{__version__}")
    print(f"📡 Painel HUD:   {url}")
    print(f"🔌 Servidor MCP: {url}/mcp  (ou via stdio: sentinela mcp)")
    if resolved_default:
        print(f"🎯 Pasta Alvo:   {resolved_default}")
    if admin_key:
        print(f"🔑 Chave API:    {admin_key}")
    print("=" * 76)
    sys.stdout.flush()

    if abrir_navegador:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor Sentinela encerrado.")
    finally:
        server.server_close()
    return 0
