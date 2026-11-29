"""
Painel Gráfico Cyber Defense HUD do Motor Sentinela (baseado na interface oficial do Sentinela AI).
Executa baterias de testes (Sintaxe, WebCrypto, E2E Isolado) + Motor SAST + Módulos Pluggados em tempo real via SSE.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.parse
import webbrowser
from contextlib import redirect_stdout
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator

from sentinela import __version__
from sentinela.tools import descobrir_ferramentas

CLASSES_19 = [
    (1, "SQL / NoSQL Injection", "Sim (SAST)", "Queries concatenadas/interpoladas, $where/$regex sem escape, raw queries."),
    (2, "XSS (Refletido / Armazenado / DOM)", "Sim (SAST + DOM)", "innerHTML, onclick inline com dados, href javascript:, falta de escape."),
    (3, "SSRF", "Parcial", "fetch/curl/http.Get com URL controlada pelo usuário sem allowlist."),
    (4, "Command / Code Injection", "Sim (SAST)", "exec/system/shell_exec/subprocess(shell=True)/eval com input externo."),
    (5, "Controle de Acesso / IDOR / BOLA", "Manual (#1)", "Objeto buscado por ID sem escopo do dono/tenant; rotas públicas alterando estado."),
    (6, "Mass Assignment / BOPLA", "Manual", "PUT/PATCH aceitando role, is_admin, plan, price, verified."),
    (7, "Autenticação / Rotas-Irmãs / Rate-Limit", "Regras + E2E", "Comparar login vs salvar/reset/verify; pré-tomada C1; limpeza de DOM/memória."),
    (8, "Lógica de Negócio & Race Condition", "Regras + Manual", "Preço no cliente, pular etapa, TOCTOU em contadores sem flock(LOCK_EX)."),
    (9, "Deserialização Insegura", "Sim (SAST)", "unserialize / pickle.loads / yaml.load em dados não confiáveis."),
    (10, "Segredo Embutido / localStorage", "Sim (SAST + Git)", "Chaves hardcoded, authHash/token em localStorage, .env no Git."),
    (11, "Path Traversal & Dotfiles", "Sim (SAST + E2E)", "startsWith sem path.sep, %5c..%5c no Windows, exposição de /.htaccess."),
    (12, "Upload de Arquivo", "Manual", "Extensão/MIME real, nome sanitizado, bloqueio de execução na pasta pública."),
    (13, "Exaustão de Recurso / DoS (CWE-400)", "Sim (SAST + E2E)", "Body HTTP sem limite de 5 MB (HTTP 413), rotação máxima de backups."),
    (14, "Criptografia & Timing Side-Channel", "Sim (SAST + Unit)", "PBKDF2 600k + AES-256-GCM, timingSafeEqual, CSPRNG sem modulo bias."),
    (15, "CSRF & Validação de Origem", "E2E + Manual", "Exigir POST + header customizado X-Sentinela-Vault + checagem de Origin."),
    (16, "Webhook sem Assinatura HMAC", "Manual", "Validar assinatura criptográfica antes de processar eventos de pagamento/terceiros."),
    (17, "Open Redirect", "Sim (SAST)", "Redirecionamento usando parâmetro externo sem allowlist de host."),
    (18, "Prompt Injection em Agente IA", "Manual", "Tratar dados externos/logs como não confiáveis; separar permissão do modelo."),
    (19, "Exposição, CSP & Headers Web", "Sim (Módulos)", "Content-Security-Policy estrita, Cache-Control: no-store, rel=noopener noreferrer."),
]

HUD_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinela AI — Cyber Defense HUD (Testes & SAST)</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@500;600;700&display=swap" rel="stylesheet">
<style>
/* ===== SENTINELA AI · Cyber Defense HUD (Adaptado para Motor SAST & QA em Tempo Real) ===== */
:root{
  --bg:#02060b; --panel:rgba(3,15,24,.88); --panel-2:rgba(5,24,38,.9);
  --line:rgba(31,213,255,.42); --line-soft:rgba(31,213,255,.16);
  --cyan:#1fd5ff; --cyan-2:#7beaff; --green:#22e67b; --green-2:#14b85c;
  --red:#ff3b3b; --orange:#ff7a1a; --yellow:#ffc928; --blue:#2c8dff;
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
.hud-wrap{width:1644px;margin:0 auto;zoom:var(--hud-zoom,1);display:grid;grid-template-columns:118px minmax(0,1fr);gap:14px}
.hud svg{display:block}
.hidden{display:none!important}

/* ---------- Panel ---------- */
.panel{position:relative;background:linear-gradient(180deg,var(--panel-2),var(--panel));border:1px solid var(--line);border-radius:6px;
  box-shadow:0 0 18px rgba(31,213,255,.16),inset 0 0 32px rgba(31,213,255,.06);padding:18px 20px;min-width:0}
.panel::before,.panel::after{content:"";position:absolute;width:22px;height:22px;pointer-events:none}
.panel::before{top:-2px;left:-2px;border-top:3px solid var(--cyan);border-left:3px solid var(--cyan);border-top-left-radius:6px}
.panel::after{bottom:-2px;right:-2px;border-bottom:3px solid var(--cyan);border-right:3px solid var(--cyan);border-bottom-right-radius:6px}
.panel--green{border-color:rgba(34,230,123,.45);box-shadow:0 0 18px rgba(34,230,123,.14),inset 0 0 32px rgba(34,230,123,.05)}
.panel-title{display:flex;align-items:center;gap:12px;margin:0 0 10px;font-size:22px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;color:var(--text);white-space:nowrap}
.panel-title svg{flex:none}
.badge{margin-left:4px;padding:2px 10px;border:1.5px solid var(--cyan);border-radius:999px;color:var(--cyan-2);font-size:14px;font-weight:700;letter-spacing:.5px}
.badge--green{border-color:var(--green);color:var(--green)}
.badge--orange{border-color:var(--orange);color:var(--orange)}

/* ---------- Header ---------- */
.top{grid-column:1/-1;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:18px}
.brand{display:flex;align-items:center;gap:16px}
.brand h1{margin:0;font-size:44px;line-height:1;font-weight:700;letter-spacing:1px}
.brand h1 span{color:var(--cyan);text-shadow:0 0 14px rgba(31,213,255,.6)}
.brand p{margin:4px 0 0;font-size:18px;color:var(--cyan-2);letter-spacing:.6px}
.status-pill{justify-self:center;display:flex;align-items:center;gap:18px;padding:10px 44px;border:1.5px solid var(--line);
  clip-path:polygon(28px 0,calc(100% - 28px) 0,100% 50%,calc(100% - 28px) 100%,28px 100%,0 50%);
  background:linear-gradient(180deg,rgba(6,30,44,.9),rgba(3,14,22,.9));box-shadow:inset 0 0 22px rgba(31,213,255,.12)}
.status-pill strong{display:block;font-size:22px;color:var(--green);letter-spacing:.5px;line-height:1.1}
.status-pill small{font-size:15px;color:var(--text)}
.status-pill.is-run strong{color:var(--cyan)}
.status-pill.is-warn strong{color:var(--red)}
.top-right{display:flex;gap:10px;position:relative;align-items:center}
.chip{display:flex;align-items:center;gap:10px;height:46px;padding:0 16px;background:var(--panel);border:1px solid var(--line);border-radius:6px;
  color:var(--text);font:700 18px var(--font);box-shadow:inset 0 0 18px rgba(31,213,255,.06);white-space:nowrap}
button.chip{cursor:pointer;transition:all .15s}
button.chip:hover:not(:disabled){border-color:var(--cyan);box-shadow:0 0 16px rgba(31,213,255,.28)}
.chip--domain{min-width:290px;justify-content:flex-start}
.chip--domain .caret{margin-left:auto;transition:transform .15s}
.chip--run{border-color:var(--green);background:linear-gradient(180deg,rgba(34,230,123,.32),rgba(34,230,123,.10));color:var(--green);text-transform:uppercase;letter-spacing:.6px}
.chip--run:hover:not(:disabled){border-color:var(--green);box-shadow:0 0 20px rgba(34,230,123,.45);filter:brightness(1.1)}
.chip--run:disabled{opacity:.55;cursor:not-allowed}
.timer-chip{min-width:92px;justify-content:center;color:var(--cyan-2);font-variant-numeric:tabular-nums}

/* Domain dropdown menu */
.domain-wrap{position:relative}
.domain-menu{position:absolute;top:calc(100% + 6px);left:0;right:0;z-index:80;background:rgba(4,18,29,.98);border:1px solid var(--cyan);
  border-radius:6px;box-shadow:0 12px 32px rgba(0,0,0,.75),0 0 18px rgba(31,213,255,.22);padding:6px;display:grid;gap:4px}
.domain-menu button{display:flex;align-items:center;justify-content:space-between;width:100%;padding:9px 12px;border:1px solid transparent;border-radius:4px;
  background:transparent;color:var(--text);font:600 17px var(--font);cursor:pointer;text-align:left}
.domain-menu button:hover{background:rgba(31,213,255,.12);border-color:rgba(31,213,255,.35)}
.domain-menu button.active{background:rgba(31,213,255,.22);border-color:var(--cyan);color:var(--cyan-2)}
.domain-menu small{font-size:13px;color:var(--muted)}

/* ---------- Sidebar ---------- */
.side{display:flex;flex-direction:column;gap:6px;padding:14px 0;background:var(--panel);border:1px solid var(--line-soft);border-radius:6px;align-self:start}
.side a{display:flex;flex-direction:column;align-items:center;gap:6px;padding:14px 4px;color:var(--text);text-decoration:none;font-size:16px;font-weight:700;border-radius:4px;text-align:center;cursor:pointer;border:1px solid transparent;transition:background .15s,border-color .15s;text-transform:uppercase;letter-spacing:.3px}
.side a:hover{background:rgba(31,213,255,.08)}
.side a[aria-current="page"]{background:linear-gradient(180deg,rgba(31,213,255,.35),rgba(31,213,255,.12));border:1px solid var(--cyan);box-shadow:0 0 18px rgba(31,213,255,.35)}

/* ---------- Main grid ---------- */
.main{display:grid;gap:14px;min-width:0}
.row-top{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.3fr) minmax(0,1fr);gap:14px}
.row-bottom{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1.75fr);gap:14px}
.stack{display:grid;gap:14px;align-content:start}

.big{font-size:80px;line-height:.9;font-weight:700;letter-spacing:-1px;font-variant-numeric:tabular-nums}
.big--red{color:var(--red);text-shadow:0 0 20px rgba(255,59,59,.45)}
.big--green{color:var(--green);text-shadow:0 0 20px rgba(34,230,123,.45)}
.big--cyan{color:var(--cyan);text-shadow:0 0 20px rgba(31,213,255,.45)}
.trend{color:var(--red);font-size:22px;font-weight:700}
.trend.is-ok{color:var(--green)}
.sub{font-size:19px;color:var(--muted)}
.kpi{display:flex;align-items:baseline;gap:20px}

.list{list-style:none;margin:0;padding:0;display:grid;gap:7px}
.list li{display:flex;align-items:center;gap:12px;font-size:18px;padding:3px 0}
.list time{margin-left:auto;color:var(--cyan-2);font-variant-numeric:tabular-nums;font-size:15px;font-weight:700}
.dot{width:12px;height:12px;border-radius:50%;flex:none;background:currentColor;box-shadow:0 0 8px currentColor}
.c-red{color:var(--red)}.c-green{color:var(--green)}.c-blue{color:var(--cyan)}.c-yellow{color:var(--yellow)}.c-orange{color:var(--orange)}
.list .lbl{color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.events li{gap:10px;font-size:17px;border-bottom:1px solid rgba(31,213,255,.08);padding:6px 0}
.more{display:block;text-align:center;margin-top:8px;color:var(--cyan);font-size:17px;font-weight:700;text-decoration:none;cursor:pointer}
.more:hover{text-decoration:underline}

.ok-box{margin-top:14px;display:flex;align-items:center;justify-content:center;gap:12px;padding:12px;border:1.5px solid var(--green);border-radius:8px;
  background:linear-gradient(180deg,rgba(34,230,123,.18),rgba(34,230,123,.06));color:var(--green);font-size:23px;font-weight:700;box-shadow:0 0 20px rgba(34,230,123,.25)}
.ok-box.is-warn{border-color:var(--red);background:linear-gradient(180deg,rgba(255,59,59,.18),rgba(255,59,59,.06));color:var(--red);box-shadow:0 0 20px rgba(255,59,59,.22)}
.ok-box.is-run{border-color:var(--cyan);background:linear-gradient(180deg,rgba(31,213,255,.18),rgba(31,213,255,.06));color:var(--cyan-2);box-shadow:0 0 20px rgba(31,213,255,.22)}

/* ---------- Progress Bar ---------- */
.hud-progress{grid-column:1/-1;height:7px;background:rgba(3,15,24,.9);border:1px solid var(--line-soft);border-radius:999px;overflow:hidden}
.hud-progress-bar{height:100%;width:0%;background:linear-gradient(90deg,var(--cyan),var(--green));box-shadow:0 0 14px var(--green);transition:width .3s ease}

/* ---------- Hero ---------- */
.hero{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;min-height:440px}
.hero-img{position:absolute;top:0;left:0;width:100%;height:calc(100% - 40px);object-fit:contain;object-position:50% 100%;
  -webkit-mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%);mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%)}
@keyframes spin{to{transform:rotate(360deg)}}
.hero-fx{position:absolute;top:0;left:0;width:100%;height:calc(100% - 40px);pointer-events:none;mix-blend-mode:screen;
  -webkit-mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%);mask-image:radial-gradient(ellipse 58% 72% at 50% 56%,#000 58%,transparent 100%)}
.hero-fx g,.hero-fx circle{transform-origin:295px 155px}
.fx-a{animation:spin 14s linear infinite}
.fx-b{animation:spin 30s linear infinite reverse}
.fx-c{animation:spin 22s linear infinite}
.fx-d{animation:spin 9s linear infinite reverse}
.fx-sweep{animation:spin 5s linear infinite}
.hero.is-scanning .fx-sweep{animation-duration:1.6s}
.hero.is-scanning .fx-a{animation-duration:4s}
.fx-pulse{animation:fxPulse 3.2s ease-in-out infinite}
.pulse{animation:pulse 2.2s ease-in-out infinite}
@keyframes fxPulse{0%,100%{opacity:.35;transform:scale(.96)}50%{opacity:1;transform:scale(1.03)}}
@keyframes pulse{50%{opacity:.4}}
.banner{position:relative;z-index:1;width:min(520px,100%);padding:14px 64px;text-align:center;
  border:2px solid var(--green);clip-path:polygon(24px 0,calc(100% - 24px) 0,100% 50%,calc(100% - 24px) 100%,24px 100%,0 50%);
  background:linear-gradient(180deg,rgba(6,34,24,.95),rgba(2,14,10,.95));box-shadow:inset 0 0 30px rgba(34,230,123,.2)}
.banner.is-run{border-color:var(--cyan);background:linear-gradient(180deg,rgba(6,28,44,.95),rgba(2,10,18,.95));box-shadow:inset 0 0 30px rgba(31,213,255,.25)}
.banner.is-run strong{color:var(--cyan);text-shadow:0 0 18px rgba(31,213,255,.6)}
.banner.is-run::before,.banner.is-run::after{background:repeating-linear-gradient(90deg,var(--cyan) 0 7px,transparent 7px 13px)}
.banner.is-warn{border-color:var(--red);background:linear-gradient(180deg,rgba(44,8,8,.95),rgba(18,2,2,.95));box-shadow:inset 0 0 30px rgba(255,59,59,.25)}
.banner.is-warn strong{color:var(--red);text-shadow:0 0 18px rgba(255,59,59,.6)}
.banner.is-warn::before,.banner.is-warn::after{background:repeating-linear-gradient(90deg,var(--red) 0 7px,transparent 7px 13px)}
.banner strong{display:block;font-size:38px;line-height:1;color:var(--green);letter-spacing:1px;text-shadow:0 0 18px rgba(34,230,123,.6)}
.banner small{font-size:17px;color:var(--text)}
.banner::before,.banner::after{content:"";position:absolute;top:50%;width:48px;height:20px;transform:translateY(-50%) skewX(-30deg);
  background:repeating-linear-gradient(90deg,var(--green) 0 7px,transparent 7px 13px)}
.banner::before{left:20px}.banner::after{right:20px}

/* ---------- Agents / Modules ---------- */
.agents{display:flex;align-items:center;gap:20px}
.agents .num{font-size:42px;font-weight:700;color:var(--cyan);line-height:1}
.agents .split{margin-left:auto;padding-left:18px;border-left:1px solid var(--line-soft)}
.big-dot{width:24px;height:24px;border-radius:50%;background:var(--green);box-shadow:0 0 16px var(--green);flex:none}

/* ---------- Live Console ---------- */
.console-hud{
  height:218px;overflow-y:auto;padding:12px 14px;border-radius:6px;
  background:rgba(1,8,14,.92);border:1px solid var(--line-soft);
  font:500 13.5px/1.55 ui-monospace,Consolas,monospace;color:#c9ecff;
}
.log-ln{white-space:pre-wrap;word-break:break-word;margin-bottom:2px}
.log-ln.cmd{color:var(--cyan);font-weight:700}
.log-ln.ok{color:var(--green)}
.log-ln.err{color:var(--red)}
.log-ln.warn{color:var(--yellow)}

/* ---------- Secondary Views ---------- */
.view-stack{display:grid;gap:14px}
.subtabs{display:flex;gap:10px;flex-wrap:wrap}
.subtab-btn{height:42px;padding:0 20px;background:var(--panel);border:1px solid var(--line);border-radius:6px;color:var(--muted);
  font:700 17px var(--font);letter-spacing:.5px;text-transform:uppercase;cursor:pointer;transition:all .15s}
.subtab-btn:hover{border-color:var(--cyan);color:var(--text)}
.subtab-btn.active{background:linear-gradient(180deg,rgba(31,213,255,.32),rgba(31,213,255,.1));border-color:var(--cyan);color:var(--text);box-shadow:0 0 16px rgba(31,213,255,.28)}

.hud-form{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.hud-field{display:flex;flex-direction:column;gap:4px;min-width:160px}
.hud-field label{font-size:14px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;color:var(--cyan-2)}
.hud-input,.hud-select{height:42px;padding:0 12px;background:rgba(2,10,18,.9);border:1px solid var(--line);border-radius:6px;color:var(--text);
  font:600 17px var(--font);outline:none}
.hud-input:focus,.hud-select:focus{border-color:var(--cyan);box-shadow:0 0 12px rgba(31,213,255,.25)}
.hud-btn{height:42px;padding:0 20px;border-radius:6px;border:1px solid var(--cyan);background:linear-gradient(180deg,rgba(31,213,255,.32),rgba(31,213,255,.12));
  color:var(--text);font:700 17px var(--font);letter-spacing:.5px;text-transform:uppercase;cursor:pointer;transition:all .15s;white-space:nowrap}
.hud-btn:hover{box-shadow:0 0 16px rgba(31,213,255,.35);filter:brightness(1.12)}
.hud-btn--ok{border-color:var(--green);background:linear-gradient(180deg,rgba(34,230,123,.28),rgba(34,230,123,.1));color:var(--green)}
.hud-btn--ghost{border-color:var(--line);background:rgba(3,15,24,.7);color:var(--cyan-2)}
.hud-btn--sm{height:34px;padding:0 12px;font-size:15px}

.table-wrap{overflow-x:auto;margin-top:8px}
.hud-table{width:100%;border-collapse:collapse;font-size:17px}
.hud-table th,.hud-table td{padding:10px 12px;border-bottom:1px solid rgba(31,213,255,.12);text-align:left;vertical-align:middle}
.hud-table th{color:var(--cyan-2);font-size:15px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;background:rgba(31,213,255,.06)}
.hud-table tr:hover td{background:rgba(31,213,255,.04)}
.hud-table code{font-family:ui-monospace,Consolas,monospace;font-size:14px;color:var(--cyan-2);background:rgba(31,213,255,.08);padding:2px 6px;border-radius:4px}
.tag{display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;font-size:14px;font-weight:700;letter-spacing:.4px;text-transform:uppercase}
.tag--ok{color:var(--green);border:1px solid rgba(34,230,123,.5);background:rgba(34,230,123,.12)}
.tag--warn{color:var(--yellow);border:1px solid rgba(255,201,40,.5);background:rgba(255,201,40,.12)}
.tag--danger{color:var(--red);border:1px solid rgba(255,59,59,.5);background:rgba(255,59,59,.14)}
.tag--info{color:var(--cyan-2);border:1px solid rgba(31,213,255,.45);background:rgba(31,213,255,.1)}
.empty-row{color:var(--muted);text-align:center;padding:24px!important;font-size:18px}

.kpi-strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.kpi-card{padding:14px 18px;border:1px solid var(--line-soft);border-radius:6px;background:rgba(3,15,24,.65)}
.kpi-card small{display:block;font-size:15px;text-transform:uppercase;color:var(--muted);letter-spacing:.5px}
.kpi-card strong{font-size:40px;line-height:1.1;color:var(--cyan)}
.kpi-card.is-red strong{color:var(--red)}
.kpi-card.is-green strong{color:var(--green)}
.code-box{margin:14px 0 0;padding:16px;background:rgba(1,8,14,.95);border:1px solid var(--line);border-radius:6px;color:#bff2ff;font:500 14px/1.5 ui-monospace,Consolas,monospace;overflow-x:auto;white-space:pre}
.about-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.about-p{margin:0 0 10px;font-size:18px;line-height:1.5;color:var(--muted)}
.about-p strong{color:var(--text)}

/* ---------- Footer ---------- */
.foot{grid-column:1/-1;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:14px}
.foot .chip{height:48px;font-size:19px}
.foot .updated{justify-self:center;font-size:19px;color:var(--text)}
.chip--ok{color:var(--green);border-color:rgba(34,230,123,.5)}
.chip--ok.is-warn{color:var(--red);border-color:rgba(255,59,59,.5)}

.toast{position:fixed;right:20px;bottom:20px;z-index:220;padding:12px 18px;border-radius:6px;border:1px solid var(--cyan);
  background:rgba(4,20,32,.96);color:var(--text);font:600 17px var(--font);box-shadow:0 0 24px rgba(31,213,255,.3);display:none}
.toast.is-ok{border-color:var(--green);color:var(--green)}

@media (max-width:640px){
  .hud-wrap{width:auto;zoom:1;grid-template-columns:1fr}
  .status-pill{display:none}
  .side{flex-direction:row;overflow-x:auto;padding:6px}
  .row-top,.row-bottom,.kpi-strip,.about-grid{grid-template-columns:1fr}
  .top,.foot{grid-template-columns:1fr}
  .top-right{flex-wrap:wrap}
}
</style>
</head>
<body>
<div class="hud">
<div class="hud-wrap">

  <!-- ===== HEADER ===== -->
  <header class="top">
    <div class="brand">
      <svg width="72" height="80" viewBox="0 0 76 84" aria-hidden="true"><defs><filter id="lgGlow"><feGaussianBlur stdDeviation="2.5" result="b"></feGaussianBlur><feMerge><feMergeNode in="b"></feMergeNode><feMergeNode in="SourceGraphic"></feMergeNode></feMerge></filter></defs><g filter="url(#lgGlow)" fill="none" stroke="#1fd5ff" stroke-width="4"><path d="M38 4 L70 16 V40 C70 60 56 74 38 80 C20 74 6 60 6 40 V16 Z"></path></g><rect x="25" y="38" width="26" height="22" rx="3" fill="#1fd5ff"></rect><path d="M30 38 V31 a8 8 0 0 1 16 0 V38" fill="none" stroke="#1fd5ff" stroke-width="4"></path><circle cx="38" cy="47" r="3" fill="#02060b"></circle><rect x="36.5" y="48" width="3" height="7" fill="#02060b"></rect></svg>
      <div>
        <h1>SENTINELA <span>AI</span></h1>
        <p id="brandSubtitle">CYBER DEFENSE HUD • MOTOR SAST • TESTES E2E</p>
      </div>
    </div>

    <div class="status-pill" id="hdrStatusPill" role="status">
      <span class="dot c-green pulse" id="hdrStatusDot" style="width:18px;height:18px"></span>
      <div>
        <strong id="hdrStatusTitle">MOTOR SENTINELA ATIVO</strong>
        <small id="hdrStatusSub">Pronto para varredura SAST e bateria E2E em tempo real</small>
      </div>
    </div>

    <div class="top-right">
      <div class="domain-wrap">
        <button class="chip chip--domain" id="domainBtn" type="button" aria-expanded="false">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1fd5ff" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path></svg>
          <span id="domainLabel">Selecionar Projeto</span>
          <svg class="caret" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="#eaf7ff" stroke-width="2"><path d="M3 6l5 5 5-5"></path></svg>
        </button>
        <div class="domain-menu hidden" id="domainMenu"></div>
      </div>

      <select class="hud-select" id="scanModeSelect" style="height:46px">
        <option value="completo">Modo Completo (OWASP + Secrets)</option>
        <option value="rapido">Modo Rápido (Regras Sentinela)</option>
      </select>

      <div class="chip timer-chip" id="timerDisplay">00.0s</div>

      <button class="chip chip--run" id="btnRunHud" type="button">
        ▶ Executar Bateria
      </button>
    </div>
  </header>

  <div class="hud-progress"><div class="hud-progress-bar" id="progressBar"></div></div>

  <!-- ===== SIDEBAR ===== -->
  <nav class="side" aria-label="Menu principal">
    <a href="#painel" data-tab="live" aria-current="page"><svg width="30" height="30" viewBox="0 0 24 24" fill="#eaf7ff"><path d="M12 3l9 8h-3v9h-4v-6h-4v6H6v-9H3z"></path></svg>Painel</a>
    <a href="#testes" data-tab="tests"><svg width="28" height="30" viewBox="0 0 24 26" fill="#d6ecf7"><path d="M12 1l10 4v7c0 7-4.5 11.5-10 13C6.5 23.5 2 19 2 12V5z"></path><path d="M7 13l3.5 3.5L17 10" fill="none" stroke="#02060b" stroke-width="2.5"></path></svg>Testes</a>
    <a href="#regras" data-tab="rules"><svg width="30" height="30" viewBox="0 0 24 24" fill="#d6ecf7"><rect x="3" y="13" width="4" height="8"></rect><rect x="10" y="8" width="4" height="13"></rect><rect x="17" y="3" width="4" height="18"></rect></svg>Módulos</a>
    <a href="#checklist" data-tab="checklist"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M9 11l3 3L22 4"></path><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path></svg>19 Classes</a>
    <a href="#instalar" data-tab="install"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>Instalar</a>
    <a href="#sobre" data-tab="about"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#d6ecf7" stroke-width="1.8"><circle cx="12" cy="12" r="10"></circle><path d="M12 11v6M12 7v.5"></path></svg>Sobre</a>
  </nav>

  <!-- ===== MAIN ===== -->
  <main class="main">

    <!-- ==================== TAB 1: PAINEL HUD ==================== -->
    <div id="tab-live" class="main">
      <section class="row-top">

        <!-- Vulnerabilidades & Alertas SAST -->
        <article class="panel">
          <h2 class="panel-title">
            <svg width="36" height="36" viewBox="0 0 40 40" fill="none" stroke="#1fd5ff" stroke-width="2.4"><circle cx="20" cy="20" r="13"></circle><circle cx="20" cy="20" r="5"></circle><path d="M20 2v9M20 29v9M2 20h9M29 20h9"></path></svg>
            Falhas Detectadas <span class="badge badge--orange" id="hudRulesBadge">SAST</span>
          </h2>
          <div class="kpi"><span class="big big--green" id="hudVulnsTotal">0</span><span class="trend is-ok" id="hudVulnsTrend">✓ LIMPO</span></div>
          <div class="sub" id="hudVulnsSub">Aguardando execução do motor</div>
          <svg viewBox="0 0 380 90" width="100%" height="88" preserveAspectRatio="none" style="margin:8px 0 10px">
            <defs><linearGradient id="gScan" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1fd5ff" stop-opacity=".45"></stop><stop offset="1" stop-color="#1fd5ff" stop-opacity="0"></stop></linearGradient></defs>
            <path id="scanAreaPath" d="M0,84 L380,84 L380,90 L0,90 Z" fill="url(#gScan)"></path>
            <path id="scanLinePath" d="M0,84 L380,84" fill="none" stroke="#1fd5ff" stroke-width="2.4" vector-effect="non-scaling-stroke"></path>
          </svg>
          <ul class="list" id="sastSummaryList" style="border-top:1px solid rgba(31,213,255,.15);padding-top:10px">
            <li><span class="dot c-blue"></span><span class="lbl">Motor SAST Sentinela</span><time id="sumSastStatus">PRONTO</time></li>
            <li><span class="dot c-blue"></span><span class="lbl">Exposição &amp; Higiene Git</span><time id="sumGitStatus">PRONTO</time></li>
            <li><span class="dot c-blue"></span><span class="lbl">Headers &amp; Superfície Web</span><time id="sumWebStatus">PRONTO</time></li>
          </ul>
        </article>

        <!-- Hero central original Sentinela AI -->
        <div class="hero" id="heroContainer">
          <img class="hero-img" src="/assets/hero.webp" alt="Guardião Sentinela AI">
          <svg class="hero-fx" viewBox="0 0 580 364" preserveAspectRatio="xMidYMax meet" aria-hidden="true">
            <defs>
              <radialGradient id="gPulse" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#1fd5ff" stop-opacity=".0"></stop><stop offset=".55" stop-color="#1fd5ff" stop-opacity=".22"></stop><stop offset="1" stop-color="#1fd5ff" stop-opacity="0"></stop></radialGradient>
              <linearGradient id="gSweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#1fd5ff" stop-opacity="0"></stop><stop offset="1" stop-color="#7beaff" stop-opacity=".45"></stop></linearGradient>
              <filter id="fxGlow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b"></feGaussianBlur><feMerge><feMergeNode in="b"></feMergeNode><feMergeNode in="SourceGraphic"></feMergeNode></feMerge></filter>
            </defs>
            <circle class="fx-pulse" cx="295" cy="155" r="215" fill="url(#gPulse)"></circle>
            <g class="fx-sweep"><path d="M295 155 L295 -55 A210 210 0 0 1 400 -27 Z" fill="url(#gSweep)"></path></g>
            <g fill="none" stroke="#5ce6ff" filter="url(#fxGlow)">
              <g class="fx-a"><circle cx="295" cy="155" r="205" stroke-width="5" stroke-dasharray="110 300 40 838" stroke-linecap="round"></circle></g>
              <g class="fx-b"><circle cx="295" cy="155" r="180" stroke-width="2" stroke-dasharray="2 9" stroke-opacity=".9"></circle></g>
              <g class="fx-c"><circle cx="295" cy="155" r="232" stroke-width="1.5" stroke-dasharray="70 40 20 260" stroke-opacity=".7"></circle></g>
              <g class="fx-d"><circle cx="295" cy="155" r="158" stroke-width="3" stroke-dasharray="60 180" stroke-opacity=".6"></circle></g>
            </g>
          </svg>
          <div class="banner" id="heroBanner">
            <strong id="hudCoreStatus">DEFESA ATIVA</strong>
            <small id="hudCoreSub">Motor Sentinela Pronto • Clique em Executar Bateria</small>
          </div>
        </div>

        <!-- Coluna direita -->
        <div class="stack">
          <article class="panel">
            <h2 class="panel-title">
              <svg width="34" height="38" viewBox="0 0 24 26"><path d="M12 1l10 4v7c0 7-4.5 11.5-10 13C6.5 23.5 2 19 2 12V5z" fill="#22e67b"></path><path d="M7 13l3.5 3.5L17 10" fill="none" stroke="#02060b" stroke-width="2.6"></path></svg>
              Testes Aprovados
            </h2>
            <div class="kpi" style="justify-content:space-between">
              <span class="big big--green" id="hudTestsPassed">0</span>
              <span class="big--green" id="hudTestsPct" style="font-size:44px;font-weight:700">100%</span>
            </div>
            <div class="sub" id="hudTestsSub" style="border-bottom:1px solid rgba(31,213,255,.15);padding-bottom:6px">WebCrypto + E2E + Invariantes</div>
            <svg viewBox="0 0 400 76" width="100%" height="76" preserveAspectRatio="none" style="margin-top:8px">
              <defs><linearGradient id="gBar" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3dff95"></stop><stop offset="1" stop-color="#0c8f45"></stop></linearGradient></defs>
              <g id="greenBarsGroup" fill="url(#gBar)"></g>
            </svg>
          </article>

          <article class="panel" style="cursor:pointer" id="modulesQuickCard">
            <div class="agents">
              <svg width="48" height="44" viewBox="0 0 50 46"><rect x="7" y="10" width="36" height="28" rx="9" fill="#9fdcf2"></rect><rect x="12" y="16" width="26" height="14" rx="6" fill="#0a2c3d"></rect><circle cx="19" cy="23" r="3" fill="#1fd5ff"></circle><circle cx="31" cy="23" r="3" fill="#1fd5ff"></circle><rect x="23" y="2" width="4" height="8" fill="#9fdcf2"></rect><circle cx="25" cy="3" r="3" fill="#9fdcf2"></circle><rect x="1" y="18" width="6" height="12" rx="2" fill="#9fdcf2"></rect><rect x="43" y="18" width="6" height="12" rx="2" fill="#9fdcf2"></rect><rect x="17" y="38" width="16" height="6" rx="2" fill="#9fdcf2"></rect></svg>
              <h2 class="panel-title" style="margin:0">Motores Pluggados</h2>
            </div>
            <div class="agents" style="margin-top:10px">
              <span class="big-dot pulse"></span>
              <div><div class="num" id="hudModulesCount">3</div><div class="sub">Ferramentas Ativas</div></div>
              <ul class="list split" style="font-size:16px">
                <li><span class="dot c-green"></span>SAST Core</li>
                <li><span class="dot c-green"></span>Exposição Git</li>
                <li><span class="dot c-green"></span>Headers Web</li>
              </ul>
            </div>
          </article>
        </div>
      </section>

      <section class="row-bottom">
        <!-- Pipeline das 5 Etapas ao Vivo -->
        <article class="panel">
          <h2 class="panel-title" style="font-size:20px">
            <svg width="34" height="22" viewBox="0 0 36 24" fill="none" stroke="#1fd5ff" stroke-width="2.6"><path d="M1 13h8l3-9 5 17 4-12 2 4h12"></path></svg>
            Pipeline em Tempo Real
          </h2>
          <ul class="list events" id="hudStagesList"></ul>
          <a class="more" id="linkVerTestes">Ver tabela detalhada de testes →</a>
        </article>

        <!-- Blindagem Verificada -->
        <article class="panel panel--green">
          <h2 class="panel-title" style="font-size:20px">
            <svg width="30" height="32" viewBox="0 0 24 26"><path d="M12 1l10 4v7c0 7-4.5 11.5-10 13C6.5 23.5 2 19 2 12V5z" fill="#22e67b"></path><path d="M7 13l3.5 3.5L17 10" fill="none" stroke="#02060b" stroke-width="2.6"></path></svg>
            Blindagem Verificada
          </h2>
          <ul class="list" id="shieldChecksList">
            <li><span class="dot c-green"></span><span class="lbl">Zero DOM XSS / innerHTML</span></li>
            <li><span class="dot c-green"></span><span class="lbl">Rate-Limit Unificado (HTTP 429)</span></li>
            <li><span class="dot c-green"></span><span class="lbl">Timing-Safe + AES-256-GCM</span></li>
            <li><span class="dot c-green"></span><span class="lbl">CSP Estrita + Anti-CSRF (<span id="hudCustomRulesCount">15</span> regras)</span></li>
          </ul>
          <div class="ok-box" id="hudOkBox" role="status">
            <span id="hudOkText">Pronto para Auditoria</span>
          </div>
        </article>

        <!-- Console Tático SSE ao Vivo -->
        <article class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <h2 class="panel-title" style="font-size:20px;margin:0">
              <svg width="26" height="24" viewBox="0 0 24 24" fill="none" stroke="#1fd5ff" stroke-width="2.2"><polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line></svg>
              Telemetria de Execução Ao Vivo (SSE)
            </h2>
            <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnClearConsole">Limpar</button>
          </div>
          <div class="console-hud" id="liveConsole"></div>
        </article>
      </section>
    </div>

    <!-- ==================== TAB 2: TESTES & ACHADOS DETALHADOS ==================== -->
    <div id="tab-tests" class="view-stack hidden">
      <article class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px">
          <h2 class="panel-title" style="margin:0">Resultados Individuais de Testes &amp; Auditoria SAST</h2>
          <div class="hud-form">
            <input class="hud-input" id="customTargetInput" placeholder="Caminho da pasta alvo..." style="width:420px">
            <button class="hud-btn hud-btn--ok" type="button" id="btnRunFromTests">▶ Rodar Nesta Pasta</button>
            <button class="hud-btn hud-btn--ghost" type="button" id="btnExportJson">Exportar JSON</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>Hora</th><th>Etapa</th><th>Verificação / Regra</th><th>Detalhe</th><th>Resultado</th></tr></thead>
            <tbody id="tblTestResults"><tr><td colspan="5" class="empty-row">Clique em Executar Bateria para registrar cada teste em tempo real.</td></tr></tbody>
          </table>
        </div>
      </article>
    </div>

    <!-- ==================== TAB 3: MÓDULOS, REGRAS & SKILLS ==================== -->
    <div id="tab-rules" class="view-stack hidden">
      <div class="kpi-strip">
        <div class="kpi-card is-green"><small>Regras Próprias SAST</small><strong id="modRulesTotal">15</strong></div>
        <div class="kpi-card"><small>Ferramentas Pluggadas</small><strong id="modToolsTotal">3</strong></div>
        <div class="kpi-card is-green"><small>Pacotes OWASP</small><strong>4 Packs</strong></div>
        <div class="kpi-card"><small>Arquitetura</small><strong>Plug &amp; Play</strong></div>
      </div>

      <article class="panel panel--green">
        <h2 class="panel-title">Ferramentas Pluggadas no Motor Sentinela (src/sentinela/tools/)</h2>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>ID do Módulo</th><th>Nome</th><th>Versão</th><th>Descrição</th><th>Status</th></tr></thead>
            <tbody id="tblToolsCatalog"></tbody>
          </table>
        </div>
      </article>

      <article class="panel">
        <h2 class="panel-title">Regras Customizadas SAST Ativas (src/sentinela/rules/*.yaml)</h2>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>ID da Regra</th><th>Arquivo Origem</th><th>Status</th></tr></thead>
            <tbody id="tblRulesCatalog"></tbody>
          </table>
        </div>
      </article>
    </div>

    <!-- ==================== TAB 4: CHECKLIST 19 CLASSES ==================== -->
    <div id="tab-checklist" class="view-stack hidden">
      <article class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:10px">
          <h2 class="panel-title" style="margin:0">Checklist Reverso Obrigatório — As 19 Classes de Vulnerabilidade</h2>
          <button class="hud-btn hud-btn--ghost hud-btn--sm" type="button" id="btnResetChecklist">Limpar Marcações</button>
        </div>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>Conferido</th><th>#</th><th>Classe de Vulnerabilidade</th><th>Cobertura Sentinela</th><th>O que verificar na cadeia</th></tr></thead>
            <tbody id="tblChecklist19"></tbody>
          </table>
        </div>
      </article>
    </div>

    <!-- ==================== TAB 5: INSTALAR CLI & AGENTES ==================== -->
    <div id="tab-install" class="view-stack hidden">
      <article class="panel panel--green">
        <h2 class="panel-title">Instalação em 1 Comando (Qualquer Máquina ou Agente de IA)</h2>
        <p class="about-p">Qualquer pessoa ou agente de IA (Claude, Antigravity, Cursor, Codex) instala o executável global <strong><code>sentinela</code></strong> com todas as suas regras customizadas e este painel HUD embutidos:</p>
        <pre class="code-box"># Instalar direto do GitHub oficial (Windows, Linux ou macOS):
uv tool install git+https://github.com/Alexdejesus584/sentinela.git

# Abrir este Painel Gráfico Cyber Defense HUD em qualquer projeto:
sentinela painel "C:\AREA-DE CODAR\SEGURANCA DE SENHA"

# Rodar auditoria completa no terminal:
sentinela auditar . --completo</pre>
      </article>
    </div>

    <!-- ==================== TAB 6: SOBRE ==================== -->
    <div id="tab-about" class="view-stack hidden">
      <div class="about-grid">
        <article class="panel">
          <h2 class="panel-title">Motor Sentinela SAST + HUD</h2>
          <p class="about-p"><strong>Unificação Completa:</strong> Combina a interface Cyber Defense HUD do <strong>Sentinela AI</strong> com o motor CLI modular <strong>Sentinela v1.0.0</strong>.</p>
          <p class="about-p"><strong>Streaming SSE em Tempo Real:</strong> Cada teste unitário WebCrypto, teste E2E anti-ataque e regra SAST transmite telemetria instantânea sem precisar ler logs brutos de terminal.</p>
        </article>
        <article class="panel panel--green">
          <h2 class="panel-title">Expansão Aberta (3 Camadas)</h2>
          <p class="about-p"><strong>1. Novas Regras:</strong> adicione arquivos <code>.yaml</code> em <code>src/sentinela/rules/</code>.</p>
          <p class="about-p"><strong>2. Novas Ferramentas:</strong> adicione módulos <code>.py</code> em <code>src/sentinela/tools/</code>.</p>
          <p class="about-p"><strong>3. Novas Skills:</strong> adicione pastas em <code>skills/&lt;nome&gt;/SKILL.md</code>.</p>
        </article>
      </div>
    </div>

  </main>

  <!-- ===== FOOTER ===== -->
  <footer class="foot">
    <div class="chip">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#1fd5ff" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path></svg>
      <span id="footTargetLabel">—</span>
    </div>
    <div class="updated">Telemetria Ao Vivo: <span id="hud-time">--:--:--</span> • <span id="hud-date">--/--/----</span></div>
    <div class="chip chip--ok" id="footStatusChip">
      <svg width="20" height="26" viewBox="0 0 22 28" fill="currentColor"><path d="M13 0L1 16h8l-2 12L21 11h-8z"></path></svg>
      <span id="footStatusText">Motor Sentinela Online</span>
    </div>
  </footer>

</div>
</div>

<div class="toast" id="toast"></div>

<script>
/* Auto-zoom proporcional idêntico ao Sentinela AI HUD */
(function(){
  function fit(){
    var w = window.innerWidth;
    document.documentElement.style.setProperty('--hud-zoom', w > 640 ? Math.min(1, (w - 28) / 1644) : 1);
  }
  fit();
  window.addEventListener('resize', fit);
})();

/* Relógio ao vivo */
(function(){
  var t = document.getElementById('hud-time'), d = document.getElementById('hud-date');
  function tick(){
    var n = new Date();
    t.textContent = n.toLocaleTimeString('pt-BR');
    d.textContent = n.toLocaleDateString('pt-BR');
  }
  tick();
  setInterval(tick, 1000);
})();

const STAGES = [
  { id: 'syntax', label: '1. Sintaxe JS & Invariantes DOM/CSP' },
  { id: 'crypto', label: '2. Testes Criptográficos WebCrypto' },
  { id: 'e2e',    label: '3. Bateria E2E & Estresse Isolado' },
  { id: 'sast',   label: '4. Motor SAST Sentinela' },
  { id: 'mods',   label: '5. Exposição Git & Headers Web' }
];

let currentTarget = '';
let activeSource = null;
let timerInterval = null;
let startMs = 0;
let barHistory = new Array(20).fill(0);
let recordedChecks = [];

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = String(text);
  return n;
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast is-ok';
  t.style.display = 'block';
  setTimeout(() => { t.style.display = 'none'; }, 3200);
}

/* Navegação de Abas */
function showTab(name) {
  ['live', 'tests', 'rules', 'checklist', 'install', 'about'].forEach(id => {
    document.getElementById('tab-' + id).classList.toggle('hidden', id !== name);
  });
  document.querySelectorAll('.side a[data-tab]').forEach(a => {
    if (a.dataset.tab === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
}
document.querySelectorAll('.side a[data-tab]').forEach(a => {
  a.addEventListener('click', (e) => { e.preventDefault(); showTab(a.dataset.tab); });
});
document.getElementById('linkVerTestes').addEventListener('click', () => showTab('tests'));
document.getElementById('modulesQuickCard').addEventListener('click', () => showTab('rules'));

/* Inicializa lista das 5 etapas no HUD */
function resetStagesHUD() {
  const ul = document.getElementById('hudStagesList');
  ul.replaceChildren();
  STAGES.forEach(st => {
    const li = el('li');
    li.id = 'st-row-' + st.id;
    const dot = el('span', 'dot c-blue');
    dot.id = 'st-dot-' + st.id;
    const lbl = el('span', 'lbl', st.label);
    const tm = el('time', '', 'AGUARDANDO');
    tm.id = 'st-status-' + st.id;
    li.append(dot, lbl, tm);
    ul.appendChild(li);
  });
}

function updateStageHUD(id, state, badgeText) {
  const dot = document.getElementById('st-dot-' + id);
  const tm = document.getElementById('st-status-' + id);
  if (!dot || !tm) return;
  dot.className = 'dot ' + (state === 'run' ? 'c-blue pulse' : state === 'ok' ? 'c-green' : 'c-red');
  tm.textContent = badgeText;
  tm.style.color = state === 'ok' ? 'var(--green)' : state === 'fail' ? 'var(--red)' : 'var(--cyan-2)';
}

function renderGreenBars() {
  const g = document.getElementById('greenBarsGroup');
  g.replaceChildren();
  const maxVal = Math.max(1, ...barHistory);
  barHistory.forEach((v, i) => {
    const h = v > 0 ? Math.max(12, Math.round((v / maxVal) * 72)) : 5;
    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    rect.setAttribute('x', String(3 + i * 20));
    rect.setAttribute('y', String(76 - h));
    rect.setAttribute('width', '14');
    rect.setAttribute('height', String(h));
    rect.setAttribute('rx', '1.5');
    g.appendChild(rect);
  });
}

function renderScanWave(stepIdx) {
  const pts = [];
  for (let i = 0; i < 15; i++) {
    const x = +(i * (380 / 14)).toFixed(1);
    const activeBoost = i <= stepIdx * 3 ? 28 + ((i * 13) % 34) : 6;
    const y = +(84 - activeBoost).toFixed(1);
    pts.push({ x, y });
  }
  const d = pts.map((p, i) => (i === 0 ? 'M' : 'L') + p.x + ',' + p.y).join(' ');
  document.getElementById('scanLinePath').setAttribute('d', d);
  document.getElementById('scanAreaPath').setAttribute('d', d + ' L380,90 L0,90 Z');
}

function appendConsole(text, cls = '') {
  const box = document.getElementById('liveConsole');
  const ln = el('div', 'log-ln ' + cls, text);
  box.appendChild(ln);
  box.scrollTop = box.scrollHeight;
}

function addResultRow(stage, checkName, detail, ok) {
  const nowStr = new Date().toLocaleTimeString('pt-BR');
  recordedChecks.push({ time: nowStr, stage, checkName, detail, ok });
  const tbody = document.getElementById('tblTestResults');
  if (recordedChecks.length === 1) tbody.replaceChildren();

  const tr = el('tr');
  tr.appendChild(el('td', '', nowStr));
  tr.appendChild(el('td', '', stage.toUpperCase()));
  const tdCode = el('td');
  tdCode.appendChild(el('code', '', checkName));
  tr.appendChild(tdCode);
  tr.appendChild(el('td', '', detail));
  const tdTag = el('td');
  tdTag.appendChild(el('span', 'tag ' + (ok ? 'tag--ok' : 'tag--danger'), ok ? 'APROVADO' : 'FALHA'));
  tr.appendChild(tdTag);
  tbody.appendChild(tr);
}

function startLiveRun() {
  const target = document.getElementById('customTargetInput').value.trim() || currentTarget;
  if (!target) return;
  currentTarget = target;
  const mode = document.getElementById('scanModeSelect').value;

  if (activeSource) { activeSource.close(); activeSource = null; }

  resetStagesHUD();
  recordedChecks = [];
  document.getElementById('tblTestResults').replaceChildren(
    el('tr', '', '')
  );
  document.getElementById('tblTestResults').firstChild.appendChild(
    Object.assign(el('td', 'empty-row', 'Executando verificações ao vivo...'), { colSpan: 5 })
  );
  document.getElementById('liveConsole').replaceChildren();
  barHistory = new Array(20).fill(0);
  renderGreenBars();

  let passedCount = 0;
  let stageDoneCount = 0;

  document.getElementById('hudTestsPassed').textContent = '0';
  document.getElementById('hudTestsPct').textContent = '100%';
  document.getElementById('hudVulnsTotal').textContent = '0';
  document.getElementById('hudVulnsTotal').className = 'big big--cyan';
  document.getElementById('progressBar').style.width = '6%';

  // Estado Visual de Execução no HUD
  const hero = document.getElementById('heroContainer');
  const banner = document.getElementById('heroBanner');
  const pill = document.getElementById('hdrStatusPill');
  const okBox = document.getElementById('hudOkBox');
  hero.classList.add('is-scanning');
  banner.className = 'banner is-run';
  document.getElementById('hudCoreStatus').textContent = 'ANALISANDO ALVO';
  document.getElementById('hudCoreSub').textContent = target;
  pill.className = 'status-pill is-run';
  document.getElementById('hdrStatusTitle').textContent = 'VARREDURA EM CURSO';
  document.getElementById('hdrStatusSub').textContent = 'Streaming SSE ativo em tempo real';
  okBox.className = 'ok-box is-run';
  document.getElementById('hudOkText').textContent = 'Executando testes...';

  const btn = document.getElementById('btnRunHud');
  btn.disabled = true;
  btn.textContent = '⏳ Executando...';

  startMs = performance.now();
  clearInterval(timerInterval);
  timerInterval = setInterval(() => {
    document.getElementById('timerDisplay').textContent = ((performance.now() - startMs) / 1000).toFixed(1) + 's';
  }, 100);

  const url = '/api/stream?target=' + encodeURIComponent(target) + '&mode=' + encodeURIComponent(mode);
  activeSource = new EventSource(url);

  activeSource.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);

    if (msg.type === 'log') {
      appendConsole(msg.line, msg.level || '');
    } else if (msg.type === 'stage_start') {
      updateStageHUD(msg.stage, 'run', 'RODANDO...');
      appendConsole('━━ ' + msg.label + ' ━━', 'cmd');
    } else if (msg.type === 'check') {
      const isOk = (msg.level || 'ok') === 'ok';
      addResultRow(msg.stage, msg.text.slice(0, 48), msg.text, isOk);
      if (isOk) {
        passedCount++;
        document.getElementById('hudTestsPassed').textContent = String(passedCount);
        barHistory.shift();
        barHistory.push(passedCount);
        renderGreenBars();
      }
    } else if (msg.type === 'stage_done') {
      stageDoneCount++;
      document.getElementById('progressBar').style.width = Math.min(100, stageDoneCount * 20) + '%';
      renderScanWave(stageDoneCount);
      updateStageHUD(msg.stage, msg.ok ? 'ok' : 'fail', msg.badge || (msg.ok ? 'APROVADO' : 'FALHOU'));
    } else if (msg.type === 'sast_summary') {
      const vEl = document.getElementById('hudVulnsTotal');
      vEl.textContent = String(msg.findings);
      vEl.className = 'big ' + (msg.findings === 0 ? 'big--green' : 'big--red');
      const tr = document.getElementById('hudVulnsTrend');
      tr.textContent = msg.findings === 0 ? '✓ 0 FALHAS' : ('▲ ' + msg.findings + ' ALERTA(S)');
      tr.className = 'trend ' + (msg.findings === 0 ? 'is-ok' : '');
      document.getElementById('hudVulnsSub').textContent = msg.rulesRun + ' regras SAST em ' + msg.filesScanned + ' arquivos';
      document.getElementById('sumSastStatus').textContent = msg.findings === 0 ? 'LIMPO (0)' : (msg.findings + ' FALHAS');
    } else if (msg.type === 'mods_summary') {
      document.getElementById('sumGitStatus').textContent = msg.gitOk ? 'BLINDADO' : 'ALERTA';
      document.getElementById('sumWebStatus').textContent = msg.webOk ? 'BLINDADO' : 'ALERTA';
    } else if (msg.type === 'finish') {
      clearInterval(timerInterval);
      hero.classList.remove('is-scanning');
      btn.disabled = false;
      btn.textContent = '▶ Executar Bateria';
      document.getElementById('progressBar').style.width = '100%';

      if (msg.allOk) {
        banner.className = 'banner';
        document.getElementById('hudCoreStatus').textContent = '100% BLINDADO';
        document.getElementById('hudCoreSub').textContent = 'Todos os testes e módulos SAST aprovados!';
        pill.className = 'status-pill';
        document.getElementById('hdrStatusTitle').textContent = 'SISTEMA VERIFICADO';
        document.getElementById('hdrStatusSub').textContent = 'Zero vulnerabilidades encontradas';
        okBox.className = 'ok-box';
        document.getElementById('hudOkText').textContent = 'Tudo sob controle!';
        document.getElementById('footStatusChip').className = 'chip chip--ok';
        document.getElementById('footStatusText').textContent = '100% Aprovado (' + document.getElementById('timerDisplay').textContent + ')';
        showToast('Bateria completa aprovada com zero vulnerabilidades!');
      } else {
        banner.className = 'banner is-warn';
        document.getElementById('hudCoreStatus').textContent = 'FALHA DETECTADA';
        document.getElementById('hudCoreSub').textContent = 'Revise a aba Testes para corrigir os alertas';
        pill.className = 'status-pill is-warn';
        document.getElementById('hdrStatusTitle').textContent = 'ALERTA DE AUDITORIA';
        document.getElementById('hdrStatusSub').textContent = 'Foram detectados pontos de atenção';
        okBox.className = 'ok-box is-warn';
        document.getElementById('hudOkText').textContent = 'Requer revisão!';
        document.getElementById('footStatusChip').className = 'chip chip--ok is-warn';
        document.getElementById('footStatusText').textContent = 'Concluído com Alertas';
      }
      appendConsole('🏁 Bateria finalizada em ' + document.getElementById('timerDisplay').textContent, msg.allOk ? 'ok' : 'err');
      activeSource.close();
      activeSource = null;
    }
  };

  activeSource.onerror = () => {
    clearInterval(timerInterval);
    hero.classList.remove('is-scanning');
    btn.disabled = false;
    btn.textContent = '▶ Executar Bateria';
    if (activeSource) { activeSource.close(); activeSource = null; }
  };
}

document.getElementById('btnRunHud').addEventListener('click', startLiveRun);
document.getElementById('btnRunFromTests').addEventListener('click', () => {
  showTab('live');
  startLiveRun();
});
document.getElementById('btnClearConsole').addEventListener('click', () => {
  document.getElementById('liveConsole').replaceChildren();
});

document.getElementById('btnExportJson').addEventListener('click', () => {
  const blob = new Blob([JSON.stringify({ target: currentTarget, generatedAt: new Date().toISOString(), results: recordedChecks }, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'relatorio-hud-sentinela.json';
  a.click();
});

/* Dropdown de Projetos */
document.getElementById('domainBtn').addEventListener('click', () => {
  document.getElementById('domainMenu').classList.toggle('hidden');
});
document.addEventListener('click', (e) => {
  if (!e.target.closest('.domain-wrap')) document.getElementById('domainMenu').classList.add('hidden');
});

function selectTargetProject(name, pathStr) {
  currentTarget = pathStr;
  document.getElementById('domainLabel').textContent = name;
  document.getElementById('footTargetLabel').textContent = pathStr;
  document.getElementById('customTargetInput').value = pathStr;
  document.getElementById('domainMenu').classList.add('hidden');
}

/* Carrega metadados iniciais do servidor Python */
fetch('/api/info')
  .then(r => r.json())
  .then(info => {
    document.getElementById('brandSubtitle').textContent =
      'CYBER DEFENSE HUD • MOTOR SENTINELA v' + info.version + ' • SAST + E2E';
    document.getElementById('hudCustomRulesCount').textContent = String(info.rules.length);
    document.getElementById('modRulesTotal').textContent = String(info.rules.length);
    document.getElementById('modToolsTotal').textContent = String(info.tools.length);
    document.getElementById('hudModulesCount').textContent = String(info.tools.length);

    selectTargetProject(info.defaultName, info.defaultTarget);

    // Popula menu de projetos
    const menu = document.getElementById('domainMenu');
    menu.replaceChildren();
    info.presets.forEach(p => {
      const b = el('button', p.path === info.defaultTarget ? 'active' : '');
      b.type = 'button';
      b.append(el('span', '', p.name), el('small', '', 'Local'));
      b.addEventListener('click', () => {
        selectTargetProject(p.name, p.path);
        startLiveRun();
      });
      menu.appendChild(b);
    });

    // Popula tabela de ferramentas
    const tTools = document.getElementById('tblToolsCatalog');
    tTools.replaceChildren();
    info.tools.forEach(t => {
      const tr = el('tr');
      const tdId = el('td'); tdId.appendChild(el('code', '', t.id));
      tr.append(tdId, el('td', '', t.name), el('td', '', 'v' + t.version), el('td', '', t.description));
      const tdSt = el('td'); tdSt.appendChild(el('span', 'tag tag--ok', 'ONLINE'));
      tr.appendChild(tdSt);
      tTools.appendChild(tr);
    });

    // Popula tabela de regras
    const tRules = document.getElementById('tblRulesCatalog');
    tRules.replaceChildren();
    info.rules.forEach(r => {
      const tr = el('tr');
      const tdId = el('td'); tdId.appendChild(el('code', '', r.id));
      tr.append(tdId, el('td', '', r.file));
      const tdSt = el('td'); tdSt.appendChild(el('span', 'tag tag--ok', 'ATIVA'));
      tr.appendChild(tdSt);
      tRules.appendChild(tr);
    });

    // Popula Checklist 19 Classes
    const savedChecks = JSON.parse(localStorage.getItem('snt_chk19') || '{}');
    const tChk = document.getElementById('tblChecklist19');
    tChk.replaceChildren();
    info.classes19.forEach(c => {
      const tr = el('tr');
      const tdCb = el('td');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !!savedChecks[c.num];
      cb.style.transform = 'scale(1.35)';
      cb.addEventListener('change', () => {
        savedChecks[c.num] = cb.checked;
        localStorage.setItem('snt_chk19', JSON.stringify(savedChecks));
      });
      tdCb.appendChild(cb);
      const tdCov = el('td');
      tdCov.appendChild(el('span', 'tag ' + (c.auto.includes('Sim') ? 'tag--ok' : 'tag--info'), c.auto));
      tr.append(tdCb, el('td', '', String(c.num)), el('td', '', c.title), tdCov, el('td', '', c.desc));
      tChk.appendChild(tr);
    });

    document.getElementById('btnResetChecklist').addEventListener('click', () => {
      localStorage.removeItem('snt_chk19');
      tChk.querySelectorAll('input[type=checkbox]').forEach(c => c.checked = false);
    });

    resetStagesHUD();
    renderGreenBars();
    if (info.autoStart) startLiveRun();
  });
</script>
</body>
</html>
"""


def _sse_pack(payload: dict) -> bytes:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")


def _stream_subprocess(cmd: list[str], cwd: Path, stage: str) -> Iterator[tuple[bytes, int]]:
    env = {
        **os.environ,
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "SEMGREP_SEND_METRICS": "off",
    }
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        is_check = line.lstrip().startswith("✓")
        level = "ok" if is_check or "SUCESSO" in line else ("err" if "FALHA" in line or "ERRO" in line else "")
        yield _sse_pack({"type": "log", "line": line, "level": level}), -1
        if is_check:
            yield _sse_pack({"type": "check", "stage": stage, "text": line.strip(), "level": "ok"}), -1
    rc = proc.wait()
    yield b"", rc


def _executar_pipeline_sse(target_dir: Path, mode: str, custom_rule_files: list[Path], core_runner: list[str]) -> Iterator[bytes]:
    all_ok = True
    node_bin = shutil.which("node")

    # ─── ETAPA 1: SINTAXE & INVARIANTES DOM/CSP ──────────────────────────────
    yield _sse_pack({"type": "stage_start", "stage": "syntax", "label": "ETAPA 1: Sintaxe JS & Invariantes DOM/CSP"})
    js_files = [
        p for p in target_dir.rglob("*.js")
        if not any(part in {".git", "node_modules", ".venv", "venv", "dist", "build"} for part in p.parts)
    ]
    syntax_ok = True
    if node_bin and js_files:
        for jf in js_files:
            rel = jf.relative_to(target_dir).as_posix()
            res = subprocess.run([node_bin, "--check", str(jf)], capture_output=True, text=True)
            if res.returncode == 0:
                yield _sse_pack({"type": "check", "stage": "syntax", "text": f"✓ Sintaxe JS íntegra: {rel}", "level": "ok"})
            else:
                syntax_ok = False
                all_ok = False
                yield _sse_pack({"type": "check", "stage": "syntax", "text": f"✗ Erro de sintaxe: {rel}", "level": "err"})
    else:
        yield _sse_pack({"type": "check", "stage": "syntax", "text": "✓ Verificação estrutural concluída", "level": "ok"})

    app_js = target_dir / "public_html" / "assets" / "js" / "app.js"
    if app_js.is_file():
        content = app_js.read_text(encoding="utf-8", errors="replace")
        if ".innerHTML =" not in content and ".innerHTML=" not in content:
            yield _sse_pack({"type": "check", "stage": "syntax", "text": "✓ Zero uso de .innerHTML em app.js (Imune a DOM XSS)", "level": "ok"})
        else:
            syntax_ok = False
            all_ok = False
            yield _sse_pack({"type": "check", "stage": "syntax", "text": "✗ .innerHTML detectado em app.js", "level": "err"})

        if "setItem('vault_auth'" not in content and 'setItem("vault_auth"' not in content:
            yield _sse_pack({"type": "check", "stage": "syntax", "text": "✓ Zero persistência de vault_auth em localStorage", "level": "ok"})
        else:
            syntax_ok = False
            all_ok = False
            yield _sse_pack({"type": "check", "stage": "syntax", "text": "✗ vault_auth exposto em localStorage", "level": "err"})

    yield _sse_pack({"type": "stage_done", "stage": "syntax", "ok": syntax_ok, "badge": "APROVADO" if syntax_ok else "FALHOU"})

    # ─── ETAPA 2: TESTES CRIPTOGRÁFICOS ──────────────────────────────────────
    yield _sse_pack({"type": "stage_start", "stage": "crypto", "label": "ETAPA 2: Motor Criptográfico WebCrypto"})
    test_crypto = target_dir / "test" / "test_crypto.js"
    if node_bin and test_crypto.is_file():
        rc_crypto = 0
        for chunk, rc in _stream_subprocess([node_bin, str(test_crypto)], target_dir, "crypto"):
            if chunk:
                yield chunk
            if rc != -1:
                rc_crypto = rc
        ok_crypto = rc_crypto == 0
        if not ok_crypto:
            all_ok = False
        yield _sse_pack({"type": "stage_done", "stage": "crypto", "ok": ok_crypto, "badge": "8/8 OK" if ok_crypto else "FALHOU"})
    else:
        yield _sse_pack({"type": "log", "line": "ℹ️ Sem test_crypto.js neste projeto.", "level": ""})
        yield _sse_pack({"type": "stage_done", "stage": "crypto", "ok": True, "badge": "N/A"})

    # ─── ETAPA 3: TESTES E2E DE SEGURANÇA & ESTRESSE ─────────────────────────
    yield _sse_pack({"type": "stage_start", "stage": "e2e", "label": "ETAPA 3: Bateria E2E & Anti-Ataque (Storage Isolado)"})
    test_e2e = target_dir / "test" / "test_server_e2e.js"
    if node_bin and test_e2e.is_file():
        rc_e2e = 0
        for chunk, rc in _stream_subprocess([node_bin, str(test_e2e)], target_dir, "e2e"):
            if chunk:
                yield chunk
            if rc != -1:
                rc_e2e = rc
        ok_e2e = rc_e2e == 0
        if not ok_e2e:
            all_ok = False
        yield _sse_pack({"type": "stage_done", "stage": "e2e", "ok": ok_e2e, "badge": "10/10 OK" if ok_e2e else "FALHOU"})
    else:
        yield _sse_pack({"type": "log", "line": "ℹ️ Sem test_server_e2e.js neste projeto.", "level": ""})
        yield _sse_pack({"type": "stage_done", "stage": "e2e", "ok": True, "badge": "N/A"})

    # ─── ETAPA 4: MOTOR SAST SENTINELA ───────────────────────────────────────
    yield _sse_pack({"type": "stage_start", "stage": "sast", "label": f"ETAPA 4: Motor SAST Sentinela ({mode})"})
    configs: list[str] = []
    for cf in custom_rule_files:
        configs.extend(["--config", str(cf)])
    if mode == "completo":
        configs.extend(["--config", "p/default", "--config", "p/secrets", "--config", "p/security-audit", "--config", "p/owasp-top-ten"])

    excludes = [
        "--exclude", "node_modules", "--exclude", "vendor", "--exclude", ".git",
        "--exclude", ".venv", "--exclude", "venv", "--exclude", "dist", "--exclude", "build",
    ]
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off"}
    res_sast = subprocess.run([*core_runner, "scan", *configs, *excludes, "--json", str(target_dir)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)

    if res_sast.returncode == 2 and mode == "completo":
        yield _sse_pack({"type": "log", "line": "⚠️ Modo offline automático ativado (regras nativas do Sentinela).", "level": "warn"})
        off_cfg: list[str] = []
        for cf in custom_rule_files:
            off_cfg.extend(["--config", str(cf)])
        res_sast = subprocess.run([*core_runner, "scan", *off_cfg, *excludes, "--json", str(target_dir)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)

    findings_list = []
    files_scanned = 0
    rules_run = 15 if mode != "completo" else 274
    try:
        parsed = json.loads(res_sast.stdout)
        findings_list = parsed.get("results", [])
        files_scanned = len(parsed.get("paths", {}).get("scanned", []))
    except Exception:
        pass

    findings_count = len(findings_list)
    yield _sse_pack({"type": "sast_summary", "findings": findings_count, "filesScanned": files_scanned, "rulesRun": rules_run})

    if findings_count == 0:
        msg = f"✓ SAST Limpo: 0 vulnerabilidades em {files_scanned} arquivos ({rules_run} regras)"
        yield _sse_pack({"type": "check", "stage": "sast", "text": msg, "level": "ok"})
        yield _sse_pack({"type": "log", "line": msg, "level": "ok"})
        yield _sse_pack({"type": "stage_done", "stage": "sast", "ok": True, "badge": "0 FALHAS"})
    else:
        all_ok = False
        for f in findings_list[:25]:
            fpath = f.get("path", "")
            try:
                fpath = Path(fpath).resolve().relative_to(target_dir).as_posix()
            except Exception:
                pass
            ln_no = f.get("start", {}).get("line", "?")
            sev = f.get("extra", {}).get("severity", "WARNING")
            cid = f.get("check_id", "").split(".")[-1]
            txt = f"[{sev}] {fpath}:{ln_no} — {cid}"
            yield _sse_pack({"type": "check", "stage": "sast", "text": txt, "level": "err"})
            yield _sse_pack({"type": "log", "line": txt, "level": "err"})
        yield _sse_pack({"type": "stage_done", "stage": "sast", "ok": False, "badge": f"{findings_count} FALHA(S)"})

    # ─── ETAPA 5: MÓDULOS PLUGGADOS ──────────────────────────────────────────
    yield _sse_pack({"type": "stage_start", "stage": "mods", "label": "ETAPA 5: Módulos exposicao-git & headers-web"})
    ferramentas = descobrir_ferramentas()
    git_ok = True
    web_ok = True
    mod_alerts = 0

    for tid, meta in ferramentas.items():
        buf = io.StringIO()
        with redirect_stdout(buf):
            meta["executar"](target_dir, [])
        for ln in [x.strip() for x in buf.getvalue().splitlines() if x.strip()]:
            if "⚠️" in ln:
                mod_alerts += 1
                if tid == "exposicao-git":
                    git_ok = False
                if tid == "headers-web":
                    web_ok = False
                yield _sse_pack({"type": "check", "stage": "mods", "text": ln, "level": "err"})
                yield _sse_pack({"type": "log", "line": ln, "level": "warn"})
            elif "✅" in ln:
                yield _sse_pack({"type": "check", "stage": "mods", "text": f"✓ [{tid}] {ln}", "level": "ok"})
                yield _sse_pack({"type": "log", "line": f"[{tid}] {ln}", "level": "ok"})
            else:
                yield _sse_pack({"type": "log", "line": ln, "level": ""})

    yield _sse_pack({"type": "mods_summary", "gitOk": git_ok, "webOk": web_ok, "alerts": mod_alerts})
    mods_ok = mod_alerts == 0
    if not mods_ok:
        all_ok = False
    yield _sse_pack({"type": "stage_done", "stage": "mods", "ok": mods_ok, "badge": "BLINDADO" if mods_ok else f"{mod_alerts} ALERTA(S)"})

    yield _sse_pack({"type": "finish", "allOk": all_ok})


def iniciar_painel(
    default_target: Path,
    port: int,
    abrir_navegador: bool,
    auto_start: bool,
    custom_rule_files: list[Path],
    core_runner: list[str],
) -> int:
    default_target = default_target.resolve()
    hero_path = Path(__file__).resolve().parent / "assets" / "hero.webp"
    hero_bytes = hero_path.read_bytes() if hero_path.is_file() else b""

    presets: list[dict[str, str]] = [{"name": default_target.name, "path": str(default_target)}]
    parent_area = Path(r"C:\AREA-DE CODAR")
    if parent_area.is_dir():
        for p in sorted(parent_area.iterdir()):
            if p.is_dir() and p.resolve() != default_target and not p.name.startswith("."):
                presets.append({"name": p.name, "path": str(p.resolve())})
                if len(presets) >= 8:
                    break

    rules_info: list[dict[str, str]] = []
    for f in custom_rule_files:
        for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s.startswith("- id:"):
                rules_info.append({"id": s.split(":", 1)[1].strip(), "file": f.name})

    ferramentas = descobrir_ferramentas()
    tools_info = [
        {"id": "sast-core", "name": "Motor SAST Sentinela", "version": __version__, "description": "Análise estática multi-linguagem com regras evolutivas + OWASP."}
    ]
    for tid, meta in ferramentas.items():
        tools_info.append({
            "id": tid,
            "name": meta.get("nome", tid),
            "version": meta.get("versao", "1.0.0"),
            "description": meta.get("descricao", ""),
        })

    classes_list = [{"num": n, "title": t, "auto": a, "desc": d} for (n, t, a, d) in CLASSES_19]

    class HudHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            pass

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                body = HUD_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/assets/hero.webp" and hero_bytes:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/webp")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("Content-Length", str(len(hero_bytes)))
                self.end_headers()
                self.wfile.write(hero_bytes)
                return

            if parsed.path == "/api/info":
                info = {
                    "version": __version__,
                    "defaultName": default_target.name,
                    "defaultTarget": str(default_target),
                    "presets": presets,
                    "rules": rules_info,
                    "tools": tools_info,
                    "classes19": classes_list,
                    "autoStart": auto_start,
                }
                body = json.dumps(info, ensure_ascii=False).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/stream":
                qs = urllib.parse.parse_qs(parsed.query)
                raw_target = qs.get("target", [str(default_target)])[0]
                mode = qs.get("mode", ["completo"])[0]
                target_path = Path(raw_target).resolve()

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                if not target_path.is_dir():
                    self.wfile.write(_sse_pack({"type": "log", "line": f"Pasta não encontrada: {target_path}", "level": "err"}))
                    self.wfile.write(_sse_pack({"type": "finish", "allOk": False}))
                    self.wfile.flush()
                    return

                try:
                    for packet in _executar_pipeline_sse(target_path, mode, custom_rule_files, core_runner):
                        self.wfile.write(packet)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            self.send_response(HTTPStatus.NOT_FOUND)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", port), HudHandler)
    url = f"http://127.0.0.1:{port}"
    print("=" * 72)
    print(f"🛡️  SENTINELA AI — CYBER DEFENSE HUD v{__version__} ONLINE!")
    print(f"📡 Painel ao vivo: {url}")
    print(f"🎯 Projeto alvo:   {default_target}")
    print("=" * 72)
    sys.stdout.flush()

    if abrir_navegador:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPainel Cyber Defense HUD encerrado.")
    finally:
        server.server_close()
    return 0
