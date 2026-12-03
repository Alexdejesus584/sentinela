---
name: sentinela
description: >-
  Plataforma modular de auditoria defensiva de código com o Motor Sentinela (Interface Gráfica Cyber Defense HUD
  ao vivo + Servidor MCP integrado + SAST com regras customizadas + Relatório Final para cliente). Use SEMPRE que
  o usuário pedir para auditar uma pasta/repositório, procurar vulnerabilidades, acompanhar testes/scan na interface
  gráfica ou gerar relatório de segurança. PROIBIDO vasculhar outras pastas do computador: opere exclusivamente na
  pasta escolhida pelo usuário.
---

# 🛡️ Motor Sentinela — Skill Oficial (HUD Gráfico Ao Vivo + MCP + SAST)

O **Sentinela (`sentinela`)** (`https://github.com/Alexdejesus584/sentinela.git`) possui **Interface Gráfica Web em Tempo Real (Cyber Defense HUD)** e **Servidor MCP** integrados na mesma porta local (padrão `127.0.0.1:8787`, configurável via `--porta <PORTA>`).

> **REGRA INQUEBRÁVEL DE PRIVACIDADE:** É **PROIBIDO** vasculhar pastas do computador. Escanear **exclusivamente** a pasta que o usuário informar.

---

## Passo 0: Instalação (Caso ainda não esteja na máquina)

```bash
sentinela --version
# Se não existir, instale via uv (sem .exe avulso barrado pelo Windows Defender):
uv tool install git+https://github.com/Alexdejesus584/sentinela.git
```

---

## Passo 1: Subir a Interface Gráfica + Servidor MCP na Porta Local

Inicie o servidor do Sentinela apontando **apenas** para a pasta escolhida pelo usuário (na porta `8787` ou outra porta livre com `--porta <PORTA>`):

```bash
sentinela painel "<pasta-escolhida-pelo-usuario>" --porta 8787 --sem-abrir
```

Abra `http://127.0.0.1:8787` (ou a porta usada) no navegador para o usuário acompanhar cada etapa e arquivo em tempo real!

---

## Passo 2: Executar a Auditoria via MCP (`POST http://127.0.0.1:<PORTA>/mcp`) e Publicar o Relatório Final

Autentique com `Authorization: Bearer <chave em ~/.sentinela/local_admin_key.txt>`:

1. Chame a tool MCP **`auditar_pasta`** (`{"caminho": "<pasta-escolhida>", "modo": "completo"}`) — a interface gráfica transmite o progresso arquivo por arquivo ao vivo!
2. Faça a revisão humana/técnica das **19 classes** (`sentinela checklist`: controle de acesso/IDOR, bypass de rate-limit em rotas-irmãs, lógica de negócio, race conditions, DOM XSS, segredos, CSP/headers), descartando falsos positivos.
3. Chame a tool MCP **`publicar_relatorio_agente`** (`{"parecer_markdown": "...", "nota_revisada": "..."}`) para publicar o **Relatório Final completo para o cliente** direto na aba **Relatório** da interface gráfica (com exportação PDF, Markdown e JSON)!

---

## Passo 3 (Opcional): Auditoria Externa por Domínio & Comprovação de Posse (3 Métodos)

Quando o usuário solicitar diagnóstico externo (não-intrusivo) de um domínio autorizado:
1. Chame **`gerar_verificacao_dominio`** (`{"url": "https://site.com.br"}`) para gerar o token e enviar ao cliente as 3 opções (**DNS TXT**, **`/.well-known/sentinela-verify.txt`** ou **Meta Tag HTML**).
2. Chame **`verificar_posse_dominio`** (`{"url": "https://site.com.br", "metodo": "auto"}`) para comprovar a posse.
3. Chame **`auditar_dominio`** (`{"url": "https://site.com.br"}`) para auditar TLS/SSL, Headers, Cookies, CORS, SPF/DMARC, HTML/SRI e SAST em JS público com o selo de posse no Relatório Final.
