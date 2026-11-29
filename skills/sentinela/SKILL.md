---
name: sentinela
description: >-
  Plataforma modular de auditoria defensiva de código com o Motor Sentinela CLI (SAST com regras
  customizadas evolutivas + módulos de exposição/headers + checklist das 19 classes). Use SEMPRE que
  o usuário pedir para auditar um repositório/pasta, procurar vulnerabilidades/falhas de segurança no
  código, rodar o Sentinela, iniciar auditoria de Bug Bounty em código aberto, revisar segurança antes
  de deploy ou implantar novas regras/ferramentas/skills no Sentinela. Se `sentinela` não estiver
  instalado na máquina, instale automaticamente via `uv tool install git+https://github.com/Alexdejesus584/sentinela.git`.
---

# 🛡️ Motor Sentinela — Skill Oficial para Agentes de IA

O **Sentinela (`sentinela`)** é a plataforma CLI modular de auditoria de código do Alex de Jesus (`https://github.com/Alexdejesus584/sentinela.git`), com arquitetura aberta para evolução contínua de **regras SAST**, **ferramentas/módulos plugáveis** e **skills**.

---

## Passo 0: Garantir instalação do executável `sentinela`

Verifique se `sentinela` está instalado (`sentinela --version` ou `%USERPROFILE%\.local\bin\sentinela.exe` / `~/.local/bin/sentinela`).
Se não estiver, instale imediatamente com 1 comando:

```bash
uv tool install git+https://github.com/Alexdejesus584/sentinela.git
# alternativa: pipx install git+https://github.com/Alexdejesus584/sentinela.git
```

---

## Passo 1: Executar o Pipeline do Motor `sentinela` (CLI ou MCP sincronizado ao HUD)

Se o painel HUD (`http://127.0.0.1:8787`) estiver ativo, chame `POST http://127.0.0.1:8787/mcp` (`auditar_pasta` + `publicar_relatorio_agente` com `Authorization: Bearer <chave em ~/.sentinela/local_admin_key.txt>`) para que o usuário acompanhe a execução ao vivo na tela e receba o Relatório Final no painel!

Ou pelo terminal:
```bash
# Painel Gráfico + Gerenciador de Pastas + Servidor MCP HTTP:
sentinela painel "<pasta-do-projeto>"

# Servidor MCP via STDIO:
sentinela mcp

# Pipeline Completo via CLI:
sentinela auditar "<pasta-do-projeto>" --completo
```

Comandos de inspeção e expansão:
- `sentinela ferramentas` — lista ferramentas plugadas em `src/sentinela/tools/`
- `sentinela regras` — lista regras próprias em `src/sentinela/rules/`
- `sentinela validar` — valida regras YAML adicionadas/editadas
- `sentinela skills` — lista skills embarcadas em `skills/`
- `sentinela checklist` — exibe o checklist reverso das 19 classes

---

## Passo 2: Triagem + Auditoria Manual das 19 Classes

1. **Confirme cada candidato na cadeia real** (`rota -> middleware -> validação -> banco/arquivo/DOM`) e descarte falsos positivos.
2. **Execute a auditoria manual obrigatória das classes lógicas:**
   - Controle de acesso / IDOR / BOLA
   - Comparação de rotas-irmãs (`login` vs `salvar`/`reset`/`verify`) buscando bypass de rate-limit ou limpeza incompleta (Método C1)
   - Race conditions (TOCTOU em arquivos/contadores sem lock exclusivo) e DoS por body sem limite
   - DOM XSS (`innerHTML`, `href` sem filtro de protocolo `http/https`, quebra de atributo `onclick`), persistência em `localStorage` e CSRF/CSP.
3. **Entregue diagnóstico completo:** severidade, `arquivo:linha`, causa-raiz comprovada e correção defensiva.
