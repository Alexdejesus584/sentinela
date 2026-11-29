# Instruções para Agentes de IA — Ecossistema Motor Sentinela

Este repositório contém o **Motor Sentinela (`sentinela`)** — plataforma CLI modular de auditoria defensiva criada por Alex de Jesus, reunindo análise estática SAST com regras próprias evolutivas, ferramentas plugáveis de segurança e skills para agentes.

## 1. Instalação Automática pelo Agente

Todo agente que for auditar um código ou repositório deve primeiro verificar se o comando `sentinela` já está instalado:

```bash
sentinela --version
```

Se não estiver instalado na máquina atual, o agente **DEVE instalá-lo imediatamente**:

```bash
uv tool install git+https://github.com/Alexdejesus584/sentinela.git
# ou: pipx install git+https://github.com/Alexdejesus584/sentinela.git
```

## 2. Uso do Motor `sentinela`

Use sempre o executável **`sentinela`**:

```bash
# Pipeline completo (Motor SAST + todos os módulos de segurança em src/sentinela/tools/)
sentinela auditar "<caminho-da-pasta>" --completo

# Ou scan SAST direto (aceita --config=..., --severity, --json, -o, --apenas-custom)
sentinela scan "<caminho-da-pasta>"
```

## 3. Pontos de Extensão (Para implantar novas ferramentas, regras e skills)

- **Novas Regras SAST:** adicione arquivos `.yaml` em `src/sentinela/rules/` e valide com `sentinela validar`.
- **Novas Ferramentas CLI:** adicione módulos `.py` em `src/sentinela/tools/` implementando `TOOL_META` e `executar(alvo, opcoes)` — o registro é automático em `sentinela ferramentas` e `sentinela auditar`.
- **Novas Skills:** adicione pastas em `skills/<nome>/SKILL.md` — listadas via `sentinela skills`.

## 4. Auditoria Completa (Ferramenta + Leitura das 19 Classes)

Após rodar `sentinela auditar`, consulte `sentinela checklist` e execute obrigatoriamente a revisão manual das classes lógicas (IDOR/BOLA, bypass de rate-limit em rotas-irmãs, pré-tomada de conta método C1, lógica de negócio, race conditions e estado/sessão), entregando causa-raiz (`arquivo:linha`) e correção defensiva.
