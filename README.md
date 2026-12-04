# 🛡️ Sentinela — Plataforma Modular de Auditoria e Segurança de Código

**Sentinela (`sentinela`)** é uma plataforma CLI extensível de auditoria defensiva de código-fonte (SAST + Módulos de Segurança + Skills para Agentes de IA), pré-carregada com as **regras customizadas do Alex de Jesus** e projetada com arquitetura aberta (*plug-and-play*) para receber novas ferramentas, novas regras e novas habilidades continuamente.

Roda **100% local**, analisando projetos em PHP, JavaScript/TypeScript, Node.js, Python, Go, Ruby, Java, HTML e configurações web, sem atacar servidores externos.

---

## 🚀 Instalação Rápida (Qualquer Computador ou Agente de IA)

### Opção 1: Instalar direto do GitHub em 1 comando (Windows, Linux ou macOS)

```bash
uv tool install git+https://github.com/Alexdejesus584/sentinela.git
```
*(Ou via `pipx`: `pipx install git+https://github.com/Alexdejesus584/sentinela.git`)*

Isso instala o lançador CLI **`sentinela`** via ambiente Python oficial (`python -m sentinela`), **sem gerar executáveis `.exe` standalone empacotados** (PyInstaller/Nuitka) que o Windows Defender / SmartScreen bloqueiam sem certificado EV.

### Opção 2: Clonar o repositório e rodar o instalador

```bash
git clone https://github.com/Alexdejesus584/sentinela.git
cd sentinela
```

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\instalar.ps1
  ```
- **Linux / macOS / WSL:**
  ```bash
  chmod +x instalar.sh sentinela auditar.sh
  ./instalar.sh
  ```

---

## 🔍 Como usar o Motor `sentinela`

### 0. Interface Gráfica Ao Vivo + Servidor MCP (`sentinela painel`)
Abre o painel visual **Sentinela AI Cyber Defense HUD** localmente (`http://127.0.0.1:8787`, ou em outra porta livre com `--porta <PORTA>`):
- **Escopo estrito (Zero Vasculhamento):** analisa **exclusivamente** a pasta que o usuário informou (nunca vasculha diretórios vizinhos do computador).
- **Execução em tempo real:** barra superior ao vivo + SSE mostrando cada etapa adaptada às tecnologias reais da pasta (Node, PHP, Python, Go, HTML) e alerta explícito se a pasta estiver vazia (`0 arquivos`).
- **Relatório Final Completo para o Cliente (`Relatório`):** Nota de Segurança (`A+` a `F`), tabela `arquivo:linha`, exportação em PDF/Impressão, Markdown (`.md`), JSON e Resumo Executivo opcional com IA.
- **Chave API (`snt_...`) + MCP integrado:** suporte a chaves API travadas na pasta escolhida (`pasta_permitida`), chaves de IA (OpenRouter/Gemini/OpenAI) e endpoint MCP JSON-RPC em `http://127.0.0.1:8787/mcp` (além de `sentinela mcp` via `stdio`).

```bash
sentinela painel "<caminho-exato-da-pasta>" --porta 8787
```

### 1. Pipeline Completo de Auditoria (`sentinela auditar`)
Executa em sequência o **Motor SAST Sentinela** + **todas as ferramentas plugadas** (`exposicao-git`, `headers-web` e qualquer nova ferramenta adicionada):
```bash
sentinela auditar <caminho-da-pasta>
sentinela auditar <caminho-da-pasta> --completo
```

### 1B. Auditoria Externa Não-Intrusiva por Domínio & Posse (3 Métodos)
Diagnostica a superfície pública de sites autorizados (**TLS/SSL, HTTP Security Headers, Cookies, CORS, DNS SPF/DMARC, HTML/SRI e SAST nos scripts JS públicos**) sem ataques/payloads e com comprovação técnica de posse via **DNS TXT**, **Arquivo `/.well-known/sentinela-verify.txt`** ou **Meta Tag `<head>`**:
```bash
sentinela dominio token https://sitedocliente.com.br      # Gera token e instruções dos 3 métodos
sentinela dominio verificar https://sitedocliente.com.br  # Valida posse automaticamente (3 métodos)
sentinela dominio https://sitedocliente.com.br            # Audita e carimba a prova no Relatório
```
*(Veja a documentação passo a passo para agentes e clientes em [`src/sentinela/docs/VALIDACAO-DOMINIO-AGENTES.md`](src/sentinela/docs/VALIDACAO-DOMINIO-AGENTES.md) ou na aba **Validação** do Painel HUD.)*

### 2. Scanner SAST (`sentinela scan` — aceita todas as flags e configurações padrão)
```bash
sentinela scan <caminho-da-pasta>
sentinela scan --config=auto --config=p/security-audit --config=p/secrets <pasta>
sentinela scan <pasta> --completo
sentinela scan <pasta> --apenas-custom
sentinela scan <pasta> --severity ERROR --json -o relatorio.json
```
*(As regras próprias do Sentinela em `src/sentinela/rules/` rodam junto automaticamente em todos os scans!)*

### 3. Comandos de Gestão e Inspeção
```bash
sentinela ferramentas                 # Lista todas as ferramentas/módulos plugados no motor
sentinela modulo exposicao-git .      # Executa um módulo específico isoladamente
sentinela regras                      # Lista todas as regras customizadas ativas
sentinela validar                     # Valida a sintaxe YAML das suas regras
sentinela skills                      # Lista as skills de IA embarcadas no repositório
sentinela checklist                   # Exibe o checklist reverso das 19 classes
sentinela testar                      # Autoteste na pasta projeto-teste-sentinela/
sentinela --version                   # Versão e status dos módulos ativos
```

---

## 🧩 Arquitetura Aberta: Como expandir o Sentinela

O projeto foi desenhado em **3 camadas abertas** para evolução contínua:

1. **Novas Regras SAST (`src/sentinela/rules/*.yaml`):**
   Basta editar `regras-custom.yaml` ou jogar um novo arquivo `.yaml` dentro de `src/sentinela/rules/`. O motor `sentinela` descobre e carrega automaticamente no próximo scan!
2. **Novas Ferramentas / Módulos (`src/sentinela/tools/*.py`):**
   Basta criar um arquivo Python em `src/sentinela/tools/` com o dicionário `TOOL_META` e a função `executar(alvo, opcoes)`. Ele entra automaticamente no `sentinela ferramentas` e no pipeline `sentinela auditar`!
3. **Novas Skills de Agentes (`skills/<nome-da-skill>/SKILL.md`):**
   Adicione novas pastas de habilidades em `skills/` para ensinar fluxos especializados aos agentes de IA.

Para atualizar qualquer máquina após subir novidades no GitHub:
```bash
uv tool upgrade sentinela
```
