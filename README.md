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

Isso instala o executável global **`sentinela`** (`sentinela.exe` no Windows / `sentinela` no Linux e macOS) pronto para uso de qualquer pasta.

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

### 0. Interface Gráfica Ao Vivo — Cyber Defense HUD (`sentinela painel`)
Abre o painel visual **Sentinela AI Cyber Defense HUD** no navegador (`http://127.0.0.1:8787`) com telemetria SSE em tempo real das 5 etapas (Sintaxe/DOM, WebCrypto, E2E Isolado, SAST e Módulos Git/Headers), gráficos ao vivo e Checklist das 19 Classes:
```bash
sentinela painel <caminho-da-pasta>
# ou apenas:
sentinela painel
```

### 1. Pipeline Completo de Auditoria (`sentinela auditar`)
Executa em sequência o **Motor SAST Sentinela** + **todas as ferramentas plugadas** (`exposicao-git`, `headers-web` e qualquer nova ferramenta adicionada):
```bash
sentinela auditar <caminho-da-pasta>
sentinela auditar <caminho-da-pasta> --completo
```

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
