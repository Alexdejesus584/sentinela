# Instruções Obrigatórias para Agentes de IA — Ecossistema Motor Sentinela

Este repositório fornece o **Motor Sentinela (`sentinela`)** — plataforma modular de auditoria defensiva criada por Alex de Jesus, com **Interface Gráfica Cyber Defense HUD ao vivo**, **Servidor MCP integrado (`/mcp` HTTP e `sentinela mcp` stdio)**, regras SAST customizadas e geração de **Relatório Final para o cliente**.

---

## 1. Regra Absoluta de Escopo e Privacidade

- **PROIBIDO vasculhar ou listar pastas do computador.**
- O Sentinela e qualquer agente conectado a ele **só podem operar exatamente na pasta que o usuário informou/escolheu para escaneamento**.

---

## 2. Instalação Local (Sem Executável Avulso Bloqueado pelo Windows)

Verifique se o motor já está instalado:
```bash
sentinela --version
# ou via módulo Python direto:
python -m sentinela --version
```

Se não estiver instalado na máquina atual, instale via gerenciador oficial Python (`uv` ou `pipx`), que cria os wrappers autenticados no ambiente Python local sem gerar `.exe` avulso bloqueado pelo SmartScreen/Defender:

```bash
uv tool install git+https://github.com/Alexdejesus584/sentinela.git
# alternativa:
pipx install git+https://github.com/Alexdejesus584/sentinela.git
```

---

## 3. Como os Agentes DEVEM Rodar a Interface Gráfica + Servidor MCP Localmente

Todo agente deve saber que o Sentinela possui **Interface Gráfica em Tempo Real + Servidor MCP HTTP** na mesma porta local (padrão `127.0.0.1:8787`, ou qualquer porta livre definida com `--porta <PORTA>`):

1. **Subir o Painel HUD + Servidor MCP local apontando apenas para a pasta escolhida pelo usuário:**
   ```bash
   sentinela painel "<caminho-exato-da-pasta-do-usuario>" --porta 8787 --sem-abrir
   ```
   *(Se a porta `8787` estiver ocupada, passe `--porta 8788` ou outra porta livre e use essa mesma porta nas chamadas abaixo.)*

2. **Ler a Chave API local (`snt_...`)** gerada em `~/.sentinela/local_admin_key.txt` (ou informada pelo usuário).

3. **Disparar a auditoria pelo MCP HTTP (`POST http://127.0.0.1:8787/mcp`)** com `Authorization: Bearer <chave_snt>`:
   - Ferramenta `auditar_pasta` (`{"caminho": "<pasta-do-usuario>", "modo": "completo"}`): executa os testes nativos da stack + Regras Sentinela + OWASP + Exposição Git + Headers Web **mostrando tudo ao vivo arquivo por arquivo na interface gráfica do navegador (`http://127.0.0.1:8787`)**!
   - Em seguida, o agente faz a leitura manual das classes lógicas (`sentinela checklist` — 19 classes) e chama a ferramenta MCP **`publicar_relatorio_agente`** (`{"parecer_markdown": "...", "nota_revisada": "..."}`) para gravar o **Relatório Final revisado** direto na aba **Relatório** do HUD (pronto para o usuário imprimir em PDF ou baixar em Markdown/JSON para o cliente!).

4. **Abrir `http://127.0.0.1:8787` (ou a porta escolhida)** no navegador para o usuário acompanhar a execução em tempo real e visualizar o Relatório Final.

---

## 4. Auditoria Externa Não-Intrusiva por Domínio + Comprovação de Posse (3 Métodos)

O Sentinela também permite auditar a **superfície externa pública** de sites autorizados (`TLS/SSL`, `HTTP Security Headers`, `Cookies`, `CORS`, `DNS SPF/DMARC`, `HTML/SRI` e `SAST` nos scripts JS públicos) **sem ataques ou payloads**, com validação técnica de posse pelos 3 métodos padrão de mercado:
1. **DNS TXT:** `sentinela-verification=<token>`
2. **Arquivo HTTP:** `https://<dominio>/.well-known/sentinela-verify.txt`
3. **Meta Tag HTML:** `<meta name="sentinela-verification" content="<token>">`

Ferramentas MCP / CLI correspondentes:
- `gerar_verificacao_dominio` (`sentinela dominio token <url>`)
- `verificar_posse_dominio` (`sentinela dominio verificar <url> [--metodo auto|dns_txt|well_known|meta_tag]`)
- `auditar_dominio` (`sentinela dominio <url> [--autorizado]`) — carimba automaticamente a prova técnica de posse no Relatório Final do cliente.

📖 **Guia completo de validação para agentes e desenvolvedores (cabeçalho `<head>`, `.well-known` e DNS TXT por stack):** veja [`src/sentinela/docs/VALIDACAO-DOMINIO-AGENTES.md`](src/sentinela/docs/VALIDACAO-DOMINIO-AGENTES.md) ou a aba **Validação** no Painel HUD (`http://127.0.0.1:8787/#validacao` / `GET /docs/validacao`).
