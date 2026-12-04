# 📘 Documentação de Validação de Domínio — Motor Sentinela AI (Para Agentes de IA & Desenvolvedores)

Este documento ensina **qualquer agente de IA** (Antigravity, Claude, Cursor, Codex, etc.) ou desenvolvedor a **instalar o Motor Sentinela**, **configurar o cabeçalho/arquivo/DNS de um site** com uma das **3 opções oficiais de comprovação de posse** e **validar o domínio** para gerar o Relatório Final de Auditoria Não-Intrusiva com selo técnico.

> **Importante:** Não é necessário hospedar o Sentinela em servidor para validar ou auditar domínios — ele funciona **100% localmente** a partir do computador onde está instalado (`http://127.0.0.1:8787` ou via CLI/MCP).

---

## 1. Instalação Rápida do Sentinela (Qualquer Máquina ou Agente)

Não gere executáveis `.exe` avulsos (PyInstaller/Nuitka), pois o Windows SmartScreen/Defender bloqueia binários sem assinatura. Instale sempre via gerenciador oficial Python (`uv` ou `pipx`):

```bash
# Verificar se já está instalado:
sentinela --version

# Instalar / atualizar direto do GitHub:
uv tool install --force git+https://github.com/Alexdejesus584/sentinela.git
# alternativa:
pipx install git+https://github.com/Alexdejesus584/sentinela.git
```

---

## 2. Como Gerar o Token Único do Domínio

O agente ou operador gera o token único (`snt_verify_...`) para o site desejado por qualquer um destes canais:

- **Via CLI:**
  ```bash
  sentinela dominio token https://sitedocliente.com.br
  ```
- **Via Painel HUD:**
  Abra `http://127.0.0.1:8787` → aba **Escopo** (ou clique em **🔐 Posse (3 Métodos)**) → informe o domínio → **🔑 Gerar Token & Instruções**.
- **Via MCP (`POST http://127.0.0.1:8787/mcp` ou `sentinela mcp`):**
  Chame a tool `gerar_verificacao_dominio` com `{"url": "https://sitedocliente.com.br"}`.

Substitua `<SEU_TOKEN>` abaixo pelo token real gerado (formato `snt_verify_...`).

---

## 3. As 3 Opções Oficiais para Validar o Site (Escolha Apenas UMA)

Basta configurar **UMA** das 3 opções abaixo no site/domínio do cliente. O validador automático (`metodo="auto"`) testa as 3 em sequência e aprova assim que encontrar o token.

---

### Opção A — Meta Tag no Cabeçalho (`<head>`) do Site *(Mais rápida para Agentes de Frontend)*

Insira a tag abaixo dentro da seção `<head>` da página inicial (`https://sitedocliente.com.br/`):

```html
<meta name="sentinela-verification" content="<SEU_TOKEN>">
```

#### Exemplos prontos por tecnologia (para o agente aplicar direto no projeto do cliente):

- **HTML puro / PHP (`index.html`, `index.php`, `header.php`):**
  ```html
  <head>
    <meta charset="utf-8">
    <meta name="sentinela-verification" content="<SEU_TOKEN>">
    ...
  </head>
  ```

- **React / Vite (`index.html` na raiz do projeto):**
  ```html
  <head>
    <meta name="sentinela-verification" content="<SEU_TOKEN>" />
  </head>
  ```

- **Next.js App Router (`app/layout.tsx` ou `src/app/layout.tsx`):**
  ```ts
  import type { Metadata } from "next";

  export const metadata: Metadata = {
    title: "Site do Cliente",
    other: {
      "sentinela-verification": "<SEU_TOKEN>",
    },
  };
  ```

- **WordPress (`functions.php` do tema filho ou plugin de snippets):**
  ```php
  add_action('wp_head', function () {
      echo '<meta name="sentinela-verification" content="<SEU_TOKEN>">' . "\n";
  }, 1);
  ```

- **Nuxt 3 (`nuxt.config.ts`):**
  ```ts
  export default defineNuxtConfig({
    app: {
      head: {
        meta: [{ name: "sentinela-verification", content: "<SEU_TOKEN>" }],
      },
    },
  });
  ```

> **Atenção:** Se o site for SPA (React/Vue), coloque a `<meta>` no HTML inicial entregue pelo servidor (SSR ou `index.html` estático), pois o validador lê o HTML retornado diretamente no `GET /` sem executar JavaScript.

---

### Opção B — Arquivo Estático em `/.well-known/sentinela-verify.txt` *(Ideal quando não quer alterar código HTML)*

Publique um arquivo de texto simples acessível em:
`https://sitedocliente.com.br/.well-known/sentinela-verify.txt`

Com o conteúdo exato (uma linha, UTF-8):
```text
sentinela-verification=<SEU_TOKEN>
```

#### Onde salvar o arquivo por stack:
- **Hostinger / cPanel / PHP / Apache:** `public_html/.well-known/sentinela-verify.txt`
- **Next.js / React / Vite / Astro / Nuxt:** `public/.well-known/sentinela-verify.txt`
- **Laravel:** `public/.well-known/sentinela-verify.txt`

#### Cuidado no `.htaccess` (Apache / Hostinger) se houver bloqueio de arquivos com ponto:
Se o `.htaccess` bloqueia pastas iniciadas com `.` (dotfiles), libere apenas `/.well-known/sentinela-verify.txt`:
```apache
# Permite validação RFC 8615 / Sentinela mesmo bloqueando outros dotfiles (.git, .env)
<Files "sentinela-verify.txt">
    Require all granted
</Files>
```

---

### Opção C — Registro TXT no DNS *(Padrão Ouro — Zero alteração no código do site)*

No painel DNS do domínio (Cloudflare, Registro.br, Hostinger, Route53, GoDaddy), crie um registro **TXT**:

| Campo | Valor |
| :--- | :--- |
| **Tipo** | `TXT` |
| **Host / Nome** | `@` (domínio raiz `sitedocliente.com.br`) **ou** `_sentinela` (`_sentinela.sitedocliente.com.br`) |
| **Valor / Conteúdo** | `sentinela-verification=<SEU_TOKEN>` |
| **TTL** | Automático (ou 300s) |

> **Nota:** Registros DNS podem levar de 1 a 15 minutos para propagar globalmente. O Sentinela consulta via DNS-over-HTTPS público em `hostname`, `_sentinela.<hostname>` e domínio raiz.

---

## 4. Como Validar e Rodar a Auditoria (CLI, Painel HUD ou MCP)

Depois de publicar uma das 3 opções no site/DNS:

### Via CLI
```bash
# 1. Validar posse automaticamente (testa DNS TXT, .well-known e Meta Tag):
sentinela dominio verificar https://sitedocliente.com.br

# Ou forçar um método específico:
sentinela dominio verificar https://sitedocliente.com.br --metodo meta_tag
sentinela dominio verificar https://sitedocliente.com.br --metodo well_known
sentinela dominio verificar https://sitedocliente.com.br --metodo dns_txt

# 2. Executar auditoria não-intrusiva (TLS/SSL, Headers, Cookies, CORS, SPF/DMARC, HTML/SRI e SAST nos scripts JS públicos):
sentinela dominio https://sitedocliente.com.br -o relatorio-cliente.md
```

### Via Servidor MCP (`POST http://127.0.0.1:8787/mcp` com `Authorization: Bearer <CHAVE_SNT>`)
1. `gerar_verificacao_dominio` → `{"url": "https://sitedocliente.com.br"}`
2. *(Publicar Meta Tag no `<head>`, arquivo `/.well-known/sentinela-verify.txt` ou DNS TXT)*
3. `verificar_posse_dominio` → `{"url": "https://sitedocliente.com.br", "metodo": "auto"}`
4. `auditar_dominio` → `{"url": "https://sitedocliente.com.br", "exigir_comprovacao": true, "modo": "completo"}`
5. `publicar_relatorio_agente` → anexar o parecer técnico e plano de remediação no Relatório Final do cliente.

---

## 5. Prompt Pronto para Copiar e Colar em Outro Agente de IA

Se outro agente estiver editando o projeto do site do cliente, copie e envie este comando para ele:

```text
Configure a validação de posse do Motor Sentinela neste site usando UMA das opções abaixo (preferencialmente a Meta Tag no <head> ou o arquivo /.well-known/sentinela-verify.txt):

- Domínio alvo: https://SEU-DOMINIO.COM.BR
- Token Sentinela: <SEU_TOKEN>

Opção 1 (Cabeçalho HTML <head>):
Adicione dentro do <head> da página inicial (HTML entregue pelo servidor):
<meta name="sentinela-verification" content="<SEU_TOKEN>">

Opção 2 (Arquivo estático público):
Crie o arquivo público em /.well-known/sentinela-verify.txt contendo exatamente:
sentinela-verification=<SEU_TOKEN>

Após publicar/subir para produção, confirme que o endereço responde HTTP 200 com o token visível e me avise para eu rodar:
sentinela dominio verificar https://SEU-DOMINIO.COM.BR
```
