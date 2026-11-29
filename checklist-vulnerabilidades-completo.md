# Checklist completo de auditoria reversa — TODAS as classes, de TODAS as skills

> **Regra de ouro (pedido do Alex, 29/11/2026):** toda auditoria de código cobre **TODAS**
> estas classes, NÃO só a que o alvo "parece ser". Auditar um servidor de auth só olhando
> auth, ou um fórum só olhando XSS, é perder tempo e bug. A auditoria reversa é: cada skill
> protege uma defesa; aqui a gente procura onde o alvo **NÃO tem** essa defesa.
>
> **Fluxo:** o Semgrep (`lucy-semgrep`) pega as classes de INJEÇÃO automático; as de LÓGICA
> são leitura manual grep-dirigida. Rode o Semgrep primeiro, depois varra a lista manual
> inteira. Só então conclua.

## As classes (Semgrep pega? + como caçar + skill que protege)

| # | Classe | Semgrep? | Como caçar |
|---|---|---|---|
| 1 | **SQL/NoSQL injection** | Sim | query com concatenação/interpolação de input; `$where`, `$regex` de input sem escape; ORM `raw/extra/queryRaw`. |
| 2 | **XSS (refletido/armazenado)** | Parcial | `echo`/render de input sem escape; `dangerouslySetInnerHTML`, `v-html`, `innerHTML=`, `|safe`, `html/template` contornado. Render de dado de OUTRO usuário. |
| 3 | **SSRF** | Parcial | `fetch`/`http.Get`/`curl`/`wp_remote_get` com URL do usuário sem validação de egress/allowlist (olhar o DIAL, não só o save). |
| 4 | **Command/Code injection** | Sim | `exec/system/shell_exec/os.system/subprocess(shell=True)/eval` com input. |
| 5 | **Controle de acesso / IDOR / BOLA** | **Não (manual)** | objeto carregado por id SEM escopo do dono/tenant na query; rota que confia em `userId/id` do corpo em vez da sessão; `permission_callback` fraco (`__return_true`, `is_user_logged_in`); role checado na tela mas não no servidor. **Onde mais paga.** |
| 6 | **Mass assignment / BOPLA** | **Não (manual)** | `PUT/PATCH` que aceita campo sensível (`role`, `is_verified`, `price`, `plan`, `owner`, `tenant`) que aparece no `GET`. |
| 7 | **Autenticação / tomada de conta** | **Não (manual)** | reset/verify/link que promove `verified` sem limpar credencial pré-plantada; brute-force sem limite (código curto + sem lockout); enumeração; sessão não re-checada no banco. |
| 8 | **Lógica de negócio** | **Não (manual)** | preço/valor/desconto vindo do cliente; pular etapa da máquina de estados; quantidade negativa/fracionada; cupom reaplicável; webhook de pagamento sem comparar valor. |
| 9 | **Deserialização insegura** | Sim | `unserialize/pickle.loads/yaml.load` de input (superglobal, corpo, cookie). |
| 10 | **Segredo embutido** | Sim | chave/token/senha fixa no código (cuidado: chave pública Firebase/Stripe `pk_`/Sentry DSN são OK). |
| 11 | **Path traversal** | Sim | leitura/escrita/download de arquivo com caminho do usuário sem sanitizar (`../`). |
| 12 | **Upload de arquivo** | **Não (manual)** | validação de extensão/MIME/destino; nome sanitizado; executável em pasta servida. |
| 13 | **Vazamento de recurso (CWE-772/400)** | Parcial | conexão/pool/socket/FD/cursor aberto em caminho de request/retry SEM `Close()`/`defer`. Exaure o serviço = DoS. |
| 14 | **Cripto fraca** | Sim | `md5/sha1` pra senha; `math/rand` pra token; compare de segredo não-constant-time. |
| 15 | **CSRF** | **Não (manual)** | ação que muda estado via cookie de sessão sem token/nonce (`check_ajax_referer`, CSRF middleware). |
| 16 | **Webhook sem assinatura** | **Não (manual)** | processa webhook (Stripe/GitHub) sem verificar o HMAC/assinatura. |
| 17 | **Open redirect** | Sim | redirect pra URL do usuário sem validar contra allowlist (confirmar se há allowlist). |
| 18 | **Prompt injection / agente de IA** | **Não (manual)** | texto de terceiro (e-mail, doc, RAG, página) vira ORDEM pro agente; ferramenta roda com permissão do MODELO, não do usuário. (skill `lucy-blindar-agente-ia`) |
| 19 | **Exposição / config** | Parcial | CORS refletindo origem arbitrária + `credentials:true`; debug/stacktrace ligado; endpoint interno exposto; segredo em `.env`/bundle público. (skill `lucy-varredura-exposicao`, parte de código) |

Skills de origem: `lucy-auditar-vulnerabilidades` (1-14, 17), `padroes-controle-acesso.md` (5,6,8),
`lucy-blindar-agente-ia` (18), `lucy-varredura-exposicao` (19), `secure-by-design` (baseline de todas),
`security-auditor` (mapeamento OWASP/CWE), `lucy-skill-bug-bounty` (triagem/dedup/relatório no fim).

## Ordem de trabalho (uma passada que cobre tudo)

1. **Semgrep** `--config=auto` + `p/security-audit` + `p/secrets` no clone → pega 1,2,3,4,9,10,11,14,17.
2. **Varredura manual grep-dirigida** das classes "Não/Parcial" (5,6,7,8,12,13,15,16,18,19): listar as rotas
   que recebem id/corpo, os PUT/PATCH, os pontos de auth, os fluxos de negócio, os uploads, os webhooks, e
   ler a cadeia de cada um.
3. **Confirmar a cadeia** (rota→middleware→validação→query), nunca reportar o finding cru.
4. **7 perguntas** (`lucy-skill-bug-bounty`) + **dedup** (GitHub issues/PR/CVE; lembrar: dup PRIVADO é
   invisível e inerente).
5. **Relatório** defensivo com causa-raiz + patch (`relatorio-defensivo-remediacao`).

## Por que isto existe

Em 29/11/2026 a gente estreitou a caça na lógica de auth (porque os alvos eram libs de auth) e o Alex
apontou: "você tá procurando só uma coisa quando devia procurar várias; faz o reverso de todas as skills".
Perder tempo/token procurando uma classe só é o oposto de auditar. Este checklist é a correção: **tudo, em
todo alvo.**

## Prioridade HOJE (OWASP Top 10 2025 + tendência de bug bounty, pesquisado 29/11/2026)

Cobrir TODAS as classes, mas gastar o tempo MANUAL onde paga e é mais atacado hoje:

1. **Controle de acesso quebrado / IDOR** = **#1 do OWASP 2025** E **~38% dos bugs válidos** de bug bounty,
   com pagamento **SUBINDO**. Em 2025 o OWASP **juntou o SSRF DENTRO de Controle de Acesso** (#1). Prioridade máxima.
2. **Lógica de negócio** = "o campo premium" (os maiores prêmios): preço no cliente, pular etapa, abuso de
   fluxo, corrida. O scanner NÃO pega, só leitura.
3. **Autenticação / tomada de conta** (OWASP #7): pré-tomada, reset/verify, brute-force, enumeração.
4. **Misconfiguration (#2)** e **supply chain / dependência (#3, NOVO)**: config que expõe, segredo, dependência
   vulnerável/typosquat.
5. **Injeção (#5, caiu de posição)**: SQLi/command ainda é crítico quando existe; o Semgrep pega e os alvos
   sérios já blindam.
6. **XSS**: o MAIS reportado, mas pagamento **CAINDO** (robô de IA entope de XSS raso). Reportar só o
   **armazenado com impacto real**.

Regra: deixe o Semgrep cobrir injeção/segredo/cripto/redirect rápido; o seu tempo manual vai PRIMEIRO pra
**controle de acesso/IDOR e lógica de negócio**, que é onde o dinheiro está em 2025.

## O método que achou o C1 (rotas-irmãs + limpeza incompleta) — reaplicar sempre

O C1 (tomada de conta no better-auth) saiu de uma técnica específica que serve pra qualquer lib de auth/conta:

1. **Liste TODA rota/caminho que prova a mesma coisa.** Ex.: tudo que marca `emailVerified: true` / "conta
   verificada" / "e-mail provado" (`grep -rn "emailVerified: true"`). Magic-link, OTP, verify-email, reset, OAuth link.
2. **Compare o que cada uma faz JUNTO.** Se uma limpa o acesso antigo (apaga credencial pré-plantada) e a outra
   NÃO, ali está a pergunta.
3. **Limpeza que não conhece os plugins.** Função do núcleo que "revoga tudo" (apaga `account`+`session`) costuma
   ESQUECER autenticadores que plugins guardam em tabela própria (passkey, carteira SIWE, telefone, 2FA, API key).
   Pergunta: o login daquele plugin depende da linha que a limpeza apaga, ou de outra?
4. **Pré-tomada de conta:** (1) o caminho que pré-cria dá sessão sem `requireEmailVerification`? (2) dá pra
   prender um autenticador próprio nessa conta? (3) a "adoção" pelo dono apaga esse autenticador? Se não apaga →
   takeover. (mais em `padroes-controle-acesso.md` seção 4. O C1 foi dup privado, mas o MÉTODO é ouro.)

## O Semgrep procura os NOSSOS padrões (regra custom)

O Semgrep é open source e aceita regra custom (`.yaml`). As regras que encodam o que a gente caça (padrão do
C1, IDOR do Rails, SQLi interpolado, mass assignment) ficam em `~/ferramentas-claude/seguranca/regras-custom.yaml`.
Rodar junto com as regras da comunidade:

```bash
semgrep scan --config=auto --config=~/ferramentas-claude/seguranca/regras-custom.yaml <pasta>
```
