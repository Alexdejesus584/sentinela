# Checklist completo de auditoria reversa — TODAS as 19 classes do Motor Sentinela

> **Regra de ouro (Alex de Jesus):** toda auditoria de código cobre **TODAS** estas classes, NÃO só a que o alvo "parece ser". Auditar um servidor de auth só olhando auth, ou um fórum só olhando XSS, é perder tempo e bug. A auditoria reversa procura onde o alvo **NÃO tem** cada defesa.
>
> **Fluxo oficial:** o **Motor Sentinela (`sentinela auditar`)** pega automaticamente as classes de injeção, segredos, exposição Git e headers; as classes de **LÓGICA** são leitura manual grep-dirigida. Rode o `sentinela` primeiro, depois varra a lista manual inteira. Só então conclua.

## As 19 classes (Motor Sentinela pega? + como caçar)

| # | Classe | Sentinela Auto? | Como caçar |
|---|---|---|---|
| 1 | **SQL/NoSQL injection** | Sim | query com concatenação/interpolação de input; `$where`, `$regex` de input sem escape; ORM `raw/extra/queryRaw`. |
| 2 | **XSS (refletido/armazenado/DOM)** | Sim/Parcial | `echo`/render de input sem escape; `dangerouslySetInnerHTML`, `v-html`, `innerHTML=`, `href="javascript:..."`, quebra de atributo `onclick="..."`. |
| 3 | **SSRF** | Parcial | `fetch`/`http.Get`/`curl`/`wp_remote_get` com URL do usuário sem validação de egress/allowlist. |
| 4 | **Command/Code injection** | Sim | `exec/system/shell_exec/os.system/subprocess(shell=True)/eval` com input. |
| 5 | **Controle de acesso / IDOR / BOLA** | **Manual** | objeto carregado por id SEM escopo do dono/tenant na query; rota que confia em `userId/id` do corpo em vez da sessão; `permission_callback` fraco (`__return_true`). **Prioridade #1.** |
| 6 | **Mass assignment / BOPLA** | **Manual** | `PUT/PATCH` que aceita campo sensível (`role`, `is_verified`, `price`, `plan`, `owner`, `tenant`). |
| 7 | **Autenticação / tomada de conta / rate-limit** | **Manual + Regras** | rotas-irmãs (`login` vs `salvar`/`reset`/`verify`): uma aplica rate-limit/limpeza e a outra não; enumeração; sessão não revalidada. |
| 8 | **Lógica de negócio** | **Manual** | preço/valor/desconto vindo do cliente; pular etapa da máquina de estados; quantidade negativa; corrida (TOCTOU sem lock). |
| 9 | **Deserialização insegura** | Sim | `unserialize/pickle.loads/yaml.load` de input externo. |
| 10 | **Segredo embutido / localStorage** | Sim | chave/token/senha fixa no código; persistência de `authHash`/tokens em `localStorage`; `.env` rastreado no Git. |
| 11 | **Path traversal** | Sim | leitura/escrita/download de arquivo com caminho do usuário sem sanitizar ou `startsWith` sem separador de diretório. |
| 12 | **Upload de arquivo** | **Manual** | validação de extensão/MIME/destino; nome sanitizado; executável em pasta pública. |
| 13 | **Vazamento de recurso / DoS (CWE-772/400)** | Sim/Parcial | leitura de body HTTP sem limite de bytes (`req.on('data')`); conexões/pools sem `Close()`. |
| 14 | **Cripto fraca / Timing Attack** | Sim | `md5/sha1` pra senha; `math/rand` pra token; comparação de hash/segredo sem tempo constante (`!==` em vez de `timingSafeEqual`). |
| 15 | **CSRF** | **Manual** | ação que muda estado sem token/nonce ou checagem de origem/sessão. |
| 16 | **Webhook sem assinatura** | **Manual** | processa webhook (Stripe/GitHub/etc.) sem verificar HMAC/assinatura. |
| 17 | **Open redirect** | Sim | redirect pra URL do usuário sem validar contra allowlist. |
| 18 | **Prompt injection / agente de IA** | **Manual** | texto de terceiro vira instrução pro agente; ferramenta roda com permissão excessiva. |
| 19 | **Exposição / Headers / Config** | Sim (`exposicao-git` + `headers-web`) | CORS refletindo origem arbitrária; ausência de CSP; `target="_blank"` sem `noopener`; `.env`/backups expostos. |

## Ordem de trabalho (uma passada que cobre tudo)

1. **`sentinela auditar <pasta> --completo`** → roda o Motor SAST Sentinela + módulos `exposicao-git` e `headers-web`.
2. **Varredura manual grep-dirigida** das classes lógicas (5, 6, 7, 8, 12, 15, 16, 18): listar todas as rotas, comparar rotas-irmãs (`login` vs `salvar`), PUT/PATCH, uploads, locks de concorrência e fluxos de negócio.
3. **Confirmar a cadeia** (`rota -> middleware -> validação -> banco/arquivo/DOM`), nunca reportar achado cru sem ler o código.
4. **Relatório defensivo** com causa-raiz exata (`arquivo:linha`) + patch de correção.
