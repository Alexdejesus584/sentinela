---
name: lucy-semgrep
description: >-
  Auditoria defensiva de código acelerada pelo Semgrep (SAST). Use SEMPRE que o dono disser
  "audita com o semgrep", "roda o semgrep", "passa o semgrep", "começa a auditoria", "audita
  esse código/repositório/projeto", "procura vulnerabilidade no código", "escaneia o código",
  ou ao INICIAR uma auditoria de código aberto de bug bounty, e também pra revisar um projeto
  do próprio dono em desenvolvimento local. O Semgrep roda LOCAL no código já clonado, aponta
  os candidatos rápido, e o Claude confirma cada um lendo a cadeia. Ele NÃO ataca nada, só lê
  código. Trabalha junto com auditoria-codigo-defensiva, padroes-controle-acesso,
  lucy-skill-bug-bounty e relatorio-defensivo-remediacao.
---

# Auditar código com Semgrep — o scanner acha o candidato, a leitura confirma

Semgrep é um "super-grep que entende a linguagem": lê o código-fonte e aponta possível
falha (SQLi, command/code injection, XSS, SSRF, segredo embutido, deserialização...) em PHP,
JS/TS, Python, Go, Java, Ruby e mais. Ele **acelera** a auditoria: em vez de ler 2000
arquivos na mão, o Semgrep aponta os 20-30 pontos suspeitos e o Claude confirma a cadeia de
cada um.

Por que existe: a auditoria 100% manual é lenta (Matomo, Mender e Jetpack levaram horas de
leitura). O Semgrep corta a parte mecânica. **MAS** ele é barulhento e **não acha bug de
LÓGICA** (IDOR, pré-tomada de conta, escalada de papel): o C1, o único achado real do
projeto, saiu de leitura manual da cadeia, não de scanner. Então o Semgrep é o começo, não o
fim.

## Limites que não se quebram (ler antes)

- **Semgrep roda LOCAL, no código já clonado. Só lê, não ataca servidor nenhum.** É
  defensivo. Nunca apontar scanner/fuzzer contra servidor de terceiro (regra nº 1 do
  `AGENTS.md`; isso bane e tira o Safe Harbor).
- **Regra de disco:** um projeto clonado por vez em `auditorias/<alvo>/`, leve (`--depth 1`
  + sparse). Apagar ao terminar a bateria (ver `auditorias/LEIA-ME.md`).
- O Semgrep está instalado (pipx, comando `semgrep` global; também em `~/.local/bin/semgrep`).
  Docs e atalho em `~/ferramentas-claude/seguranca/`.

## Processo

1. **Alvo.** Confirmar que é código aberto, em escopo e **pago** (lista em
   `alvos/lista-programas-opensource-2026-11-27.md`), com Safe Harbor. Reconferir o escopo na
   página do programa antes de reportar.
2. **Clonar leve** em `auditorias/<alvo>/`, só o código-fonte (não testes/vendor/build/docs):
   ```bash
   git clone --depth 1 --filter=blob:none --sparse <repo> auditorias/<alvo>
   cd auditorias/<alvo> && git sparse-checkout set <pasta-do-código>
   ```
3. **Rodar o Semgrep** na pasta do código:
   ```bash
   semgrep scan --config=auto <pasta> 2>&1 | tail -200
   semgrep scan --config=p/security-audit --config=p/secrets <pasta>   # reforço
   ```
   Repo grande: salvar em JSON e ler depois:
   ```bash
   semgrep scan --config=auto --json -o /tmp/semgrep.json <pasta>
   ```
4. **Triar os candidatos.** Pra cada finding: o input vem de um ATACANTE (rota pública, corpo
   da requisição, parâmetro de URL) ou é interno/admin/config? Matar falso positivo (nome de
   tabela interno, valor fixo, caminho de admin). Priorizar o que toca acesso, autenticação ou
   dado sensível.
5. **Confirmar lendo a cadeia.** Rota → middleware → validação de sessão/papel → query no
   adaptador. Nunca reportar "o Semgrep acusou"; reportar a cadeia confirmada, com
   `arquivo:linha`.
6. **O que o Semgrep NÃO pega, olhar na mão:** controle de acesso / IDOR / BOLA (objeto
   carregado por id sem escopo do dono), pré-tomada de conta, escalada de papel, lógica de
   negócio (preço no cliente, pular etapa). Usar `auditoria-codigo-defensiva` e
   `padroes-controle-acesso.md`. **É aqui que mora o achado que paga.**
7. **Portão das 7 perguntas** (`lucy-skill-bug-bounty`) + dedup (issue/PR/CVE conhecido) antes
   de reportar.
8. **Relatório** defensivo: causa-raiz no código + patch (`relatorio-defensivo-remediacao`).
9. **Apagar o clone** e registrar no diário (`diario-aprendizado.md`).

## Comandos úteis

```bash
semgrep scan --config=auto .                     # auto: escolhe regras por linguagem
semgrep scan --config=p/security-audit .         # foco em segurança
semgrep scan --config=p/secrets .                # segredo/credencial embutida
semgrep scan --config=p/owasp-top-ten .          # OWASP Top 10
semgrep scan --config=p/golang .                 # por linguagem (p/javascript, p/php, p/python...)
semgrep scan --config=auto --severity ERROR .    # só os mais graves
semgrep scan --config=auto --json -o out.json .  # salvar resultado
```

## Armadilhas

| Armadilha | O que acontece |
|---|---|
| Confiar só no Semgrep | Ele não acha IDOR, pré-tomada, escalada de papel (bug de lógica). O achado que paga sai da leitura da cadeia. |
| Reportar o finding cru | Falso positivo. Sempre confirmar a cadeia e que o input é de atacante. |
| Rodar contra servidor no ar | Semgrep é pra CÓDIGO local. Nunca contra alvo de terceiro no ar. |
| Esquecer de apagar o clone | Quebra a regra de disco. Apagar ao fim da bateria. |
| Escanear vendor/testes/build | Barulho. Sparse-checkout só o código-fonte. |
| Dizer "está limpo" com 0 findings | O Semgrep não vê lógica. 0 findings dele NÃO quer dizer código seguro; falta a leitura manual da cadeia. |

## Exemplo

Entrada: "audita o Ory Kratos com o semgrep".
Saída: clone leve do kratos em `auditorias/`, `semgrep scan --config=auto` nos pacotes de
auth, lista de candidatos triada (falsos positivos descartados), e os 2-3 que sobrevivem
confirmados lendo a cadeia (rota→handler→store), prontos pro portão das 7 perguntas; depois a
leitura manual de controle de acesso (IDOR/pré-tomada) que o scanner não enxerga.
