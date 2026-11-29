# Ferramentas de Segurança do Claude

## Semgrep (SAST — análise estática de código)

**O que é:** um "super-grep que entende a linguagem". Lê o código-fonte e aponta
possíveis falhas (SQL injection, command injection, XSS, segredo embutido, SSRF, etc.)
em várias linguagens (PHP, JS/TS, Python, Go, Java, Ruby...). Roda **local**, no código
que você já tem. **Não ataca nada: só lê.** É ferramenta defensiva, serve tanto pra
auditar código aberto de bug bounty quanto pra revisar os seus próprios projetos em
desenvolvimento local.

**Como foi instalado:** via `pipx` (29/11/2026), versão 1.187.0. O comando `semgrep`
está **global** (funciona em qualquer pasta). Se um dia sumir do PATH, ele está em
`~/.local/bin/semgrep`.

### Como usar nos seus projetos

Entre na pasta do projeto e rode:

```bash
semgrep scan --config=auto .
```

O `--config=auto` escolhe as regras certas pra cada linguagem que encontrar. Outras
opções úteis:

```bash
semgrep scan --config=p/security-audit .     # foco em segurança
semgrep scan --config=p/secrets .            # procura segredo/credencial embutida
semgrep scan --config=p/owasp-top-ten .      # OWASP Top 10
semgrep scan --config=p/php .                # só PHP (troque por p/javascript, p/python, p/golang...)
```

Salvar/filtrar resultado:

```bash
semgrep scan --config=auto --json -o resultado.json .   # salva em JSON
semgrep scan --config=auto --severity ERROR .           # só os mais graves
```

Atalho pronto nesta pasta:

```bash
~/ferramentas-claude/seguranca/auditar.sh <pasta-do-projeto>
```

**Importante:** o Semgrep é **barulhento** (dá falso positivo). Ele aponta o CANDIDATO;
confirmar se é bug de verdade é leitura humana (ou do Claude, lendo a cadeia). Ele
**acelera** a auditoria, não substitui.

### Teste da ferramenta

A pasta `projeto-teste-semgrep/` tem código vulnerável de propósito (PHP, JS, Python).
Pra confirmar que o Semgrep está funcionando:

```bash
semgrep scan --config=auto ~/ferramentas-claude/seguranca/projeto-teste-semgrep
```

Esperado: ele acha SQL injection, command injection, code injection (`eval`) e
`subprocess shell=True`. **Testado e funcionando em 29/11/2026.**

### Atualizar

```bash
pipx upgrade semgrep
```
