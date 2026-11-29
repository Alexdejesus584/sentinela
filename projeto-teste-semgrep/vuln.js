// Fixture de teste do Semgrep — VULNERÁVEL DE PROPÓSITO. Não é código de produção.
const child_process = require("child_process");

// Segredo embutido (parece chave de AWS)
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

function handle(req) {
  const name = req.query.name;

  // Command Injection
  child_process.exec("echo " + name);

  // Code Injection
  eval(req.query.code);
}

module.exports = { handle, AWS_KEY };
