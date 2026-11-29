# Fixture de teste do Semgrep — VULNERAVEL DE PROPOSITO. Nao e codigo de producao.
import os
import subprocess

# Segredo embutido
PASSWORD = "hunter2-super-secret"


def handle(req):
    name = req.get("name")

    # Command Injection
    os.system("ls " + name)
    subprocess.call("grep " + name, shell=True)

    # Code Injection
    eval(req.get("expr"))
