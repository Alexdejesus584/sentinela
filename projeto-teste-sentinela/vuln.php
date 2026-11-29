<?php
// Fixture de teste do Semgrep — VULNERÁVEL DE PROPÓSITO. Não é código de produção.

// Credencial embutida (hardcoded secret)
$conn = mysqli_connect("localhost", "root", "SuperSecret123!", "app");

// SQL Injection (concatenação de input na query)
$id  = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = " . $id;
$res = mysqli_query($conn, $sql);

// Command Injection (input do usuário no shell)
$host = $_GET['host'];
system("ping -c 1 " . $host);

// XSS refletido (eco de input sem escapar)
echo "Olá " . $_GET['name'];
