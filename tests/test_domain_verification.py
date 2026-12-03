"""
Testes automatizados isolados para os 3 métodos de comprovação de posse de domínio
(DNS TXT, /.well-known/sentinela-verify.txt e Meta Tag HTML) e proteção anti-SSRF.
"""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinela import domain_auditor
from sentinela.storage_state import SentinelaStore


class _FakeHTTPResponse:
    def __init__(self, body: str, url: str) -> None:
        self._stream = io.BytesIO(body.encode("utf-8"))
        self._url = url

    def read(self, amt: int = -1) -> bytes:
        return self._stream.read(amt)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        pass


def _fake_public_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
    return [(2, 1, 6, "", ("93.184.216.34", 443))]


class TestDomainVerificationThreeMethods(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="sentinela_test_")
        self.store = SentinelaStore(state_path=Path(self._tmp.name) / "state.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_anti_ssrf_blocks_private_and_loopback_ips(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(PermissionError):
                domain_auditor.normalizar_e_validar_dominio("https://interno.example.com")

        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 80))]):
            with self.assertRaises(PermissionError):
                domain_auditor.normalizar_e_validar_dominio("http://metadata.example.com")

    def test_generate_challenge_contains_all_three_instructions(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            res = domain_auditor.gerar_desafio_dominio("https://cliente.com.br", self.store)

        token = res["record"]["token"]
        self.assertTrue(token.startswith("snt_verify_"))
        self.assertFalse(res["record"]["verified"])
        inst = res["instructions"]
        self.assertEqual(inst["dns_txt"]["valor"], f"sentinela-verification={token}")
        self.assertEqual(inst["well_known"]["url"], "https://cliente.com.br/.well-known/sentinela-verify.txt")
        self.assertIn(token, inst["meta_tag"]["tag"])

    def test_method_1_dns_txt_verification(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            ch = domain_auditor.gerar_desafio_dominio("cliente-dns.com.br", self.store)
            token = ch["record"]["token"]

            with mock.patch.object(
                domain_auditor,
                "_consultar_dns_doh",
                return_value=[f"sentinela-verification={token}"],
            ):
                ver = domain_auditor.verificar_posse_dominio("cliente-dns.com.br", self.store, metodo="dns_txt")

        self.assertTrue(ver["verified"])
        self.assertEqual(ver["method"], "DNS TXT")
        saved = self.store.get_domain_record("cliente-dns.com.br")
        self.assertIsNotNone(saved)
        self.assertTrue(saved["verified"])
        self.assertEqual(saved["verified_method"], "DNS TXT")

    def test_method_2_well_known_file_verification(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            ch = domain_auditor.gerar_desafio_dominio("cliente-file.com.br", self.store)
            token = ch["record"]["token"]

            fake_resp = _FakeHTTPResponse(
                f"sentinela-verification={token}\n",
                "https://cliente-file.com.br/.well-known/sentinela-verify.txt",
            )
            with mock.patch("urllib.request.urlopen", return_value=fake_resp):
                ver = domain_auditor.verificar_posse_dominio("cliente-file.com.br", self.store, metodo="well_known")

        self.assertTrue(ver["verified"])
        self.assertEqual(ver["method"], "Arquivo /.well-known")

    def test_method_3_meta_tag_html_verification(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            ch = domain_auditor.gerar_desafio_dominio("cliente-meta.com.br", self.store)
            token = ch["record"]["token"]

            html_doc = (
                "<!doctype html><html><head>"
                f'<meta name="sentinela-verification" content="{token}">'
                "<title>Site Cliente</title></head><body>OK</body></html>"
            )
            fake_resp = _FakeHTTPResponse(html_doc, "https://cliente-meta.com.br/")
            with mock.patch("urllib.request.urlopen", return_value=fake_resp):
                ver = domain_auditor.verificar_posse_dominio("cliente-meta.com.br", self.store, metodo="meta_tag")

        self.assertTrue(ver["verified"])
        self.assertEqual(ver["method"], "Meta Tag HTML")

    def test_auto_mode_fails_cleanly_when_none_match(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            domain_auditor.gerar_desafio_dominio("sem-token.com.br", self.store)
            with (
                mock.patch.object(domain_auditor, "_consultar_dns_doh", return_value=["v=spf1 -all"]),
                mock.patch("urllib.request.urlopen", side_effect=OSError("404 Not Found")),
            ):
                ver = domain_auditor.verificar_posse_dominio("sem-token.com.br", self.store, metodo="auto")

        self.assertFalse(ver["verified"])
        self.assertEqual(len(ver["checked_methods"]), 3)
        self.assertEqual([m["metodo"] for m in ver["checked_methods"]], ["dns_txt", "well_known", "meta_tag"])

    def test_strict_audit_blocks_unverified_domain(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_dns):
            with self.assertRaises(PermissionError):
                domain_auditor.executar_auditoria_dominio(
                    raw_url="https://nao-verificado.com.br",
                    autorizado=True,
                    mode="rapido",
                    actor="Test",
                    custom_rule_files=[],
                    core_runner=[],
                    store=self.store,
                    exigir_comprovacao=True,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
