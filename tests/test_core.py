from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from gerenciador_senhas_desktop.aes_gcm import aes_256_gcm_decrypt, aes_256_gcm_encrypt
from gerenciador_senhas_desktop.core import DomainError, PasswordManager


class AesGcmTest(unittest.TestCase):
    def test_matches_node_aes_256_gcm_vector(self) -> None:
        key = bytes(32)
        iv = bytes(12)
        aad = b"entry:test"
        plaintext = "SenhaMuitoSecreta!42".encode("utf-8")

        ciphertext, tag = aes_256_gcm_encrypt(key, iv, plaintext, aad)

        self.assertEqual(ciphertext.hex(), "9dc22e552c2d1e07732196b6d981f86c134137f8")
        self.assertEqual(tag.hex(), "9cd7f43f70f1a350264cc05327c57040")
        self.assertEqual(aes_256_gcm_decrypt(key, iv, ciphertext, tag, aad), plaintext)

    def test_empty_payload_vector(self) -> None:
        ciphertext, tag = aes_256_gcm_encrypt(bytes(32), bytes(12), b"", b"")
        self.assertEqual(ciphertext, b"")
        self.assertEqual(tag.hex(), "530f8afbc74536b9a963b4f1c4cb738b")


class PasswordManagerTest(unittest.TestCase):
    def make_manager(self, tmpdir: str) -> PasswordManager:
        return PasswordManager(
            root_dir=tmpdir,
            data_dir=Path(tmpdir) / "data",
            setup_token="codigo-inicial-seguro-2026",
            storage_provider="file",
        )

    def test_setup_login_vault_and_users(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = self.make_manager(tmpdir)
            self.assertFalse(manager.has_users())

            with self.assertRaisesRegex(DomainError, "Codigo de instalacao invalido"):
                manager.setup_first_admin({
                    "name": "Administrador",
                    "username": "admin01",
                    "password": "Senha26!",
                    "setupToken": "codigo-errado",
                })

            admin = manager.setup_first_admin({
                "name": "Administrador",
                "username": "ADMIN01",
                "password": "Senha26!",
                "setupToken": "codigo-inicial-seguro-2026",
            })
            self.assertEqual(admin["role"], "admin")
            self.assertEqual(admin["username"], "admin01")

            logged = manager.login({"username": "admin01", "password": "Senha26!"})
            self.assertEqual(logged["username"], "admin01")

            entry = manager.create_entry({
                "title": "Sistema interno",
                "login": "setor",
                "password": "SenhaMuitoSecreta!42",
                "url": "https://intranet.local",
                "category": "Infra",
                "notes": "Registro de teste",
            }, logged)
            self.assertEqual(entry["password"], "SenhaMuitoSecreta!42")

            entries = manager.list_entries(logged)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["title"], "Sistema interno")

            raw_database = (Path(tmpdir) / "data" / "database.json").read_text(encoding="utf-8")
            self.assertNotIn("SenhaMuitoSecreta!42", raw_database)
            stored = json.loads(raw_database)
            payload = stored["entries"][0]["password"]
            self.assertEqual(payload["algorithm"], "aes-256-gcm")
            self.assertTrue(base64.b64decode(payload["iv"]))

            created = manager.create_user({
                "name": "Equipe",
                "username": "equipe01",
                "password": "Equipe1!",
                "role": "user",
            }, logged)
            self.assertEqual(created["role"], "user")
            self.assertTrue(any(user["username"] == "equipe01" for user in manager.list_users(logged)))

            manager.disable_user(created["id"], logged)
            disabled = next(user for user in manager.list_users(logged) if user["id"] == created["id"])
            self.assertFalse(disabled["active"])

            audit_actions = [item["action"] for item in manager.list_audit(logged)]
            self.assertIn("entry.create", audit_actions)
            self.assertIn("user.disable", audit_actions)

    def test_list_entries_skips_records_with_invalid_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = self.make_manager(tmpdir)
            admin = manager.setup_first_admin({
                "name": "Administrador",
                "username": "admin01",
                "password": "Senha26!",
                "setupToken": "codigo-inicial-seguro-2026",
            })
            manager.create_entry({"title": "Valida", "password": "SenhaMuitoSecreta!42"}, admin)
            invalid = manager._create_entry_object({"title": "Quebrada", "password": "temporaria"}, manager._find_user(admin["id"]))
            invalid["password"]["tag"] = "AAAAAAAAAAAAAAAAAAAAAA=="
            manager.db["entries"].append(invalid)

            entries = manager.list_entries(admin)

            self.assertEqual([entry["title"] for entry in entries], ["Valida"])
            self.assertEqual(manager.last_vault_errors, ["Quebrada"])

    def test_verifies_node_scrypt_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = self.make_manager(tmpdir)
            stored = {
                "algorithm": "scrypt",
                "params": {"N": 16384, "r": 8, "p": 1, "keyLength": 64},
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
                "hash": "iQplpC6VF3UI+WRpMRnckzmEMgtEMbEtNzDKEeoEJMtXso8f/EzXC1XlS2qYctWs9DFrOq3bqAuH/L4KMYXRIg==",
            }
            self.assertTrue(manager._verify_password("Senha26!", stored))
            self.assertFalse(manager._verify_password("Senha27!", stored))

    def test_auto_sql_driver_candidates_use_available_drivers(self) -> None:
        class FakePyodbc:
            @staticmethod
            def drivers() -> list[str]:
                return ["SQL Server", "ODBC Driver 18 for SQL Server"]

        candidates = PasswordManager._sql_driver_candidates(FakePyodbc, "auto")

        self.assertEqual(candidates[0], "ODBC Driver 18 for SQL Server")
        self.assertIn("SQL Server", candidates)

    def test_rejects_weak_password_and_short_username(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = self.make_manager(tmpdir)
            with self.assertRaisesRegex(DomainError, "Usuario deve ter entre"):
                manager.setup_first_admin({
                    "name": "Administrador",
                    "username": "adm",
                    "password": "Senha26!",
                    "setupToken": "codigo-inicial-seguro-2026",
                })
            with self.assertRaisesRegex(DomainError, "Senha precisa"):
                manager.setup_first_admin({
                    "name": "Administrador",
                    "username": "admin01",
                    "password": "senhasemnumero",
                    "setupToken": "codigo-inicial-seguro-2026",
                })


if __name__ == "__main__":
    unittest.main()
