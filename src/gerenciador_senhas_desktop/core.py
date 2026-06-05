from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .aes_gcm import aes_256_gcm_decrypt, aes_256_gcm_encrypt


SESSION_TTL_MS = 8 * 60 * 60 * 1000
LOGIN_WINDOW_MS = 15 * 60 * 1000
LOGIN_MAX_FAILURES = 8
SCRYPT_PARAMS = {
    "N": 16384,
    "r": 8,
    "p": 1,
    "keyLength": 64,
    "maxmem": 64 * 1024 * 1024,
}


class DomainError(Exception):
    """Erro esperado de validacao, permissao ou regra de negocio."""


def load_dotenv(file_path: Path) -> None:
    if not file_path.exists():
        return

    for line in file_path.read_text(encoding="utf-8").splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        separator = trimmed.find("=")
        if separator == -1:
            continue

        key = trimmed[:separator].strip()
        value = trimmed[separator + 1:].strip()
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key, re.IGNORECASE) or key in os.environ:
            continue

        if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
            value = value[1:-1]
        os.environ[key] = value


def parse_boolean(value: Any, fallback: bool = False) -> bool:
    if value is None or value == "":
        return fallback
    return str(value).strip().lower() in {"1", "true", "yes", "sim", "s"}


def quote_sql_name(name: str) -> str:
    parts = [part.strip() for part in str(name or "").split(".") if part.strip()]
    if not parts or len(parts) > 2:
        raise DomainError(f"Nome SQL invalido: {name}")

    quoted = []
    for part in parts:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", part):
            raise DomainError(f"Nome SQL invalido: {name}")
        quoted.append(f"[{part}]")
    return ".".join(quoted)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def to_iso_or_none(value: Any) -> str | None:
    if not value:
        return None
    if isinstance(value, datetime):
        current = value
    else:
        current = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    else:
        current = current.astimezone(timezone.utc)
    return current.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def to_sql_date(value: str | None) -> datetime | None:
    if not value:
        return None
    current = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return current


def normalize_database(current: dict[str, Any] | None) -> dict[str, Any]:
    current = current or {}
    return {
        "version": 1,
        "users": current.get("users") if isinstance(current.get("users"), list) else [],
        "entries": current.get("entries") if isinstance(current.get("entries"), list) else [],
        "audit": current.get("audit") if isinstance(current.get("audit"), list) else [],
    }


class PasswordManager:
    def __init__(
        self,
        root_dir: Path | str,
        data_dir: Path | str | None = None,
        setup_token: str | None = None,
        env_file: Path | str | None = None,
        storage_provider: str | None = None,
    ):
        self.root_dir = Path(root_dir).resolve()
        load_dotenv(Path(env_file).resolve() if env_file else self.root_dir / ".env")

        self.storage_provider = str(storage_provider or os.getenv("DB_PROVIDER") or "file").strip().lower()
        raw_data_dir = data_dir or os.getenv("DATA_DIR") or self.root_dir / "data"
        self.data_dir = Path(raw_data_dir)
        if not self.data_dir.is_absolute():
            self.data_dir = self.root_dir / self.data_dir
        self.data_dir = self.data_dir.resolve()

        self.database_file = self.data_dir / "database.json"
        self.master_key_file = self.data_dir / "master.key"
        self.setup_token = str(setup_token if setup_token is not None else os.getenv("APP_SETUP_TOKEN") or "").strip()
        self.sql_tables = {
            "users": quote_sql_name(os.getenv("SQLSERVER_TABLE_USUARIOS") or "dbo.fatoUsuarios"),
            "entries": quote_sql_name(os.getenv("SQLSERVER_TABLE_SENHAS") or "dbo.fatoSenhasCofre"),
            "audit": quote_sql_name(os.getenv("SQLSERVER_TABLE_AUDITORIA") or "dbo.fatoAuditoria"),
        }
        self.login_failures: dict[str, dict[str, float]] = {}
        self.pyodbc = None
        self.sql_connection = None
        self.master_key: bytes | None = None
        self.db: dict[str, Any] = normalize_database({})
        self.last_vault_errors: list[str] = []
        self.init()

    def init(self) -> None:
        if self.storage_provider not in {"file", "sqlserver"}:
            raise DomainError("DB_PROVIDER deve ser file ou sqlserver.")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.master_key = self._load_master_key()
        if self.storage_provider == "sqlserver":
            self._init_sql_server()
        self.db = self._load_database()

    def has_users(self) -> bool:
        return bool(self.db["users"])

    def setup_first_admin(self, body: dict[str, Any]) -> dict[str, Any]:
        if self.db["users"]:
            raise DomainError("Administrador inicial ja foi criado.")
        self._require_valid_setup_token(body)
        user = self._create_user({**body, "role": "admin"}, creator=None, forced_role="admin")
        user["lastLoginAt"] = utc_now()
        self._save_database()
        return self.serialize_user(user)

    def login(self, body: dict[str, Any]) -> dict[str, Any]:
        username = self._normalize_username(body.get("username"))
        key = f"local:{username}"
        self._assert_login_allowed(key)

        user = self._find_user_by_username(username)
        password = self._require_text(body, "password", "Senha", min_len=1, max_len=256, trim=False)
        valid = user is not None and user.get("active") is not False and self._verify_password(password, user["passwordHash"])

        if not valid:
            self._register_login_failure(key)
            raise DomainError("Usuario ou senha invalidos.")

        self._clear_login_failures(key)
        user["lastLoginAt"] = utc_now()
        self._add_audit(user, "auth.login", user["id"], "Login realizado")
        self._save_database()
        return self.serialize_user(user)

    def logout(self, user: dict[str, Any] | None) -> None:
        if not user:
            return
        try:
            current = self._require_active_user(user)
        except DomainError:
            return
        self._add_audit(current, "auth.logout", current["id"], "Logout realizado")
        self._save_database()

    def list_entries(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        self._require_active_user(user)
        entries = sorted(self.db["entries"], key=lambda item: str(item.get("title") or "").casefold())
        visible_entries = []
        self.last_vault_errors = []
        for entry in entries:
            try:
                visible_entries.append(self.serialize_entry(entry))
            except DomainError:
                self.last_vault_errors.append(str(entry.get("title") or entry.get("id") or "sem titulo"))
        return visible_entries

    def create_entry(self, body: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
        current = self._require_active_user(user)
        entry = self._create_entry_object(body, current)
        self.db["entries"].append(entry)
        self._add_audit(current, "entry.create", entry["id"], f"Senha {entry['title']} criada")
        self._save_database()
        return self.serialize_entry(entry)

    def update_entry(self, entry_id: str, body: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
        current = self._require_active_user(user)
        entry = self._find_entry(entry_id)
        if entry is None:
            raise DomainError("Senha nao encontrada.")
        self._update_entry_from_body(entry, body, current)
        self._add_audit(current, "entry.update", entry["id"], f"Senha {entry['title']} atualizada")
        self._save_database()
        return self.serialize_entry(entry)

    def delete_entry(self, entry_id: str, user: dict[str, Any]) -> None:
        current = self._require_active_user(user)
        index = next((position for position, item in enumerate(self.db["entries"]) if item.get("id") == entry_id), -1)
        if index == -1:
            raise DomainError("Senha nao encontrada.")
        removed = self.db["entries"].pop(index)
        self._add_audit(current, "entry.delete", removed["id"], f"Senha {removed['title']} excluida")
        self._save_database()

    def list_users(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        current = self._require_active_user(user)
        self._require_admin(current)
        return [self.serialize_user(item) for item in self.db["users"]]

    def create_user(self, body: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
        current = self._require_active_user(user)
        self._require_admin(current)
        created = self._create_user(body, creator=current)
        return self.serialize_user(created)

    def disable_user(self, target_id: str, user: dict[str, Any]) -> dict[str, Any]:
        current = self._require_active_user(user)
        self._require_admin(current)
        target = self._find_user(target_id)
        if target is None:
            raise DomainError("Usuario nao encontrado.")
        if target["id"] == current["id"]:
            raise DomainError("Nao e possivel desativar o proprio usuario.")
        target["active"] = False
        target["updatedAt"] = utc_now()
        self._add_audit(current, "user.disable", target["id"], f"Usuario {target['username']} desativado")
        self._save_database()
        return self.serialize_user(target)

    def list_audit(self, user: dict[str, Any], limit: int = 80) -> list[dict[str, Any]]:
        current = self._require_active_user(user)
        self._require_admin(current)
        return self.db["audit"][:limit]

    def serialize_user(self, user: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": user["id"],
            "name": user["name"],
            "username": user["username"],
            "role": user["role"],
            "active": user.get("active") is not False,
            "createdAt": user.get("createdAt"),
            "updatedAt": user.get("updatedAt"),
            "lastLoginAt": user.get("lastLoginAt") or None,
        }

    def serialize_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": entry["id"],
            "title": entry["title"],
            "login": entry.get("login") or "",
            "url": entry.get("url") or "",
            "notes": entry.get("notes") or "",
            "category": entry.get("category") or "",
            "password": self._decrypt_secret(entry["password"], f"entry:{entry['id']}"),
            "createdAt": entry.get("createdAt"),
            "updatedAt": entry.get("updatedAt"),
            "createdBy": entry.get("createdBy"),
            "updatedBy": entry.get("updatedBy"),
        }

    def _load_master_key(self) -> bytes:
        env_key = str(os.getenv("APP_MASTER_KEY") or "").strip()
        if env_key:
            parsed = bytes.fromhex(env_key) if re.fullmatch(r"[a-f0-9]{64}", env_key, re.IGNORECASE) else base64.b64decode(env_key)
            if len(parsed) != 32:
                raise DomainError("APP_MASTER_KEY precisa ter 32 bytes em hex ou base64.")
            return parsed

        try:
            stored = self.master_key_file.read_text(encoding="utf-8").strip()
            parsed = bytes.fromhex(stored) if re.fullmatch(r"[a-f0-9]{64}", stored, re.IGNORECASE) else base64.b64decode(stored)
            if len(parsed) != 32:
                raise DomainError("master.key invalido: esperado 32 bytes.")
            return parsed
        except FileNotFoundError:
            generated = secrets.token_bytes(32)
            self.master_key_file.write_text(f"{generated.hex()}\n", encoding="utf-8")
            return generated

    def _load_database(self) -> dict[str, Any]:
        if self.storage_provider == "sqlserver":
            return self._load_sql_database()
        try:
            return normalize_database(json.loads(self.database_file.read_text(encoding="utf-8")))
        except FileNotFoundError:
            initial = normalize_database({})
            self._save_file_database(initial)
            return initial

    def _save_database(self) -> None:
        if self.storage_provider == "sqlserver":
            self._save_sql_database(self.db)
            return
        self._save_file_database(self.db)

    def _save_file_database(self, next_db: dict[str, Any]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        handle, temp_name = tempfile.mkstemp(prefix="database.", suffix=".tmp", dir=self.data_dir)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                json.dump(next_db, file, ensure_ascii=False, indent=2)
            os.replace(temp_name, self.database_file)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def _hash_password(self, password: str) -> dict[str, Any]:
        salt = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt.encode("utf-8"),
            n=SCRYPT_PARAMS["N"],
            r=SCRYPT_PARAMS["r"],
            p=SCRYPT_PARAMS["p"],
            dklen=SCRYPT_PARAMS["keyLength"],
            maxmem=SCRYPT_PARAMS["maxmem"],
        )
        return {
            "algorithm": "scrypt",
            "params": {
                "N": SCRYPT_PARAMS["N"],
                "r": SCRYPT_PARAMS["r"],
                "p": SCRYPT_PARAMS["p"],
                "keyLength": SCRYPT_PARAMS["keyLength"],
            },
            "salt": salt,
            "hash": base64.b64encode(derived).decode("ascii"),
        }

    def _verify_password(self, password: str, stored: dict[str, Any]) -> bool:
        if not stored or stored.get("algorithm") != "scrypt":
            return False
        params = stored.get("params") or {}
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=str(stored.get("salt") or "").encode("utf-8"),
            n=int(params.get("N") or SCRYPT_PARAMS["N"]),
            r=int(params.get("r") or SCRYPT_PARAMS["r"]),
            p=int(params.get("p") or SCRYPT_PARAMS["p"]),
            dklen=int(params.get("keyLength") or SCRYPT_PARAMS["keyLength"]),
            maxmem=SCRYPT_PARAMS["maxmem"],
        )
        expected = base64.b64decode(stored.get("hash") or "")
        return len(expected) == len(derived) and hmac.compare_digest(expected, derived)

    def _encrypt_secret(self, secret: str, context: str) -> dict[str, str]:
        if self.master_key is None:
            raise DomainError("Chave mestra nao carregada.")
        iv = secrets.token_bytes(12)
        ciphertext, tag = aes_256_gcm_encrypt(
            self.master_key,
            iv,
            str(secret).encode("utf-8"),
            context.encode("utf-8"),
        )
        return {
            "algorithm": "aes-256-gcm",
            "iv": base64.b64encode(iv).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

    def _decrypt_secret(self, payload: dict[str, Any], context: str) -> str:
        if self.master_key is None:
            raise DomainError("Chave mestra nao carregada.")
        if not payload or payload.get("algorithm") != "aes-256-gcm":
            raise DomainError("Registro criptografado invalido.")
        try:
            plaintext = aes_256_gcm_decrypt(
                self.master_key,
                base64.b64decode(payload["iv"]),
                base64.b64decode(payload["ciphertext"]),
                base64.b64decode(payload["tag"]),
                context.encode("utf-8"),
            )
            return plaintext.decode("utf-8")
        except Exception as exc:
            raise DomainError("Registro criptografado invalido.") from exc

    def _create_user(self, body: dict[str, Any], creator: dict[str, Any] | None, forced_role: str | None = None) -> dict[str, Any]:
        username = self._normalize_username(body.get("username"))
        if self._find_user_by_username(username):
            raise DomainError("Este usuario ja existe.")

        password = self._require_strong_password(body)
        now = utc_now()
        user = {
            "id": str(uuid.uuid4()),
            "name": self._require_text(body, "name", "Nome", min_len=2, max_len=80),
            "username": username,
            "role": forced_role or self._normalize_role(body.get("role")),
            "active": True,
            "passwordHash": self._hash_password(password),
            "createdAt": now,
            "updatedAt": now,
            "lastLoginAt": None,
        }
        self.db["users"].append(user)
        self._add_audit(creator, "user.create", user["id"], f"Usuario {user['username']} criado")
        self._save_database()
        return user

    def _create_entry_object(self, body: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        entry_id = str(uuid.uuid4())
        password = self._require_text(body, "password", "Senha armazenada", min_len=1, max_len=4096, trim=False)
        return {
            "id": entry_id,
            "title": self._require_text(body, "title", "Titulo", min_len=1, max_len=120),
            "login": self._optional_text(body, "login", "Login", 180),
            "url": self._optional_text(body, "url", "URL", 300),
            "notes": self._optional_text(body, "notes", "Notas", 2000),
            "category": self._optional_text(body, "category", "Categoria", 80),
            "password": self._encrypt_secret(password, f"entry:{entry_id}"),
            "createdAt": now,
            "updatedAt": now,
            "createdBy": user["id"],
            "updatedBy": user["id"],
        }

    def _update_entry_from_body(self, entry: dict[str, Any], body: dict[str, Any], user: dict[str, Any]) -> None:
        if "title" in body:
            entry["title"] = self._require_text(body, "title", "Titulo", min_len=1, max_len=120)
        if "login" in body:
            entry["login"] = self._optional_text(body, "login", "Login", 180)
        if "url" in body:
            entry["url"] = self._optional_text(body, "url", "URL", 300)
        if "notes" in body:
            entry["notes"] = self._optional_text(body, "notes", "Notas", 2000)
        if "category" in body:
            entry["category"] = self._optional_text(body, "category", "Categoria", 80)
        if "password" in body:
            password = self._require_text(body, "password", "Senha armazenada", min_len=1, max_len=4096, trim=False)
            entry["password"] = self._encrypt_secret(password, f"entry:{entry['id']}")
        entry["updatedAt"] = utc_now()
        entry["updatedBy"] = user["id"]

    def _add_audit(self, user: dict[str, Any] | None, action: str, target_id: str | None, summary: str) -> None:
        self.db["audit"].insert(0, {
            "id": str(uuid.uuid4()),
            "at": utc_now(),
            "userId": user.get("id") if user else None,
            "username": user.get("username") if user else "sistema",
            "action": action,
            "targetId": target_id,
            "summary": summary,
        })
        self.db["audit"] = self.db["audit"][:300]

    def _require_active_user(self, user: dict[str, Any] | str | None) -> dict[str, Any]:
        user_id = user if isinstance(user, str) else (user or {}).get("id")
        current = self._find_user(str(user_id)) if user_id else None
        if current is None or current.get("active") is False:
            raise DomainError("Login necessario.")
        return current

    @staticmethod
    def _require_admin(user: dict[str, Any]) -> None:
        if user.get("role") != "admin":
            raise DomainError("Acesso restrito a administradores.")

    @staticmethod
    def _require_text(body: dict[str, Any], field: str, label: str, min_len: int = 1, max_len: int = 255, trim: bool = True) -> str:
        raw = body.get(field)
        value = raw if isinstance(raw, str) else ""
        if trim:
            value = value.strip()
        if len(value) < min_len or len(value) > max_len:
            raise DomainError(f"{label} deve ter entre {min_len} e {max_len} caracteres.")
        return value

    @staticmethod
    def _optional_text(body: dict[str, Any], field: str, label: str, max_len: int = 255) -> str:
        raw = body.get(field)
        if raw is None:
            return ""
        value = str(raw).strip()
        if len(value) > max_len:
            raise DomainError(f"{label} deve ter no maximo {max_len} caracteres.")
        return value

    @staticmethod
    def _normalize_username(value: Any) -> str:
        username = str(value or "").strip().lower()
        if len(username) < 7 or len(username) > 40:
            raise DomainError(f"Usuario deve ter entre 7 e 40 caracteres. Atual: {len(username)}.")
        if not re.fullmatch(r"[a-z0-9._-]+", username):
            raise DomainError("Usuario aceita apenas letras, numeros, ponto, hifen e sublinhado.")
        return username

    def _require_valid_setup_token(self, body: dict[str, Any]) -> None:
        if len(self.setup_token) < 16:
            raise DomainError("Criacao inicial bloqueada. Configure APP_SETUP_TOKEN no .env com pelo menos 16 caracteres.")
        provided = str(body.get("setupToken") or "").strip()
        expected = self.setup_token.encode("utf-8")
        current = provided.encode("utf-8")
        if len(expected) != len(current) or not hmac.compare_digest(expected, current):
            raise DomainError("Codigo de instalacao invalido.")

    def _require_strong_password(self, body: dict[str, Any], field: str = "password") -> str:
        password = self._require_text(body, field, "Senha", min_len=8, max_len=256, trim=False)
        if not re.search(r"[a-zA-Z]", password) or not re.search(r"[0-9]", password):
            raise DomainError("Senha precisa ter ao menos letras e numeros.")
        return password

    @staticmethod
    def _normalize_role(role: Any) -> str:
        return "admin" if role == "admin" else "user"

    def _find_user(self, user_id: str) -> dict[str, Any] | None:
        return next((user for user in self.db["users"] if user.get("id") == user_id), None)

    def _find_user_by_username(self, username: str) -> dict[str, Any] | None:
        return next((user for user in self.db["users"] if user.get("username") == username), None)

    def _find_entry(self, entry_id: str) -> dict[str, Any] | None:
        return next((entry for entry in self.db["entries"] if entry.get("id") == entry_id), None)

    def _assert_login_allowed(self, key: str) -> None:
        record = self.login_failures.get(key)
        if not record or (time.time() * 1000) - record["firstAt"] > LOGIN_WINDOW_MS:
            return
        if record["count"] >= LOGIN_MAX_FAILURES:
            raise DomainError("Muitas tentativas. Aguarde alguns minutos e tente novamente.")

    def _register_login_failure(self, key: str) -> None:
        now = time.time() * 1000
        current = self.login_failures.get(key)
        if not current or now - current["firstAt"] > LOGIN_WINDOW_MS:
            self.login_failures[key] = {"count": 1, "firstAt": now}
            return
        current["count"] += 1

    def _clear_login_failures(self, key: str) -> None:
        self.login_failures.pop(key, None)

    def _init_sql_server(self) -> None:
        try:
            import pyodbc  # type: ignore
        except ImportError as exc:
            raise DomainError("DB_PROVIDER=sqlserver requer pyodbc instalado no Python usado pelo desktop.") from exc

        database = os.getenv("SQLSERVER_DATABASE")
        user = os.getenv("SQLSERVER_USER")
        password = os.getenv("SQLSERVER_PASSWORD")
        if not database or not user or not password:
            raise DomainError("Preencha SQLSERVER_DATABASE, SQLSERVER_USER e SQLSERVER_PASSWORD no .env.")

        host = os.getenv("SQLSERVER_HOST") or "127.0.0.1"
        instance = os.getenv("SQLSERVER_INSTANCE")
        server = f"{host}\\{instance}" if instance else f"{host},{os.getenv('SQLSERVER_PORT') or '1433'}"
        requested_driver = os.getenv("SQLSERVER_DRIVER") or "auto"
        encrypt = "yes" if parse_boolean(os.getenv("SQLSERVER_ENCRYPT"), False) else "no"
        trust = "yes" if parse_boolean(os.getenv("SQLSERVER_TRUST_SERVER_CERTIFICATE"), True) else "no"
        driver_candidates = self._sql_driver_candidates(pyodbc, requested_driver)

        self.pyodbc = pyodbc
        last_error = None
        for driver in driver_candidates:
            connection_string = (
                f"DRIVER={{{driver}}};"
                f"SERVER={server};"
                f"DATABASE={database};"
                f"UID={user};"
                f"PWD={password};"
                f"Encrypt={encrypt};"
                f"TrustServerCertificate={trust};"
            )
            try:
                self.sql_connection = pyodbc.connect(connection_string)
                os.environ["SQLSERVER_DRIVER_RESOLVED"] = driver
                return
            except pyodbc.Error as exc:
                last_error = exc
                if "IM002" not in str(exc):
                    break

        available = ", ".join(pyodbc.drivers()) or "nenhum driver listado pelo pyodbc"
        tried = ", ".join(driver_candidates)
        raise DomainError(
            "Nao foi possivel conectar ao SQL Server pelo ODBC. "
            f"Drivers tentados: {tried}. Drivers disponiveis: {available}. "
            f"Erro: {last_error}"
        )

    @staticmethod
    def _sql_driver_candidates(pyodbc_module: Any, requested_driver: str) -> list[str]:
        preferred = [
            "ODBC Driver 18 for SQL Server",
            "ODBC Driver 17 for SQL Server",
            "ODBC Driver 13 for SQL Server",
            "SQL Server Native Client 11.0",
            "SQL Server",
        ]
        available = list(pyodbc_module.drivers())
        requested = str(requested_driver or "").strip()
        candidates: list[str] = []

        if requested and requested.lower() != "auto":
            candidates.append(requested)

        for driver in preferred:
            if (not available or driver in available) and driver not in candidates:
                candidates.append(driver)

        for driver in available:
            if "sql server" in driver.lower() and driver not in candidates:
                candidates.append(driver)

        if not candidates:
            candidates = preferred

        return candidates

    def _load_sql_database(self) -> dict[str, Any]:
        cursor = self.sql_connection.cursor()
        users = cursor.execute(f"""
            SELECT
              Id, Nome, Usuario, Perfil, Ativo, AlgoritmoHashSenha, SaltSenha,
              HashSenha, ParametrosHashSenha, CriadoEm, AtualizadoEm, UltimoLoginEm
            FROM {self.sql_tables["users"]}
            ORDER BY CriadoEm ASC
        """).fetchall()
        entries = cursor.execute(f"""
            SELECT
              Id, Titulo, Login, Url, Categoria, Observacoes, AlgoritmoCriptografia,
              SenhaCriptografada, VetorInicial, TagAutenticacao, CriadoPorUsuarioId,
              AtualizadoPorUsuarioId, CriadoEm, AtualizadoEm
            FROM {self.sql_tables["entries"]}
            ORDER BY Titulo ASC
        """).fetchall()
        audit = cursor.execute(f"""
            SELECT TOP (300)
              Id, UsuarioId, Usuario, Acao, RegistroAlvoId, Resumo, CriadoEm
            FROM {self.sql_tables["audit"]}
            ORDER BY CriadoEm DESC
        """).fetchall()
        return normalize_database({
            "users": [self._map_sql_user(row) for row in users],
            "entries": [self._map_sql_entry(row) for row in entries],
            "audit": [self._map_sql_audit(row) for row in audit],
        })

    def _save_sql_database(self, next_db: dict[str, Any]) -> None:
        cursor = self.sql_connection.cursor()
        try:
            cursor.execute(f"DELETE FROM {self.sql_tables['audit']}")
            cursor.execute(f"DELETE FROM {self.sql_tables['entries']}")
            cursor.execute(f"DELETE FROM {self.sql_tables['users']}")
            for user in next_db["users"]:
                self._insert_sql_user(cursor, user)
            for entry in next_db["entries"]:
                self._insert_sql_entry(cursor, entry)
            for audit_item in reversed(next_db["audit"]):
                self._insert_sql_audit(cursor, audit_item)
            self.sql_connection.commit()
        except Exception:
            self.sql_connection.rollback()
            raise

    def _map_sql_user(self, row: Any) -> dict[str, Any]:
        params = json.loads(row.ParametrosHashSenha) if row.ParametrosHashSenha else dict(SCRYPT_PARAMS)
        return {
            "id": str(row.Id).lower(),
            "name": row.Nome,
            "username": str(row.Usuario).lower(),
            "role": self._from_sql_role(row.Perfil),
            "active": bool(row.Ativo) if row.Ativo is not None else True,
            "passwordHash": {
                "algorithm": row.AlgoritmoHashSenha or "scrypt",
                "params": params,
                "salt": base64.b64encode(bytes(row.SaltSenha)).decode("ascii"),
                "hash": base64.b64encode(bytes(row.HashSenha)).decode("ascii"),
            },
            "createdAt": to_iso_or_none(row.CriadoEm),
            "updatedAt": to_iso_or_none(row.AtualizadoEm),
            "lastLoginAt": to_iso_or_none(row.UltimoLoginEm),
        }

    def _map_sql_entry(self, row: Any) -> dict[str, Any]:
        entry_id = str(row.Id).lower()
        return {
            "id": entry_id,
            "title": row.Titulo,
            "login": row.Login or "",
            "url": row.Url or "",
            "notes": row.Observacoes or "",
            "category": row.Categoria or "",
            "password": {
                "algorithm": row.AlgoritmoCriptografia or "aes-256-gcm",
                "iv": base64.b64encode(bytes(row.VetorInicial)).decode("ascii"),
                "tag": base64.b64encode(bytes(row.TagAutenticacao)).decode("ascii"),
                "ciphertext": base64.b64encode(bytes(row.SenhaCriptografada)).decode("ascii"),
            },
            "createdAt": to_iso_or_none(row.CriadoEm),
            "updatedAt": to_iso_or_none(row.AtualizadoEm),
            "createdBy": str(row.CriadoPorUsuarioId).lower(),
            "updatedBy": str(row.AtualizadoPorUsuarioId).lower(),
        }

    @staticmethod
    def _map_sql_audit(row: Any) -> dict[str, Any]:
        return {
            "id": str(row.Id).lower(),
            "at": to_iso_or_none(row.CriadoEm),
            "userId": str(row.UsuarioId).lower() if row.UsuarioId else None,
            "username": row.Usuario or "sistema",
            "action": row.Acao,
            "targetId": str(row.RegistroAlvoId).lower() if row.RegistroAlvoId else None,
            "summary": row.Resumo or "",
        }

    @staticmethod
    def _to_sql_role(role: str) -> str:
        if role == "admin":
            return os.getenv("SQLSERVER_ROLE_ADMIN") or "administrador"
        return os.getenv("SQLSERVER_ROLE_USER") or "usuario"

    @staticmethod
    def _from_sql_role(role: Any) -> str:
        value = str(role or "").lower()
        admin_value = str(os.getenv("SQLSERVER_ROLE_ADMIN") or "administrador").lower()
        return "admin" if value in {admin_value, "admin"} else "user"

    def _insert_sql_user(self, cursor: Any, user: dict[str, Any]) -> None:
        cursor.execute(f"""
            INSERT INTO {self.sql_tables["users"]} (
              Id, Nome, Usuario, Perfil, Ativo, AlgoritmoHashSenha, SaltSenha,
              HashSenha, ParametrosHashSenha, CriadoEm, AtualizadoEm, UltimoLoginEm
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            user["id"],
            user["name"],
            user["username"],
            self._to_sql_role(user["role"]),
            user.get("active") is not False,
            user["passwordHash"]["algorithm"],
            base64.b64decode(user["passwordHash"]["salt"]),
            base64.b64decode(user["passwordHash"]["hash"]),
            json.dumps(user["passwordHash"].get("params") or {}),
            to_sql_date(user.get("createdAt")),
            to_sql_date(user.get("updatedAt")),
            to_sql_date(user.get("lastLoginAt")),
        )

    def _insert_sql_entry(self, cursor: Any, entry: dict[str, Any]) -> None:
        cursor.execute(f"""
            INSERT INTO {self.sql_tables["entries"]} (
              Id, Titulo, Login, Url, Categoria, Observacoes, AlgoritmoCriptografia,
              SenhaCriptografada, VetorInicial, TagAutenticacao, CriadoPorUsuarioId,
              AtualizadoPorUsuarioId, CriadoEm, AtualizadoEm
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            entry["id"],
            entry["title"],
            entry.get("login") or None,
            entry.get("url") or None,
            entry.get("category") or None,
            entry.get("notes") or None,
            entry["password"]["algorithm"],
            base64.b64decode(entry["password"]["ciphertext"]),
            base64.b64decode(entry["password"]["iv"]),
            base64.b64decode(entry["password"]["tag"]),
            entry["createdBy"],
            entry["updatedBy"],
            to_sql_date(entry.get("createdAt")),
            to_sql_date(entry.get("updatedAt")),
        )

    def _insert_sql_audit(self, cursor: Any, audit_item: dict[str, Any]) -> None:
        cursor.execute(f"""
            INSERT INTO {self.sql_tables["audit"]} (
              Id, UsuarioId, Usuario, Acao, RegistroAlvoId, Resumo, CriadoEm
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
            audit_item["id"],
            audit_item.get("userId"),
            audit_item.get("username"),
            audit_item["action"],
            audit_item.get("targetId"),
            audit_item.get("summary"),
            to_sql_date(audit_item.get("at")),
        )
