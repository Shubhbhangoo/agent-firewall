"""Secret manager integration with redaction and fail-closed resolution."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Optional, Protocol


_SECRET_REF_RE = re.compile(r"^\$\{secret:([a-zA-Z0-9_-]+):([a-zA-Z0-9_./:-]+)\}$")


class SecretError(RuntimeError):
    """Raised when a secret cannot be safely located or retrieved."""


class SecretValue:
    """Wrapper ensuring secret material is never accidentally printed or logged."""

    __slots__ = ("_value", "source")

    def __init__(self, value: str, *, source: str = "unknown") -> None:
        if not isinstance(value, str):
            raise TypeError("secret value must be a string")
        self._value = value
        self.source = source

    def reveal(self) -> str:
        return self._value

    def __str__(self) -> str:
        return "[redacted]"

    def __repr__(self) -> str:
        return "SecretValue([redacted])"

    def __bool__(self) -> bool:
        return bool(self._value)


class SecretProvider(Protocol):
    def get(self, key: str) -> SecretValue: ...


class MemorySecretProvider:
    """In-memory provider intended for tests and local demonstrations."""

    def __init__(self, secrets: Mapping[str, str]) -> None:
        self._secrets = {str(k): str(v) for k, v in secrets.items()}

    def get(self, key: str) -> SecretValue:
        if key not in self._secrets:
            raise SecretError(f"secret not found in memory provider: {key!r}")
        return SecretValue(self._secrets[key], source=f"memory:{key}")


class EnvSecretProvider:
    """Resolve secrets from environment variables with an explicit prefix."""

    def __init__(self, prefix: str = "FIREWALL_SECRET_") -> None:
        self.prefix = str(prefix)

    def get(self, key: str) -> SecretValue:
        if not key or not re.fullmatch(r"[a-zA-Z0-9_]+", key):
            raise SecretError(f"invalid env secret key: {key!r}")
        env_name = f"{self.prefix}{key}"
        value = os.environ.get(env_name)
        if value is None:
            raise SecretError(f"environment secret {env_name!r} is not set")
        return SecretValue(value, source=f"env:{env_name}")


class FileSecretProvider:
    """Resolve secrets from mounted files (e.g. Kubernetes or Docker secrets).

    Refuses absolute paths, parent traversal (``..``), and symlink escapes
    outside ``root_dir``.
    """

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir = Path(root_dir).resolve()

    def get(self, key: str) -> SecretValue:
        if not key or key.startswith("/") or key.startswith("\\"):
            raise SecretError(f"invalid secret path: {key!r}")
        parts = Path(key).parts
        if any(part in ("..", "") for part in parts):
            raise SecretError(f"path traversal denied for secret: {key!r}")
        candidate = (self.root_dir / key).resolve()
        try:
            candidate.relative_to(self.root_dir)
        except ValueError as exc:
            raise SecretError(f"secret escapes root directory: {key!r}") from exc
        if not candidate.is_file():
            raise SecretError(f"secret file not found: {key!r}")
        try:
            content = candidate.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise SecretError(f"unable to read secret {key!r}: {exc}") from exc
        return SecretValue(content, source=f"file:{key}")


class VaultSecretProvider:
    """Minimal HashiCorp Vault KV v2 HTTP client using stdlib urllib."""

    def __init__(
        self,
        url: str,
        token: str | SecretValue,
        *,
        mount: str = "secret",
        timeout: float = 5.0,
    ) -> None:
        if not isinstance(url, str) or not (url.startswith("http://") or url.startswith("https://")):
            raise SecretError("Vault URL must start with http:// or https://")
        self.url = url.rstrip("/")
        self._token = token if isinstance(token, SecretValue) else SecretValue(str(token), source="vault-token")
        self.mount = mount.strip("/")
        self.timeout = float(timeout)

    def get(self, key: str) -> SecretValue:
        if not key or ".." in key.split("/"):
            raise SecretError(f"invalid vault secret path: {key!r}")
        endpoint = f"{self.url}/v1/{self.mount}/data/{key.lstrip('/')}"
        req = urllib.request.Request(
            endpoint,
            method="GET",
            headers={"X-Vault-Token": self._token.reveal()},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
            raise SecretError(f"vault lookup failed for {key!r}: {type(exc).__name__}") from exc
        data = body.get("data", {}).get("data")
        if not isinstance(data, Mapping):
            raise SecretError(f"vault secret {key!r} returned unexpected shape")
        value = data.get("value")
        if value is None:
            raise SecretError(f"vault secret {key!r} missing 'value' field")
        return SecretValue(str(value), source=f"vault:{key}")


class SecretResolver:
    """Resolve ``${secret:<provider>:<key>}`` references across providers."""

    def __init__(self, providers: Optional[Mapping[str, SecretProvider]] = None) -> None:
        self._providers: dict[str, SecretProvider] = dict(providers or {})

    def register(self, name: str, provider: SecretProvider) -> None:
        if not isinstance(name, str) or not name.strip():
            raise SecretError("provider name must be non-empty")
        self._providers[name.strip()] = provider

    def resolve(self, ref: str) -> SecretValue:
        match = _SECRET_REF_RE.fullmatch(ref.strip()) if isinstance(ref, str) else None
        if match is None:
            raise SecretError(f"invalid secret reference syntax: {ref!r}")
        provider_name, key = match.group(1), match.group(2)
        provider = self._providers.get(provider_name)
        if provider is None:
            raise SecretError(f"unknown secret provider: {provider_name!r}")
        return provider.get(key)

    def resolve_mapping(self, data: Mapping[str, Any]) -> dict[str, Any]:
        """Recursively replace ``${secret:...}`` strings with ``SecretValue`` objects."""
        def _walk(value: Any) -> Any:
            if isinstance(value, str) and _SECRET_REF_RE.fullmatch(value.strip()):
                return self.resolve(value)
            if isinstance(value, Mapping):
                return {k: _walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [_walk(item) for item in value]
            if isinstance(value, tuple):
                return tuple(_walk(item) for item in value)
            return value

        return _walk(dict(data))
