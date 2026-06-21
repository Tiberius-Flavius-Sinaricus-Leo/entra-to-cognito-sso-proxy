import base64
import json
import os
from dataclasses import dataclass
from functools import lru_cache

import boto3

from src.constants import DEFAULT_STATE_TTL_SECONDS, DEFAULT_TOKEN_TTL_SECONDS
from src.errors import ConfigError


@dataclass(frozen=True)
class BrokerConfig:
    broker_issuer: str
    broker_callback_url: str
    external_redirect_uri: str
    cognito_domain: str
    cognito_issuer: str
    cognito_client_id: str
    cognito_client_secret: str
    broker_signing_private_key: str
    broker_signing_key_id: str
    broker_token_ttl_seconds: int
    state_signing_secret: str
    state_ttl_seconds: int


def _required_environment() -> dict[str, str]:
    names = (
        "BROKER_ISSUER",
        "BROKER_CALLBACK_URL",
        "EXTERNAL_REDIRECT_URI",
        "COGNITO_DOMAIN",
        "COGNITO_ISSUER",
        "COGNITO_CLIENT_ID",
        "COGNITO_CLIENT_SECRET",
        "BROKER_SIGNING_PRIVATE_KEY_SECRET_ID",
        "BROKER_SIGNING_KEY_ID",
        "BROKER_STATE_SIGNING_SECRET_ID",
    )
    values = {name: os.getenv(name, "") for name in names}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise ConfigError(
            f"Missing required environment variables: {', '.join(missing)}"
        )
    return values


def _positive_integer(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero")
    return value


def _load_secret(secret_id: str) -> str:
    try:
        response = boto3.client("secretsmanager").get_secret_value(SecretId=secret_id)
        value = response.get("SecretString")
        if value is None:
            binary = response.get("SecretBinary")
            if binary is None:
                raise ConfigError("Secrets Manager returned no secret value")
            if isinstance(binary, str):
                binary = binary.encode("utf-8")
            value = base64.b64decode(binary).decode("utf-8")
        return value.strip()
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Failed to read secret {secret_id} from Secrets Manager") from exc


def _json_secret(value: str, description: str) -> dict[str, object] | None:
    if not value.startswith("{"):
        return None
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{description} JSON is malformed") from exc
    if not isinstance(parsed, dict):
        raise ConfigError(f"{description} JSON must be an object")
    return parsed


def _private_key(value: str) -> str:
    parsed = _json_secret(value, "Broker private key secret")
    if parsed is None:
        return value
    private_key = parsed.get("private_key") or parsed.get("BROKER_SIGNING_PRIVATE_KEY")
    if not isinstance(private_key, str) or not private_key:
        raise ConfigError("Broker private key JSON must contain 'private_key'")
    return private_key


def _state_secret(value: str) -> str:
    parsed = _json_secret(value, "State signing secret")
    if parsed is not None:
        value = parsed.get("state_signing_secret", "")
    if not isinstance(value, str) or len(value.encode("utf-8")) < 32:
        raise ConfigError("State signing secret must contain at least 32 bytes")
    return value


@lru_cache(maxsize=1)
def get_config() -> BrokerConfig:
    env = _required_environment()
    private_key = _private_key(
        _load_secret(env["BROKER_SIGNING_PRIVATE_KEY_SECRET_ID"])
    )
    state_secret = _state_secret(
        _load_secret(env["BROKER_STATE_SIGNING_SECRET_ID"])
    )

    return BrokerConfig(
        broker_issuer=env["BROKER_ISSUER"].rstrip("/"),
        broker_callback_url=env["BROKER_CALLBACK_URL"],
        external_redirect_uri=env["EXTERNAL_REDIRECT_URI"],
        cognito_domain=env["COGNITO_DOMAIN"].rstrip("/"),
        cognito_issuer=env["COGNITO_ISSUER"].rstrip("/"),
        cognito_client_id=env["COGNITO_CLIENT_ID"],
        cognito_client_secret=env["COGNITO_CLIENT_SECRET"],
        broker_signing_private_key=private_key,
        broker_signing_key_id=env["BROKER_SIGNING_KEY_ID"],
        broker_token_ttl_seconds=_positive_integer(
            "BROKER_TOKEN_TTL_SECONDS", DEFAULT_TOKEN_TTL_SECONDS
        ),
        state_signing_secret=state_secret,
        state_ttl_seconds=_positive_integer(
            "BROKER_STATE_TTL_SECONDS", DEFAULT_STATE_TTL_SECONDS
        ),
    )
