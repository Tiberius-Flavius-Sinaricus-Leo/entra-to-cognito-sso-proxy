import base64
import hashlib
import hmac
import json
import time
from typing import Any

from src.errors import RequestValidationError


def _base64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _base64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def create_signed_state(
    external_state: str,
    nonce: str,
    secret: str,
    ttl_seconds: int,
) -> str:
    now = int(time.time())
    payload = json.dumps(
        {
            "v": 1,
            "s": external_state,
            "n": nonce,
            "iat": now,
            "exp": now + ttl_seconds,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    encoded_payload = _base64url_encode(payload)
    signature = hmac.new(
        secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{encoded_payload}.{_base64url_encode(signature)}"


def verify_signed_state(state: str, secret: str) -> dict[str, Any]:
    try:
        encoded_payload, encoded_signature = state.split(".", 1)
        supplied_signature = _base64url_decode(encoded_signature)
        expected_signature = hmac.new(
            secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256
        ).digest()
    except (ValueError, TypeError):
        raise RequestValidationError("invalid_request")

    if not hmac.compare_digest(supplied_signature, expected_signature):
        raise RequestValidationError("invalid_request")

    try:
        payload = json.loads(_base64url_decode(encoded_payload).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise RequestValidationError("invalid_request")

    now = int(time.time())
    if (
        not isinstance(payload, dict)
        or payload.get("v") != 1
        or not isinstance(payload.get("s"), str)
        or not isinstance(payload.get("n"), str)
        or not isinstance(payload.get("iat"), int)
        or not isinstance(payload.get("exp"), int)
        or payload["iat"] > now
        or payload["exp"] < now
    ):
        raise RequestValidationError("invalid_request")

    return payload
