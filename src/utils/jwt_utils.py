import base64
import json
import time
import urllib.error
import urllib.request
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwt

from src.config import BrokerConfig
from src.constants import (
    ALGORITHM,
    IAT_FUTURE_SKEW_SECONDS,
    JWKS_CACHE_TTL_SECONDS,
    MAX_NONCE_LENGTH,
)
from src.errors import ConfigError, UpstreamError


_jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def validate_cognito_id_token(config: BrokerConfig, token: str) -> dict[str, object]:
    try:
        header = jwt.get_unverified_header(token)
    except Exception as exc:
        raise UpstreamError("Invalid token header") from exc

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise UpstreamError("Token header is missing kid")
    matching_key = find_cognito_jwk(config.cognito_issuer, kid)

    try:
        claims = jwt.decode(
            token,
            matching_key,
            algorithms=[ALGORITHM],
            audience=config.cognito_client_id,
            issuer=config.cognito_issuer,
            options={"verify_at_hash": False},
        )
    except Exception as exc:
        raise UpstreamError("Cognito token validation failed") from exc

    if claims.get("token_use") != "id":
        raise UpstreamError("Unexpected token_use")
    nonce = claims.get("nonce")
    if not nonce or len(nonce) > MAX_NONCE_LENGTH:
        raise UpstreamError("Missing or invalid nonce")
    issued_at = claims.get("iat")
    if not isinstance(issued_at, int):
        raise UpstreamError("Invalid iat")
    if issued_at > int(time.time()) + IAT_FUTURE_SKEW_SECONDS:
        raise UpstreamError("Unreasonable iat")

    return claims


def get_cached_jwks(
    issuer: str, force_refresh: bool = False
) -> dict[str, Any]:
    now = time.monotonic()
    cached = _jwks_cache.get(issuer)
    if not force_refresh and cached is not None:
        expires_at, jwks = cached
        if expires_at > now:
            return jwks

    jwks = fetch_json(f"{issuer}/.well-known/jwks.json")
    if not isinstance(jwks.get("keys"), list):
        raise UpstreamError("Cognito JWKS response has no keys array")

    _jwks_cache[issuer] = (
        time.monotonic() + JWKS_CACHE_TTL_SECONDS,
        jwks,
    )
    return jwks


def find_cognito_jwk(issuer: str, kid: str) -> dict[str, Any]:
    matching_key = _find_jwk(get_cached_jwks(issuer), kid)
    if matching_key is None:
        # Refresh immediately when Cognito rotates to an unknown signing key.
        matching_key = _find_jwk(
            get_cached_jwks(issuer, force_refresh=True), kid
        )
    if matching_key is None:
        raise UpstreamError("No matching JWKS key found")
    return matching_key


def _find_jwk(jwks: dict[str, Any], kid: str) -> dict[str, Any] | None:
    return next(
        (
            key
            for key in jwks["keys"]
            if isinstance(key, dict) and key.get("kid") == kid
        ),
        None,
    )


def mint_broker_id_token(config: BrokerConfig, cognito_claims: dict[str, object]) -> str:
    now = int(time.time())
    claims = {
        "iss": config.broker_issuer,
        "sub": cognito_claims["sub"],
        "aud": config.cognito_client_id,
        "iat": now,
        "exp": now + config.broker_token_ttl_seconds,
        "nonce": cognito_claims["nonce"],
    }

    for claim_name in ("auth_time", "email", "email_verified", "name"):
        if claim_name in cognito_claims:
            claims[claim_name] = cognito_claims[claim_name]

    return jwt.encode(
        claims,
        config.broker_signing_private_key,
        algorithm=ALGORITHM,
        headers={"kid": config.broker_signing_key_id, "typ": "JWT"},
    )


def build_broker_jwk(config: BrokerConfig) -> dict[str, str]:
    private_key = serialization.load_pem_private_key(
        config.broker_signing_private_key.encode("utf-8"),
        password=None,
    )
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ConfigError("BROKER_SIGNING_PRIVATE_KEY must be an RSA private key")

    public_numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": config.broker_signing_key_id,
        "use": "sig",
        "alg": ALGORITHM,
        "n": to_base64url_uint(public_numbers.n),
        "e": to_base64url_uint(public_numbers.e),
    }


def fetch_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
        raise UpstreamError(f"Failed to fetch JSON from {url}") from exc


def to_base64url_uint(value: int) -> str:
    byte_length = max(1, (value.bit_length() + 7) // 8)
    encoded = base64.urlsafe_b64encode(value.to_bytes(byte_length, "big")).decode("ascii")
    return encoded.rstrip("=")
