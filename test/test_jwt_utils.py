import pytest

from src.errors import UpstreamError
from src.utils import jwt_utils


@pytest.fixture(autouse=True)
def clear_jwks_cache() -> None:
    jwt_utils._jwks_cache.clear()


def test_jwks_cache_reuses_fresh_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(jwt_utils.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(
        jwt_utils,
        "fetch_json",
        lambda url: calls.append(url) or {"keys": [{"kid": "key-1"}]},
    )

    first = jwt_utils.get_cached_jwks("https://issuer.example.com")
    second = jwt_utils.get_cached_jwks("https://issuer.example.com")

    assert first is second
    assert calls == ["https://issuer.example.com/.well-known/jwks.json"]


def test_jwks_cache_refreshes_expired_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [1000.0]
    responses = iter(
        [
            {"keys": [{"kid": "key-1"}]},
            {"keys": [{"kid": "key-2"}]},
        ]
    )
    monkeypatch.setattr(jwt_utils.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(jwt_utils, "fetch_json", lambda url: next(responses))

    first = jwt_utils.get_cached_jwks("https://issuer.example.com")
    now[0] += jwt_utils.JWKS_CACHE_TTL_SECONDS + 1
    second = jwt_utils.get_cached_jwks("https://issuer.example.com")

    assert first["keys"][0]["kid"] == "key-1"
    assert second["keys"][0]["kid"] == "key-2"


def test_unknown_kid_forces_refresh_for_key_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def fetch(url: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        kid = "old-key" if calls == 1 else "new-key"
        return {"keys": [{"kid": kid}]}

    monkeypatch.setattr(jwt_utils, "fetch_json", fetch)

    key = jwt_utils.find_cognito_jwk("https://issuer.example.com", "new-key")

    assert key["kid"] == "new-key"
    assert calls == 2


def test_failed_refresh_does_not_replace_cached_jwks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issuer = "https://issuer.example.com"
    cached_jwks = {"keys": [{"kid": "key-1"}]}
    monkeypatch.setattr(jwt_utils, "fetch_json", lambda url: cached_jwks)
    jwt_utils.get_cached_jwks(issuer)
    cached_entry = jwt_utils._jwks_cache[issuer]
    monkeypatch.setattr(
        jwt_utils,
        "fetch_json",
        lambda url: (_ for _ in ()).throw(UpstreamError("fetch failed")),
    )

    with pytest.raises(UpstreamError):
        jwt_utils.get_cached_jwks(issuer, force_refresh=True)

    assert jwt_utils._jwks_cache[issuer] is cached_entry
