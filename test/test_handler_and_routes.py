from collections.abc import Iterator
from types import SimpleNamespace
import json
import urllib.parse

import boto3
import pytest

from src import config as app_config
from src import handler, routes
from src.config import BrokerConfig
from src.errors import ConfigError, RequestValidationError, UpstreamError


@pytest.fixture
def base_route_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    settings = {
        "BROKER_ISSUER": "https://broker.example.com",
        "BROKER_CALLBACK_URL": "https://broker.example.com/callback",
        "EXTERNAL_REDIRECT_URI": "https://external.example.com/post",
        "COGNITO_DOMAIN": "https://cognito.example.com",
        "COGNITO_ISSUER": "https://cognito.example.com",
        "COGNITO_CLIENT_ID": "client-id",
        "COGNITO_CLIENT_SECRET": "client-secret",
        "BROKER_SIGNING_KEY_ID": "key-id",
        "BROKER_TOKEN_TTL_SECONDS": "300",
        "BROKER_STATE_TTL_SECONDS": "600",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    app_config.get_config.cache_clear()
    yield
    app_config.get_config.cache_clear()


@pytest.fixture
def moto_secret_id(aws_mock) -> str:
    secret_id = "broker-signing-key"
    boto3.client("secretsmanager", region_name="us-east-1").create_secret(
        Name=secret_id, SecretString="private-key-material"
    )
    return secret_id


@pytest.fixture
def moto_state_secret_id(aws_mock) -> str:
    secret_id = "broker-state-signing-key"
    boto3.client("secretsmanager", region_name="us-east-1").create_secret(
        Name=secret_id, SecretString="s" * 32
    )
    return secret_id


@pytest.fixture
def minimal_config(
    monkeypatch: pytest.MonkeyPatch,
    base_route_settings: None,
    moto_secret_id: str,
    moto_state_secret_id: str,
) -> BrokerConfig:
    monkeypatch.setenv("BROKER_SIGNING_PRIVATE_KEY_SECRET_ID", moto_secret_id)
    monkeypatch.setenv("BROKER_STATE_SIGNING_SECRET_ID", moto_state_secret_id)
    return app_config.get_config()


def test_lambda_handler_returns_405_for_non_get() -> None:
    event = {
        "path": "/authorize",
        "httpMethod": "POST",
        "requestContext": {"requestId": "req-1"},
    }
    response = handler.lambda_handler(event, SimpleNamespace(aws_request_id="ctx-1"))

    assert response["statusCode"] == 405
    assert '"invalid_request"' in response["body"]


def test_lambda_handler_maps_resolver_404(monkeypatch: pytest.MonkeyPatch) -> None:
    event = {
        "rawPath": "/missing",
        "requestContext": {"requestId": "req-1", "http": {"method": "GET"}},
    }
    monkeypatch.setattr(
        handler.app, "resolve", lambda event, context: {"statusCode": 404, "body": ""}
    )

    response = handler.lambda_handler(
        event, SimpleNamespace(aws_request_id="ctx-1")
    )

    assert response["statusCode"] == 404
    assert '"not_found"' in response["body"]


def test_lambda_handler_logs_resolver_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = {
        "rawPath": "/authorize",
        "requestContext": {"requestId": "req-1", "http": {"method": "GET"}},
    }
    logged: list[dict[str, object]] = []
    monkeypatch.setattr(
        handler.app,
        "resolve",
        lambda event, context: (_ for _ in ()).throw(RuntimeError("resolver failed")),
    )
    monkeypatch.setattr(
        handler.logger,
        "exception",
        lambda message, extra: logged.append({"message": message, **extra}),
    )

    response = handler.lambda_handler(
        event, SimpleNamespace(aws_request_id="ctx-1")
    )

    assert response["statusCode"] == 500
    assert logged[0]["error_type"] == "RuntimeError"
    assert logged[0]["error_message"] == "resolver failed"


def test_lambda_handler_resolves_discovery_response(
    monkeypatch: pytest.MonkeyPatch, minimal_config: BrokerConfig
) -> None:
    path = "/.well-known/openid-configuration"
    event = {
        "version": "2.0",
        "routeKey": f"GET {path}",
        "rawPath": path,
        "rawQueryString": "",
        "headers": {},
        "requestContext": {
            "accountId": "test",
            "apiId": "test",
            "domainName": "test",
            "domainPrefix": "test",
            "http": {
                "method": "GET",
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "127.0.0.1",
                "userAgent": "pytest",
            },
            "requestId": "req-1",
            "routeKey": f"GET {path}",
            "stage": "$default",
            "time": "",
            "timeEpoch": 0,
        },
        "isBase64Encoded": False,
    }
    monkeypatch.setattr(routes, "get_config", lambda: minimal_config)

    response = handler.lambda_handler(
        event, SimpleNamespace(aws_request_id="ctx-1")
    )

    assert response["statusCode"] == 200
    discovery = json.loads(response["body"])
    assert discovery["issuer"] == "https://broker.example.com"
    assert discovery["jwks_uri"] == "https://broker.example.com/.well-known/jwks.json"


def test_load_config_reads_secret_from_moto(minimal_config: BrokerConfig) -> None:
    assert minimal_config.broker_issuer == "https://broker.example.com"
    assert minimal_config.broker_signing_private_key == "private-key-material"
    assert minimal_config.broker_token_ttl_seconds == 300
    assert app_config.get_config() is minimal_config


def test_load_config_json_secret_supported(
    aws_mock,
    monkeypatch: pytest.MonkeyPatch,
    base_route_settings: None,
    moto_state_secret_id: str,
) -> None:
    boto3.client("secretsmanager", region_name="us-east-1").create_secret(
        Name="json-secret", SecretString='{"private_key":"pem-json"}'
    )
    monkeypatch.setenv("BROKER_SIGNING_PRIVATE_KEY_SECRET_ID", "json-secret")
    monkeypatch.setenv("BROKER_STATE_SIGNING_SECRET_ID", moto_state_secret_id)

    assert app_config.get_config().broker_signing_private_key == "pem-json"


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        (RequestValidationError("invalid_request"), 400),
        (UpstreamError("upstream details"), 502),
        (RuntimeError("unexpected details"), 500),
    ],
)
def test_execute_route_logs_exception_details(
    monkeypatch: pytest.MonkeyPatch,
    minimal_config: BrokerConfig,
    error: Exception,
    expected_status: int,
) -> None:
    logged: list[dict[str, object]] = []
    monkeypatch.setattr(routes, "get_config", lambda: minimal_config)
    monkeypatch.setattr(
        routes.logger,
        "exception",
        lambda message, extra: logged.append({"message": message, **extra}),
    )

    def fail(config: BrokerConfig):
        raise error

    response = routes._execute_route("/test", fail)

    assert response.status_code == expected_status
    assert logged == [
        {
            "message": "Route request failed",
            "endpoint": "/test",
            "error_type": type(error).__name__,
            "error_message": str(error),
        }
    ]


def test_execute_route_logs_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged: list[dict[str, object]] = []
    error = ConfigError("missing configuration details")
    monkeypatch.setattr(routes, "get_config", lambda: (_ for _ in ()).throw(error))
    monkeypatch.setattr(
        routes.logger,
        "exception",
        lambda message, extra: logged.append({"message": message, **extra}),
    )

    response = routes._execute_route("/test", lambda config: routes.json_response(200, {}))

    assert response.status_code == 500
    assert logged[0]["error_type"] == "ConfigError"
    assert logged[0]["error_message"] == "missing configuration details"


def test_handle_authorize_success(minimal_config: BrokerConfig) -> None:
    response = routes.handle_authorize(
        minimal_config,
        {
            "response_type": "id_token",
            "client_id": "client-id",
            "redirect_uri": "https://external.example.com/post",
            "scope": "openid profile",
            "state": "abc",
            "nonce": "xyz",
        },
    )

    assert response.status_code == 302
    location = response.headers["Location"]
    assert isinstance(location, str)
    assert location.startswith("https://cognito.example.com/oauth2/authorize?")
    signed_state = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["state"][0]
    transaction = routes.verify_signed_state(
        signed_state, minimal_config.state_signing_secret
    )
    assert transaction["s"] == "abc"
    assert transaction["n"] == "xyz"


def test_handle_authorize_invalid_scope_raises(minimal_config: BrokerConfig) -> None:
    with pytest.raises(RequestValidationError):
        routes.handle_authorize(
            minimal_config,
            {
                "response_type": "id_token",
                "client_id": "client-id",
                "redirect_uri": "https://external.example.com/post",
                "scope": "email profile",
                "state": "abc",
                "nonce": "xyz",
            },
        )


def test_handle_callback_error_passthrough(minimal_config: BrokerConfig) -> None:
    signed_state = routes.create_signed_state(
        "s1", "n1", minimal_config.state_signing_secret, 600
    )
    response = routes.handle_callback(
        minimal_config, {"error": "access_denied", "state": signed_state}
    )

    assert response.status_code == 200
    assert 'name="error" value="access_denied"' in response.body
    assert 'name="state" value="s1"' in response.body


def test_handle_callback_success_uses_token_flow(
    monkeypatch: pytest.MonkeyPatch, minimal_config: BrokerConfig
) -> None:
    monkeypatch.setattr(
        routes,
        "exchange_code_for_tokens",
        lambda config, code: {"id_token": "cognito-token"},
    )
    monkeypatch.setattr(
        routes,
        "validate_cognito_id_token",
        lambda config, token: {"sub": "123", "nonce": "n1"},
    )
    monkeypatch.setattr(
        routes, "mint_broker_id_token", lambda config, claims: "broker-token"
    )
    signed_state = routes.create_signed_state(
        "s1", "n1", minimal_config.state_signing_secret, 600
    )

    response = routes.handle_callback(
        minimal_config, {"code": "abc", "state": signed_state}
    )

    assert response.status_code == 200
    assert 'name="id_token" value="broker-token"' in response.body
    assert 'name="state" value="s1"' in response.body


def test_handle_callback_rejects_nonce_mismatch(
    monkeypatch: pytest.MonkeyPatch, minimal_config: BrokerConfig
) -> None:
    monkeypatch.setattr(
        routes,
        "exchange_code_for_tokens",
        lambda config, code: {"id_token": "cognito-token"},
    )
    monkeypatch.setattr(
        routes,
        "validate_cognito_id_token",
        lambda config, token: {"sub": "123", "nonce": "other"},
    )
    signed_state = routes.create_signed_state(
        "s1", "expected", minimal_config.state_signing_secret, 600
    )

    with pytest.raises(routes.UpstreamError):
        routes.handle_callback(
            minimal_config, {"code": "abc", "state": signed_state}
        )


def test_handle_callback_rejects_tampered_state(
    minimal_config: BrokerConfig,
) -> None:
    signed_state = routes.create_signed_state(
        "s1", "n1", minimal_config.state_signing_secret, 600
    )
    tampered_state = ("A" if signed_state[0] != "A" else "B") + signed_state[1:]

    with pytest.raises(RequestValidationError):
        routes.handle_callback(
            minimal_config, {"code": "abc", "state": tampered_state}
        )
