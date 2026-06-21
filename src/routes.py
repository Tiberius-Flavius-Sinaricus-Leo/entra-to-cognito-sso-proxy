import hmac
import urllib.parse
from collections.abc import Callable

from aws_lambda_powertools.event_handler import APIGatewayHttpResolver, Response

from src.config import BrokerConfig, get_config
from src.constants import (
    ALGORITHM,
    MAX_NONCE_LENGTH,
    MAX_SIGNED_STATE_LENGTH,
    MAX_STATE_LENGTH,
)
from src.errors import ConfigError, RequestValidationError, UpstreamError
from src.utils.cognito_utils import exchange_code_for_tokens
from src.utils.http_utils import form_post_response, json_response
from src.utils.jwt_utils import (
    build_broker_jwk,
    mint_broker_id_token,
    validate_cognito_id_token,
)
from src.utils.logging_utils import log_event, logger
from src.utils.state_utils import create_signed_state, verify_signed_state
from src.utils.validation_utils import require_bounded_value


ALLOWED_SCOPES = {"openid", "email", "profile"}
app = APIGatewayHttpResolver()


def _request_id() -> str | None:
    try:
        return app.current_event.request_context.request_id
    except Exception:
        return None


def _log_route_exception(path: str, exc: Exception) -> None:
    logger.exception(
        "Route request failed",
        extra={
            "endpoint": path,
            "error_type": type(exc).__name__,
            "error_message": str(exc),
        },
    )


def _execute_route(
    path: str,
    action: Callable[[BrokerConfig], Response],
    server_error: Callable[[BrokerConfig], Response] | None = None,
) -> Response:
    config: BrokerConfig | None = None
    try:
        config = get_config()
        response = action(config)
        log_event(_request_id(), path, "success")
        return response
    except RequestValidationError as exc:
        _log_route_exception(path, exc)
        log_event(_request_id(), path, "error", exc.error)
        return json_response(exc.status_code, {"error": exc.error})
    except ConfigError as exc:
        _log_route_exception(path, exc)
        log_event(_request_id(), path, "error", "server_error")
        return json_response(500, {"error": "server_error"})
    except UpstreamError as exc:
        _log_route_exception(path, exc)
        log_event(_request_id(), path, "error", "server_error")
        if config is not None and server_error is not None:
            return server_error(config)
        return json_response(502, {"error": "server_error"})
    except Exception as exc:
        _log_route_exception(path, exc)
        log_event(_request_id(), path, "error", "server_error")
        if config is not None and server_error is not None:
            return server_error(config)
        return json_response(500, {"error": "server_error"})


def handle_discovery(config: BrokerConfig) -> Response:
    return json_response(
        200,
        {
            "issuer": config.broker_issuer,
            "authorization_endpoint": f"{config.broker_issuer}/authorize",
            "jwks_uri": f"{config.broker_issuer}/.well-known/jwks.json",
            "response_types_supported": ["id_token"],
            "response_modes_supported": ["form_post"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": [ALGORITHM],
            "scopes_supported": ["openid", "email", "profile"],
            "claims_supported": [
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "email",
                "email_verified",
                "name",
            ],
        },
    )


def handle_jwks(config: BrokerConfig) -> Response:
    return json_response(200, {"keys": [build_broker_jwk(config)]})


def handle_authorize(config: BrokerConfig, params: dict[str, str]) -> Response:
    state = require_bounded_value(
        params.get("state"), "invalid_request", MAX_STATE_LENGTH
    )
    nonce = require_bounded_value(
        params.get("nonce"), "invalid_request", MAX_NONCE_LENGTH
    )
    scopes = [
        scope
        for scope in params.get("scope", "").replace("+", " ").split()
        if scope in ALLOWED_SCOPES
    ]

    if params.get("response_type") != "id_token":
        raise RequestValidationError("unsupported_response_type")
    if params.get("client_id") != config.cognito_client_id:
        raise RequestValidationError("invalid_client")
    if params.get("redirect_uri") != config.external_redirect_uri:
        raise RequestValidationError("invalid_redirect_uri")
    if "openid" not in scopes:
        raise RequestValidationError("invalid_scope")

    signed_state = create_signed_state(
        state, nonce, config.state_signing_secret, config.state_ttl_seconds
    )
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": config.cognito_client_id,
            "redirect_uri": config.broker_callback_url,
            "scope": " ".join(scopes),
            "state": signed_state,
            "nonce": nonce,
        }
    )
    return Response(
        status_code=302,
        headers={
            "Location": f"{config.cognito_domain}/oauth2/authorize?{query}",
            "Cache-Control": "no-store",
        },
        body="",
    )


def handle_callback(config: BrokerConfig, params: dict[str, str]) -> Response:
    signed_state = require_bounded_value(
        params.get("state"), "invalid_request", MAX_SIGNED_STATE_LENGTH
    )
    transaction = verify_signed_state(signed_state, config.state_signing_secret)
    external_state = transaction["s"]

    if params.get("error"):
        return _external_response(
            config, {"error": params.get("error", "access_denied")}, external_state
        )

    code = params.get("code")
    if not code:
        raise RequestValidationError("invalid_request")
    token_response = exchange_code_for_tokens(config, code)
    claims = validate_cognito_id_token(config, token_response["id_token"])
    if not hmac.compare_digest(claims["nonce"], transaction["n"]):
        raise UpstreamError("Cognito token nonce mismatch")

    return _external_response(
        config, {"id_token": mint_broker_id_token(config, claims)}, external_state
    )


def _external_response(
    config: BrokerConfig, payload: dict[str, str], state: str | None
) -> Response:
    fields = dict(payload)
    if state is not None:
        fields["state"] = state
    return form_post_response(config.external_redirect_uri, fields)


def _callback_server_error(
    config: BrokerConfig, params: dict[str, str]
) -> Response:
    state = None
    signed_state = params.get("state")
    if signed_state and len(signed_state) <= MAX_SIGNED_STATE_LENGTH:
        try:
            state = verify_signed_state(signed_state, config.state_signing_secret)["s"]
        except RequestValidationError:
            pass
    return _external_response(config, {"error": "server_error"}, state)


@app.get("/.well-known/openid-configuration")
def discovery() -> Response:
    return _execute_route("/.well-known/openid-configuration", handle_discovery)


@app.get("/.well-known/jwks.json")
def jwks() -> Response:
    return _execute_route("/.well-known/jwks.json", handle_jwks)


@app.get("/authorize")
def authorize() -> Response:
    params = app.current_event.query_string_parameters or {}
    return _execute_route("/authorize", lambda config: handle_authorize(config, params))


@app.get("/callback")
def callback() -> Response:
    params = app.current_event.query_string_parameters or {}
    return _execute_route(
        "/callback",
        lambda config: handle_callback(config, params),
        lambda config: _callback_server_error(config, params),
    )
