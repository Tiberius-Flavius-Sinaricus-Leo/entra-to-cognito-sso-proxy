import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from src.config import BrokerConfig
from src.errors import UpstreamError


def exchange_code_for_tokens(config: BrokerConfig, code: str) -> dict[str, object]:
    body = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": config.cognito_client_id,
            "code": code,
            "redirect_uri": config.broker_callback_url,
        }
    ).encode("utf-8")
    basic_auth = base64.b64encode(
        f"{config.cognito_client_id}:{config.cognito_client_secret}".encode("utf-8")
    ).decode("ascii")
    request = urllib.request.Request(
        url=f"{config.cognito_domain}/oauth2/token",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {basic_auth}",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
        raise UpstreamError("Cognito token exchange failed") from exc

    if "id_token" not in payload:
        raise UpstreamError("Cognito token response missing id_token")
    return payload
