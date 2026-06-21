import json
from html import escape
from typing import Any

from aws_lambda_powertools.event_handler import Response


def json_response(status_code: int, payload: dict[str, Any]) -> Response:
    return Response(
        status_code=status_code,
        content_type="application/json",
        headers={"Cache-Control": "no-store"},
        body=json.dumps(payload),
    )


def form_post_response(action_url: str, form_fields: dict[str, str]) -> Response:
    inputs = "\n".join(
        f'<input type="hidden" name="{escape(key)}" value="{escape(value)}" />'
        for key, value in form_fields.items()
    )
    body = (
        "<!doctype html>"
        "<html><head><meta charset=\"utf-8\"><title>Signing in</title></head>"
        "<body onload=\"document.forms[0].submit()\">"
        f'<form method="post" action="{escape(action_url)}">{inputs}</form>'
        "</body></html>"
    )
    return Response(
        status_code=200,
        content_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
        body=body,
    )


def serialize_response(response: Response) -> dict[str, Any]:
    return {
        "statusCode": response.status_code,
        "headers": response.headers,
        "body": response.body or "",
    }
