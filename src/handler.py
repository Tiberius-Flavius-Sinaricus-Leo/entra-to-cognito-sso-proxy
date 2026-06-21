from typing import Any

from src.utils.http_utils import json_response, serialize_response
from src.utils.logging_utils import log_event, logger
from src.routes import app


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    request_id = getattr(context, "aws_request_id", None) or event.get("requestContext", {}).get("requestId")
    path = event.get("rawPath") or event.get("path") or "/"
    method = (event.get("requestContext", {}).get("http", {}).get("method") or event.get("httpMethod") or "GET").upper()

    try:
        if method != "GET":
            log_event(request_id, path, "error", "invalid_request")
            return serialize_response(json_response(405, {"error": "invalid_request"}))

        response = app.resolve(event, context)
        if response.get("statusCode") == 404:
            return serialize_response(json_response(404, {"error": "not_found"}))
        return response
    except Exception as exc:
        logger.exception(
            "Lambda handler failed",
            extra={
                "request_id": request_id,
                "endpoint": path,
                "method": method,
                "error_type": type(exc).__name__,
                "error_message": str(exc),
            },
        )
        log_event(request_id, path, "error", "server_error")
        return serialize_response(json_response(500, {"error": "server_error"}))

