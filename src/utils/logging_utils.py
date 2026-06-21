import time

from aws_lambda_powertools import Logger


logger = Logger(service="entra-to-cognito-sso-proxy")


def log_event(request_id: str | None, endpoint: str, result: str, error_code: str | None = None) -> None:
    logger.info(
        "request_complete",
        extra={
            "request_id": request_id,
            "endpoint": endpoint,
            "result": result,
            "error_code": error_code,
            "timestamp": int(time.time()),
        },
    )
