from src.errors import RequestValidationError


def require_bounded_value(value: str | None, error: str, max_length: int) -> str:
    if not value or len(value) > max_length:
        raise RequestValidationError(error)
    return value
