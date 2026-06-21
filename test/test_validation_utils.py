import pytest

from src.errors import RequestValidationError
from src.utils.validation_utils import require_bounded_value


def test_require_bounded_value_returns_value_when_valid() -> None:
    assert require_bounded_value("ok", "invalid_request", 10) == "ok"


@pytest.mark.parametrize("value", [None, "", "x" * 5])
def test_require_bounded_value_raises_when_invalid(value: str | None) -> None:
    with pytest.raises(RequestValidationError):
        require_bounded_value(value, "invalid_request", 4)
