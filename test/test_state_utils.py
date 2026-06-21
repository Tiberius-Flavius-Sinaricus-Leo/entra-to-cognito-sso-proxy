import pytest

from src.errors import RequestValidationError
from src.utils import state_utils


SECRET = "state-signing-secret-that-is-long-enough"


def test_signed_state_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state_utils.time, "time", lambda: 1000)

    state = state_utils.create_signed_state("external", "nonce", SECRET, 600)
    payload = state_utils.verify_signed_state(state, SECRET)

    assert payload["s"] == "external"
    assert payload["n"] == "nonce"
    assert payload["exp"] == 1600


def test_signed_state_rejects_expired_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state_utils.time, "time", lambda: 1000)
    state = state_utils.create_signed_state("external", "nonce", SECRET, 10)
    monkeypatch.setattr(state_utils.time, "time", lambda: 1011)

    with pytest.raises(RequestValidationError):
        state_utils.verify_signed_state(state, SECRET)


def test_signed_states_are_independent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state_utils.time, "time", lambda: 1000)
    states = [
        state_utils.create_signed_state(f"state-{index}", f"nonce-{index}", SECRET, 600)
        for index in range(100)
    ]

    assert [state_utils.verify_signed_state(value, SECRET)["s"] for value in states] == [
        f"state-{index}" for index in range(100)
    ]
