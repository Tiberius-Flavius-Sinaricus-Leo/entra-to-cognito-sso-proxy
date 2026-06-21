from src.utils.http_utils import form_post_response, json_response


def test_json_response_shapes_payload() -> None:
    response = json_response(201, {"ok": True})

    assert response.status_code == 201
    assert response.headers["Content-Type"] == "application/json"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.body == '{"ok": true}'


def test_form_post_response_contains_form_and_hidden_inputs() -> None:
    response = form_post_response(
        "https://example.com/callback",
        {"id_token": "token-value", "state": "abc123"},
    )

    assert response.status_code == 200
    assert response.headers["Content-Type"] == "text/html; charset=utf-8"
    assert '<form method="post" action="https://example.com/callback">' in response.body
    assert 'name="id_token" value="token-value"' in response.body
    assert 'name="state" value="abc123"' in response.body
