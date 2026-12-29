import json
import secrets

from optimus_prime_server import APIApplication, RateLimiter, verify_bearer_token

TOKEN = secrets.token_urlsafe(48)


def test_bearer_token_authentication() -> None:
    assert verify_bearer_token(f"Bearer {TOKEN}", TOKEN)
    assert not verify_bearer_token("Bearer incorrect", TOKEN)
    assert not verify_bearer_token(None, TOKEN)


def test_api_auth_input_validation_and_rate_limiting() -> None:
    app = APIApplication(TOKEN, RateLimiter(max_requests=2, window_seconds=60))
    accepted = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {TOKEN}",
        client_ip="127.0.0.1",
        body=json.dumps({}).encode(),
    )
    assert accepted.status == 200
    malformed = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {TOKEN}",
        client_ip="127.0.0.2",
        body=b"[]",
    )
    assert malformed.status == 400
    duplicate_key = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {TOKEN}",
        client_ip="127.0.0.4",
        body=b'{"mode":"safe","mode":"unsafe"}',
    )
    assert duplicate_key.status == 400
    unauthorized = app.dispatch(
        path="/v1/status",
        authorization="Bearer invalid",
        client_ip="127.0.0.3",
        body=b"{}",
    )
    assert unauthorized.status == 401
    app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {TOKEN}",
        client_ip="127.0.0.1",
        body=b"{}",
    )
    limited = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {TOKEN}",
        client_ip="127.0.0.1",
        body=b"{}",
    )
    assert limited.status == 429
