import json
import secrets
import socket
import threading

from optimus_prime_server import APIApplication, RateLimiter, create_server, verify_bearer_token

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


def test_malformed_http09_crlf_request_emits_status_and_security_headers() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])
    server = create_server(TOKEN, host="127.0.0.1", port=port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        raw_request = (
            f"POST /v1/status\r\nX-Injected: yes HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode("utf-8")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            client.sendall(raw_request)
            client.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            while data := client.recv(4096):
                chunks.append(data)
        raw_response = b"".join(chunks)
        assert b"\r\n\r\n" in raw_response
        head, body = raw_response.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1").split("\r\n")
        assert lines[0].startswith("HTTP/1.0 400 ")
        headers = {
            name.strip().casefold(): value.strip()
            for name, value in (line.split(":", 1) for line in lines[1:] if ":" in line)
        }
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("cache-control") == "no-store"
        assert headers.get("x-frame-options") == "DENY"
        assert headers.get("referrer-policy") == "no-referrer"
        assert "x-injected" not in headers
        assert json.loads(body) == {"error": "invalid_request"}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
