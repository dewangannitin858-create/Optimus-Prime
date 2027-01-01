from __future__ import annotations

import hmac
import ipaddress
import json
import math
import re
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 4096
_MAX_DRAIN_BYTES = 4096
_MAX_PENDING_CLOSES = 128
_REJECT_LINGER_SECONDS = 0.25
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_REG_NAME_RE = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+\Z")


def _drain_buffered_nonblocking(sock: Any, *, max_bytes: int = _MAX_DRAIN_BYTES) -> None:
    """Drain already-buffered unread request bytes without blocking to avoid TCP RST on close."""
    try:
        previous_timeout = sock.gettimeout()
    except OSError:
        return
    try:
        sock.setblocking(False)
        remaining = max_bytes
        while remaining > 0:
            try:
                chunk = sock.recv(min(1024, remaining))
            except (BlockingIOError, OSError):
                break
            if not chunk:
                break
            remaining -= len(chunk)
    except OSError:
        return
    finally:
        try:
            sock.settimeout(previous_timeout)
        except OSError:
            pass


def _token_entropy(token: str) -> float:
    frequencies = {character: token.count(character) / len(token) for character in set(token)}
    return -sum(frequency * math.log2(frequency) for frequency in frequencies.values())


def verify_bearer_token(header: str | None, expected_token: str) -> bool:
    if not isinstance(header, str) or not isinstance(expected_token, str) or not header.startswith("Bearer "):
        return False
    provided = header[7:]
    if not provided:
        return False
    try:
        return hmac.compare_digest(provided, expected_token)
    except TypeError:
        return False


def _valid_host_header(value: str) -> bool:
    if not value or value != value.strip() or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        return False
    if value.endswith("."):
        return False
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0:
            return False
        try:
            address = ipaddress.ip_address(value[1:closing])
        except ValueError:
            return False
        if not isinstance(address, ipaddress.IPv6Address):
            return False
        suffix = value[closing + 1 :]
        if not suffix:
            return True
        if not suffix.startswith(":"):
            return False
        port = suffix[1:]
    else:
        if value.count(":") > 1:
            return False
        host, separator, port = value.rpartition(":")
        if not separator:
            host = value
            port = ""
        if not _REG_NAME_RE.fullmatch(host):
            return False
    return not port or (port.isascii() and port.isdigit() and 0 < int(port) <= 65535)


class RateLimiter:
    def __init__(
        self,
        max_requests: int = 30,
        window_seconds: float = 60.0,
        *,
        clock: Any = time.monotonic,
        max_clients: int = 4096,
    ) -> None:
        if type(max_requests) is not int or max_requests < 1:
            raise ValueError("max_requests must be a positive integer")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if type(max_clients) is not int or max_clients < 1:
            raise ValueError("max_clients must be a positive integer")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._clock = clock
        self._requests: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if not isinstance(key, str) or not key or len(key) > 128:
            return False
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            if key not in self._requests and len(self._requests) >= self.max_clients:
                expired = [
                    client
                    for client, requests in self._requests.items()
                    if not requests or requests[-1] <= cutoff
                ]
                for client in expired:
                    del self._requests[client]
                if len(self._requests) >= self.max_clients:
                    return False
            recent = self._requests.setdefault(key, deque())
            while recent and recent[0] <= cutoff:
                recent.popleft()
            if len(recent) >= self.max_requests:
                return False
            recent.append(now)
            return True


@dataclass(frozen=True)
class APIResponse:
    status: int
    body: dict[str, Any]


class APIApplication:
    def __init__(self, api_token: str, limiter: RateLimiter | None = None) -> None:
        if (
            not isinstance(api_token, str)
            or len(api_token) < 32
            or api_token != api_token.strip()
            or len(set(api_token)) < 8
            or _token_entropy(api_token) < 4.0
            or re.fullmatch(r"[A-Za-z0-9._~-]+", api_token) is None
        ):
            raise ValueError(
                "API token must be a diverse, non-whitespace URL-safe value of at least 32 characters"
            )
        self._api_token = api_token
        self._limiter = limiter or RateLimiter()

    def dispatch(
        self,
        *,
        path: str,
        authorization: str | None,
        client_ip: str,
        body: bytes,
    ) -> APIResponse:
        if path != "/v1/status":
            return APIResponse(404, {"error": "not_found"})
        if not self._limiter.allow(client_ip):
            return APIResponse(429, {"error": "rate_limited"})
        if not verify_bearer_token(authorization, self._api_token):
            return APIResponse(401, {"error": "unauthorized"})
        if len(body) > MAX_BODY_BYTES:
            return APIResponse(413, {"error": "request_too_large"})
        try:
            payload = json.loads(body, object_pairs_hook=_unique_json_object)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
            return APIResponse(400, {"error": "invalid_json"})
        if not isinstance(payload, dict) or payload:
            return APIResponse(400, {"error": "invalid_request"})
        return APIResponse(200, {"status": "ready", "read_only": True})


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _validate_loopback(host: str) -> str:
    if not isinstance(host, str) or host != host.strip():
        raise ValueError("server host must be a loopback address")
    if host.casefold() == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError("server may bind only to localhost or a loopback IP") from error
    if not address.is_loopback:
        raise ValueError("server may bind only to localhost or a loopback IP")
    return str(address)


def create_server(
    api_token: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    limiter: RateLimiter | None = None,
    max_concurrent_requests: int = 32,
) -> ThreadingHTTPServer:
    bind_host = _validate_loopback(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 through 65535")
    if type(max_concurrent_requests) is not int or max_concurrent_requests < 1:
        raise ValueError("max_concurrent_requests must be a positive integer")
    application = APIApplication(api_token, limiter)

    class _HardenedHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = min(128, max(64, max_concurrent_requests * 2))

        def __init__(
            self,
            server_address: tuple[str, int],
            handler_cls: type[BaseHTTPRequestHandler],
        ) -> None:
            super().__init__(server_address, handler_cls)
            self._connection_slots = threading.BoundedSemaphore(max_concurrent_requests)
            self._closing_lock = threading.Lock()
            self._closing_queue: deque[tuple[float, Any]] = deque()
            self._closing_stop = threading.Event()
            self._reaper_thread: threading.Thread | None = None

        def handle_error(self, request: Any, client_address: Any) -> None:
            return

        def _enqueue_close(self, request: Any) -> None:
            evicted: Any = None
            with self._closing_lock:
                if self._closing_stop.is_set():
                    evicted = request
                else:
                    self._closing_queue.append((time.monotonic() + _REJECT_LINGER_SECONDS, request))
                    if len(self._closing_queue) > _MAX_PENDING_CLOSES:
                        _, evicted = self._closing_queue.popleft()
                    if self._reaper_thread is None or not self._reaper_thread.is_alive():
                        self._reaper_thread = threading.Thread(
                            target=self._reap_closed,
                            daemon=True,
                        )
                        self._reaper_thread.start()
            if evicted is not None:
                self.close_request(evicted)

        def _reap_closed(self) -> None:
            while True:
                self._closing_stop.wait(0.02)
                with self._closing_lock:
                    batch = list(self._closing_queue)
                    self._closing_queue.clear()
                keep: list[tuple[float, Any]] = []
                now = time.monotonic()
                stopping = self._closing_stop.is_set()
                for deadline, sock in batch:
                    should_close = stopping or now >= deadline
                    if not should_close:
                        try:
                            sock.setblocking(False)
                            chunk = sock.recv(1024)
                            if not chunk:
                                should_close = True
                        except BlockingIOError:
                            pass
                        except OSError:
                            should_close = True
                    if should_close:
                        self.close_request(sock)
                    else:
                        keep.append((deadline, sock))
                with self._closing_lock:
                    if keep:
                        self._closing_queue.extendleft(reversed(keep))
                    if not self._closing_queue:
                        return

        def server_close(self) -> None:
            self._closing_stop.set()
            reaper = self._reaper_thread
            if reaper is not None and reaper.is_alive():
                reaper.join(timeout=1.0)
            with self._closing_lock:
                remaining = [sock for _, sock in self._closing_queue]
                self._closing_queue.clear()
            for sock in remaining:
                self.close_request(sock)
            super().server_close()

        def process_request(self, request: Any, client_address: Any) -> None:
            if not self._connection_slots.acquire(blocking=False):
                self._reject_busy(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._connection_slots.release()
                raise

        def process_request_thread(self, request: Any, client_address: Any) -> None:
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._connection_slots.release()

        def _reject_busy(self, request: Any) -> None:
            encoded = json.dumps({"error": "server_busy"}, sort_keys=True).encode("utf-8")
            response = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(encoded)}\r\n".encode("ascii")
                + b"Connection: close\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Cache-Control: no-store\r\n"
                b"Pragma: no-cache\r\n"
                b"X-Frame-Options: DENY\r\n"
                b"Referrer-Policy: no-referrer\r\n\r\n"
                + encoded
            )
            sent = False
            try:
                request.settimeout(0.05)
                request.sendall(response)
                sent = True
            except OSError:
                pass
            if not sent:
                self.shutdown_request(request)
                return
            try:
                request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            _drain_buffered_nonblocking(request)
            self._enqueue_close(request)

    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "Optimus-Prime"
        sys_version = ""
        timeout = 2.0

        def parse_request(self) -> bool:
            line = self.raw_requestline
            if (
                not line.endswith(b"\r\n")
                or b"\r" in line[:-2]
                or b"\n" in line[:-2]
            ):
                self.requestline = line.decode("iso-8859-1").rstrip("\r\n")
                self.request_version = self.protocol_version
                self.close_connection = True
                self.send_error(400)
                return False

            source = self.rfile

            class StrictHeaderReader:
                def __init__(self, stream: Any) -> None:
                    self.stream = stream
                    self.invalid_line_ending = False

                def readline(self, *args: Any) -> bytes:
                    header_line = self.stream.readline(*args)
                    if header_line and not header_line.endswith(b"\r\n"):
                        self.invalid_line_ending = True
                    if header_line.endswith(b"\r\n") and (
                        b"\r" in header_line[:-2] or b"\n" in header_line[:-2]
                    ):
                        self.invalid_line_ending = True
                    return header_line

                def __getattr__(self, name: str) -> Any:
                    return getattr(self.stream, name)

            strict_reader = StrictHeaderReader(source)
            self.rfile = strict_reader
            try:
                parsed = super().parse_request()
            finally:
                self.rfile = source
            if strict_reader.invalid_line_ending:
                self.send_error(400)
                return False
            return parsed

        def do_POST(self) -> None:
            if any(not _HEADER_NAME_RE.fullmatch(name) for name in self.headers.keys()):
                self._send(APIResponse(400, {"error": "invalid_header_name"}))
                return
            host_values = self.headers.get_all("Host", [])
            if (
                len(host_values) > 1
                or (self.request_version == "HTTP/1.1" and len(host_values) != 1)
                or (host_values and not _valid_host_header(host_values[0]))
            ):
                self._send(APIResponse(400, {"error": "invalid_host_header"}))
                return
            if self.headers.get_all("Transfer-Encoding"):
                self._send(APIResponse(400, {"error": "invalid_transfer_encoding"}))
                return
            authorization_values = self.headers.get_all("Authorization", [])
            if len(authorization_values) != 1:
                self._send(APIResponse(401, {"error": "unauthorized"}))
                return
            content_type_values = self.headers.get_all("Content-Type", [])
            if len(content_type_values) > 1 or (
                content_type_values
                and content_type_values[0].split(";", 1)[0].strip().casefold()
                != "application/json"
            ):
                self._send(APIResponse(415, {"error": "unsupported_media_type"}))
                return
            length_values = self.headers.get_all("Content-Length", [])
            if len(length_values) != 1:
                self._send(APIResponse(400, {"error": "invalid_content_length"}))
                return
            try:
                content_length = int(length_values[0])
            except ValueError:
                self._send(APIResponse(400, {"error": "invalid_content_length"}))
                return
            if content_length < 0:
                self._send(APIResponse(400, {"error": "invalid_content_length"}))
                return
            if content_length > MAX_BODY_BYTES:
                self._send(APIResponse(413, {"error": "request_too_large"}))
                return
            body = self.rfile.read(content_length)
            if len(body) != content_length:
                self._send(APIResponse(400, {"error": "incomplete_body"}))
                return
            result = application.dispatch(
                path=self.path,
                authorization=authorization_values[0],
                client_ip=self.client_address[0],
                body=body,
            )
            self._send(result)

        def _send(self, response: APIResponse) -> None:
            if self.request_version == "HTTP/0.9":
                self.request_version = self.protocol_version
            self.close_connection = True
            encoded = json.dumps(response.body, sort_keys=True).encode("utf-8")
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            try:
                self.end_headers()
                self.wfile.write(encoded)
                self.wfile.flush()
                if response.status >= 400:
                    _drain_buffered_nonblocking(self.connection)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, TimeoutError):
                return

        def send_error(
            self,
            code: int,
            message: str | None = None,
            explain: str | None = None,
        ) -> None:
            status = 405 if code == 501 else code
            error = "method_not_allowed" if status == 405 else "invalid_request"
            self._send(APIResponse(status, {"error": error}))

        def log_message(self, format: str, *args: object) -> None:
            return

    return _HardenedHTTPServer((bind_host, port), RequestHandler)
