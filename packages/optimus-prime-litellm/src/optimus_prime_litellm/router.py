from __future__ import annotations

import json
import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO, Any

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
MAX_RESPONSE_BYTES = 1_000_000


@dataclass(frozen=True)
class LocalModelResult:
    text: str
    used_local_model: bool
    fallback_reason: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


class OllamaRouter:
    def __init__(self, base_url: str = DEFAULT_OLLAMA_URL, model: str = "qwen2.5:1.5b") -> None:
        parsed = urllib.parse.urlsplit(base_url)
        try:
            address = ipaddress.ip_address(parsed.hostname) if parsed.hostname is not None else None
            is_loopback_ip = (
                address is not None
                and address.is_loopback
                and getattr(address, "ipv4_mapped", None) is None
            )
        except ValueError:
            is_loopback_ip = False
        if (
            parsed.scheme != "http"
            or not is_loopback_ip
            or parsed.port != 11434
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Ollama must use the local HTTP endpoint on port 11434")
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", model):
            raise ValueError("model name contains unsupported characters")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def generate(self, prompt: str) -> LocalModelResult:
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 8000:
            raise ValueError("prompt must contain 1 to 8000 characters")
        payload = json.dumps({"model": self.model, "prompt": prompt, "stream": False}).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=2) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                return LocalModelResult(
                    "Local model response exceeded the size limit; no external provider was contacted.",
                    False,
                    "response_too_large",
                )
            result: Any = json.loads(body)
            generated = result.get("response") if isinstance(result, dict) else None
            if not isinstance(generated, str):
                return LocalModelResult(
                    "Local model returned an invalid response; no external provider was contacted.",
                    False,
                    "invalid_response",
                )
            return LocalModelResult(generated, True)
        except (OSError, TimeoutError, urllib.error.URLError, json.JSONDecodeError) as error:
            return LocalModelResult(
                "Local model unavailable; no external provider was contacted.",
                False,
                type(error).__name__,
            )
