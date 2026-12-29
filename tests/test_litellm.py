import urllib.error
from contextlib import contextmanager

import pytest

from optimus_prime_litellm import DEFAULT_OLLAMA_URL, OllamaRouter


def test_router_defaults_to_loopback_only() -> None:
    assert DEFAULT_OLLAMA_URL == "http://127.0.0.1:11434"
    with pytest.raises(ValueError, match="local HTTP endpoint"):
        OllamaRouter("https://example.com:11434")
    with pytest.raises(ValueError, match="local HTTP endpoint"):
        OllamaRouter("http://192.0.2.1:11434")
    with pytest.raises(ValueError, match="local HTTP endpoint"):
        OllamaRouter("http://localhost:11434")


def test_unavailable_local_model_uses_explicit_offline_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailedOpener:
        @contextmanager
        def open(self, *args: object, **kwargs: object):
            raise urllib.error.URLError("local service unavailable")
            yield

    monkeypatch.setattr(
        "optimus_prime_litellm.router.urllib.request.build_opener",
        lambda *args, **kwargs: FailedOpener(),
    )

    result = OllamaRouter().generate("Summarize this local diagnostic.")
    assert result.used_local_model is False
    assert result.fallback_reason == "URLError"
    assert "no external provider was contacted" in result.text


def test_router_rejects_oversized_prompt() -> None:
    with pytest.raises(ValueError, match="8000"):
        OllamaRouter().generate("x" * 8001)
