import json
import logging

from optimus_prime_deception import DecoyResponder, TarpitLogger


def test_decoy_responder_sanitizes_labels() -> None:
    result = DecoyResponder().respond("status<script>")
    assert result["request_label"] == "statusscript"
    assert "response" in result


def test_decoy_responder_redacts_high_profile_secret_formats() -> None:
    samples = {
        "pem": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "SYNTH_PEM_MATERIAL_77\n"
            "-----END OPENSSH PRIVATE KEY-----"
        ),
        "quoted_assignment": '"api_key": "SYNTH_QUOTED_99"',
        "colon_assignment": "api_key: SYNTH_COLON_99",
        "oauth_query": (
            "https://example.invalid/path/?client_secret=SYNTH_CLIENT_77"
            "&refresh_token=SYNTH_REFRESH_77"
        ),
        "quoted_bearer": 'Authorization: Bearer "SYNTH_BEARER_77"',
        "ansi_csi": "\x1b[31mSYNTH_ANSI_77\x1b[0m",
    }
    secrets = (
        "SYNTH_PEM_MATERIAL_77",
        "SYNTH_QUOTED_99",
        "SYNTH_COLON_99",
        "SYNTH_CLIENT_77",
        "SYNTH_REFRESH_77",
        "SYNTH_BEARER_77",
    )
    labels = {
        name: DecoyResponder().respond(value)["request_label"]
        for name, value in samples.items()
    }
    encoded = json.dumps(labels)

    for secret in secrets:
        assert secret not in encoded
    assert labels["oauth_query"].startswith("https://example.invalid/path/?")
    assert "31m" not in labels["ansi_csi"]
    assert "0m" not in labels["ansi_csi"]
    assert labels["ansi_csi"] == "SYNTH_ANSI_77"


def test_tarpit_logger_emits_structured_event(caplog) -> None:
    logger = logging.getLogger("test.optimus-prime.deception")
    with caplog.at_level(logging.INFO, logger=logger.name):
        event = TarpitLogger(logger).record("connection_seen", source_label="local client")
    decoded = json.loads(caplog.records[0].message)
    assert decoded["event_type"] == event["event_type"] == "connection_seen"
    assert decoded["source_label"] == "local_client"
