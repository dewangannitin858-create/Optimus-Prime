import json
import logging

from optimus_prime_deception import DecoyResponder, TarpitLogger


def test_decoy_responder_sanitizes_labels() -> None:
    result = DecoyResponder().respond("status<script>")
    assert result["request_label"] == "statusscript"
    assert "response" in result


def test_tarpit_logger_emits_structured_event(caplog) -> None:
    logger = logging.getLogger("test.optimus-prime.deception")
    with caplog.at_level(logging.INFO, logger=logger.name):
        event = TarpitLogger(logger).record("connection_seen", source_label="local client")
    decoded = json.loads(caplog.records[0].message)
    assert decoded["event_type"] == event["event_type"] == "connection_seen"
    assert decoded["source_label"] == "local_client"
