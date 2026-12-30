from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit_log import append_audit_event

DEFAULT_MAX_EVENT_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_EVENTS = 10_000
_MAX_TRACKED_SOURCES = 4096
_MAX_LABEL_LEN = 64

_SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9_.-]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_COOKIE_RE = re.compile(r"(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+")
_CRED_PREFIX_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_ASSIGN_RE = re.compile(r"(?i)\b(?:api[_-]?token|api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,;]+")


def shannon_entropy(text: str) -> float:
    """Return Shannon entropy in bits per character for the supplied string."""
    if not isinstance(text, str) or not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_junction(path: Path) -> bool:
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _sanitize_identifier(value: object, *, default: str = "unknown") -> str:
    if not isinstance(value, str):
        return default
    cleaned = _COOKIE_RE.sub("redacted", value)
    cleaned = _ASSIGN_RE.sub("redacted", cleaned)
    cleaned = _JWT_RE.sub("jwt", cleaned)
    cleaned = _CRED_PREFIX_RE.sub("redacted", cleaned)
    cleaned = _SAFE_LABEL_RE.sub("_", cleaned).strip("_")
    return cleaned[:_MAX_LABEL_LEN] if cleaned else default


def _event_payload_text(event: dict[str, Any]) -> str:
    for key in ("payload", "detail", "message"):
        if key in event and event[key] is not None:
            raw = event[key]
            if isinstance(raw, str):
                return raw
            try:
                return json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError, RecursionError):
                return str(raw)
    return ""


def _non_ascii_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(1 for ch in text if ord(ch) > 127) / len(text)


def _has_control_chars(text: str) -> bool:
    return bool(_CONTROL_CHARS_RE.search(text))


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


@dataclass(frozen=True)
class BehavioralBaseline:
    """Compact statistical baseline built from benign events without storing raw payloads."""

    event_count: int
    event_type_counts: dict[str, int]
    source_counts: dict[str, int]
    mean_payload_len: float
    max_payload_len: int
    mean_entropy: float
    max_entropy: float
    mean_non_ascii_ratio: float
    max_non_ascii_ratio: float

    @classmethod
    def from_events(cls, events: Iterable[dict[str, Any]]) -> BehavioralBaseline:
        type_counts: Counter[str] = Counter()
        source_counts: Counter[str] = Counter()
        lengths: list[int] = []
        entropies: list[float] = []
        non_ascii_ratios: list[float] = []

        for event in events:
            if not isinstance(event, dict):
                raise ValueError("baseline events must be dictionaries")
            etype = _sanitize_identifier(event.get("event_type"), default="unspecified")
            source = _sanitize_identifier(
                event.get("source", event.get("source_label")),
                default="unspecified",
            )
            payload_text = _event_payload_text(event)
            type_counts[etype] += 1
            source_counts[source] += 1
            lengths.append(len(payload_text))
            entropies.append(shannon_entropy(payload_text))
            non_ascii_ratios.append(_non_ascii_ratio(payload_text))

        count = len(lengths)
        if count == 0:
            return cls(
                event_count=0,
                event_type_counts={},
                source_counts={},
                mean_payload_len=0.0,
                max_payload_len=0,
                mean_entropy=0.0,
                max_entropy=0.0,
                mean_non_ascii_ratio=0.0,
                max_non_ascii_ratio=0.0,
            )
        return cls(
            event_count=count,
            event_type_counts=dict(sorted(type_counts.items())),
            source_counts=dict(sorted(source_counts.items())),
            mean_payload_len=round(sum(lengths) / count, 3),
            max_payload_len=max(lengths),
            mean_entropy=round(sum(entropies) / count, 3),
            max_entropy=round(max(entropies), 3),
            mean_non_ascii_ratio=round(sum(non_ascii_ratios) / count, 4),
            max_non_ascii_ratio=round(max(non_ascii_ratios), 4),
        )

    def to_summary(self) -> dict[str, Any]:
        return {
            "event_count": self.event_count,
            "event_type_counts": dict(self.event_type_counts),
            "source_counts": dict(self.source_counts),
            "mean_payload_len": self.mean_payload_len,
            "max_payload_len": self.max_payload_len,
            "mean_entropy": self.mean_entropy,
            "max_entropy": self.max_entropy,
            "mean_non_ascii_ratio": self.mean_non_ascii_ratio,
            "max_non_ascii_ratio": self.max_non_ascii_ratio,
        }


@dataclass(frozen=True)
class AnomalyAssessment:
    score: float
    severity: str
    is_anomalous: bool
    reasons: list[str]
    novel_features: list[str]
    event_type: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "score": self.score,
            "severity": self.severity,
            "is_anomalous": self.is_anomalous,
            "reasons": list(self.reasons),
            "novel_features": list(self.novel_features),
        }


class AnomalyDetector:
    """Explainable heuristic anomaly detector for structured defensive event dicts."""

    def __init__(
        self,
        baseline: BehavioralBaseline | None = None,
        *,
        threshold: float = 0.35,
        burst_limit: int = 20,
        burst_window_seconds: float = 60.0,
    ) -> None:
        if type(threshold) not in {int, float} or not math.isfinite(threshold) or not 0.0 < threshold <= 1.0:
            raise ValueError("threshold must be a finite number in (0.0, 1.0]")
        if type(burst_limit) is not int or burst_limit < 1:
            raise ValueError("burst_limit must be a positive integer")
        if type(burst_window_seconds) not in {int, float} or not math.isfinite(burst_window_seconds) or burst_window_seconds <= 0:
            raise ValueError("burst_window_seconds must be positive")
        self.baseline = baseline
        self.threshold = float(threshold)
        self.burst_limit = burst_limit
        self.burst_window_seconds = float(burst_window_seconds)
        self._window_by_source: dict[str, deque[float]] = {}

    def _record_and_check_burst(self, source: str, timestamp: float) -> bool:
        cutoff = timestamp - self.burst_window_seconds
        if source not in self._window_by_source and len(self._window_by_source) >= _MAX_TRACKED_SOURCES:
            stale = [
                key
                for key, bucket in self._window_by_source.items()
                if not bucket or bucket[-1] <= cutoff
            ]
            for key in stale:
                del self._window_by_source[key]
            if len(self._window_by_source) >= _MAX_TRACKED_SOURCES:
                return True
        bucket = self._window_by_source.setdefault(source, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        bucket.append(timestamp)
        return len(bucket) > self.burst_limit

    def score_event(
        self,
        event: dict[str, Any],
        *,
        now: float | None = None,
    ) -> AnomalyAssessment:
        if not isinstance(event, dict):
            raise ValueError("event must be a dictionary")
        raw_type = event.get("event_type")
        raw_source = event.get("source", event.get("source_label"))
        etype = _sanitize_identifier(raw_type, default="unspecified")
        source = _sanitize_identifier(raw_source, default="unspecified")
        payload_text = _event_payload_text(event)
        payload_len = len(payload_text)
        entropy = shannon_entropy(payload_text)
        non_ascii = _non_ascii_ratio(payload_text)

        score = 0.0
        reasons: list[str] = []
        novel_features: list[str] = []

        baseline = self.baseline
        if baseline is not None and baseline.event_count > 0:
            if etype not in baseline.event_type_counts:
                score += 0.25
                reasons.append("unseen event_type relative to baseline")
                novel_features.append("unseen_event_type")
            if source not in baseline.source_counts:
                score += 0.20
                reasons.append("unseen source relative to baseline")
                novel_features.append("unseen_source")
            len_ceiling = max(baseline.max_payload_len * 2, baseline.mean_payload_len + 128)
            if payload_len >= 64 and payload_len > len_ceiling:
                score += 0.35
                reasons.append("payload length exceeds baseline")
                novel_features.append("length_spike")
            if non_ascii > max(0.15, baseline.max_non_ascii_ratio + 0.15):
                score += 0.20
                reasons.append("elevated non-ASCII character ratio")
                novel_features.append("non_ascii_spike")
            if payload_len >= 24 and (entropy >= 4.5 or (entropy >= 4.2 and entropy > baseline.max_entropy + 0.8)):
                score += 0.35
                reasons.append("high-entropy payload indicates possible obfuscation")
                novel_features.append("high_entropy_payload")
        else:
            if payload_len >= 512:
                score += 0.35
                reasons.append("payload length exceeds standalone threshold")
                novel_features.append("length_spike")
            if payload_len >= 24 and entropy >= 4.5:
                score += 0.35
                reasons.append("high-entropy payload indicates possible obfuscation")
                novel_features.append("high_entropy_payload")
            if payload_len >= 8 and non_ascii >= 0.25:
                score += 0.20
                reasons.append("elevated non-ASCII character ratio")
                novel_features.append("non_ascii_spike")

        if any(
            isinstance(candidate, str) and _has_control_chars(candidate)
            for candidate in (raw_type, raw_source, payload_text)
        ):
            score += 0.35
            reasons.append("control, ANSI, or BiDi characters detected")
            novel_features.append("control_chars_detected")

        raw_ts = event.get("ts")
        if now is not None and math.isfinite(now):
            event_time = float(now)
        elif type(raw_ts) in {int, float} and math.isfinite(raw_ts):
            event_time = float(raw_ts)
        else:
            event_time = time.monotonic()
        if self._record_and_check_burst(source, event_time):
            score += 0.35
            reasons.append("event burst rate exceeds window limit")
            novel_features.append("burst_rate")

        bounded_score = round(min(1.0, score), 3)
        if bounded_score >= 0.7:
            severity = "high"
        elif bounded_score >= 0.35:
            severity = "medium"
        else:
            severity = "low"
        return AnomalyAssessment(
            score=bounded_score,
            severity=severity,
            is_anomalous=bounded_score >= self.threshold,
            reasons=reasons,
            novel_features=novel_features,
            event_type=etype,
        )


def _read_bounded_jsonl(path: Path, *, max_bytes: int) -> str:
    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError("could not inspect event file") from error
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or _is_junction(path):
        raise ValueError("event file must be a regular file, not a link")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("could not safely open event file") from error
    try:
        opened = os.fstat(descriptor)
        after = path.lstat()
        identity_before = (before.st_dev, before.st_ino)
        identity_opened = (opened.st_dev, opened.st_ino)
        identity_after = (after.st_dev, after.st_ino)
        if (
            not stat.S_ISREG(opened.st_mode)
            or identity_before != identity_opened
            or identity_opened != identity_after
            or opened.st_nlink > 1
        ):
            raise ValueError("event file changed or has multiple hard links")
        if opened.st_size > max_bytes:
            raise ValueError("event file exceeds maximum permitted size")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("event file exceeds maximum permitted size")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("event file must be valid UTF-8") from error
    finally:
        os.close(descriptor)


def analyze_jsonl_events(
    path: str | Path,
    baseline: BehavioralBaseline | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_EVENT_BYTES,
    max_events: int = DEFAULT_MAX_EVENTS,
    detector: AnomalyDetector | None = None,
) -> dict[str, Any]:
    """Read and score a bounded local JSONL event file without modifying it."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    if type(max_events) is not int or max_events < 1:
        raise ValueError("max_events must be a positive integer")
    text = _read_bounded_jsonl(Path(path), max_bytes=max_bytes)
    active_detector = detector if detector is not None else AnomalyDetector(baseline)

    total_lines = 0
    analyzed = 0
    anomalous_count = 0
    high_count = 0
    medium_count = 0
    malformed_lines = 0
    findings: list[dict[str, Any]] = []
    malformed: list[dict[str, Any]] = []

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        total_lines += 1
        if total_lines > max_events:
            raise ValueError("event file exceeds maximum permitted event count")
        try:
            event = json.loads(line, object_pairs_hook=_unique_pairs)
        except (json.JSONDecodeError, ValueError, RecursionError):
            malformed_lines += 1
            malformed.append({"line": line_no, "error": "malformed_event"})
            continue
        if not isinstance(event, dict):
            malformed_lines += 1
            malformed.append({"line": line_no, "error": "malformed_event"})
            continue
        analyzed += 1
        assessment = active_detector.score_event(event)
        if assessment.severity == "high":
            high_count += 1
        elif assessment.severity == "medium":
            medium_count += 1
        if assessment.is_anomalous:
            anomalous_count += 1
            findings.append({"line": line_no, **assessment.to_dict()})

    return {
        "total_lines": total_lines,
        "analyzed_events": analyzed,
        "anomalous_count": anomalous_count,
        "malformed_lines": malformed_lines,
        "high_severity_count": high_count,
        "medium_severity_count": medium_count,
        "findings": findings,
        "malformed": malformed,
        "read_only": True,
    }


def record_anomaly_alert(
    log_path: str | Path,
    assessment: AnomalyAssessment,
    *,
    source_label: str = "unspecified",
) -> str:
    """Append a sanitized anomaly alert to the canonical hash-chained audit log."""
    if not isinstance(assessment, AnomalyAssessment):
        raise ValueError("assessment must be an AnomalyAssessment")
    safe_source = _sanitize_identifier(source_label, default="unspecified")
    safe_event_type = _sanitize_identifier(assessment.event_type, default="unknown")
    safe_reasons = [
        _CONTROL_CHARS_RE.sub("", str(reason))[:160]
        for reason in assessment.reasons[:10]
    ]
    safe_features = [
        _sanitize_identifier(feature, default="unknown")
        for feature in assessment.novel_features[:10]
    ]
    event = {
        "kind": "anomaly_alert",
        "event_type": safe_event_type,
        "source_label": safe_source,
        "score": float(assessment.score),
        "severity": assessment.severity if assessment.severity in {"low", "medium", "high"} else "low",
        "is_anomalous": bool(assessment.is_anomalous),
        "reasons": safe_reasons,
        "novel_features": safe_features,
    }
    return append_audit_event(log_path, event)
