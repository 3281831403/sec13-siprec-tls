"""SIPREC over TLS: recording session, participants, media streams and transport."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid recording session"
STAGES = ("session", "participants", "streams", "tls", "verdict")
MODES = ("pause", "record", "resume")
ROLES = ("callee", "caller", "recorder")
MEDIA = ("audio", "message", "video")
DIRECTIONS = ("inactive", "recvonly", "sendonly", "sendrecv")
VERSIONS = ("tls1.2", "tls1.3")
CIPHERS = {
    "tls1.2": ("ecdhe-rsa-aes128-gcm-sha256", "ecdhe-rsa-aes256-gcm-sha384"),
    "tls1.3": ("tls-aes-128-gcm-sha256", "tls-aes-256-gcm-sha384", "tls-chacha20-poly1305-sha256"),
}
MAX_PARTICIPANTS = 4
MAX_STREAMS = 6
MAX_SPAN = 86400
MAX_STAMP = 4294967295
ID_CHARS = "0123456789abcdef-"
LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _label(value):
    text = _text(value, 64)
    if any(char not in LABEL_CHARS for char in text):
        raise ValueError(ERROR)
    if text.startswith("-") or text.endswith("-"):
        raise ValueError(ERROR)
    return text


def _identity(value):
    text = _text(value, 32)
    if text[0] not in "abcdefghijklmnopqrstuvwxyz":
        raise ValueError(ERROR)
    if any(char not in LABEL_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def canonical_session(session):
    """Serialize a submitted session into comparable canonical bytes."""
    return json.dumps(session, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest_of(session):
    """Derive the lowercase hexadecimal digest of a submitted session."""
    return hashlib.sha256(canonical_session(session)).hexdigest()


def siprec_profile(policy="strict"):
    """Report the vocabularies, the cipher table and the budgets."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "modes": list(MODES),
        "roles": list(ROLES),
        "media": list(MEDIA),
        "directions": list(DIRECTIONS),
        "versions": list(VERSIONS),
        "ciphers": {name: list(items) for name, items in CIPHERS.items()},
        "max_participants": MAX_PARTICIPANTS,
        "max_streams": MAX_STREAMS,
        "max_span": MAX_SPAN,
        "stages": list(STAGES),
    }


def parse_session(raw):
    """Check the envelope and the recording session window."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"session", "participants", "streams", "tls"}:
        raise ValueError(ERROR)
    session = raw["session"]
    if not isinstance(session, dict) or set(session) != {"id", "mode", "start", "end"}:
        raise ValueError(ERROR)
    ident = _text(session["id"], 64)
    if len(ident) < 16:
        raise ValueError(ERROR)
    if any(char not in ID_CHARS for char in ident):
        raise ValueError(ERROR)
    mode = _text(session["mode"], 16)
    if mode not in MODES:
        raise ValueError(ERROR)
    start = _count(session["start"], 0, MAX_STAMP)
    end = _count(session["end"], 0, MAX_STAMP)
    if end < start or end - start > MAX_SPAN:
        raise ValueError(ERROR)
    return {
        "state": "session",
        "stage": "session",
        "stages": list(STAGES[:1]),
        "source": raw,
        "session": {"id": ident, "mode": mode, "start": start, "end": end},
        "participants": [],
        "streams": [],
        "tls": {},
        "decision": "",
    }


def check_participants(state):
    """Check participant identities, roles and the SDP labels they own."""
    if state.get("state") != "session":
        return state
    raw = state["source"]["participants"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_PARTICIPANTS:
        raise ValueError(ERROR)
    entries = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"id", "role", "label"}:
            raise ValueError(ERROR)
        role = _text(entry["role"], 16)
        if role not in ROLES:
            raise ValueError(ERROR)
        entries.append({"id": _identity(entry["id"]), "role": role, "label": _label(entry["label"])})
    ids = [item["id"] for item in entries]
    labels = [item["label"] for item in entries]
    if len(set(ids)) != len(ids):
        raise ValueError(ERROR)
    if len(set(labels)) != len(labels):
        raise ValueError(ERROR)
    if [item["role"] for item in entries].count("recorder") > 1:
        raise ValueError(ERROR)
    out = dict(state)
    out["participants"] = entries
    out["state"] = "participants"
    out["stage"] = "participants"
    out["stages"] = list(STAGES[:2])
    return out


def check_streams(state):
    """Check media streams, their labels and the synchronisation sources."""
    if state.get("state") != "participants":
        return state
    raw = state["source"]["streams"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_STREAMS:
        raise ValueError(ERROR)
    known = [item["label"] for item in state["participants"]]
    entries = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"label", "media", "direction", "ssrc"}:
            raise ValueError(ERROR)
        label = _label(entry["label"])
        if label not in known:
            raise ValueError(ERROR)
        media = _text(entry["media"], 16)
        if media not in MEDIA:
            raise ValueError(ERROR)
        direction = _text(entry["direction"], 16)
        if direction not in DIRECTIONS:
            raise ValueError(ERROR)
        entries.append(
            {
                "label": label,
                "media": media,
                "direction": direction,
                "ssrc": _count(entry["ssrc"], 1, MAX_STAMP),
            }
        )
    sources = [item["ssrc"] for item in entries]
    if len(set(sources)) != len(sources):
        raise ValueError(ERROR)
    out = dict(state)
    out["streams"] = entries
    out["state"] = "streams"
    out["stage"] = "streams"
    out["stages"] = list(STAGES[:3])
    return out


def check_transport(state):
    """Check the TLS version, the cipher family and the certificate fingerprint."""
    if state.get("state") != "streams":
        return state
    raw = state["source"]["tls"]
    if not isinstance(raw, dict) or set(raw) != {"version", "cipher", "fingerprint"}:
        raise ValueError(ERROR)
    version = _text(raw["version"], 16)
    if version not in VERSIONS:
        raise ValueError(ERROR)
    cipher = _text(raw["cipher"], 32)
    if cipher not in CIPHERS[version]:
        raise ValueError(ERROR)
    fingerprint = _text(raw["fingerprint"], 64)
    if len(fingerprint) != 64:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in fingerprint):
        raise ValueError(ERROR)
    if state["session"]["mode"] == "record" and version != "tls1.3":
        raise ValueError(ERROR)
    out = dict(state)
    out["tls"] = {"version": version, "cipher": cipher, "fingerprint": fingerprint}
    out["state"] = "secured"
    out["stage"] = "tls"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "mode": "",
        "version": "",
        "cipher": "",
        "streams": 0,
        "decision": "",
        "digest": "",
    }


def run_recording(raw, policy="strict"):
    """Walk session, participants, streams, tls and verdict."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("session", "malformed_session")
    try:
        parsed = parse_session(raw)
    except ValueError:
        return _reject("session", "malformed_session")
    try:
        people = check_participants(parsed)
    except ValueError:
        return _reject("participants", "participant_refused")
    try:
        media = check_streams(people)
    except ValueError:
        return _reject("streams", "stream_refused")
    try:
        secured = check_transport(media)
    except ValueError:
        return _reject("tls", "transport_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "mode": secured["session"]["mode"],
        "version": secured["tls"]["version"],
        "cipher": secured["tls"]["cipher"],
        "span": secured["session"]["end"] - secured["session"]["start"],
        "participants": len(secured["participants"]),
        "streams": len(secured["streams"]),
        "policy": policy,
        "decision": "recording",
        "digest": digest_of(raw),
    }