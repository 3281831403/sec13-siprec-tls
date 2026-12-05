"""Public smoke tests for the SIPREC recording chain."""

from __future__ import annotations

import hashlib

import pytest

from siprectls import (
    STAGES,
    canonical_session,
    check_participants,
    check_streams,
    check_transport,
    digest_of,
    parse_session,
    run_recording,
    siprec_profile,
)

FP = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
IDENT = "0a1b2c3d4e5f6071"


def people(caller="alice", callee="bob"):
    return [
        {"id": caller, "role": "caller", "label": "alice-audio"},
        {"id": callee, "role": "callee", "label": "bob-audio"},
    ]


def media(label="alice-audio", kind="audio", direction="sendrecv", ssrc=1001):
    return {"label": label, "media": kind, "direction": direction, "ssrc": ssrc}


def build(
    ident=IDENT,
    mode="record",
    start=1700000000,
    end=1700000060,
    participants=None,
    streams=None,
    version="tls1.3",
    cipher="tls-aes-128-gcm-sha256",
    fingerprint=FP,
):
    return {
        "session": {"id": ident, "mode": mode, "start": start, "end": end},
        "participants": people() if participants is None else [dict(item) for item in participants],
        "streams": [media()] if streams is None else [dict(item) for item in streams],
        "tls": {"version": version, "cipher": cipher, "fingerprint": fingerprint},
    }


def parsed(raw):
    return parse_session(raw)


def joined(raw):
    return check_participants(parsed(raw))


def streamed(raw):
    return check_streams(joined(raw))


def test_profile_table_and_canonical_digest():
    front = siprec_profile()
    assert front["modes"] == ["pause", "record", "resume"]
    assert front["roles"] == ["callee", "caller", "recorder"]
    assert front["versions"] == ["tls1.2", "tls1.3"]
    assert front["ciphers"]["tls1.2"] == ["ecdhe-rsa-aes128-gcm-sha256", "ecdhe-rsa-aes256-gcm-sha384"]
    assert front["ciphers"]["tls1.3"] == [
        "tls-aes-128-gcm-sha256",
        "tls-aes-256-gcm-sha384",
        "tls-chacha20-poly1305-sha256",
    ]
    assert front["max_participants"] == 4 and front["max_streams"] == 6
    assert front["max_span"] == 86400 and front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        siprec_profile("half")

    assert canonical_session({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = build()
    assert digest_of(raw) == hashlib.sha256(canonical_session(raw)).hexdigest()
    one = parsed(raw)
    assert one["state"] == "session" and one["stages"] == ["session"]
    assert one["session"] == {"id": IDENT, "mode": "record", "start": 1700000000, "end": 1700000060}


def test_session_window_and_identifier():
    with pytest.raises(ValueError):
        parsed(build(end=1699999999))
    with pytest.raises(ValueError):
        parsed(build(end=1700000000 + 86401))
    with pytest.raises(ValueError):
        parsed(build(ident="0a1b2c3d"))
    with pytest.raises(ValueError):
        parsed(build(ident="0A1B2C3D4E5F6071"))
    with pytest.raises(ValueError):
        parsed(build(mode="start"))
    with pytest.raises(ValueError):
        parsed(build(start=-1))
    with pytest.raises(ValueError):
        parsed(dict(build(), extra=1))
    with pytest.raises(ValueError):
        parsed({"session": {"id": IDENT, "mode": "record", "start": 1}})

    assert parsed(build(end=1700000000 + 86400))["session"]["end"] == 1700086400
    assert parsed(build(mode="pause"))["session"]["mode"] == "pause"


def test_participant_ids_roles_and_labels():
    with pytest.raises(ValueError):
        joined(build(participants=[people()[0], {"id": "alice", "role": "callee", "label": "x-audio"}]))
    with pytest.raises(ValueError):
        joined(build(participants=[{"id": "alice", "role": "observer", "label": "a"}]))
    with pytest.raises(ValueError):
        joined(build(participants=[{"id": "Alice", "role": "caller", "label": "a"}]))
    with pytest.raises(ValueError):
        joined(build(participants=[{"id": "alice", "role": "caller", "label": "-a"}]))
    with pytest.raises(ValueError):
        joined(build(participants=[people()[0], {"id": "bob", "role": "caller", "label": "alice-audio"}]))
    three = people() + [{"id": "rec", "role": "recorder", "label": "rec-audio"}]
    recorder = joined(build(participants=three))
    assert len(recorder["participants"]) == 3 and recorder["stages"] == list(STAGES[:2])
    with pytest.raises(ValueError):
        joined(build(participants=three + [{"id": "rec2", "role": "recorder", "label": "rec2-audio"}]))
    with pytest.raises(ValueError):
        joined(build(participants=[]))


def test_stream_bindings_and_sources():
    with pytest.raises(ValueError):
        streamed(build(streams=[media(label="carol-audio")]))
    with pytest.raises(ValueError):
        streamed(build(streams=[media(ssrc=1001), media(ssrc=1001)]))
    with pytest.raises(ValueError):
        streamed(build(streams=[media(kind="data")]))
    with pytest.raises(ValueError):
        streamed(build(streams=[media(direction="both")]))
    with pytest.raises(ValueError):
        streamed(build(streams=[media(ssrc=0)]))
    with pytest.raises(ValueError):
        streamed(build(streams=[]))
    with pytest.raises(ValueError):
        streamed(build(streams=[media(ssrc=4294967296)]))

    both = streamed(
        build(streams=[media(label="alice-audio", ssrc=1001), media(label="bob-audio", ssrc=1002)])
    )
    assert len(both["streams"]) == 2 and both["stages"] == list(STAGES[:3])
    assert both["streams"][1]["ssrc"] == 1002


def test_transport_and_rollback():
    with pytest.raises(ValueError):
        check_transport(streamed(build(fingerprint="aabbccddeeff00112233445566778899aabbccdd")))
    with pytest.raises(ValueError):
        check_transport(streamed(build(fingerprint="aa" * 20)))
    with pytest.raises(ValueError):
        check_transport(streamed(build(cipher="ecdhe-rsa-aes128-gcm-sha256")))
    with pytest.raises(ValueError):
        check_transport(streamed(build(version="tls1.2", cipher="tls-aes-128-gcm-sha256")))
    with pytest.raises(ValueError):
        check_transport(streamed(build(mode="record", version="tls1.2", cipher="ecdhe-rsa-aes128-gcm-sha256")))
    paused = check_transport(
        streamed(build(mode="pause", version="tls1.2", cipher="ecdhe-rsa-aes128-gcm-sha256"))
    )
    assert paused["tls"]["version"] == "tls1.2" and paused["stages"] == list(STAGES[:4])
    with pytest.raises(ValueError):
        check_transport(streamed(build(version="tls1.0", cipher="tls-aes-128-gcm-sha256")))

    out = run_recording(dict(build(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "session"
    assert out["stages"] == ["session"]
    assert out["mode"] == "" and out["version"] == "" and out["streams"] == 0
    assert out["decision"] == "" and out["digest"] == ""

    out = run_recording(build(participants=[{"id": "alice", "role": "observer", "label": "a"}]))
    assert out["stage"] == "participants" and out["stages"] == list(STAGES[:2])
    out = run_recording(build(streams=[media(label="carol-audio")]))
    assert out["stage"] == "streams" and out["stages"] == list(STAGES[:3])
    out = run_recording(build(mode="record", version="tls1.2", cipher="ecdhe-rsa-aes128-gcm-sha256"))
    assert out["stage"] == "tls" and out["stages"] == list(STAGES[:4])

    done = run_recording(build())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["mode"] == "record" and done["version"] == "tls1.3"
    assert done["span"] == 60 and done["participants"] == 2 and done["streams"] == 1
    assert done["decision"] == "recording" and done["digest"] == digest_of(build())
    with pytest.raises(ValueError):
        run_recording(build(), "half")