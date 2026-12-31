#!/usr/bin/env python3
"""
Synapse 2 Synapse (S2S) reference smoke test.

Demonstrates:
  1. Ed25519 keypair generation (human Node + machine Node)
  2. QR first-contact nonce with TTL expiration
  3. Bounded DELEGATED_BOUNDED lease & QUEUED_ASYNC state check
  4. Canonical s2s.envelope.v1 signing and verification
  5. Replay detection via seen nonce set
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Missing dependency: install with `pip install cryptography`"
    ) from exc


PROTOCOL_VERSION = "s2s.envelope.v1"
VALID_STATES = {"QUEUED_ASYNC", "DELEGATED_BOUNDED", "HUMAN_FINAL", "REVOKED"}


def canonical_json(payload: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding for signing and digesting."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


@dataclass
class NodeIdentity:
    role: str  # "human" | "agent"
    private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, role: str) -> "NodeIdentity":
        return cls(role=role, private_key=Ed25519PrivateKey.generate())

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    @property
    def node_id(self) -> str:
        raw_pub = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        digest = hashlib.sha256(raw_pub).hexdigest()[:16]
        return f"s2s:ed25519:{digest}"

    def public_key_b64(self) -> str:
        raw_pub = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return b64e(raw_pub)

    def sign_envelope(self, envelope: dict[str, Any]) -> dict[str, Any]:
        unsigned = {k: v for k, v in envelope.items() if k != "sig"}
        sig = self.private_key.sign(canonical_json(unsigned))
        signed = dict(unsigned)
        signed["sig"] = b64e(sig)
        return signed


def verify_envelope(envelope: dict[str, Any], seen_nonces: set[str], now: float | None = None) -> tuple[bool, str]:
    now = time.time() if now is None else now

    if envelope.get("v") != PROTOCOL_VERSION:
        return False, "invalid_protocol_version"

    state = envelope.get("state")
    if state not in VALID_STATES:
        return False, "invalid_state"

    if state in {"DELEGATED_BOUNDED", "SETTLED", "VETOED"}:
        op_id = envelope.get("op_id")
        if not isinstance(op_id, str) or not op_id:
            return False, "missing_op_id"
        payload_hash = envelope.get("payload_hash")
        if not isinstance(payload_hash, str) or not payload_hash:
            return False, "missing_payload_hash"
        epoch = envelope.get("epoch")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            return False, "invalid_epoch"
    else:
        for field, err in (
            ("op_id", "invalid_op_id"),
            ("payload_hash", "invalid_payload_hash"),
        ):
            if field in envelope and (not isinstance(envelope[field], str) or not envelope[field]):
                return False, err
        if "epoch" in envelope:
            ep = envelope["epoch"]
            if not isinstance(ep, int) or isinstance(ep, bool) or ep < 0:
                return False, "invalid_epoch"

    nonce = envelope.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        return False, "missing_nonce"
    if nonce in seen_nonces:
        return False, "replay_detected"

    exp = envelope.get("exp")
    if not isinstance(exp, (int, float)) or now > exp:
        return False, "envelope_expired"

    lease = envelope.get("lease", {})
    max_calls = lease.get("max_calls", 0)
    if state == "DELEGATED_BOUNDED" and (not isinstance(max_calls, int) or max_calls <= 0):
        return False, "invalid_lease_cap"

    sender_pub_b64 = envelope.get("sender_pub")
    sig_b64 = envelope.get("sig")
    if not sender_pub_b64 or not sig_b64:
        return False, "missing_key_or_sig"

    try:
        pub = Ed25519PublicKey.from_public_bytes(b64d(sender_pub_b64))
        sig = b64d(sig_b64)
        unsigned = {k: v for k, v in envelope.items() if k != "sig"}
        pub.verify(sig, canonical_json(unsigned))
    except (InvalidSignature, ValueError):
        return False, "bad_signature"

    seen_nonces.add(nonce)
    return True, "ok"


def build_qr_nonce(ttl_seconds: int = 120) -> dict[str, Any]:
    now = int(time.time())
    return {
        "v": PROTOCOL_VERSION,
        "type": "qr_handshake_nonce",
        "nonce": secrets.token_urlsafe(18),
        "iat": now,
        "exp": now + ttl_seconds,
    }


def main() -> None:
    human = NodeIdentity.generate("human")
    agent = NodeIdentity.generate("agent")
    qr_challenge = build_qr_nonce(ttl_seconds=120)

    now = time.time()
    envelope = {
        "v": PROTOCOL_VERSION,
        "msg_id": str(uuid.uuid4()),
        "sender": agent.node_id,
        "sender_role": agent.role,
        "sender_pub": agent.public_key_b64(),
        "recipient": human.node_id,
        "state": "QUEUED_ASYNC",
        "nonce": qr_challenge["nonce"],
        "iat": int(now),
        "exp": int(now) + 120,
        "lease": {
            "scope": "read_draft_notes",
            "max_calls": 5,
            "ttl_seconds": 120,
        },
        "payload": {
            "proposal": "prepare_diff_summary",
            "requires_human_finality": True,
        },
    }

    signed = agent.sign_envelope(envelope)
    seen_nonces: set[str] = set()

    ok, reason = verify_envelope(signed, seen_nonces, now=now + 1)
    print(f"First verify:  ok={ok} reason={reason}")

    replay_ok, replay_reason = verify_envelope(signed, seen_nonces, now=now + 2)
    print(f"Replay verify: ok={replay_ok} reason={replay_reason}")

    expired_ok, expired_reason = verify_envelope(signed, set(), now=now + 10_000)
    print(f"Expiry verify: ok={expired_ok} reason={expired_reason}")

    tampered = dict(signed)
    tampered["state"] = "HUMAN_FINAL"
    tampered_ok, tampered_reason = verify_envelope(tampered, set(), now=now + 1)
    print(f"Tamper verify: ok={tampered_ok} reason={tampered_reason}")

    print("\nSample signed envelope:")
    print(json.dumps(signed, indent=2))


if __name__ == "__main__":
    main()
