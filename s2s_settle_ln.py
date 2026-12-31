#!/usr/bin/env python3
"""
Minimal post-lease Lightning settlement verifier for the S2S Protocol.
Verifies SHA-256(preimage) == payment_hash strictly after s2s_lease_settle
clears signature and nonce checks.

Usage:
  python3 s2s_settle_ln.py envelope.json
  cat envelope.json | python3 s2s_settle_ln.py
  python3 s2s_settle_ln.py --hash <64-hex> --preimage <64-hex>
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path


def _norm_hex(value: str, label: str) -> bytes:
    cleaned = value.strip().lower()
    if len(cleaned) != 64:
        raise ValueError(f"{label} must be 64 hex characters (32 bytes), got {len(cleaned)}")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex") from exc


def verify_preimage(payment_hash_hex: str, preimage_hex: str) -> tuple[bool, str]:
    expected = _norm_hex(payment_hash_hex, "payment_hash")
    preimage = _norm_hex(preimage_hex, "preimage")
    computed = hashlib.sha256(preimage).digest()
    ok = hmac.compare_digest(computed, expected)
    return ok, computed.hex()


def extract_settlement_fields(envelope: dict) -> tuple[str | None, str | None, str]:
    payload = envelope.get("payload", envelope)
    ln = payload.get("lightning") or envelope.get("lightning") or {}
    payment_hash = (
        ln.get("payment_hash")
        or payload.get("payment_hash")
        or envelope.get("payment_hash")
    )
    preimage = (
        ln.get("preimage")
        or payload.get("preimage")
        or envelope.get("preimage")
    )
    lease_id = (
        payload.get("lease_id")
        or payload.get("nonce")
        or envelope.get("nonce")
        or "unknown"
    )
    return payment_hash, preimage, str(lease_id)


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[1] == "--hash" and argv[3] == "--preimage":
        payment_hash, preimage, lease_id = argv[2], argv[4], "cli"
    else:
        raw = Path(argv[1]).read_text() if len(argv) > 1 else sys.stdin.read()
        try:
            envelope = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(json.dumps({"status": "error", "reason": f"invalid_json: {exc}"}))
            return 1
        payment_hash, preimage, lease_id = extract_settlement_fields(envelope)

    if not payment_hash or not preimage:
        print(
            json.dumps(
                {
                    "status": "error",
                    "lease_id": lease_id,
                    "reason": "missing_payment_hash_or_preimage",
                }
            )
        )
        return 1

    try:
        ok, computed_hash = verify_preimage(payment_hash, preimage)
    except ValueError as exc:
        print(json.dumps({"status": "error", "lease_id": lease_id, "reason": str(exc)}))
        return 1

    result = {
        "status": "settled" if ok else "invalid_preimage",
        "lease_id": lease_id,
        "payment_hash": payment_hash.strip().lower(),
        "computed_hash": computed_hash,
    }
    print(json.dumps(result, indent=2))
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
