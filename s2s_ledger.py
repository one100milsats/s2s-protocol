from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from typing import Any, Callable


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class LedgerRecord:
    op_id: str
    payload_hash: str
    approval_id: str
    payment_hash: str | None = None
    epoch: int = 0
    state: str = "PENDING"  # PENDING | VETOED_BEFORE_EXEC | VETOED_AFTER_SETTLEMENT | COMPLETED
    side_effects_count: int = 0
    receipt: dict[str, Any] | None = None
    reconciliation_entries: list[dict[str, Any]] = field(default_factory=list)
    nonces_seen: list[str] = field(default_factory=list)


class CorrelationLedger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, LedgerRecord] = {}
        self._consumed_approvals: dict[str, str] = {}  # approval_id -> op_id

    def register_approval(self, approval_id: str, op_id: str, payload_hash: str) -> LedgerRecord:
        with self._lock:
            existing_op = self._consumed_approvals.get(approval_id)
            if existing_op is not None and existing_op != op_id:
                raise ValueError("approval_op_mismatch")
            self._consumed_approvals[approval_id] = op_id

            rec = self._records.get(op_id)
            if rec is None:
                rec = LedgerRecord(op_id=op_id, payload_hash=payload_hash, approval_id=approval_id)
                self._records[op_id] = rec
            return rec

    def verify_binding(
        self,
        *,
        op_id: str,
        approval_id: str,
        payload_hash: str,
        payment_hash: str | None,
        nonce: str,
    ) -> tuple[bool, str]:
        with self._lock:
            bound_op = self._consumed_approvals.get(approval_id)
            if bound_op is not None and bound_op != op_id:
                return False, "approval_op_mismatch"

            rec = self._records.get(op_id)
            if rec is None:
                return False, "unknown_op_id"
            if rec.approval_id != approval_id:
                return False, "approval_op_mismatch"
            if rec.payload_hash != payload_hash:
                return False, "approval_payload_mismatch"
            if rec.payment_hash is not None and payment_hash is not None and rec.payment_hash != payment_hash:
                return False, "approval_payment_mismatch"

            if nonce not in rec.nonces_seen:
                rec.nonces_seen.append(nonce)
            return True, "ok"

    def settle_and_execute(
        self,
        *,
        op_id: str,
        approval_id: str,
        payload_hash: str,
        payment_hash: str,
        nonce: str,
        executor: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        with self._lock:
            rec = self._records.get(op_id)
            if rec is not None and rec.state == "COMPLETED":
                if rec.approval_id != approval_id:
                    return {"status": "rejected", "reason": "approval_op_mismatch", "op_id": op_id}
                if rec.payload_hash != payload_hash:
                    return {"status": "rejected", "reason": "approval_payload_mismatch", "op_id": op_id}
                if rec.payment_hash != payment_hash:
                    return {
                        "status": "already_settled_conflict",
                        "op_id": op_id,
                        "bound_payment_hash": rec.payment_hash,
                        "presented_payment_hash": payment_hash,
                        "receipt": rec.receipt,
                    }
                if nonce not in rec.nonces_seen:
                    rec.nonces_seen.append(nonce)
                return {
                    "status": "idempotent_replay",
                    "op_id": op_id,
                    "payment_hash": rec.payment_hash,
                    "side_effects_count": rec.side_effects_count,
                    "receipt": rec.receipt,
                }

        ok, reason = self.verify_binding(
            op_id=op_id,
            approval_id=approval_id,
            payload_hash=payload_hash,
            payment_hash=payment_hash,
            nonce=nonce,
        )
        if not ok:
            return {"status": "rejected", "reason": reason, "op_id": op_id}

        with self._lock:
            rec = self._records[op_id]
            if rec.state == "COMPLETED":
                if rec.payment_hash != payment_hash:
                    return {
                        "status": "already_settled_conflict",
                        "op_id": op_id,
                        "bound_payment_hash": rec.payment_hash,
                        "presented_payment_hash": payment_hash,
                        "receipt": rec.receipt,
                    }
                return {
                    "status": "idempotent_replay",
                    "op_id": op_id,
                    "payment_hash": rec.payment_hash,
                    "side_effects_count": rec.side_effects_count,
                    "receipt": rec.receipt,
                }

            if rec.state in ("VETOED_BEFORE_EXEC", "VETOED_AFTER_SETTLEMENT"):
                if rec.state == "VETOED_BEFORE_EXEC":
                    rec.state = "VETOED_AFTER_SETTLEMENT"
                    rec.payment_hash = payment_hash
                    rec.reconciliation_entries.append(
                        {"op_id": op_id, "payment_hash": payment_hash, "reason": "vetoed_after_settlement"}
                    )
                return {
                    "status": rec.state.lower(),
                    "op_id": op_id,
                    "payment_hash": rec.payment_hash,
                    "side_effects_count": rec.side_effects_count,
                    "reconciliation_required": True,
                }

            rec.payment_hash = payment_hash
            receipt = executor()
            rec.side_effects_count += 1
            rec.epoch += 1
            rec.state = "COMPLETED"
            rec.receipt = receipt
            return {
                "status": "completed",
                "op_id": op_id,
                "payment_hash": rec.payment_hash,
                "side_effects_count": rec.side_effects_count,
                "receipt": rec.receipt,
            }

    def veto(self, *, op_id: str, payment_hash: str | None = None) -> dict[str, Any]:
        with self._lock:
            rec = self._records.get(op_id)
            if rec is None:
                return {"status": "unknown_op_id", "op_id": op_id}

            if rec.state == "COMPLETED":
                return {
                    "status": "veto_conflict_already_committed",
                    "op_id": op_id,
                    "receipt": rec.receipt,
                }

            rec.epoch += 1
            effective_payment = payment_hash or rec.payment_hash
            if effective_payment is not None:
                rec.payment_hash = effective_payment
                rec.state = "VETOED_AFTER_SETTLEMENT"
                if not any(e.get("payment_hash") == effective_payment for e in rec.reconciliation_entries):
                    rec.reconciliation_entries.append(
                        {"op_id": op_id, "payment_hash": effective_payment, "reason": "vetoed_after_settlement"}
                    )
                return {
                    "status": "vetoed_after_settlement",
                    "op_id": op_id,
                    "payment_hash": effective_payment,
                    "reconciliation_required": True,
                }

            rec.state = "VETOED_BEFORE_EXEC"
            return {
                "status": "vetoed_before_exec",
                "op_id": op_id,
                "reconciliation_required": False,
            }

    def record_for(self, op_id: str) -> LedgerRecord:
        with self._lock:
            return self._records[op_id]
