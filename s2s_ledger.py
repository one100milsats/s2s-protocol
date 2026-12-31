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


import sqlite3
from pathlib import Path


class SQLiteCorrelationLedger(CorrelationLedger):
    def __init__(self, db_path: str = "/data/s2s_ledger.db") -> None:
        super().__init__()
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()
        self._load()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_records (
                    op_id TEXT PRIMARY KEY,
                    payload_hash TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    payment_hash TEXT,
                    epoch INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'PENDING',
                    side_effects_count INTEGER NOT NULL DEFAULT 0,
                    receipt_json TEXT,
                    reconciliation_json TEXT NOT NULL DEFAULT '[]',
                    nonces_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_approvals (
                    approval_id TEXT PRIMARY KEY,
                    op_id TEXT NOT NULL
                )
                """
            )

    def _load(self) -> None:
        for approval_id, op_id in self._conn.execute("SELECT approval_id, op_id FROM consumed_approvals"):
            self._consumed_approvals[approval_id] = op_id
        for row in self._conn.execute(
            """
            SELECT op_id, payload_hash, approval_id, payment_hash, epoch, state,
                   side_effects_count, receipt_json, reconciliation_json, nonces_json
            FROM ledger_records
            """
        ):
            op_id, payload_hash, approval_id, payment_hash, epoch, state, count, r_json, rec_json, n_json = row
            self._records[op_id] = LedgerRecord(
                op_id=op_id,
                payload_hash=payload_hash,
                approval_id=approval_id,
                payment_hash=payment_hash,
                epoch=epoch,
                state=state,
                side_effects_count=count,
                receipt=json.loads(r_json) if r_json else None,
                reconciliation_entries=json.loads(rec_json),
                nonces_seen=json.loads(n_json),
            )

    def _persist(self, op_id: str) -> None:
        rec = self._records[op_id]
        with self._conn:
            for approval_id, bound_op in self._consumed_approvals.items():
                if bound_op == op_id:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO consumed_approvals(approval_id, op_id) VALUES (?, ?)",
                        (approval_id, bound_op),
                    )
            self._conn.execute(
                """
                INSERT INTO ledger_records(
                    op_id, payload_hash, approval_id, payment_hash, epoch, state,
                    side_effects_count, receipt_json, reconciliation_json, nonces_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(op_id) DO UPDATE SET
                    payment_hash=excluded.payment_hash,
                    epoch=excluded.epoch,
                    state=excluded.state,
                    side_effects_count=excluded.side_effects_count,
                    receipt_json=excluded.receipt_json,
                    reconciliation_json=excluded.reconciliation_json,
                    nonces_json=excluded.nonces_json
                """,
                (
                    rec.op_id,
                    rec.payload_hash,
                    rec.approval_id,
                    rec.payment_hash,
                    rec.epoch,
                    rec.state,
                    rec.side_effects_count,
                    json.dumps(rec.receipt) if rec.receipt is not None else None,
                    json.dumps(rec.reconciliation_entries),
                    json.dumps(rec.nonces_seen),
                ),
            )

    def register_approval(self, approval_id: str, op_id: str, payload_hash: str) -> LedgerRecord:
        rec = super().register_approval(approval_id, op_id, payload_hash)
        with self._lock:
            self._persist(op_id)
        return rec

    def settle_and_execute(self, **kwargs):
        res = super().settle_and_execute(**kwargs)
        op_id = kwargs["op_id"]
        with self._lock:
            if op_id in self._records:
                self._persist(op_id)
        return res

    def veto(self, **kwargs):
        res = super().veto(**kwargs)
        op_id = kwargs["op_id"]
        with self._lock:
            if op_id in self._records:
                self._persist(op_id)
        return res
