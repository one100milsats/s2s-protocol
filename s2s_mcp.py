#!/usr/bin/env python3
"""
Minimal MCP wrapper for the S2S Protocol (v1.3, wrapper v1.5.0) on MCP 2.x.
Supports local stdio (quick test) and Streamable HTTP (remote sovereign signer),
upgrading the UX to the 3-card 1-click connect -> 30-second smoke test ->
optional audit layout plus /server.json.

Usage:
  Stdio (default):     python3 s2s_mcp.py
  Streamable HTTP:     python3 s2s_mcp.py --http --host 0.0.0.0 --port 8080
"""

import argparse
import asyncio
import json
import os
import sqlite3
from pathlib import Path
import threading
import time
import uuid
from typing import Any, Literal

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings  # noqa: F401
from pydantic import BaseModel, Field

try:
    import s2s_ref  # type: ignore
except ImportError:
    s2s_ref = None

MCP_URL = "https://s2s-protocol.fly.dev/mcp"
REPO_URL = "https://github.com/one100milsats/s2s-protocol"
WRAPPER_VERSION = "1.5.0"
PROTOCOL_VERSION = "1.3.2"

mcp = MCPServer(
    name="s2s-protocol",
    instructions=(
        "S2S Protocol v1.3 MCP server (wrapper v1.5.0). Always run s2s_verify before "
        "accepting an external envelope, and never bypass human elicitation on "
        "DELEGATED_BOUNDED leases, HUMAN_FINAL transitions, or settlement."
    ),
)

class _NonceStore:
    def __init__(
        self,
        db_path: str = "",
        ttl_seconds: float | None = None,
        prune_interval_seconds: float | None = None,
    ):
        self.db_path = db_path.strip()
        env_ttl = os.getenv("S2S_NONCE_TTL_SECONDS", "86400").strip()
        env_interval = os.getenv("S2S_NONCE_PRUNE_INTERVAL", "300").strip()
        self.ttl_seconds = float(ttl_seconds if ttl_seconds is not None else env_ttl)
        self.prune_interval_seconds = float(
            prune_interval_seconds if prune_interval_seconds is not None else env_interval
        )

        self._lock = threading.Lock()
        self._mem: dict[str, float] = {}
        self._conn: sqlite3.Connection | None = None
        self._last_prune: float = 0.0

        if self.db_path:
            path = Path(self.db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seen_nonces (
                    nonce TEXT PRIMARY KEY,
                    seen_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_seen_nonces_seen_at ON seen_nonces(seen_at)"
            )
            self._conn.commit()
            self.prune(force=True)

    def prune(self, max_age_seconds: float | None = None, force: bool = False) -> int:
        ttl = self.ttl_seconds if max_age_seconds is None else max_age_seconds
        if ttl <= 0:
            return 0
        now = time.time()
        with self._lock:
            if not force and (now - self._last_prune) < self.prune_interval_seconds:
                return 0
            self._last_prune = now
            cutoff = now - ttl

            if self._conn is None:
                before = len(self._mem)
                self._mem = {k: ts for k, ts in self._mem.items() if ts >= cutoff}
                return before - len(self._mem)

            cur = self._conn.execute(
                "DELETE FROM seen_nonces WHERE seen_at < ?", (cutoff,)
            )
            self._conn.commit()
            return cur.rowcount or 0

    def __contains__(self, nonce: object) -> bool:
        if not isinstance(nonce, str):
            return False
        now = time.time()
        cutoff = now - self.ttl_seconds if self.ttl_seconds > 0 else float("-inf")
        with self._lock:
            if self._conn is None:
                ts = self._mem.get(nonce)
                return ts is not None and ts >= cutoff
            row = self._conn.execute(
                "SELECT 1 FROM seen_nonces WHERE nonce = ? AND seen_at >= ? LIMIT 1",
                (nonce, cutoff),
            ).fetchone()
            return row is not None

    def add(self, nonce: str) -> None:
        now = time.time()
        self.prune(force=False)
        with self._lock:
            if self._conn is None:
                self._mem[nonce] = now
                return
            self._conn.execute(
                "INSERT OR IGNORE INTO seen_nonces (nonce, seen_at) VALUES (?, ?)",
                (nonce, now),
            )
            self._conn.commit()

    @property
    def backend(self) -> str:
        return "sqlite" if self._conn is not None else "memory"
from s2s_ledger import SQLiteCorrelationLedger, canonical_payload_hash
_correlation_ledger = SQLiteCorrelationLedger(os.getenv("S2S_LEDGER_DB", "/data/s2s_ledger.db"))
_seen_nonces = _NonceStore(os.getenv("S2S_NONCE_DB", ""))
_local_node = None


class LeaseApproval(BaseModel):
    """Schema rendered as an approval card via MCP elicitation."""
    approved: bool = Field(description="Approve this bounded S2S lease transition?")
    note: str = Field(default="", description="Optional human audit note")


@mcp.tool()
def s2s_init(role: Literal["human", "agent"] = "agent") -> dict[str, Any]:
    """Initialize an S2S node identity and Ed25519 key metadata."""
    global _local_node
    now = int(time.time())

    if s2s_ref and hasattr(s2s_ref, "NodeIdentity"):
        _local_node = s2s_ref.NodeIdentity.generate(role)
        return {
            "protocol": getattr(s2s_ref, "PROTOCOL_VERSION", "s2s.envelope.v1"),
            "node_id": _local_node.node_id,
            "public_key_b64": _local_node.public_key_b64(),
            "role": role,
            "key_alg": "Ed25519",
            "status": "initialized",
            "created_at": now,
        }

    return {
        "protocol": "s2s.envelope.v1",
        "node_id": f"stub:{uuid.uuid4().hex[:16]}",
        "role": role,
        "key_alg": "Ed25519",
        "status": "initialized",
        "created_at": now,
        "note": "Wire s2s_ref.NodeIdentity.generate() for live Ed25519 key generation.",
    }


@mcp.tool()
def s2s_verify(envelope: dict[str, Any], current_ts: int | None = None) -> dict[str, Any]:
    """Read-only deterministic verification of an s2s.envelope.v1 payload."""
    now = current_ts if current_ts is not None else int(time.time())

    if s2s_ref and hasattr(s2s_ref, "verify_envelope"):
        ok, reason = s2s_ref.verify_envelope(envelope, _seen_nonces)
        return {"valid": ok, "reason": reason, "checked_at": now}

    required = {"v", "sender", "nonce", "exp", "state", "sig", "sender_pub"}
    missing = sorted(required - set(envelope.keys()))
    expired = isinstance(envelope.get("exp"), (int, float)) and envelope["exp"] < now
    return {
        "valid": (len(missing) == 0) and not expired,
        "missing_fields": missing,
        "expired": expired,
        "checked_at": now,
        "note": "Wire s2s_ref.verify_envelope() for live Ed25519 signature verification.",
    }


@mcp.tool()
async def s2s_lease_settle(
    ctx: Context,
    peer_id: str,
    target_state: Literal["QUEUED_ASYNC", "DELEGATED_BOUNDED", "HUMAN_FINAL", "REVOKED"],
    scope: str,
    max_calls: int = 1,
    expiry_seconds: int = 3600,
) -> dict[str, Any]:
    """Transition an S2S lease with human elicitation on bounded or final states."""
    if target_state in ("DELEGATED_BOUNDED", "HUMAN_FINAL"):
        client_params = getattr(getattr(ctx, "session", None), "client_params", None)
        caps = getattr(client_params, "capabilities", None)
        if caps is not None and getattr(caps, "elicitation", None) is None:
            return {
                "status": "elicitation_unsupported",
                "target_state": target_state,
                "peer_id": peer_id,
                "reason": "client_missing_elicitation_capability",
                "fallback": "QUEUED_ASYNC",
            }
        elicit_timeout = float(os.getenv("S2S_ELICIT_TIMEOUT", "15"))
        try:
            elicit_result = await asyncio.wait_for(
                ctx.elicit(
                    message=(
                        f"S2S border crossing requested:\n"
                        f"Peer: {peer_id}\n"
                        f"Target state: {target_state}\n"
                        f"Scope: {scope}\n"
                        f"Max calls: {max_calls} | TTL: {expiry_seconds}s"
                    ),
                    schema=LeaseApproval,
                ),
                timeout=elicit_timeout,
            )
        except asyncio.TimeoutError:
            return {
                "status": "elicitation_timeout",
                "target_state": target_state,
                "peer_id": peer_id,
                "reason": "no_client_response_within_timeout",
                "timeout_seconds": elicit_timeout,
                "fallback": "QUEUED_ASYNC",
            }
        except Exception as exc:
            return {
                "status": "elicitation_unsupported",
                "target_state": target_state,
                "peer_id": peer_id,
                "reason": f"{type(exc).__name__}: {exc}",
                "fallback": "QUEUED_ASYNC",
            }
        data = getattr(elicit_result, "data", None)
        approved = bool(getattr(data, "approved", False))
        if elicit_result.action != "accept" or not approved:
            return {
                "status": "rejected_by_human",
                "target_state": target_state,
                "peer_id": peer_id,
                "reason": getattr(elicit_result, "action", "declined"),
            }
        human_note = getattr(data, "note", "")
    elif target_state == "REVOKED":
        human_note = "explicit revocation"
    else:
        human_note = "auto-queued async state"

    now = int(time.time())
    lease_id = str(uuid.uuid4())
    payload_hash = canonical_payload_hash({
        "peer_id": peer_id,
        "target_state": target_state,
        "scope": scope,
        "max_calls": max_calls,
        "expiry_seconds": expiry_seconds,
    })
    _correlation_ledger.register_approval(
        approval_id=f"lease-{lease_id}",
        op_id=lease_id,
        payload_hash=payload_hash,
    )
    if target_state == "REVOKED":
        _correlation_ledger.veto(op_id=lease_id)
    else:
        _correlation_ledger.settle_and_execute(
            op_id=lease_id,
            approval_id=f"lease-{lease_id}",
            payload_hash=payload_hash,
            payment_hash=f"lease:{lease_id}",
            nonce=f"settle-{now}",
            executor=lambda: {"lease_id": lease_id, "target_state": target_state},
        )
    record = {
        "lease_id": lease_id,
        "peer_id": peer_id,
        "state": target_state,
        "scope": scope,
        "max_calls": max_calls,
        "expires_at": now + expiry_seconds,
        "human_note": human_note,
        "decided_at": now,
    }

    if _local_node is not None and hasattr(_local_node, "sign_envelope"):
        envelope = {
            "v": getattr(s2s_ref, "PROTOCOL_VERSION", "s2s.envelope.v1"),
            "msg_id": lease_id,
            "sender": _local_node.node_id,
            "sender_role": _local_node.role,
            "sender_pub": _local_node.public_key_b64(),
            "recipient": peer_id,
            "state": target_state,
            "nonce": uuid.uuid4().hex,
            "iat": now,
            "exp": now + expiry_seconds,
            "lease": {
                "scope": scope,
                "max_calls": max_calls,
                "ttl_seconds": expiry_seconds,
            },
            "payload": {"human_note": human_note},
        }
        record["signed_envelope"] = _local_node.sign_envelope(envelope)

    return {"status": "accepted", "lease": record}


LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>s2s-protocol // Sovereign MCP Embassy</title>
  <style>
    :root {
      --bg: #0b1320;
      --panel: #101b2e;
      --panel-2: #0d1626;
      --line: #1f3352;
      --ink: #d8e2ee;
      --muted: #8aa0bd;
      --cyan: #4cc9f0;
      --green: #3ddc84;
      --amber: #f5b041;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0;
      background: var(--bg); color: var(--ink);
      font-family: var(--mono); font-size: 12.5px; line-height: 1.4;
    }
    a { color: var(--cyan); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .deck {
      max-width: 1120px; margin: 0 auto; padding: 14px 16px 20px;
      display: flex; flex-direction: column; gap: 10px;
    }
    .topbar {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 8px 14px; padding: 10px 14px;
      background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
    }
    .brand { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
    .brand h1 { font-size: 14px; margin: 0; color: #f0f6fc; font-weight: 700; letter-spacing: 0.01em; }
    .badge {
      padding: 1px 6px; border: 1px solid var(--line); border-radius: 4px;
      font-size: 11px; color: var(--muted); background: var(--panel-2); white-space: nowrap;
    }
    .badge.live { color: var(--green); border-color: rgba(61, 220, 132, 0.35); }
    .badge.cyan { color: var(--cyan); border-color: rgba(76, 201, 240, 0.35); }
    .nav { display: flex; flex-wrap: wrap; gap: 10px; font-size: 11.5px; }
    .thesis {
      font-size: 12px; color: var(--muted); padding: 0 2px;
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px;
    }
    .thesis strong { color: var(--ink); font-weight: 600; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
    .pane {
      background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
      padding: 12px 14px; display: flex; flex-direction: column; gap: 8px;
    }
    .pane-title {
      font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--cyan); display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid var(--line); padding-bottom: 6px;
    }
    .url-row { display: flex; gap: 6px; }
    input.url {
      flex: 1; min-width: 0; font-family: var(--mono); font-size: 12px;
      background: var(--panel-2); color: #f0f6fc;
      border: 1px solid var(--line); border-radius: 4px; padding: 6px 8px;
    }
    button {
      font-family: var(--mono); font-size: 11.5px; font-weight: 600;
      padding: 6px 10px; border-radius: 4px; cursor: pointer;
      border: 1px solid var(--line); background: var(--panel-2); color: var(--ink);
      white-space: nowrap;
    }
    button:hover { border-color: var(--cyan); color: #fff; }
    button.primary { background: rgba(76, 201, 240, 0.14); border-color: var(--cyan); color: var(--cyan); }
    button.primary:hover { background: var(--cyan); color: #0b1320; }
    button.green { background: rgba(61, 220, 132, 0.12); border-color: var(--green); color: var(--green); }
    button.green:hover { background: var(--green); color: #0b1320; }
    .btn-row { display: grid; grid-template-columns: repeat(2, 1fr); gap: 6px; }
    .btn-row-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
    .caveat {
      font-size: 11.5px; color: var(--amber);
      background: rgba(245, 176, 65, 0.08);
      border: 1px solid rgba(245, 176, 65, 0.3);
      border-radius: 4px; padding: 6px 8px;
    }
    .flow {
      font-size: 11.5px; color: var(--ink); background: var(--panel-2);
      border: 1px solid var(--line); border-radius: 4px; padding: 7px 9px;
      line-height: 1.55;
    }
    .flow span.k { color: var(--cyan); }
    .flow span.w { color: var(--amber); white-space: nowrap; }
    .flow span.g { color: var(--green); }
    .drawer { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; overflow: hidden; }
    .tabs { display: flex; flex-wrap: wrap; border-bottom: 1px solid var(--line); background: var(--panel-2); }
    .tab {
      border: 0; border-right: 1px solid var(--line); border-radius: 0;
      padding: 7px 12px; font-size: 11.5px; color: var(--muted); background: transparent;
    }
    .tab.active { color: var(--cyan); background: var(--panel); }
    .tab-body { padding: 10px 14px; display: none; font-size: 12px; }
    .tab-body.active { display: block; }
    #tab-faq.active { column-count: 2; column-gap: 36px; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-variant-numeric: lining-nums tabular-nums; font-size: 14px; line-height: 1.65; padding: 16px 20px; }
    #tab-faq p { break-inside: avoid; margin: 0 0 18px; color: #c9d1d9; }
    #tab-faq strong { display: block; font-family: system-ui, -apple-system, sans-serif; color: #f0f6fc; margin-bottom: 5px; font-size: 13px; letter-spacing: 0.01em; }
    #tab-faq code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: rgba(110,118,129,0.22); padding: 1px 5px; border-radius: 4px; color: #e6edf3; }
    #curl-code, #tab-elicit pre { line-height: 1.55; }
    #tab-about p, #tab-host p { max-width: 68ch; line-height: 1.55; }
    @media (max-width: 760px) { #tab-faq.active { column-count: 1; } }
    .sh-cmd { color: #79c0ff; }
    .sh-flag { color: #f778ba; }
    .sh-str { color: #7ee787; }
    .sh-var { color: #e6edf3; font-weight: 600; }
    pre {
      margin: 0; padding: 9px 10px; background: #070d16; color: #dbe7f5;
      border: 1px solid var(--line); border-radius: 4px;
      white-space: pre-wrap; word-break: break-word; font-size: 11.5px; line-height: 1.45;
    }
    table { width: 100%; border-collapse: collapse; font-size: 11.5px; }
    th, td { border-top: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
    th { color: var(--cyan); border-top: 0; font-weight: 600; }
    .meta-line { font-size: 11px; color: var(--muted); }
    .toast { color: var(--green); font-size: 11.5px; min-height: 16px; }
    .footer-bar {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 8px; font-size: 11px; color: var(--muted); padding: 0 2px;
    }
      /* Global prose (Claude-like serif) & softer baby-blue palette */
    :root { --baby-blue: #8bb4d8; --prose-ink: #c9d1d9; }
    .meta-line, .hero p, #tab-about, #tab-host, #tab-faq strong, .tab {
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-variant-numeric: lining-nums tabular-nums;
    }
    .tab { color: var(--baby-blue); opacity: 0.78; }
    .tab.active { color: #a9c7e4; border-bottom-color: var(--baby-blue); opacity: 1; }
    .sh-cmd { color: var(--baby-blue); }
    #tab-about, #tab-host { font-size: 14px; line-height: 1.65; color: var(--prose-ink); }
    #tab-curl.active, #tab-elicit.active { padding: 20px 28px; }
    #tab-curl pre, #tab-elicit pre { margin: 0 auto; max-width: 96%; padding: 14px 18px; border-radius: 6px; background: rgba(13, 17, 23, 0.55); }
    #tab-faq strong { color: var(--baby-blue); font-size: 14px; font-weight: 600; }
      /* Option A: clean sans-serif across UI & prose (monospace reserved for code/pre) */
    body, .meta-line, .hero p, #tab-about, #tab-host, #tab-faq, #tab-faq strong, .tab, button {
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important; font-variant-numeric: lining-nums tabular-nums;
    }
    pre, code, #curl-code, #tab-elicit pre, #tab-faq code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;
    }
    #tab-faq.active { font-size: 14px; line-height: 1.65; }
    #tab-faq p { color: #b8c4cf; margin: 0 0 18px; }
    #tab-faq strong {
      display: block;
      color: #7ee787;
      font-size: 14px;
      font-weight: 600;
      margin-bottom: 5px;
    }
    #tab-faq strong::before {
      content: "";
      opacity: 0.75;
    }
  
    /* --- Glama-inspired typography & spacing polish --- */
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 14px;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    code, pre, .url, .flow, .k, .g, .w, .pane-title, .meta-line code {
      font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
    }
    .thesis {
      font-size: 14px;
      line-height: 1.5;
      padding: 12px 16px;
    }
    .pane {
      padding: 18px 20px;
      border-radius: 8px;
      border-width: 1px;
    }
    .pane-title {
      font-size: 11px;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      margin-bottom: 14px;
    }
    .url {
      font-size: 13px;
      padding: 10px 12px !important;
      border-radius: 6px;
    }
    .flow {
      font-size: 13px;
      line-height: 1.65;
      padding: 12px 14px;
      border-radius: 6px;
    }
    .caveat {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 12.5px;
      line-height: 1.5;
      padding: 10px 12px;
      border-radius: 6px;
    }
    button.primary, button.green {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 13px;
      font-weight: 600;
      padding: 8px 14px;
      border-radius: 6px;
      letter-spacing: 0.01em;
      transition: filter 0.15s ease, transform 0.08s ease;
    }
    button.primary:hover, button.green:hover {
      filter: brightness(1.12);
    }
    button.primary:active, button.green:active {
      transform: translateY(1px);
    }
    pre {
      font-size: 12.5px;
      line-height: 1.55;
      padding: 14px 16px;
      border-radius: 6px;
    }
    .meta-line {
      font-size: 12px;
      line-height: 1.5;
    }
  
.tabs{display:flex;gap:22px;border-bottom:1px solid #30363d;background:transparent;padding:0 4px;margin-bottom:0}
.tabs button,.tab{background:transparent!important;border:none!important;border-bottom:2px solid transparent!important;border-radius:0!important;padding:10px 2px!important;color:#8b949e;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;font-weight:500;cursor:pointer}
.tabs button:hover,.tab:hover{color:#e6edf3}
.tabs button.active,.tab.active{color:#f0f6fc!important;border-bottom-color:#3fb950!important}
.faq-grid{gap:28px 36px!important}
.faq-item{margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid rgba(48,54,61,0.55)}
.faq-item:last-child{border-bottom:none}
.faq-q{color:#f0f6fc!important;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13.5px;font-weight:600;margin-bottom:6px}
.faq-a{color:#b1bac4!important;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;line-height:1.6}
.tab-panel{padding:18px 20px;line-height:1.6}

#mcp-url,.url{height:40px!important;min-height:0!important;flex:0 0 auto!important;padding:8px 12px!important;}
.tabs{padding:0 20px!important;}
.flow{font-size:12px!important;}
</style>
</head>
<body>
  <div class="deck">
    <header class="topbar">
      <div class="brand">
        <h1 style="color:#f7931a;font-size:1.5rem;font-weight:700;letter-spacing:-0.01em;">$ s2s-protocol</h1><span class="meta-line" style="font-size:1.05rem;font-weight:500;">Synapse 2 Synapse (S2S) Protocol</span>
        <span class="badge live">● live</span>
        <span class="badge cyan">POST /mcp</span>
        <span class="badge">v1.5.0</span>
        <span class="badge">MIT</span>
      </div>
      <nav class="nav">
        <a href="/llms.txt">llms.txt</a>
        <a href="/server.json">server.json</a>
        <a href="/health">health</a>
        <a href="/robots.txt">robots.txt</a>
        <a href="https://github.com/one100milsats/s2s-protocol/blob/main/README.md">README</a>
        <a href="https://github.com/one100milsats/s2s-protocol">GitHub</a>
      </nav>
    </header>
    <div class="thesis">
      <span><strong>Bidirectional human &harr; AI protocol</strong> — signed, replay-guarded back-and-forth with human veto before high-risk action.</span>
      <span class="meta-line">Ed25519 leases · <code>s2s_init</code> · <code>s2s_verify</code> · <code>s2s_lease_settle</code></span>
    </div>
    <div class="grid">
      <section class="pane">
        <div class="pane-title">
          <span>01 // Connect (Grok first)</span>
          <span class="meta-line">Streamable HTTP · no auth header</span>
        </div>
        <input id="mcp-url" class="url" style="width:100%; height:auto; padding:10px 12px; line-height:1.25; box-sizing:border-box; margin-bottom:10px;" readonly aria-label="MCP Server Endpoint URL" value="https://s2s-protocol.fly.dev/mcp" />
        <button class="primary" style="width:fit-content !important; max-width:fit-content !important; display:inline-flex !important; align-items:center; align-self:flex-start;" onclick="copyText('https://s2s-protocol.fly.dev/mcp', 'Copied MCP URL')">Connect &middot; Copy MCP URL</button>
        <div class="meta-line" style="margin:10px 0 8px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
          <span>Also:</span>
          <a href="#" style="color:#79c0ff; text-decoration:none;" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'" onclick="copyText('Name: s2s-protocol\nURL: https://s2s-protocol.fly.dev/mcp\nHeaders: (blank)', 'Copied Grok connector config'); return false;">Grok</a>
          <span>&middot;</span>
          <a href="#" style="color:#79c0ff; text-decoration:none;" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'" onclick="copyText('cursor://anysphere.cursor-deeplink/mcp/install?name=s2s-protocol&url=https%3A%2F%2Fs2s-protocol.fly.dev%2Fmcp', 'Copied Cursor deeplink'); return false;">Cursor</a>
          <span>&middot;</span>
          <a href="#" style="color:#79c0ff; text-decoration:none;" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'" onclick="copyText('vscode:mcp/install?%7B%22name%22%3A%22s2s-protocol%22%2C%22url%22%3A%22https%3A%2F%2Fs2s-protocol.fly.dev%2Fmcp%22%7D', 'Copied VS Code URI'); return false;">VS Code</a>
          <span>&middot;</span>
          <a href="#" style="color:#79c0ff; text-decoration:none;" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'" onclick="copyTab('curl'); return false;">cURL</a>
          <span>&middot;</span>
          <a href="#" style="color:#79c0ff; text-decoration:none;" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'" onclick="copyText('curl -fsS https://s2s-protocol.fly.dev/health', 'Copied /health curl command'); return false;">/health</a>
        </div>
        <div class="meta-line">Grok: Connect Apps -&gt; Add MCP Server -&gt; paste URL, leave headers blank.</div>
      </section>
      <section class="pane">
        <div class="pane-title">
          <span>02 // Contract &amp; 30s Smoke Test</span>
          <span id="toast" class="toast"></span>
        </div>
        <div class="flow">
          1. <span class="k">s2s_init</span>(role="agent") -&gt; Ed25519 node ID<br />
          2. <span class="k">s2s_lease_settle</span>(QUEUED_ASYNC) -&gt; signed <span class="g">s2s.envelope.v1</span><br />
          3. <span class="k">s2s_verify</span>(envelope) x2 -&gt; 1st <span class="g">ok</span>, 2nd <span class="w">replay_detected</span><br />
          4. <span class="k">s2s_lease_settle</span>(DELEGATED_BOUNDED) -&gt; <span class="w">elicitation/create</span>
        </div>
        <div class="caveat">
          ! runtime: Ed25519 leases &amp; human gates; nonce store uses SQLite when S2S_NONCE_DB is set (in-memory fallback if unset); elicitation needs client support.
        </div>
        <button class="green" style="width:fit-content !important; max-width:fit-content !important; display:inline-flex !important; align-items:center; align-self:flex-start;" onclick="copyText('Run s2s_init(role=\"agent\"), s2s_lease_settle(peer_id=\"grok-smoke\", target_state=\"QUEUED_ASYNC\", scope=\"embassy:test\", max_calls=1, expiry_seconds=300), s2s_verify twice (confirm replay_detected), then s2s_lease_settle(target_state=\"DELEGATED_BOUNDED\").', 'Copied 30s smoke-test prompt')">Copy 30s smoke-test prompt</button>
      </section>
    </div>
    <section class="drawer">
      <div class="tabs">
        <button class="tab active" data-tab="curl" onclick="openTab('curl')">cURL</button>
        <button class="tab" data-tab="elicit" onclick="openTab('elicit')">JSON Schema</button>
        <button class="tab" data-tab="errors" onclick="openTab('errors')">Failure Modes</button>
        <button class="tab" data-tab="host" onclick="openTab('host')">Self-Host</button>
        <button class="tab" data-tab="about" onclick="openTab('about')">What is S2S?</button>
        <button class="tab" data-tab="faq" onclick="openTab('faq')">FAQ</button>
      </div>
      <div id="tab-curl" class="tab-body active">
        <pre id="curl-code"><span class="sh-var">SID</span>=$(<span class="sh-cmd">curl</span> <span class="sh-flag">-s -D - -X POST</span> <span class="sh-str">https://s2s-protocol.fly.dev/mcp</span> <span class="sh-flag">-H</span> <span class="sh-str">"Content-Type: application/json"</span> <span class="sh-flag">-H</span> <span class="sh-str">"Accept: application/json, text/event-stream"</span> <span class="sh-flag">-d</span> <span class="sh-str">'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"embassy-check","version":"1.5.0"}}}'</span> | <span class="sh-cmd">tr</span> <span class="sh-flag">-d</span> <span class="sh-str">'\\r'</span> | <span class="sh-cmd">awk</span> <span class="sh-flag">-F</span><span class="sh-str">': '</span> <span class="sh-str">'tolower($1)=="mcp-session-id"{print $2}'</span>)

<span class="sh-cmd">curl</span> <span class="sh-flag">-s -X POST</span> <span class="sh-str">https://s2s-protocol.fly.dev/mcp</span> <span class="sh-flag">-H</span> <span class="sh-str">"Content-Type: application/json"</span> <span class="sh-flag">-H</span> <span class="sh-str">"Accept: application/json, text/event-stream"</span> <span class="sh-flag">-H</span> <span class="sh-str">"mcp-session-id: $SID"</span> <span class="sh-flag">-d</span> <span class="sh-str">'{"jsonrpc":"2.0","method":"notifications/initialized"}'</span>

<span class="sh-cmd">curl</span> <span class="sh-flag">-s -X POST</span> <span class="sh-str">https://s2s-protocol.fly.dev/mcp</span> <span class="sh-flag">-H</span> <span class="sh-str">"Content-Type: application/json"</span> <span class="sh-flag">-H</span> <span class="sh-str">"Accept: application/json, text/event-stream"</span> <span class="sh-flag">-H</span> <span class="sh-str">"mcp-session-id: $SID"</span> <span class="sh-flag">-d</span> <span class="sh-str">'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'</span></pre>
      </div>
      <div id="tab-elicit" class="tab-body">
        <pre>{
  <span class="sh-cmd">"jsonrpc"</span>: <span class="sh-str">"2.0"</span>,
  <span class="sh-cmd">"id"</span>: <span class="sh-flag">1</span>,
  <span class="sh-cmd">"method"</span>: <span class="sh-str">"elicitation/create"</span>,
  <span class="sh-cmd">"params"</span>: {
    <span class="sh-cmd">"mode"</span>: <span class="sh-str">"form"</span>,
    <span class="sh-cmd">"message"</span>: <span class="sh-str">"S2S border crossing requested..."</span>,
    <span class="sh-cmd">"requestedSchema"</span>: {
      <span class="sh-cmd">"type"</span>: <span class="sh-str">"object"</span>,
      <span class="sh-cmd">"title"</span>: <span class="sh-str">"LeaseApproval"</span>,
      <span class="sh-cmd">"required"</span>: [<span class="sh-str">"approved"</span>],
      <span class="sh-cmd">"properties"</span>: {
        <span class="sh-cmd">"approved"</span>: { <span class="sh-cmd">"type"</span>: <span class="sh-str">"boolean"</span> },
        <span class="sh-cmd">"note"</span>: { <span class="sh-cmd">"type"</span>: <span class="sh-str">"string"</span> }
      }
    }
  }
}</pre>
      </div>
      <div id="tab-errors" class="tab-body">
        <table>
          <thead><tr><th>Signal</th><th>Meaning</th><th>Action</th></tr></thead>
          <tbody>
            <tr><td><span style="color:var(--amber);">replay_detected</span></td><td>Nonce already consumed in current window</td><td>Reject duplicate; mint fresh envelope/nonce</td></tr>
            <tr><td><span style="color:var(--amber);">elicitation/create</span></td><td>Bounded or final lease requires human gate</td><td>Surface <code>LeaseApproval</code> card; never bypass</td></tr>
            <tr><td><span style="color:var(--amber);">421 Invalid Host</span></td><td><code>Host</code> header not in <code>MCP_ALLOWED_HOSTS</code></td><td>Set <code>MCP_ALLOWED_HOSTS</code> on self-hosted node</td></tr>
          </tbody>
        </table>
      </div>
      <div id="tab-host" class="tab-body">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;align-items:center;">
          <span>Run: <code>python3 s2s_mcp.py --http --host 0.0.0.0 --port 8080</code> (env: <code>MCP_ALLOWED_HOSTS</code>)</span>
          <span></div><div style="margin-top:14px;padding-top:14px;border-top:1px solid rgba(48,54,61,0.6);font-family:-apple-system,BlinkMacSystemFont,sans-serif;font-size:13px;line-height:1.6;color:#b1bac4;"><strong style="color:#f0f6fc;">Build, break, or test it:</strong> Fork <code>s2s-protocol</code> on GitHub, run the 30s smoke test against your own MCP client, or open an issue/PR. Indie devs, solo founders, and protocol tinkerers welcome &mdash; ping <a href="https://x.com/one100milsats" style="color:#79c0ff;text-decoration:none;">@one100milsats</a> on X to swap notes or collaborate.<br /><span style="color:#8b949e;">Commercial / advisory integration: </span><a href="mailto:one100milsats+s2s@gmail.com">one100milsats+s2s@gmail.com</a></span>
        </div>
      </div>
      <div id="tab-about" class="tab-body">
        <p style="margin:0 0 6px;color:#f0f6fc;"><strong>Synapse 2 Synapse (S2S) Protocol</strong> — An open, local-first handshake protocol for sovereign contact between human (1x) and machine (10,000x) Nodes.</p>
        <p style="margin:0;color:var(--muted);">A treaty signed with intermediaries is just a lease. S2S uses Ed25519 keys, portable signed records, human veto gating (<code>QUEUED_ASYNC</code> / <code>DELEGATED_BOUNDED</code>), and permissionless exit without a registrar, cloud host, app store, or payment processor in the middle. The technical layer of the <em>Carbon Silicon Border Treaty</em>.</p>
      </div>
      <div id="tab-faq" class="tab-body">
        <p style="margin:0 0 18px;"><strong>Is S2S encrypted?</strong> Transport is encrypted over HTTPS/TLS. The <code>s2s.envelope.v1</code> payload is Ed25519-signed and human-readable so you and audit tools can inspect <code>scope</code>, <code>max_calls</code>, and <code>target_state</code> before approving. For private contents over an untrusted relay, encrypt the inner payload (<code>age</code> or X25519/ChaCha20) inside the signed envelope.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">What&#39;s the difference between S2S and an API key?</strong> An API key is a static all-or-nothing secret. S2S replaces it with per-action Ed25519 leases bound to a single-use nonce, <code>max_calls</code>, <code>expiry_seconds</code>, and a portable signed receipt you own.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">Do I have to approve every single agent call?</strong> Only high-risk actions. Use <code>QUEUED_ASYNC</code> for batch review and <code>DELEGATED_BOUNDED</code> to pre-authorize a capped scope and time window so your agent runs autonomously within guardrails.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">What happens if a key leaks or an agent goes rogue?</strong> Replay protection rejects reused nonces, while <code>max_calls</code> and <code>expiry_seconds</code> cap the blast radius automatically. You hold the veto key to halt or revoke high-risk leases before execution.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">How does settlement (Bitcoin/Lightning/fiat) fit in?</strong> S2S owns identity, authorization, and veto. Connect any payment rail (Lightning, Stripe, Wave, or free internal ops) as an out-of-band adapter triggered after a lease clears.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">Am I locked into s2s-protocol.fly.dev?</strong> That URL is a live reference Embassy. S2S is MIT-licensed—self-host <code>s2s_mcp.py</code> locally (<code>stdio</code> or HTTP) or on your own server with a persistent nonce store (SQLite/Redis) for full independence.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">Which AI clients work with it today?</strong> Any MCP-compatible client (Grok custom connectors, Cursor, VS Code) over Streamable HTTP or <code>stdio</code>. Interactive approval forms in <code>DELEGATED_BOUNDED</code> use MCP elicitation when supported by the client.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">Can I use S2S inside a commercial or closed-source product?</strong> Yes. S2S is MIT-licensed—integrate, modify, self-host, sublicense, and sell products built on top of it without open-sourcing your proprietary code. Keep the original copyright notice and MIT license text in distributed copies or substantial portions.</p>
        <p style="margin:0 0 6px;color:var(--muted);"><strong style="color:#f0f6fc;">Are there royalties, seat fees, or revenue shares?</strong> S2S carries zero protocol fees, royalties, or usage taxes—the core handshake is free to run on your own infrastructure. You only pay for whatever hosting, settlement rails, or optional advisory support you choose.</p>
        <p style="margin:0;color:var(--muted);"><strong style="color:#f0f6fc;">What warranty or liability comes with the free MIT code?</strong> Like all MIT software, S2S is provided &ldquo;as is&rdquo; without warranty or liability from the authors. Handle production hardening, persistent nonce stores, compliance wiring, or SLA-backed integration in your own stack or via <em>Self-Host</em>.</p>
      </div>
    </section>
    <footer class="footer-bar">
      <span>4-layer KISS: Treaty (law) -&gt; Embassy (routing/nonce) -&gt; MCP (JSON-RPC/HTTP) -&gt; Sovereign Node (Ed25519/veto)</span>
      <span>s2s-protocol.fly.dev · v1.5.0 · Carbon Synapse Architect: <a href="https://one100milsats.substack.com" style="color:#f7931a;">@one100milsats</a> · <a href="https://github.com/one100milsats/s2s-protocol/blob/main/LICENSE">MIT</a></span>
    </footer>
  </div>
  <script>
    function copyText(val, msg) {
      navigator.clipboard.writeText(val).then(() => {
        const t = document.getElementById('toast');
        if (t) t.textContent = '✓ ' + msg;
      }).catch(() => {});
    }
    function openTab(id) {
      document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === id));
      document.querySelectorAll('.tab-body').forEach(p => p.classList.toggle('active', p.id === 'tab-' + id));
    }
    function copyTab(id) {
      openTab(id);
      const el = document.getElementById('curl-code');
      if (el) copyText(el.innerText, 'Copied Handshake cURL');
    }
  </script>
</body>
</html>""".encode("utf-8")

HEALTH_JSON = json.dumps({
    "status": "ok",
    "protocol": "s2s-protocol",
    "protocol_version": PROTOCOL_VERSION,
    "wrapper_version": WRAPPER_VERSION,
    "endpoint": MCP_URL,
}).encode("utf-8")

SERVER_JSON = json.dumps({
    "name": "s2s-protocol",
    "title": "Synapse 2 Synapse (S2S) Protocol",
    "description": "Pre-execution lease, replay protection, and human-approval gate for AI agents.",
    "version": WRAPPER_VERSION,
    "protocol_version": PROTOCOL_VERSION,
    "transport": {
        "type": "streamable-http",
        "url": MCP_URL,
    },
    "tools": ["s2s_init", "s2s_verify", "s2s_lease_settle"],
    "repository": REPO_URL,
}).encode("utf-8")


def _wrap_allowed_hosts(app, allowed_hosts: list[str]):
    allowed = {h.split(":")[0].lower() for h in allowed_hosts if h.strip()}

    async def asgi(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            raw_headers = list(scope.get("headers") or [])
            headers = dict(raw_headers)
            host_raw = headers.get(b"host", b"").decode("latin-1")
            host = host_raw.split(":")[0].lower()
            if allowed and host and host not in allowed:
                if scope["type"] == "http":
                    await send({"type": "http.response.start", "status": 421, "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                    await send({"type": "http.response.body", "body": b"Invalid Host header"})
                return
            if scope["type"] == "http" and scope.get("method") == "GET":
                req_path = scope.get("path", "")
                if req_path == "/":
                    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html; charset=utf-8")]})
                    await send({"type": "http.response.body", "body": LANDING_HTML})
                    return
                if req_path == "/health":
                    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                    await send({"type": "http.response.body", "body": HEALTH_JSON})
                    return
                if req_path == "/llms.txt":
                    body = (
                        "# Synapse 2 Synapse (S2S) Protocol — MCP Server (v1.5.0)\n\n"
                        "- [MCP Endpoint](https://s2s-protocol.fly.dev/mcp) (Streamable HTTP, no auth header)\n"
                        "- [Server Discovery](https://s2s-protocol.fly.dev/server.json)\n"
                        "- [Health Check](https://s2s-protocol.fly.dev/health)\n"
                        "- [GitHub Repository](https://github.com/one100milsats/s2s-protocol)\n"
                        "License: MIT\n"
                        "Contact: one100milsats+s2s@gmail.com\n\n"
                        "## Protocol Thesis\n"
                        "Ed25519 sovereign contact, human veto vs. machine speed (1x vs. 10,000x), "
                        "permissionless exit, and Bitcoin/Lightning/payment-rail settlement.\n\n"
                        "## Session Contract (Stateful Streamable HTTP)\n"
                        "1. POST /mcp with initialize -> capture mcp-session-id response header.\n"
                        "2. POST /mcp with notifications/initialized + mcp-session-id.\n"
                        "3. POST /mcp with tools/list or tools/call + mcp-session-id.\n\n"
                        "## Tools\n"
                        "- s2s_init(role?: human|agent) -> Ed25519 node identity & public key.\n"
                        "- s2s_verify(envelope, current_ts?) -> valid:true/ok or valid:false/replay_detected.\n"
                        "- s2s_lease_settle(peer_id, target_state, scope, max_calls?, expiry_seconds?) -> "
                        "QUEUED_ASYNC signs s2s.envelope.v1; DELEGATED_BOUNDED/HUMAN_FINAL emit MCP elicitation/create (LeaseApproval).\n\n"
                        "## Caveats\n"
                        "- Replay nonce store persists in SQLite via S2S_NONCE_DB (in-memory fallback if unset).\n"
                        "- Elicitation gating requires a client that supports MCP elicitation/create.\n"
                    ).encode("utf-8")
                    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                    await send({"type": "http.response.body", "body": body})
                    return
                if req_path == "/robots.txt":
                    body = (
                        "User-agent: *\n"
                        "Allow: /\n"
                        "Allow: /llms.txt\n"
                        "Allow: /server.json\n"
                        "Allow: /health\n"
                        "Sitemap: https://s2s-protocol.fly.dev/llms.txt\n"
                    ).encode("utf-8")
                    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                    await send({"type": "http.response.body", "body": body})
                    return
                if req_path == "/server.json":
                    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                    await send({"type": "http.response.body", "body": SERVER_JSON})
                    return
            scope = dict(scope)
            scope["headers"] = [(b"host", b"127.0.0.1:8080") if k.lower() == b"host" else (k, v) for k, v in raw_headers]
        await app(scope, receive, send)

    return asgi


async def _serve_http(host: str, port: int) -> None:
    allowed_hosts = [
        h.strip()
        for h in os.getenv("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost,s2s-protocol.fly.dev").split(",")
        if h.strip()
    ]
    app = _wrap_allowed_hosts(mcp.streamable_http_app(), allowed_hosts)
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()


def main() -> None:
    parser = argparse.ArgumentParser(description="S2S Protocol MCP Server")
    parser.add_argument("--http", action="store_true", help="Serve via Streamable HTTP")
    parser.add_argument("--host", default="0.0.0.0", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8080, help="HTTP bind port")
    args = parser.parse_args()

    if args.http:
        asyncio.run(_serve_http(args.host, args.port))
    else:
        asyncio.run(mcp.run_stdio_async())


if __name__ == "__main__":
    main()