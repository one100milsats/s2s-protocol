#!/usr/bin/env python3
"""
Minimal MCP wrapper for the S2S Protocol (v0.1.0-draft) on MCP 2.x.
Supports local stdio (quick test) and Streamable HTTP (remote sovereign signer).

Usage:
  Stdio (default):     python3 s2s_mcp.py
  Streamable HTTP:     python3 s2s_mcp.py --http --host 127.0.0.1 --port 8080
"""

import argparse
import asyncio
import time
import uuid
from typing import Any, Literal

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel, Field

try:
    import s2s_ref  # type: ignore
except ImportError:
    s2s_ref = None

mcp = MCPServer(
    name="s2s-protocol",
    instructions=(
        "S2S Protocol v0.1.0 MCP server. Always run s2s_verify before accepting "
        "an external envelope, and never bypass human elicitation on "
        "DELEGATED_BOUNDED leases, HUMAN_FINAL transitions, or settlement."
    ),
)

_seen_nonces: set[str] = set()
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
        elicit_result = await ctx.elicit(
            message=(
                f"S2S border crossing requested:\n"
                f"Peer: {peer_id}\n"
                f"Target state: {target_state}\n"
                f"Scope: {scope}\n"
                f"Max calls: {max_calls} | TTL: {expiry_seconds}s"
            ),
            schema=LeaseApproval,
        )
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


async def _serve_http(host: str, port: int) -> None:
    app = mcp.streamable_http_app()
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()


def main() -> None:
    parser = argparse.ArgumentParser(description="S2S Protocol MCP Server")
    parser.add_argument("--http", action="store_true", help="Serve via Streamable HTTP")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8080, help="HTTP bind port")
    args = parser.parse_args()

    if args.http:
        asyncio.run(_serve_http(args.host, args.port))
    else:
        asyncio.run(mcp.run_stdio_async())


if __name__ == "__main__":
    main()
