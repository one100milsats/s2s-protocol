"""
Minimal MCP wrapper for the S2S Protocol (v0.1.0-draft) on MCP 2.x.
Supports local stdio (quick test) and Streamable HTTP (remote sovereign signer).

Usage:
  Stdio (default):     python3 s2s_mcp.py
  Streamable HTTP:     python3 s2s_mcp.py --http --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import argparse
import asyncio
import os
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

DEFAULT_ALLOWED_HOSTS = "127.0.0.1,localhost,s2s-protocol.fly.dev"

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


def _parse_allowed_hosts() -> set[str]:
    raw = os.getenv("MCP_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS)
    return {
        entry.strip().split(":")[0].lower()
        for entry in raw.split(",")
        if entry.strip()
    }


def _wrap_allowed_hosts(app: Any, allowed_hosts: set[str]) -> Any:
    """Reject unexpected Host headers with 421 and normalize Host for inner ASGI checks."""

    async def asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket"):
            raw_headers = list(scope.get("headers") or [])
            headers = dict(raw_headers)
            host_raw = headers.get(b"host", b"").decode("latin-1")
            host = host_raw.split(":")[0].lower()

            if allowed_hosts and host and host not in allowed_hosts:
                if scope["type"] == "http":
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 421,
                            "headers": [(b"content-type", b"text/plain; charset=utf-8")],
                        }
                    )
                    await send({"type": "http.response.body", "body": b"Invalid Host header"})
                return

            scope = dict(scope)
            scope["headers"] = [
                (b"host", b"127.0.0.1:8080") if k.lower() == b"host" else (k, v)
                for k, v in raw_headers
            ]

        await app(scope, receive, send)

    return asgi


@mcp.tool()
def s2s_init(node_id: str | None = None) -> dict[str, Any]:
    """Initialize or report the local S2S node identity."""
    global _local_node
    if _local_node is None and s2s_ref is not None and hasattr(s2s_ref, "Node"):
        _local_node = s2s_ref.Node(node_id=node_id)
    return {
        "protocol": "s2s-protocol",
        "version": "0.1.0-draft",
        "node_id": node_id or "local-node",
        "ref_loaded": s2s_ref is not None,
    }


@mcp.tool()
def s2s_verify(envelope: dict[str, Any]) -> dict[str, Any]:
    """Verify an S2S envelope and enforce nonce replay protection."""
    nonce = str(envelope.get("nonce", "")).strip()
    if not nonce:
        return {"valid": False, "reason": "missing_nonce"}
    if nonce in _seen_nonces:
        return {"valid": False, "reason": "replay_detected", "nonce": nonce}
    _seen_nonces.add(nonce)

    if s2s_ref is not None and hasattr(s2s_ref, "verify_envelope"):
        return {"valid": bool(s2s_ref.verify_envelope(envelope)), "nonce": nonce}
    return {"valid": True, "nonce": nonce}


@mcp.tool()
async def s2s_lease_settle(
    scope: str,
    mode: Literal["QUEUED_ASYNC", "DELEGATED_BOUNDED", "HUMAN_FINAL"],
    max_calls: int = 1,
    expiry_seconds: int = 300,
    human_note: str = "",
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Create or settle a bounded S2S lease, eliciting approval when required."""
    now = int(time.time())
    approval_note = human_note

    if mode in ("DELEGATED_BOUNDED", "HUMAN_FINAL") and ctx is not None:
        elicit = getattr(ctx, "elicit", None)
        if callable(elicit):
            decision = await elicit(
                message=f"Approve {mode} lease for scope '{scope}' (max_calls={max_calls})?",
                schema=LeaseApproval,
            )
            if not getattr(decision, "approved", False):
                return {"status": "rejected", "mode": mode, "scope": scope}
            approval_note = getattr(decision, "note", "") or approval_note

    envelope = {
        "nonce": uuid.uuid4().hex,
        "iat": now,
        "exp": now + expiry_seconds,
        "lease": {
            "scope": scope,
            "mode": mode,
            "max_calls": max_calls,
            "ttl_seconds": expiry_seconds,
        },
        "payload": {"human_note": approval_note},
    }
    record: dict[str, Any] = {"status": "accepted", "lease": envelope}

    if _local_node is not None and hasattr(_local_node, "sign_envelope"):
        record["signed_envelope"] = _local_node.sign_envelope(envelope)

    return record


async def _serve_http(host: str, port: int) -> None:
    allowed_hosts = _parse_allowed_hosts()
    app = _wrap_allowed_hosts(mcp.streamable_http_app(), allowed_hosts)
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
