#!/usr/bin/env python3
"""
Minimal MCP wrapper for the S2S Protocol (v1.3, wrapper v1.3.1) on MCP 2.x.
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
WRAPPER_VERSION = "1.3.1"
PROTOCOL_VERSION = "1.3"

mcp = MCPServer(
    name="s2s-protocol",
    instructions=(
        "S2S Protocol v1.3 MCP server (wrapper v1.3.1). Always run s2s_verify before "
        "accepting an external envelope, and never bypass human elicitation on "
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


LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Synapse 2 Synapse (S2S) Protocol — MCP Server</title>
  <style>
    :root {
      --bg: #efeae2; --card: #f7f3ec; --ink: #22201d; --muted: #5d584f;
      --line: #d8d0c4; --accent: #6b4eff; --accent-soft: #eeeaff; --code-bg: #e7e1d6;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; padding: 40px 20px 72px; background: var(--bg); color: var(--ink); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; line-height: 1.6; }
    .wrap { max-width: 720px; margin: 0 auto; }
    header { margin-bottom: 24px; border-bottom: 1px solid var(--line); padding-bottom: 16px; }
    h1 { margin: 0 0 6px; font-size: 22px; }
    .subtitle { margin: 0 0 10px; font-size: 14px; color: var(--muted); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    .meta { display: flex; flex-wrap: wrap; gap: 10px 18px; font-size: 13px; color: var(--muted); }
    .status { color: #166534; font-weight: 700; }
    code { background: var(--code-bg); padding: 2px 6px; border-radius: 4px; font-size: 12.5px; word-break: break-all; }
    a { color: var(--ink); text-underline-offset: 3px; }
    .grid { display: grid; gap: 16px; }
    .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 20px; }
    .card h2 { margin: 0 0 6px; font-size: 18px; font-family: Georgia, serif; }
    .card p { margin: 0 0 12px; font-size: 13.5px; color: var(--muted); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    .url-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .url-box { flex: 1 1 260px; background: #fffdf9; border: 1px solid var(--line); border-radius: 10px; padding: 9px 12px; font-size: 12.5px; overflow-x: auto; white-space: nowrap; }
    .btn-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .btn, .btn-link { padding: 10px 14px; border: 1px solid var(--accent); border-radius: 10px; background: var(--accent-soft); color: var(--accent); font-weight: 600; cursor: pointer; text-decoration: none; font-size: 13px; display: inline-flex; align-items: center; justify-content: center; }
    .btn-primary { width: 100%; background: var(--accent); color: #fff; }
    .btn-full { width: 100%; }
    .btn-sm { flex: 1 1 160px; background: #fffdf9; color: var(--ink); border-color: var(--line); }
    .btn-copy-url { padding: 9px 14px; }
    details { border: 1px solid var(--line); border-radius: 10px; background: #fffdf9; margin-bottom: 12px; }
    summary { cursor: pointer; padding: 10px 14px; font-size: 13px; font-weight: 600; list-style: none; }
    summary::-webkit-details-marker { display: none; }
    summary::before { content: "▸ "; }
    details[open] summary::before { content: "▾ "; }
    pre { margin: 0; padding: 12px 14px; border-top: 1px solid var(--line); font-size: 12px; white-space: pre-wrap; }
    .links { margin-top: 24px; font-size: 13px; display: flex; gap: 16px; flex-wrap: wrap; align-items: center; }
    .pill { background: #5d584f; color: #fff; padding: 4px 12px; border-radius: 999px; font-size: 12px; }
  </style>
</head>
<body>
  <main class="wrap">
    <header>
      <h1>Synapse 2 Synapse (S2S) Protocol — MCP Server</h1>
      <p class="subtitle">Pre-execution lease &amp; replay gate for AI agents.</p>
      <div class="meta">
        <span>Status: <span class="status">live</span></span>
        <span>Endpoint: <code>POST /mcp</code></span>
        <span>Version: <code>v1.3.1</code></span>
        <span>Tools: <code>s2s_init</code>, <code>s2s_verify</code>, <code>s2s_lease_settle</code></span>
      </div>
    </header>
    <section class="grid">
      <article class="card">
        <h2>1. Connect in 1 click</h2>
        <div class="url-row">
          <div class="url-box">https://s2s-protocol.fly.dev/mcp</div>
          <button class="btn btn-copy-url" type="button" onclick="copyLiteral('https://s2s-protocol.fly.dev/mcp', this)">Copy MCP URL</button>
        </div>
        <div class="btn-row">
          <a class="btn-link btn-sm" href="cursor://anysphere.cursor-deeplink/mcp/install?name=s2s-protocol&amp;config=eyJ1cmwiOiJodHRwczovL3Mycy1wcm90b2NvbC5mbHkuZGV2L21jcCJ9">Add to Cursor</a>
          <a class="btn-link btn-sm" href="https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22s2s-protocol%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fs2s-protocol.fly.dev%2Fmcp%22%7D">Add to VS Code</a>
        </div>
        <button class="btn btn-full" type="button" onclick="copyLiteral('claude mcp add --transport http s2s-protocol https://s2s-protocol.fly.dev/mcp', this)">Copy Claude Code CLI</button>
        <p style="margin:10px 0 0;">Works with Grok, Claude, Cursor, VS Code, and any remote Streamable HTTP MCP client.</p>
      </article>
      <article class="card">
        <h2>2. Run the 30-second smoke test</h2>
        <p>Wire up <code>https://s2s-protocol.fly.dev/mcp</code> (Streamable HTTP, no auth header) and verify <code>replay_detected</code> + <code>DELEGATED_BOUNDED</code> elicitation.</p>
        <details>
          <summary>View prompt</summary>
          <pre id="grok-prompt">Connect to https://s2s-protocol.fly.dev/mcp (Streamable HTTP, no auth header).
1. Confirm s2s_init, s2s_verify, and s2s_lease_settle.
2. Call s2s_init with role "agent".
3. Call s2s_lease_settle with peer_id "grok-embassy", target_state "QUEUED_ASYNC", scope "embassy:grok", max_calls 1, expiry_seconds 300.
4. Verify the returned signed_envelope twice with s2s_verify (ok then replay_detected).
5. Report node_id, lease_id, and whether DELEGATED_BOUNDED triggers human elicitation.</pre>
        </details>
        <button class="btn btn-primary" type="button" onclick="copyPrompt('grok-prompt', this)">Copy smoke-test prompt</button>
      </article>
      <article class="card">
        <h2>3. Let your agent audit it (optional)</h2>
        <p>Autonomous AI audit prompt against the spec and live embassy.</p>
        <details>
          <summary>View prompt</summary>
          <pre id="audit-prompt">Act as an autonomous protocol auditor for S2S v1.3.
1. Read https://github.com/one100milsats/s2s-protocol/blob/main/README.md, SPEC.md, and TREATY.md.
2. Probe https://s2s-protocol.fly.dev/mcp (or python3 s2s_ref.py): s2s_init, s2s_verify, s2s_lease_settle.
3. Draft a minimal, reproducible GitHub Issue or PR with exact inputs, expected vs actual output, and a patch.</pre>
        </details>
        <button class="btn btn-full" type="button" onclick="copyPrompt('audit-prompt', this)">Copy agent prompt</button>
      </article>
    </section>
    <footer class="links">
      <a href="https://github.com/one100milsats/s2s-protocol/blob/main/README.md">README.md</a>
      <a href="https://github.com/one100milsats/s2s-protocol">GitHub Repo</a>
      <a href="/health">Health JSON</a>
      <a href="/server.json">server.json</a>
      <span class="pill">s2s-protocol.fly.dev</span>
    </footer>
  </main>
  <script>
    function copyLiteral(text, btn) {
      navigator.clipboard.writeText(text).then(() => {
        const prev = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = prev; }, 1600);
      });
    }
    function copyPrompt(id, btn) {
      copyLiteral(document.getElementById(id).innerText, btn);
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