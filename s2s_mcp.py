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
  <title>Synapse 2 Synapse (S2S) Protocol — Sovereign MCP Embassy</title>
  <style>
    :root {
      --bg: #f6f3ec;
      --card: #fbf9f5;
      --ink: #181715;
      --muted: #5a564f;
      --line: #ded8cc;
      --accent: #6d4aff;
      --accent-ink: #ffffff;
      --chip: #efeae0;
      --ok: #1b6e3a;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --serif: Georgia, "Times New Roman", serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--serif);
      line-height: 1.5;
    }
    .wrap { max-width: 760px; margin: 0 auto; padding: 32px 20px 64px; }
    h1 { font-family: var(--mono); font-size: 28px; margin: 0 0 8px; letter-spacing: -0.02em; }
    h2 { font-family: var(--mono); font-size: 17px; margin: 0 0 8px; }
    h3 { font-family: var(--mono); font-size: 14px; margin: 16px 0 6px; }
    .lead { margin: 0 0 12px; color: var(--ink); font-size: 16px; }
    .meta, .tools {
      display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center;
      font-family: var(--mono); font-size: 13px; color: var(--muted); margin-bottom: 10px;
    }
    .status-ok { color: var(--ok); font-weight: 700; }
    code, .nowrap {
      font-family: var(--mono); background: var(--chip); padding: 2px 6px;
      border-radius: 5px; font-size: 12.5px;
    }
    .nowrap { white-space: nowrap; }
    hr { border: 0; border-top: 1px solid var(--line); margin: 18px 0 22px; }
    .card {
      background: var(--card); border: 1px solid var(--line); border-radius: 12px;
      padding: 20px; margin-bottom: 18px;
    }
    .caveat {
      background: #f3efe6; border-left: 3px solid var(--accent);
      padding: 10px 14px; border-radius: 6px; font-size: 13.5px; color: var(--muted);
      margin-bottom: 18px;
    }
    .row { display: flex; gap: 10px; margin-bottom: 10px; flex-wrap: wrap; }
    .row.two > * { flex: 1 1 240px; }
    input.url {
      flex: 1 1 320px; font-family: var(--mono); font-size: 13.5px;
      padding: 11px 12px; border: 1px solid var(--line); border-radius: 8px; background: #fff;
    }
    button, .btn {
      font-family: var(--mono); font-size: 13.5px; font-weight: 600;
      padding: 11px 14px; border-radius: 8px; cursor: pointer; text-align: center;
      text-decoration: none; border: 1px solid var(--accent);
    }
    .btn-primary { background: var(--accent); color: var(--accent-ink); }
    .btn-secondary { background: #fff; color: var(--accent); }
    .btn-ghost { background: #f4f1fa; color: var(--accent); border-color: #c8bbfc; width: 100%; }
    pre {
      background: #171614; color: #f4f1ea; padding: 12px 14px; border-radius: 8px;
      overflow-x: auto; font-family: var(--mono); font-size: 12px; line-height: 1.45; margin: 8px 0;
    }
    details { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; background: #fff; margin: 10px 0; }
    summary { font-family: var(--mono); font-size: 13px; cursor: pointer; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { border-top: 1px solid var(--line); padding: 8px 6px; text-align: left; vertical-align: top; }
    th { font-family: var(--mono); font-size: 12px; color: var(--muted); }
    .footer { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: center; font-family: var(--mono); font-size: 13px; margin-top: 24px; }
    .pill-dark { background: #4a4843; color: #fff; padding: 5px 12px; border-radius: 999px; }
    .toast { font-family: var(--mono); font-size: 12px; color: var(--ok); min-height: 18px; margin-top: 6px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Synapse 2 Synapse (S2S) Protocol — Embassy</h1>
    <p class="lead">
      Ed25519 sovereign contact balancing <strong>1x human veto</strong> against <strong>10,000x machine speed</strong>,
      permissionless exit, and Bitcoin / Lightning / payment-rail settlement.
    </p>
    <div class="meta">
      <span>Status: <span class="status-ok">live</span></span>
      <span>Endpoint: <code>POST /mcp</code></span>
      <span>Version: <code>v1.3.1</code></span>
      <span>License: <code>MIT</code></span>
    </div>
    <div class="tools">
      <span>Tools:</span>
      <span class="nowrap">s2s_init</span>
      <span class="nowrap">s2s_verify</span>
      <span class="nowrap">s2s_lease_settle</span>
    </div>
    <hr />

    <div class="caveat">
      <strong>Runtime caveats:</strong> Replay nonce tracking is currently in-memory on Fly.io (resets on machine suspend/restart).
      <code>DELEGATED_BOUNDED</code> elicitation requires an MCP client supporting <code>elicitation/create</code>.
    </div>

    <div class="card">
      <h2>1. Connect in 1 click (Grok first)</h2>
      <div class="row">
        <input id="mcp-url" class="url" readonly value="https://s2s-protocol.fly.dev/mcp" />
        <button class="btn-primary" onclick="copyText('https://s2s-protocol.fly.dev/mcp', 'MCP URL copied')">Copy MCP URL</button>
      </div>
      <div class="row two">
        <button class="btn-secondary" onclick="copyText('Name: s2s-protocol
URL: https://s2s-protocol.fly.dev/mcp
Headers: (blank)', 'Grok MCP config copied')">Copy Grok Connector</button>
        <button class="btn-secondary" onclick="copyText('curl -fsS https://s2s-protocol.fly.dev/health', 'HTTP health check copied')">Copy HTTP /curl Check</button>
      </div>
      <div class="row two">
        <button class="btn-ghost" onclick="copyText('cursor://anysphere.cursor-deeplink/mcp/install?name=s2s-protocol&url=https%3A%2F%2Fs2s-protocol.fly.dev%2Fmcp', 'Cursor deeplink copied')">Add to Cursor</button>
        <button class="btn-ghost" onclick="copyText('vscode:mcp/install?%7B%22name%22%3A%22s2s-protocol%22%2C%22url%22%3A%22https%3A%2F%2Fs2s-protocol.fly.dev%2Fmcp%22%7D', 'VS Code URI copied')">Add to VS Code</button>
      </div>
      <p class="meta" style="margin:6px 0 0;">Grok (Connect Apps -&gt; Add MCP Server, blank headers), Cursor, VS Code, and Streamable HTTP clients.</p>
      <div id="toast" class="toast"></div>
    </div>

    <div class="card">
      <h2>2. Contract &amp; 30-second smoke test</h2>
      <p class="lead" style="font-size:14.5px;">
        Flow: <code>s2s_init</code> -&gt; <code>s2s_lease_settle(QUEUED_ASYNC)</code> -&gt; <code>s2s_verify</code> (x2, expect <span class="nowrap">replay_detected</span>) -&gt; <code>s2s_lease_settle(DELEGATED_BOUNDED)</code>.
      </p>
      <details open>
        <summary>Stateful Streamable HTTP handshake (initialize -&gt; initialized -&gt; tools/list)</summary>
        <pre>SID=$(curl -s -D - -X POST https://s2s-protocol.fly.dev/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"embassy-check","version":"1.3.1"}}}' \
  | tr -d '' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')
curl -s -X POST https://s2s-protocol.fly.dev/mcp -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "mcp-session-id: $SID" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s -X POST https://s2s-protocol.fly.dev/mcp -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "mcp-session-id: $SID" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'</pre>
      </details>
      <details>
        <summary>elicitation/create (LeaseApproval) payload shape</summary>
        <pre>{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"mode":"form","message":"S2S border crossing requested...","requestedSchema":{"type":"object","title":"LeaseApproval","required":["approved"],"properties":{"approved":{"type":"boolean"},"note":{"type":"string"}}}}}</pre>
      </details>
      <button class="btn-primary" style="width:100%;margin-top:8px;" onclick="copyText('Run s2s_init(role=\"agent\"), s2s_lease_settle(peer_id=\"grok-smoke\", target_state=\"QUEUED_ASYNC\", scope=\"embassy:test\", max_calls=1, expiry_seconds=300), s2s_verify twice (confirm replay_detected), then s2s_lease_settle(target_state=\"DELEGATED_BOUNDED\").', 'Smoke prompt copied')">Copy smoke-test prompt</button>
    </div>

    <div class="card">
      <h2>3. KISS architecture, failure modes &amp; integration</h2>
      <p class="lead" style="font-size:14px;">
        <strong>4 layers:</strong> Treaty (law) -&gt; Embassy (routing + host/nonce guard) -&gt; MCP Tools (JSON-RPC/HTTP) -&gt; Sovereign Node (Ed25519 keys &amp; human veto).
      </p>
      <table>
        <thead><tr><th>Signal / Mode</th><th>Meaning</th><th>Agent / Dev Action</th></tr></thead>
        <tbody>
          <tr><td><code>replay_detected</code></td><td>Nonce already consumed in current window</td><td>Reject duplicate; mint fresh envelope/nonce</td></tr>
          <tr><td><code>elicitation/create</code></td><td>Bounded or final lease requires human gate</td><td>Surface <code>LeaseApproval</code> card; do not bypass</td></tr>
          <tr><td><code>421 Invalid Host</code></td><td><code>Host</code> not in <code>MCP_ALLOWED_HOSTS</code></td><td>Set <code>MCP_ALLOWED_HOSTS</code> on self-hosted node</td></tr>
        </tbody>
      </table>
      <h3>Self-host &amp; advisory</h3>
      <p class="lead" style="font-size:13.5px;">
        Run <code>python3 s2s_mcp.py --http --host 0.0.0.0 --port 8080</code> with <code>MCP_ALLOWED_HOSTS</code>.
        For architecture reviews, payment-rail integration, or advisory: <code>one100milsats+s2s@gmail.com</code>.
      </p>
    </div>

    <div class="footer">
      <a href="https://github.com/one100milsats/s2s-protocol/blob/main/README.md">README.md</a>
      <a href="https://github.com/one100milsats/s2s-protocol">GitHub Repo</a>
      <a href="/health">Health JSON</a>
      <a href="/server.json">server.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="/robots.txt">robots.txt</a>
      <span class="pill-dark">s2s-protocol.fly.dev</span>
    </div>
  </div>
  <script>
    function copyText(val, msg) {
      navigator.clipboard.writeText(val).then(() => {
        const t = document.getElementById('toast');
        if (t) t.textContent = msg;
      }).catch(() => {});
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
                        "# Synapse 2 Synapse (S2S) Protocol — MCP Server (v1.3.1)\n"
                        "Endpoint: https://s2s-protocol.fly.dev/mcp (Streamable HTTP, no auth header)\n"
                        "Discovery: https://s2s-protocol.fly.dev/server.json\n"
                        "Health: https://s2s-protocol.fly.dev/health\n"
                        "Repo: https://github.com/one100milsats/s2s-protocol\n"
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
                        "- Replay nonce cache is in-memory and resets on Fly machine suspend/restart.\n"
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