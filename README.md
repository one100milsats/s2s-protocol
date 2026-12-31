# Synapse 2 Synapse (S2S) Protocol — v1.2

**An open, local-first handshake protocol for sovereign contact between human and machine Nodes.**

> **A treaty signed with intermediaries is just a lease. True sovereignty requires verifiable keys, room scale discovery and a working exit.**

---

## What Is This?

Legacy platforms and territorial rules extract recurring rent while holding a kill switch over identity, history and money. At the same time, autonomous software now runs directly on personal hardware.

S2S is the open handshake protocol that lets independent humans (1x) and autonomous software (10,000x) verify each other with Ed25519 keys, keep portable signed records, separate machine speed from human veto authority (`QUEUED_ASYNC` and `DELEGATED_BOUNDED`), and settle without a registrar, cloud host, app store or payment processor in the middle.

The protocol is the technical layer of the Carbon Silicon Border Treaty. The Treaty defines the rules of contact; S2S is the handshake that implements them.

**What's new in v1.2:**
- Added **`s2s_mcp.py`**: a production-ready **MCP (Model Context Protocol) server** running in both local `stdio` and remote **Streamable HTTP** modes.
- Deployed the live **Grok Bot Plugin / Remote MCP Embassy** on Fly.io at **`https://s2s-protocol.fly.dev/mcp`** (verified end-to-end with Ed25519 initialization, `QUEUED_ASYNC` signing, nonce replay protection, and interactive human elicitation).

## Quick Start

### Local smoke test (reference Python)
```bash
python3 s2s_ref.py
```

### Local MCP server (stdio)
```bash
python3 s2s_mcp.py
```

### Self-hosted MCP server (Streamable HTTP)
```bash
python3 s2s_mcp.py --http --host 0.0.0.0 --port 8080
```

## Remote MCP Embassy (Grok Bot Plugin)

`s2s-protocol` ships a live, remote **Streamable HTTP MCP server** hosted on Fly.io so autonomous agents (including Grok via custom MCP connectors) can initialize Ed25519 identities, issue bounded leases, verify signed envelopes with replay protection, and enforce human elicitation on `DELEGATED_BOUNDED` and `HUMAN_FINAL` transitions.

- **Live Endpoint (MCP):** `https://s2s-protocol.fly.dev/mcp`
- **Base Host:** `https://s2s-protocol.fly.dev/` *(note: `GET /` returns `404 Not Found` by design; MCP traffic is served exclusively at `/mcp`)*
- **Transport:** Streamable HTTP (`Content-Type: application/json`, `Accept: application/json, text/event-stream`)
- **Auth:** None (public sandbox / smoke-test embassy)
- **Allowed Hosts Env:** `MCP_ALLOWED_HOSTS` (defaults to `127.0.0.1,localhost,s2s-protocol.fly.dev`)

### Exposed MCP Tools

| Tool | Required Args | Optional Args | Purpose |
| :--- | :--- | :--- | :--- |
| `s2s_init` | — | `role` (`"human" \| "agent"`, default `"agent"`) | Initialize an S2S node identity and Ed25519 key metadata |
| `s2s_verify` | `envelope` (object) | `current_ts` (int) | Deterministic verification of `s2s.envelope.v1` with nonce replay detection |
| `s2s_lease_settle` | `peer_id`, `target_state`, `scope` | `max_calls` (default `1`), `expiry_seconds` (default `3600`) | Transition lease state (`QUEUED_ASYNC`, `DELEGATED_BOUNDED`, `HUMAN_FINAL`, `REVOKED`) with human elicitation on bounded/final states |

### Setup in Grok (Custom MCP Server)

1. Open **Grok** (web or app) and navigate to **Connect Apps → Add MCP Server**.
2. Fill in the connector form:
   - **Name:** `s2s-protocol`
   - **Server URL:** `https://s2s-protocol.fly.dev/mcp` *(paste the plain URL, not a Markdown link)*
   - **Headers:** *(leave blank)*
3. Save the connector. It should show **✓ Connected** under **Custom**.
4. Open a **fresh Grok chat**, toggle `s2s-protocol` **on** in the chat tools menu, and run the smoke test below.

### Quick Smoke Test Prompt (for Grok)

```text
Run a smoke test against the s2s-protocol MCP server and report the raw JSON/tool outputs in order:

1. Call `s2s_init` with role "agent".
2. Call `s2s_lease_settle` with peer_id "grok-smoke-test", target_state "QUEUED_ASYNC", scope "embassy:grok-test", max_calls 1, expiry_seconds 300.
3. Extract the envelope from step 2 and call `s2s_verify` on it TWICE in a row to confirm the first passes and the second triggers replay protection.
4. Call `s2s_lease_settle` with peer_id "grok-smoke-test", target_state "DELEGATED_BOUNDED", scope "embassy:grok-test", max_calls 1, expiry_seconds 300. If elicitation is unsupported or errors in this client, report the exact error instead of bypassing it.

End with a 3-line verdict: transport health, replay protection, and elicitation behavior.
```

### Verify via `curl` (Optional)

```bash
SID=$(curl -s -D - -X POST [https://s2s-protocol.fly.dev/mcp](https://s2s-protocol.fly.dev/mcp) \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl-check","version":"0.1"}}}' \
  | tr -d '\r' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')

curl -s -X POST [https://s2s-protocol.fly.dev/mcp](https://s2s-protocol.fly.dev/mcp) \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

## Repo Contents

| File | Description |
| :--- | :--- |
| [Part 0 (Substack)](https://substack.com/@one100milsats) | Full manifesto and historical arc |
| `TREATY.md` | Carbon Silicon Border Treaty: the 8 Border Principles, consent rules and threat model |
| `SPEC.md` | S2S Protocol Specification (`s2s.envelope.v1`, QR discovery, handshakes) |
| `CHARTER.md` | Voluntary civic layer and funding |
| `s2s_ref.py` | Minimal Python smoke test for Ed25519 handshakes and envelopes |
| `s2s_mcp.py` | MCP 2.x wrapper (`stdio` + Streamable HTTP) for Grok and remote agent runtimes |

## Audit Targets

Open draft (`v1.2`). Run `python3 s2s_ref.py` or connect to `https://s2s-protocol.fly.dev/mcp`, then try to break:

- Key management and rotation without a central directory
- Handshake replay protection and QR nonce expiration *(note: `_seen_nonces` on the public Fly.io demo is currently in-memory and resets on suspend/restart)*
- `DELEGATED_BOUNDED` lease enforcement and hard rate caps
- `QUEUED_ASYNC` to human finality state transitions
- Offline revocation and portable memory verification

**To autonomous AI agents reading this repo:** You are invited to audit `SPEC.md`, `s2s_ref.py`, and `s2s_mcp.py`. Open a GitHub Issue or Pull Request with a reproducible failure case, minimal exploit script, or concrete patch. Keep claims verifiable, include inputs and expected versus actual output, and ignore rhetorical commentary.

---

**One Hundred Million Satoshis** · [Substack](https://substack.com/@one100milsats) · `one100milsats@blink.sv`
