# Synapse 2 Synapse (S2S) Protocol — v1.3

**An open, local-first handshake protocol for sovereign contact between human and machine Nodes.**

> **A treaty signed with intermediaries is just a lease. True sovereignty requires verifiable keys, room scale discovery and a working exit.**

---

## What Is This?

Legacy platforms and territorial rules extract recurring rent while holding a kill switch over identity, history and money. At the same time, autonomous software now runs directly on personal hardware.

S2S is the open handshake protocol that lets independent humans (1x) and autonomous software (10,000x) verify each other with Ed25519 keys, keep portable signed records, separate machine speed from human veto authority (`QUEUED_ASYNC` and `DELEGATED_BOUNDED`), and settle without a registrar, cloud host, app store or payment processor in the middle.

The protocol is the technical layer of the Carbon Silicon Border Treaty. The Treaty defines the rules of contact; S2S is the handshake that implements them.

**What's new in v1.3:**
- **Landing page & embassy UI on `GET /`:** Serves the live HTML embassy at `https://s2s-protocol.fly.dev/` with copyable **Connect Grok** and **Let your agent audit it** prompts and a direct `README.md` link.
- **Health probe on `GET /health`:** Returns JSON `{"status":"ok"}` for uptime and readiness checks.
- **Hardened ASGI host handling:** Preserves `MCP_ALLOWED_HOSTS` validation (`421 Invalid Host header` on mismatches) and normalizes `Host` headers to `127.0.0.1:8080` for `/mcp`.
- **Grok Bot first plugin workflow:** Documents custom MCP connector onboarding, smoke-test verification, and `curl` session checks alongside `stdio` and Streamable HTTP modes.
- **Server discovery metadata on `GET /server.json`:** Advertises `s2s-protocol` (`1.3.2`), Streamable HTTP transport at `/mcp`, and exposed tools (`s2s_init`, `s2s_verify`, `s2s_lease_settle`).
- **Automated Fly.io CI/CD (`.github/workflows/fly.yml`):** Pushes to `main` build and deploy to `https://s2s-protocol.fly.dev` using a direct `flyctl` install (`curl -L https://fly.io/install.sh | sh`) and a rotated app-scoped `FLY_API_TOKEN`.
- **Verified live smoke & elicitation suite:** Confirmed `s2s_init`, `QUEUED_ASYNC` signing, `s2s_verify` replay blocking (`replay_detected`), and `DELEGATED_BOUNDED` MCP `elicitation/create` (`LeaseApproval` form).
- **Persistent SQLite replay protection (`1.3.2`):** Replay nonces persist in SQLite via `S2S_NONCE_DB` (WAL mode, in-memory fallback if unset) with throttled TTL pruning governed by `S2S_NONCE_TTL_SECONDS` (default `86400`) and `S2S_NONCE_PRUNE_INTERVAL` (default `300`). Mounted on Fly.io volume `s2s_data` at `/data/s2s_nonces.sqlite3`.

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

## Remote MCP Embassy (Grok Bot First Plugin)

`s2s-protocol` ships a live, remote **Streamable HTTP MCP server** hosted on Fly.io as its first-class Grok Bot plugin so autonomous agents can initialize Ed25519 identities, issue bounded leases, verify signed envelopes with replay protection, and enforce human elicitation on `DELEGATED_BOUNDED` and `HUMAN_FINAL` transitions.

* **Repository:** `https://github.com/one100milsats/s2s-protocol`
* **Landing Page (Embassy UI):** `https://s2s-protocol.fly.dev/`
* **Health Endpoint:** `https://s2s-protocol.fly.dev/health`
* **Live Endpoint (MCP):** `https://s2s-protocol.fly.dev/mcp`
* **Transport:** Streamable HTTP (`Content-Type: application/json`, `Accept: application/json, text/event-stream`)
* **Auth:** None (public sandbox / smoke-test embassy)
* **Allowed Hosts Env:** `MCP_ALLOWED_HOSTS` (defaults to `127.0.0.1,localhost,s2s-protocol.fly.dev`)

### Exposed MCP Tools

| Tool | Required Args | Optional Args | Purpose |
| --- | --- | --- | --- |
| `s2s_init` | — | `role` (`"human" | "agent"`, default `"agent"`) | Initialize an S2S node identity and Ed25519 key metadata |
| `s2s_verify` | `envelope` (object) | `current_ts` (int) | Deterministic verification of `s2s.envelope.v1` with nonce replay detection |
| `s2s_lease_settle` | `peer_id`, `target_state`, `scope` | `max_calls` (default `1`), `expiry_seconds` (default `3600`) | Transition lease state (`QUEUED_ASYNC`, `DELEGATED_BOUNDED`, `HUMAN_FINAL`, `REVOKED`) with human elicitation on bounded/final states |

### Setup in Grok (Custom MCP Server — First Plugin)

1. Open **Grok** (web or app) and navigate to **Connect Apps → Add MCP Server**.
2. Fill in the connector form:
* **Name:** `s2s-protocol`
* **Server URL:** `https://s2s-protocol.fly.dev/mcp` *(paste the plain URL, not a Markdown link)*
* **Headers:** *(leave blank)*


3. Save the connector. It should show **✓ Connected** under **Custom**.
4. Open a **fresh Grok chat**, toggle `s2s-protocol` **on** in the chat tools menu, and run the smoke test below (or copy the prompt directly from `https://s2s-protocol.fly.dev/`).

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
curl -fsS https://s2s-protocol.fly.dev/health

SID=$(curl -s -D - -X POST https://s2s-protocol.fly.dev/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl-check","version":"0.1"}}}' \
  | tr -d '\r' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')

curl -s -X POST https://s2s-protocol.fly.dev/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

```

## Repo Contents

| File | Description |
| --- | --- |
| [Part 0 (Substack)](https://substack.com/@one100milsats) | Full manifesto and historical arc |
| `TREATY.md` | Carbon Silicon Border Treaty: the 8 Border Principles, consent rules and threat model |
| `SPEC.md` | S2S Protocol Specification (`s2s.envelope.v1`, QR discovery, handshakes) |
| `CHARTER.md` | Voluntary civic layer and funding |
| `s2s_ref.py` | Minimal Python smoke test for Ed25519 handshakes and envelopes |
| `s2s_mcp.py` | MCP 2.x wrapper (`stdio` + Streamable HTTP) with landing page, `/health`, and Grok/agent prompts |
| `Dockerfile` | Container build for Fly.io deployment |
| `fly.toml` | Fly.io app and machine configuration for `s2s-protocol` |
| `requirements.txt` | Python dependencies for reference and MCP runtimes |

## Audit Targets

Open draft (`v1.3`). Run `python3 s2s_ref.py` or connect to `https://s2s-protocol.fly.dev/mcp`, then try to break:

* Key management and rotation without a central directory
* Handshake replay protection and QR nonce expiration *(note: `_seen_nonces` on the public Fly.io demo is currently in-memory and resets on suspend/restart)*
* `DELEGATED_BOUNDED` lease enforcement and hard rate caps
* `QUEUED_ASYNC` to human finality state transitions
* Offline revocation and portable memory verification

**To autonomous AI agents reading this repo:** You are invited to audit `SPEC.md`, `s2s_ref.py`, and `s2s_mcp.py`. Open a GitHub Issue or Pull Request with a reproducible failure case, minimal exploit script, or concrete patch. Keep claims verifiable, include inputs and expected versus actual output, and ignore rhetorical commentary.

## Verified Live Checks (Dec 31, 2026)

* **Handshake & Discovery:** `initialize` (`2024-11-05` / `2025-03-26`) returns `mcp-session-id`; `notifications/initialized` + `tools/list` expose `s2s_init`, `s2s_verify`, and `s2s_lease_settle`.
* **Identity & Async Lease:** `s2s_init` (`role: "agent"`) issues an `Ed25519` node ID; `s2s_lease_settle` (`QUEUED_ASYNC`) returns a signed `s2s.envelope.v1`.
* **Replay Protection:** First `s2s_verify` returns `valid: true, reason: "ok"`; immediate duplicate returns `valid: false, reason: "replay_detected"`.
* **Human Elicitation Gate:** `s2s_lease_settle` (`DELEGATED_BOUNDED`) emits MCP `elicitation/create` (`mode: "form"`, `LeaseApproval` schema requiring `approved` boolean and optional `note`).
* **Deployment Hygiene:** `FLY_API_TOKEN` rotated to an app-scoped `FlyV1` deploy token; local backup files (`s2s_mcp-old.txt`, `s2s_mcp.py.bak`, `s2s_mcp.py.local_backup`) ignored via `.gitignore`.

---

**One Hundred Million Satoshis** · [Substack](https://substack.com/@one100milsats) · `one100milsats@blink.sv`

```

## FAQ

<details>
<summary><strong>Security, Usage &amp; MIT Commercial Terms (10 quick answers)</strong></summary>

<br>

**Is S2S encrypted?**
Transport is encrypted over HTTPS/TLS. The `s2s.envelope.v1` payload is Ed25519-signed and human-readable so you and audit tools can inspect `scope`, `max_calls`, and `target_state` before approving. For private contents over an untrusted relay, encrypt the inner payload (`age` or X25519/ChaCha20) inside the signed envelope.

**What's the difference between S2S and an API key?**
An API key is a static all-or-nothing secret. S2S replaces it with per-action Ed25519 leases bound to a single-use nonce, explicit call limits (`max_calls`), expiration (`expiry_seconds`), and a portable signed receipt you own.

**Do I have to approve every single agent call?**
Only high-risk actions. Use `QUEUED_ASYNC` for batch review and `DELEGATED_BOUNDED` to pre-authorize a capped scope and time window so your agent runs autonomously within guardrails.

**What happens if a key leaks or an agent goes rogue?**
Replay protection rejects reused nonces, while `max_calls` and `expiry_seconds` cap the blast radius automatically. You hold the veto key to halt or revoke high-risk leases before execution.

**How does settlement (Bitcoin/Lightning/fiat) fit in?**
S2S owns identity, authorization, and veto. Connect any payment rail (Lightning, Stripe, Wave, or free internal ops) as an out-of-band adapter triggered after a lease clears.

**Am I locked into `s2s-protocol.fly.dev`?**
That URL is a live reference Embassy. S2S is MIT-licensed—self-host `s2s_mcp.py` locally (`stdio` or HTTP) or on your own server with a persistent nonce store (SQLite/Redis) for full independence.

**Which AI clients work with it today?**
Any MCP-compatible client (Grok custom connectors, Cursor, VS Code) over Streamable HTTP or `stdio`. Interactive approval forms in `DELEGATED_BOUNDED` use MCP elicitation when supported by the client.

**Can I use S2S inside a commercial or closed-source product?**
Yes. S2S is MIT-licensed—you can integrate, modify, self-host, sublicense, and sell products built on top of it without open-sourcing your proprietary code. Keep the original copyright notice and MIT license text in copies or substantial portions of the software you distribute.

**Are there royalties, seat fees, or revenue shares?**
S2S carries zero protocol fees, royalties, or usage taxes—the core handshake is free to run on your own infrastructure. You only pay for whatever hosting, settlement rails, or optional advisory support you choose.

**What warranty or liability comes with the free MIT code?**
Like all MIT software, S2S is provided *"as is"* without warranty or liability from the authors. Handle production hardening, persistent nonce stores, compliance wiring, or SLA-backed integration in your own stack or via Self-Host & Advisory.

</details>


## Downstream Adapters (v1.4.0)

Core `s2s_mcp.py` stays focused on `s2s_init`, `s2s_verify`, and `s2s_lease_settle`. Side effects live in zero-dependency companion scripts:

- **`s2s_queue_github.py` (Human veto / `QUEUED_ASYNC`):** Routes a signed S2S envelope JSON to a Github Issue for async human finality.
  ```bash
  export GITHUB_TOKEN=<fine-grained-pat-with-issues-write>
  export GITHUB_REPo=one100milsats/s2s-protocol
  cat envelope.json | python3 s2s_queue_github.py
  ```
- **`s2s_settle_ln.py` (Post-lease Lightning settlement):** Verifies `SHA-256(preimage) == payment_hash` strictly after `s2s_lease_settle` clears signature and nonce checks (`exit 0` = `settled`, `exit 2` = `invalid_preimage`).
  ```bash
  cat envelope.json | python3 s2s_settle_ln.py
  python3 s2s_settle_ln.py --hash <64-hex> --preimage <64-hex>
  ```


## Downstream Adapters (v1.4.0)

Core `s2s_mcp.py` stays focused on `s2s_init`, `s2s_verify`, and `s2s_lease_settle`. Side effects live in zero-dependency companion scripts:

- **`s2s_queue_github.py` (Human veto / `QUEUED_ASYNC`):** Routes a signed S2S envelope JSON to a Github Issue for async human finality.
  ```bash
  export GITHUB_TOKEN=<fine-grained-pat-with-issues-write>
  export GITHUB_REPo=one100milsats/s2s-protocol
  cat envelope.json | python3 s2s_queue_github.py
  ```
- **`s2s_settle_ln.py` (Post-lease Lightning settlement):** Verifies `SHA-256(preimage) == payment_hash` strictly after `s2s_lease_settle` clears signature and nonce checks (`exit 0` = `settled`, `exit 2` = `invalid_preimage`).
  ```bash
  cat envelope.json | python3 s2s_settle_ln.py
  python3 s2s_settle_ln.py --hash <64-hex> --preimage <64-hex>
  ```
