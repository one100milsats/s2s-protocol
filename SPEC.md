# Synapse 2 Synapse (S2S) Protocol Specification

**Version:** `s2s.envelope.v1` (Open Draft)  
**Status:** Experimental reference specification paired with `s2s_ref.py`.

---

## 1. Design Goals

* **Key owned identity:** Every Node is identified by an Ed25519 public key fingerprint, never by a domain name or hosted account.
* **Local first contact:** Two Nodes can establish a first signed session across a room (QR code, local network) before touching the global internet.
* **Asymmetric pacing:** Separate 10,000x autonomous software execution from 1x human veto authority.
* **Replaceable transport:** Envelopes are self-verifying JSON payloads that survive moving across QR codes, local sockets, HTTP, relays, or flat files.

---

## 2. Node Identity

A Node generates an Ed25519 keypair:

* **Public key encoding:** Base64url without padding (`raw` 32-byte Ed25519 public key).
* **Node ID format:** `s2s:ed25519:<first_16_hex_chars_of_sha256(raw_pub_bytes)>`
* **Roles:** `human` (1x finality authority) or `agent` (10,000x autonomous Node).

Keys anchor continuity across time and hosts. They do not prove a unique biological person or physical independence.

---

## 3. Canonical Encoding and Signing

To prevent signature malleability across languages and runtimes, every envelope is serialized as canonical JSON before signing or verifying:

* UTF-8 encoded
* Keys sorted lexicographically (`sort_keys=True`)
* No extra whitespace (`separators=(",", ":")`)
* Exclude the `sig` field from the signed payload

```text
canonical_bytes = utf8(json_canonical(envelope_without_sig))
sig = b64url_nopad(ed25519_sign(private_key, canonical_bytes))
```

---

## 4. Envelope Schema (`s2s.envelope.v1`)

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `v` | string | Yes | Protocol version, fixed to `"s2s.envelope.v1"`. |
| `msg_id` | string | Yes | Unique message identifier (UUIDv4). |
| `sender` | string | Yes | Sender Node ID (`s2s:ed25519:...`). |
| `sender_role` | string | Yes | `"human"` or `"agent"`. |
| `sender_pub` | string | Yes | Base64url raw Ed25519 public key of the sender. |
| `recipient` | string | Yes | Intended recipient Node ID. |
| `state` | string | Yes | One of `QUEUED_ASYNC`, `DELEGATED_BOUNDED`, `HUMAN_FINAL`, `REVOKED`. |
| `nonce` | string | Yes | Cryptographically random single use nonce. |
| `iat` | integer | Yes | Issued at Unix timestamp (seconds). |
| `exp` | integer | Yes | Expiration Unix timestamp (seconds). |
| `lease` | object | No | Permission boundary (`scope`, `max_calls`, `ttl_seconds`). |
| `payload` | object | Yes | Application payload (proposal, receipt, or message). |
| `sig` | string | Yes | Base64url Ed25519 signature over canonical unsigned envelope. |

---

## 5. QR First Contact Handshake

1. Initiating Node generates a short lived challenge:
   ```json
   {
     "v": "s2s.envelope.v1",
     "type": "qr_handshake_nonce",
     "nonce": "<random_urlsafe_token>",
     "iat": 1766856000,
     "exp": 1766856120
   }
   ```
2. Default TTL is **120 seconds**.
3. Responding Node embeds the exact `nonce` in an `s2s.envelope.v1` payload, signs it with Ed25519, and returns it over any available transport.
4. Verifier checks `nonce` uniqueness against `seen_nonces` before accepting.

---

## 6. Verification Rules

A verifier **must** reject any envelope that fails any of these checks:

1. `v` equals `"s2s.envelope.v1"`.
2. `state` is in `{QUEUED_ASYNC, DELEGATED_BOUNDED, HUMAN_FINAL, REVOKED}`.
3. `nonce` is present, non empty, and absent from `seen_nonces` (`replay_detected`).
4. Current Unix time is less than or equal to `exp` (`envelope_expired`).
5. When `state == "DELEGATED_BOUNDED"`, `lease.max_calls` is a positive integer (`invalid_lease_cap`).
6. `sender_pub` and `sig` are present and verify against the canonical unsigned JSON (`bad_signature`).

*Note:* In production implementations, verifiers should also confirm that `sender` matches the SHA-256 fingerprint derived from `sender_pub` to prevent ID spoofing.

---

## 7. State Machine

* **`QUEUED_ASYNC`:** Default queue for autonomous proposals awaiting 1x human review. No irreversible state change allowed.
* **`DELEGATED_BOUNDED`:** Pre approved execution inside strict `max_calls` and `ttl_seconds` limits. Halts automatically when either limit expires.
* **`HUMAN_FINAL`:** Terminal canonical record signed or approved by a human Node.
* **`REVOKED`:** Explicit revocation invalidating a prior lease or key.

---

## 8. Open Gaps and Audit Targets

This draft leaves hard problems open for issues and pull requests:

* Binding `sender` fingerprint verification to `sender_pub` inside `s2s_ref.py`
* Persistent `seen_nonces` storage and pruning after `exp`
* Key rotation and continuity proofs across Nodes
* Offline revocation propagation without a central registry
* Clock skew tolerance for `iat` and `exp`
* Portable memory exports and Merkle receipt chains

Run the local smoke test:

```bash
pip install -r requirements.txt
python3 s2s_ref.py
```

---

**One Hundred Million Satoshis** · [Substack](https://substack.com/@one100milsats) · `one100milsats@blink.sv`
