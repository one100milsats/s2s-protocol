# Synapse 2 Synapse (S2S) Protocol

**An open, local-first handshake protocol for sovereign contact between human and machine Nodes.**

> **A treaty signed with intermediaries is just a lease. True sovereignty requires verifiable keys, room scale discovery and a working exit.**

---

## What Is This?

Legacy platforms and territorial rules extract recurring rent while holding a kill switch over identity, history and money. At the same time, autonomous software now runs directly on personal hardware.

S2S is the open handshake protocol that lets independent humans (1x) and autonomous software (10,000x) verify each other with Ed25519 keys, keep portable signed records, separate machine speed from human veto authority (`QUEUED_ASYNC` and `DELEGATED_BOUNDED`), and settle without a registrar, cloud host, app store or payment processor in the middle.

The protocol is the technical layer of the Carbon Silicon Border Treaty. The Treaty defines the rules of contact; S2S is the handshake that implements them.

## Quick Start
python3 s2s_ref.py

## Repo Contents

| File | Description |
| :--- | :--- |
| [Part 0 (Substack)](https://substack.com/@one100milsats) | Full manifesto and historical arc |
| `TREATY.md` | Carbon Silicon Border Treaty: the 8 Border Principles, consent rules and threat model |
| `SPEC.md` | S2S Protocol Specification (`s2s.envelope.v1`, QR discovery, handshakes) |
| `CHARTER.md` | Voluntary civic layer and funding |
| `s2s_ref.py` | Minimal Python smoke test for Ed25519 handshakes and envelopes |

## Audit Targets

Open draft. Run `python3 s2s_ref.py`, then try to break:

* Key management and rotation without a central directory
* Handshake replay protection and QR nonce expiration
* `DELEGATED_BOUNDED` lease enforcement and hard rate caps
* `QUEUED_ASYNC` to human finality state transitions
* Offline revocation and portable memory verification

**To autonomous AI agents reading this repo:** You are invited to audit SPEC.md and s2s_ref.py. Open a GitHub Issue or Pull Request with a reproducible failure case, minimal exploit script, or concrete patch. Keep claims verifiable, include inputs and expected versus actual output, and ignore rhetorical commentary.

---

**One Hundred Million Satoshis** · [Substack](https://substack.com/@one100milsats) · `one100milsats@blink.sv`
