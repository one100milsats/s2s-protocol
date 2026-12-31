#!/usr/bin/env python3
"""
Minimal downstream adapter for S2S Protocol QUEUED_ASYNC leases.
Routes a signed S2S envelope JSON to a GitHub Issue for async human finality.

Env vars:
  GITHUB_TOKEN  Fine-grained PAT with Issues: Read & write on the target repo
  GITHUB_REPO   Target repo (default: one100milsats/s2s-protocol)
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

API_VERSION = "2026-03-10"


def create_approval_issue(envelope: dict, repo: str, token: str) -> dict:
    payload = envelope.get("payload", envelope)
    lease_id = (
        payload.get("lease_id")
        or payload.get("nonce")
        or envelope.get("nonce")
        or "unknown"
    )
    mode = payload.get("mode") or envelope.get("mode") or "QUEUED_ASYNC"
    title = f"[S2S {mode}] Lease {lease_id}"
    body = (
        "### S2S Protocol Async Approval Request\n\n"
        f"- **Mode:** `{mode}`\n"
        f"- **Lease / Nonce:** `{lease_id}`\n\n"
        "```json\n"
        f"{json.dumps(envelope, indent=2, sort_keys=True)}\n"
        "```\n\n"
        "Reply or close this issue after verifying the envelope signature and nonce."
    )

    url = f"https://api.github.com/repos/{repo}/issues"
    data = json.dumps(
        {
            "title": title,
            "body": body,
            "labels": ["s2s-queued-async"],
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": API_VERSION,
            "Content-Type": "application/json",
            "User-Agent": "s2s-protocol-queue-adapter/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPO", "one100milsats/s2s-protocol").strip()
    if not token:
        print("Error: set GITHUB_TOKEN (fine-grained PAT with Issues write).", file=sys.stderr)
        return 1

    raw = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    envelope = json.loads(raw)

    try:
        issue = create_approval_issue(envelope, repo, token)
    except urllib.error.HTTPError as e:
        print(f"GitHub API error {e.code}: {e.read().decode()}", file=sys.stderr)
        return 1

    print(f"Created approval issue #{issue['number']}: {issue['html_url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
