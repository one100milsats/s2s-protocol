import concurrent.futures
import json
import os
import threading
import time
import urllib.request

MCP_URL = os.getenv("S2S_MCP_URL", "https://s2s-protocol.fly.dev/mcp")


def mcp_post(payload: dict, session_id: str | None = None, timeout: int = 25):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["mcp-session-id"] = session_id
    req = urllib.request.Request(
        MCP_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        sid = resp.headers.get("mcp-session-id")
        return resp.status, sid, raw


def parse_sse_or_json(raw: str) -> dict:
    for line in raw.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip())
    return json.loads(raw)


def init_session(client_caps: dict | None = None) -> str:
    status, sid, _ = mcp_post({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": client_caps or {},
            "clientInfo": {"name": "s2s-stress-test", "version": "1.0.0"},
        },
    })
    assert status == 200 and sid, f"initialize failed: {status}, sid={sid}"
    mcp_post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    return sid


def call_tool(sid: str, name: str, arguments: dict, req_id: int = 2) -> dict:
    status, _, raw = mcp_post(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        sid,
    )
    assert status == 200, f"HTTP {status}: {raw[:200]}"
    return parse_sse_or_json(raw)


def extract_json(rpc_resp: dict) -> dict:
    if "error" in rpc_resp:
        return {"_rpc_error": rpc_resp["error"]}
    content = rpc_resp.get("result", {}).get("content", [])
    for item in content:
        if item.get("type") == "text":
            try:
                return json.loads(item["text"])
            except Exception:
                return {"_raw_text": item["text"]}
    return rpc_resp.get("result", {})


def get_signed_envelope(sid: str, mode: str = "QUEUED_ASYNC"):
    init_res = extract_json(call_tool(sid, "s2s_init", {"role": "agent"}, 2))
    peer_id = init_res.get("node_id", "did:key:stress-test-peer")
    lease_res = extract_json(
        call_tool(
            sid,
            "s2s_lease_settle",
            {
                "peer_id": peer_id,
                "target_state": mode,
                "scope": "stress_test:verify",
                "mode": mode,
            },
            3,
        )
    )
    return init_res, lease_res


def test_1_thundering_herd_replay():
    print("\n[1/4] Thundering-herd replay race (20 concurrent s2s_verify calls)...")
    sid = init_session()
    _, lease_res = get_signed_envelope(sid, "QUEUED_ASYNC")
    lease = lease_res.get("lease", lease_res)
    envelope = lease.get("signed_envelope", lease) if isinstance(lease, dict) else lease

    if "_raw_text" in lease_res or not isinstance(envelope, dict):
        print("  SETUP FAIL:", lease_res)
        return

    barrier = threading.Barrier(20)

    def worker(i: int):
        try:
            barrier.wait(timeout=10)
            return extract_json(call_tool(sid, "s2s_verify", {"envelope": envelope}, 100 + i))
        except Exception as e:
            return {"_exception": repr(e)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(worker, range(20)))

    ok_count = sum(1 for r in results if r.get("valid") is True)
    replay_count = sum(1 for r in results if "replay" in json.dumps(r).lower())
    print(f"  Results -> valid: {ok_count} | replay_detected: {replay_count}")
    assert ok_count == 1 and replay_count == 19, f"Unexpected race result: {results[:2]}"
    print("  PASS: Strictly 1 accepted, 19 blocked as replay_detected.")


def test_2_tampered_envelope():
    print("\n[2/4] Parameter tampering check...")
    sid = init_session()
    _, lease_res = get_signed_envelope(sid, "QUEUED_ASYNC")
    lease = lease_res.get("lease", lease_res)
    envelope = lease.get("signed_envelope", lease) if isinstance(lease, dict) else lease
    tampered = json.loads(json.dumps(envelope))
    tampered["nonce"] = str(tampered.get("nonce", "x")) + "-tampered"
    res = extract_json(call_tool(sid, "s2s_verify", {"envelope": tampered}, 11))
    print("  Tampered response:", res)
    assert res.get("valid") is False


def test_3_non_elicitation_client():
    print("\n[3/4] Non-elicitation client (empty capabilities) on DELEGATED_BOUNDED...")
    sid = init_session(client_caps={})
    try:
        _, lease_res = get_signed_envelope(sid, "DELEGATED_BOUNDED")
        print("  Response:", lease_res)
    except Exception as e:
        print("  FINDING (timeout/error on non-elicitation client):", repr(e))


def test_4_outcome_correlation():
    print("\n[4/4] Outcome correlation & lost-response retry check (local harness)...")
    sid = init_session()
    _, lease_res = get_signed_envelope(sid, "QUEUED_ASYNC")
    lease = lease_res.get("lease", lease_res)
    envelope = lease.get("signed_envelope", lease) if isinstance(lease, dict) else lease

    first_verify = extract_json(call_tool(sid, "s2s_verify", {"envelope": envelope}, 300))
    assert first_verify.get("valid") is True, first_verify
    verify_res = extract_json(call_tool(sid, "s2s_verify", {"envelope": envelope}, 301))
    assert verify_res.get("valid") is False and "replay" in json.dumps(verify_res).lower(), verify_res

    ledger: dict[str, dict] = {}
    correlation = {
        "envelope_sig": envelope.get("sig"),
        "lease_id": lease.get("lease_id") if isinstance(lease, dict) else None,
        "payment_hash": "sim_l402_hash_9f86d081",
        "operation_id": "op_2026_12_31_001",
    }

    def execute_once(corr: dict, drop_response: bool):
        key = corr["operation_id"]
        if key in ledger:
            return ledger[key], True
        ledger[key] = {"correlation": corr, "side_effects_count": 1, "status": "completed"}
        if drop_response:
            raise TimeoutError("simulated post-settlement response drop")
        return ledger[key], False

    try:
        execute_once(correlation, drop_response=True)
    except TimeoutError:
        pass

    final_state, deduplicated = execute_once(correlation, drop_response=False)
    assert deduplicated and final_state["side_effects_count"] == 1
    print("  PASS: Correlated receipt + idempotent retry kept side_effects_count=1.")


if __name__ == "__main__":
    print(f"Targeting: {MCP_URL}")
    t0 = time.time()
    test_1_thundering_herd_replay()
    test_2_tampered_envelope()
    test_3_non_elicitation_client()
    test_4_outcome_correlation()
    print(f"\nDone in {time.time() - t0:.2f}s")


def _run_l402_nwc_boundary_checks() -> None:
    from s2s_ledger import CorrelationLedger, canonical_payload_hash

    payload_x = {"action": "release_lease", "amount_sats": 1000}
    payload_y = {"action": "release_lease", "amount_sats": 9000}
    hash_x = canonical_payload_hash(payload_x)
    hash_y = canonical_payload_hash(payload_y)

    # [5/7] Scenario 1: Dropped response + fresh nonce_2 retry
    ledger_1 = CorrelationLedger()
    ledger_1.register_approval("appr-1", "op_id_1", hash_x)
    first = ledger_1.settle_and_execute(
        op_id="op_id_1",
        approval_id="appr-1",
        payload_hash=hash_x,
        payment_hash="payment_hash_A",
        nonce="nonce_1",
        executor=lambda: {"tx": "settled-1"},
    )
    retry = ledger_1.settle_and_execute(
        op_id="op_id_1",
        approval_id="appr-1",
        payload_hash=hash_x,
        payment_hash="payment_hash_A",
        nonce="nonce_2",
        executor=lambda: {"tx": "should-not-run"},
    )
    conflict = ledger_1.settle_and_execute(
        op_id="op_id_1",
        approval_id="appr-1",
        payload_hash=hash_x,
        payment_hash="payment_hash_B",
        nonce="nonce_3",
        executor=lambda: {"tx": "should-not-run"},
    )
    assert first["status"] == "completed" and retry["status"] == "idempotent_replay"
    assert ledger_1.record_for("op_id_1").side_effects_count == 1
    assert conflict["status"] == "already_settled_conflict"
    print("[5/7] Scenario 1 (dropped response + nonce_2 retry): PASS")

    # [6/7] Scenario 2: Veto vs settlement CAS race
    ledger_2 = CorrelationLedger()
    ledger_2.register_approval("appr-2", "op_id_2", hash_x)
    veto_res = ledger_2.veto(op_id="op_id_2", payment_hash="payment_hash_A")
    late_settle = ledger_2.settle_and_execute(
        op_id="op_id_2",
        approval_id="appr-2",
        payload_hash=hash_x,
        payment_hash="payment_hash_A",
        nonce="nonce_2",
        executor=lambda: {"tx": "should-not-run"},
    )
    rec_2 = ledger_2.record_for("op_id_2")
    assert veto_res["status"] == "vetoed_after_settlement"
    assert late_settle["status"] == "vetoed_after_settlement"
    assert rec_2.side_effects_count == 0
    assert len(rec_2.reconciliation_entries) == 1
    print("[6/7] Scenario 2 (veto vs settlement CAS race): PASS")

    # [7/7] Scenario 3: Approval reuse on mutated payload / op_id
    ledger_3 = CorrelationLedger()
    ledger_3.register_approval("appr-3", "op_id_3", hash_x)
    bad_payload = ledger_3.settle_and_execute(
        op_id="op_id_3",
        approval_id="appr-3",
        payload_hash=hash_y,
        payment_hash="payment_hash_A",
        nonce="nonce_2",
        executor=lambda: {"tx": "should-not-run"},
    )
    ok_bind, bad_op_reason = ledger_3.verify_binding(
        op_id="op_id_other",
        approval_id="appr-3",
        payload_hash=hash_x,
        payment_hash="payment_hash_A",
        nonce="nonce_3",
    )
    assert bad_payload["reason"] == "approval_payload_mismatch"
    assert not ok_bind and bad_op_reason == "approval_op_mismatch"
    assert ledger_3.record_for("op_id_3").side_effects_count == 0
    print("[7/7] Scenario 3 (tuple-binding reuse rejection): PASS")


if __name__ == "__main__" and os.getenv("S2S_SKIP_LEDGER_TESTS") != "1":
    _run_l402_nwc_boundary_checks()
