import time
import unittest

import s2s_ref


def _signed_envelope(signer: s2s_ref.NodeIdentity, **overrides):
    now = time.time()
    env = {
        "v": s2s_ref.PROTOCOL_VERSION,
        "state": "QUEUED_ASYNC",
        "sender_id": signer.node_id,
        "sender_pub": signer.public_key_b64(),
        "nonce": "nonce-" + s2s_ref.secrets.token_urlsafe(8),
        "iat": now,
        "exp": now + 120,
        "payload": {"action": "ping"},
    }
    env.update(overrides)
    return signer.sign_envelope(env)


class TestRefTupleBinding(unittest.TestCase):
    def setUp(self):
        self.signer = s2s_ref.NodeIdentity.generate("agent")
        self.seen_nonces = set()
        self.now = time.time()

    def test_non_stateful_envelope_passes(self):
        env = _signed_envelope(self.signer, iat=self.now, exp=self.now + 120)
        ok, reason = s2s_ref.verify_envelope(env, self.seen_nonces, now=self.now + 1)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_stateful_requires_tuple_fields(self):
        for state in sorted(s for s in ("DELEGATED_BOUNDED", "SETTLED", "VETOED") if s in s2s_ref.VALID_STATES):
            base_kwargs = {
                "state": state,
                "lease": {"scope": "exec", "max_calls": 1, "ttl_seconds": 60},
                "iat": self.now,
                "exp": self.now + 120,
            }

            missing_op = _signed_envelope(
                self.signer, **base_kwargs, payload_hash="sha256:abc", epoch=1
            )
            ok, reason = s2s_ref.verify_envelope(missing_op, set(), now=self.now + 1)
            self.assertFalse(ok)
            self.assertEqual(reason, "missing_op_id")

            missing_hash = _signed_envelope(
                self.signer, **base_kwargs, op_id="op-1", epoch=1
            )
            ok, reason = s2s_ref.verify_envelope(missing_hash, set(), now=self.now + 1)
            self.assertFalse(ok)
            self.assertEqual(reason, "missing_payload_hash")

            for bad_epoch in (-1, True, False, "1"):
                bad_env = _signed_envelope(
                    self.signer,
                    **base_kwargs,
                    op_id="op-1",
                    payload_hash="sha256:abc",
                    epoch=bad_epoch,
                )
                ok, reason = s2s_ref.verify_envelope(bad_env, set(), now=self.now + 1)
                self.assertFalse(ok)
                self.assertEqual(reason, "invalid_epoch")

    def test_stateful_valid_tuple_passes(self):
        env = _signed_envelope(
            self.signer,
            state="DELEGATED_BOUNDED",
            lease={"scope": "exec", "max_calls": 1, "ttl_seconds": 60},
            op_id="op-1",
            payload_hash="sha256:abc",
            epoch=0,
            iat=self.now,
            exp=self.now + 120,
        )
        ok, reason = s2s_ref.verify_envelope(env, self.seen_nonces, now=self.now + 1)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_non_stateful_rejects_malformed_optional_fields(self):
        bad_op = _signed_envelope(self.signer, op_id="", iat=self.now, exp=self.now + 120)
        ok, reason = s2s_ref.verify_envelope(bad_op, set(), now=self.now + 1)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_op_id")

        bad_epoch = _signed_envelope(self.signer, epoch=True, iat=self.now, exp=self.now + 120)
        ok, reason = s2s_ref.verify_envelope(bad_epoch, set(), now=self.now + 1)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_epoch")


if __name__ == "__main__":
    unittest.main()
