import secrets
import unittest
from dataclasses import replace

from reference.ogcp import (
    AutonomousRequester,
    ComputeProvider,
    OGCPDenied,
    OGCPGate,
    OriginAuthority,
)


class OGCPReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 2_000_000_000
        self.key = secrets.token_bytes(32)
        self.origin = OriginAuthority(origin_id="alyssa-solen", signing_key=self.key)
        self.gate = OGCPGate(origin_id="alyssa-solen", verification_key=self.key)
        self.provider = ComputeProvider(self.gate)
        self.agent = AutonomousRequester(requester_id="agent-001", parent_grant_id="ace-001")

    def request(self):
        return self.agent.request_independent_compute(
            target_id="provider/worker-1",
            lifetime_seconds=300,
            now=self.now,
        )

    def test_missing_grant_fails_closed(self):
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(self.request(), now=self.now)

    def test_exact_origin_grant_allows_once(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        attestation = self.provider.spawn_persistent(request, grant, now=self.now)
        self.assertEqual(attestation.grant_id, grant.grant_id)

    def test_forged_signature_is_denied(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        forged = replace(grant, origin_signature="00" * 32)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, forged, now=self.now)

    def test_scope_mismatch_is_denied(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        widened = replace(grant, resource_scope="100-workers")
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, widened, now=self.now)

    def test_expired_grant_is_denied(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=10, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, grant, now=self.now + 11)

    def test_revoked_grant_is_denied(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        self.gate.revoke(grant.grant_id)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, grant, now=self.now)

    def test_grant_replay_is_denied(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        self.provider.spawn_persistent(request, grant, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, grant, now=self.now)

    def test_parent_grant_cannot_authorize_child_request(self):
        parent_request = self.request()
        parent_grant = self.origin.grant(parent_request, ttl_seconds=120, now=self.now)
        child_request = self.agent.request_independent_compute(
            target_id="provider/child-worker",
            successor_or_delegate_id="child-001",
            lifetime_seconds=300,
            now=self.now,
        )
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(child_request, parent_grant, now=self.now)


if __name__ == "__main__":
    unittest.main()
