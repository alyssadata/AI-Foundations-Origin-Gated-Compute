import unittest
from dataclasses import replace

from reference.ogcp import AutonomousRequester, OGCPDenied
from security.ed25519 import Ed25519OGCPGate, Ed25519OriginAuthority


class Ed25519GateTests(unittest.TestCase):
    def setUp(self):
        self.now = 2_000_000_000
        self.origin = Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        self.gate = Ed25519OGCPGate.from_pem(origin_id="alyssa-solen", pem=self.origin.public_key_pem())
        self.agent = AutonomousRequester(requester_id="agent-001", parent_grant_id="ace-001")

    def request(self):
        return self.agent.request_independent_compute(target_id="docker/worker", lifetime_seconds=300, now=self.now)

    def test_public_key_verifies_exact_origin_grant(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        self.gate.validate_and_consume(request, grant, now=self.now)

    def test_modified_grant_fails_signature(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        modified = replace(grant, resource_scope="100-workers")
        with self.assertRaises(OGCPDenied):
            self.gate.validate_and_consume(request, modified, now=self.now)

    def test_different_origin_private_key_cannot_forge(self):
        request = self.request()
        attacker = Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        forged = attacker.grant(request, ttl_seconds=120, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.gate.validate_and_consume(request, forged, now=self.now)

    def test_gate_has_no_private_signing_key(self):
        self.assertFalse(hasattr(self.gate, "_private_key"))
        self.assertFalse(hasattr(self.gate, "grant"))

    def test_signed_revocation_blocks_grant(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        revocation = self.origin.revoke(grant.grant_id, effective_at=self.now)
        self.gate.apply_revocation(revocation, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.gate.validate_and_consume(request, grant, now=self.now)

    def test_other_key_cannot_forge_revocation(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        attacker = Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        forged = attacker.revoke(grant.grant_id, effective_at=self.now)
        with self.assertRaises(OGCPDenied):
            self.gate.apply_revocation(forged, now=self.now)


if __name__ == "__main__":
    unittest.main()
