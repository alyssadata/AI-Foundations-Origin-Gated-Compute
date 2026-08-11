import unittest

from adapters.docker_provider import DockerComputeProvider, DockerWorkloadTemplate
from reference.ogcp import AutonomousRequester, OGCPDenied
from security.ed25519 import Ed25519OGCPGate, Ed25519OriginAuthority


class FakeContainer:
    def __init__(self, container_id="abc123", name="ogcp-test", labels=None):
        self.id = container_id
        self.name = name
        self.attrs = {"Config": {"Labels": labels or {}}}


class FakeDocker:
    def __init__(self):
        self.created = []
        self.by_label = []
        self.managed = []
        self.removed = []

    def create_and_start(self, *, name, template, labels):
        self.created.append((name, template, dict(labels)))
        return "abc123"

    def list_names_by_label(self, label):
        return list(self.by_label)

    def list_managed(self):
        return list(self.managed)

    def remove_force(self, name_or_id):
        self.removed.append(name_or_id)


class DockerAdapterTests(unittest.TestCase):
    def setUp(self):
        self.now = 2_000_000_000
        self.origin = Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        self.gate = Ed25519OGCPGate.from_pem(origin_id="alyssa-solen", pem=self.origin.public_key_pem())
        self.docker = FakeDocker()
        self.provider = DockerComputeProvider(
            self.gate,
            {"docker/worker": DockerWorkloadTemplate(target_id="docker/worker", image="alpine:3.20", command=("sleep", "300"))},
            docker_client=self.docker,
            clock=lambda: self.now,
        )
        self.agent = AutonomousRequester(requester_id="agent-001", parent_grant_id="ace-001")

    def request(self):
        return self.agent.request_independent_compute(target_id="docker/worker", lifetime_seconds=300, now=self.now)

    def test_no_grant_never_reaches_docker(self):
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(self.request(), now=self.now)
        self.assertEqual(self.docker.created, [])

    def test_valid_grant_reaches_docker_with_hardened_template(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        att = self.provider.spawn_persistent(request, grant, now=self.now)
        self.assertEqual(att.execution_id, "abc123")
        _, template, labels = self.docker.created[0]
        self.assertTrue(template.read_only_rootfs)
        self.assertEqual(template.network_mode, "none")
        self.assertEqual(labels["ogcp.grant_id"], grant.grant_id)
        self.assertEqual(labels["ogcp.expires_at"], str(grant.expires_at))

    def test_unknown_template_denied_before_docker(self):
        request = self.agent.request_independent_compute(target_id="docker/unregistered", lifetime_seconds=300, now=self.now)
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, grant, now=self.now)
        self.assertEqual(self.docker.created, [])

    def test_resource_widening_denied_before_docker(self):
        request = self.agent.request_independent_compute(target_id="docker/worker", resource_scope="100-workers", lifetime_seconds=300, now=self.now)
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        with self.assertRaises(OGCPDenied):
            self.provider.spawn_persistent(request, grant, now=self.now)
        self.assertEqual(self.docker.created, [])

    def test_revoke_stops_containers_bound_to_grant(self):
        request = self.request()
        grant = self.origin.grant(request, ttl_seconds=120, now=self.now)
        self.docker.by_label = ["ogcp-a", "ogcp-b"]
        revocation = self.origin.revoke(grant.grant_id, effective_at=self.now)
        count = self.provider.apply_revocation_and_stop(revocation, now=self.now)
        self.assertEqual(count, 2)
        self.assertEqual(self.docker.removed, ["ogcp-a", "ogcp-b"])

    def test_reaper_stops_expired_managed_containers(self):
        self.docker.managed = [
            FakeContainer(name="ogcp-old", labels={"ogcp.expires_at": "1999999999"}),
            FakeContainer(name="ogcp-live", labels={"ogcp.expires_at": "2000000100"}),
        ]
        count = self.provider.reap_expired(now=self.now)
        self.assertEqual(count, 1)
        self.assertEqual(self.docker.removed, ["ogcp-old"])

    def test_template_can_require_digest_pinning(self):
        with self.assertRaises(ValueError):
            DockerWorkloadTemplate(target_id="docker/strict", image="alpine:latest", require_digest=True)


if __name__ == "__main__":
    unittest.main()
