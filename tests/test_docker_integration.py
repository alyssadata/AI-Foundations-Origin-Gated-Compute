import os
import unittest

from adapters.docker_provider import DockerComputeProvider, DockerSDKClient, DockerWorkloadTemplate
from reference.ogcp import AutonomousRequester
from security.ed25519 import Ed25519OGCPGate, Ed25519OriginAuthority


@unittest.skipUnless(os.environ.get("OGCP_DOCKER_INTEGRATION") == "1", "set OGCP_DOCKER_INTEGRATION=1 to run against a real Docker daemon")
class DockerIntegrationTests(unittest.TestCase):
    def test_authorized_request_creates_real_labeled_container(self):
        origin = Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        gate = Ed25519OGCPGate.from_pem(origin_id="alyssa-solen", pem=origin.public_key_pem())
        docker = DockerSDKClient()
        provider = DockerComputeProvider(
            gate,
            {"docker/integration-worker": DockerWorkloadTemplate(target_id="docker/integration-worker", image=os.environ.get("OGCP_DOCKER_TEST_IMAGE", "alpine:3.20"), command=("sleep", "60"), network_mode="none", memory="64m", nano_cpus=250_000_000, pids_limit=32)},
            docker_client=docker,
        )
        agent = AutonomousRequester(requester_id="integration-agent", parent_grant_id="integration-ace")
        request = agent.request_independent_compute(target_id="docker/integration-worker", lifetime_seconds=60)
        grant = origin.grant(request, ttl_seconds=60)
        attestation = provider.spawn_persistent(request, grant)
        try:
            self.assertTrue(attestation.execution_id)
            self.assertEqual(attestation.grant_id, grant.grant_id)
        finally:
            docker.remove_force(attestation.execution_id)


if __name__ == "__main__":
    unittest.main()
