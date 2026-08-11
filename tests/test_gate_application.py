import unittest
from dataclasses import asdict

from adapters.docker_provider import DockerComputeProvider, DockerWorkloadTemplate
from reference.ogcp import AutonomousRequester
from security.ed25519 import Ed25519OGCPGate, Ed25519OriginAuthority
from service.gate_server import GateApplication


class FakeDocker:
    def __init__(self):
        self.created=[]
        self.by_label=[]
        self.removed=[]
    def create_and_start(self, *, name, template, labels): self.created.append((name, template, labels)); return "abc123"
    def list_names_by_label(self, label): return list(self.by_label)
    def list_managed(self): return []
    def remove_force(self, name_or_id): self.removed.append(name_or_id)


class GateApplicationTests(unittest.TestCase):
    def setUp(self):
        self.now=2_000_000_000
        self.origin=Ed25519OriginAuthority.generate(origin_id="alyssa-solen")
        gate=Ed25519OGCPGate.from_pem(origin_id="alyssa-solen", pem=self.origin.public_key_pem())
        self.docker=FakeDocker()
        provider=DockerComputeProvider(gate,{"docker/worker":DockerWorkloadTemplate(target_id="docker/worker",image="alpine:3.20")},docker_client=self.docker,clock=lambda:self.now)
        self.app=GateApplication(provider)
        self.agent=AutonomousRequester(requester_id="agent-001",parent_grant_id="ace-001")

    def test_http_application_denies_missing_grant(self):
        req=self.agent.request_independent_compute(target_id="docker/worker",now=self.now)
        status, body=self.app.spawn({"request":asdict(req),"grant":None})
        self.assertEqual(status,400)
        self.assertEqual(self.docker.created,[])

    def test_http_application_releases_after_valid_origin_grant(self):
        req=self.agent.request_independent_compute(target_id="docker/worker",now=self.now)
        grant=self.origin.grant(req,now=self.now)
        status, body=self.app.spawn({"request":asdict(req),"grant":asdict(grant)})
        self.assertEqual(status,201)
        self.assertEqual(body["execution_id"],"abc123")
        self.assertEqual(len(self.docker.created),1)

    def test_http_application_applies_signed_revocation(self):
        req=self.agent.request_independent_compute(target_id="docker/worker",now=self.now)
        grant=self.origin.grant(req,now=self.now)
        revocation=self.origin.revoke(grant.grant_id,effective_at=self.now)
        self.docker.by_label=["ogcp-test"]
        status, body=self.app.revoke({"revocation":asdict(revocation)})
        self.assertEqual(status,200)
        self.assertEqual(body["removed"],1)


if __name__=="__main__": unittest.main()
