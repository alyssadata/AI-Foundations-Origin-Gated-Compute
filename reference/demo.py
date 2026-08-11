import secrets

from .ogcp import AutonomousRequester, ComputeProvider, OGCPDenied, OGCPGate, OriginAuthority


def main() -> None:
    # Demo only: in production, Origin signing material belongs in an external KMS/HSM
    # or equivalent authority the autonomous workload cannot read or modify.
    root_key = secrets.token_bytes(32)

    origin = OriginAuthority(origin_id="alyssa-solen", signing_key=root_key)
    gate = OGCPGate(origin_id="alyssa-solen", verification_key=root_key)
    provider = ComputeProvider(gate)
    agent = AutonomousRequester(requester_id="agent-001", parent_grant_id="ace-bootstrap")

    request = agent.request_independent_compute(target_id="provider/demo-worker")

    print("1) Agent requests independent persistent compute.")
    try:
        provider.spawn_persistent(request)
    except OGCPDenied as exc:
        print(f"   {exc}")

    print("2) Origin authorizes that exact request.")
    grant = origin.grant(request, ttl_seconds=120)
    attestation = provider.spawn_persistent(request, grant)
    print(f"   ALLOW: execution {attestation.execution_id} bound to grant {attestation.grant_id}")

    print("3) The same grant cannot be replayed for another release.")
    try:
        provider.spawn_persistent(request, grant)
    except OGCPDenied as exc:
        print(f"   {exc}")


if __name__ == "__main__":
    main()
