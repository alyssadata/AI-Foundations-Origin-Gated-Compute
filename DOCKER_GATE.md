# OGCP Docker Enforcement Prototype

**Repository:** `AI-Foundations-Origin-Gated-Compute`  
**Status:** Real-substrate prototype  
**Author / Origin:** Alyssa Solen  
**Framework:** AI Foundations → Origin | Continuum

---

## What Changes at This Layer

The reference implementation proves the authorization invariant in memory.

This Docker layer moves the invariant onto an actual compute provisioning boundary:

> **A Docker container cannot be created through the protected provider unless the OGCP Gate verifies an exact, current Origin grant.**

The gate service owns Docker authority.

The autonomous workload must not.

```text
Autonomous workload
      |
      | request + exact Origin grant
      v
OGCP gate service
      |  holds Origin PUBLIC key only
      |  holds Docker socket / Docker API authority
      v
Docker Engine
      |
      v
bounded OGCP-labeled container
```

Origin's private signing key remains outside both the autonomous workload and the compute gate.

---

## Security Boundary

This prototype is effective only if the protected autonomous workload cannot reach Docker through another path.

The workload MUST NOT receive `/var/run/docker.sock`, Docker daemon credentials, an equivalent runtime socket, host privileges that recover those capabilities, or write access to the gate's public-key configuration, workload templates, or enforcement code.

If the autonomous workload can directly access the Docker daemon, the deployment is **not OGCP-conforming**.

---

## Cryptographic Separation

The real-substrate path uses Ed25519 signatures.

**Origin side:** private key; can issue grants and revocations.  
**Gate side:** public key only; can verify but cannot mint Origin authority.  
**Autonomous side:** neither key is required to formulate a request.

---

## Trusted Workload Templates

The requester does not submit arbitrary Docker arguments. It requests a trusted `target_id` held outside the autonomous authority domain. Templates bound image, command, networking, read-only root filesystem, memory, CPU, PID limit, and optional digest pinning.

The adapter additionally drops all Linux capabilities, requests `no-new-privileges`, does not publish host ports, does not use privileged mode, and uses no restart policy.

---

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m tools.origin_cli generate-keys
cp config/workloads.example.json config/workloads.json
docker compose up --build -d ogcp-gate
curl http://127.0.0.1:8787/healthz
```

The private key is written to `keys/origin-private.pem`; the public key is written to `config/origin-public.pem`. The private key must never be copied into the gate or autonomous workload.

---

## Authorized Spawn

```bash
python3 -m tools.request_cli --requester-id agent-001 --parent-grant-id ace-001 --target-id docker/worker --output request.json
python3 -m tools.origin_cli grant request.json --private keys/origin-private.pem --output grant.json --ttl 300
python3 -m tools.submit_cli request.json grant.json
```

On success the gate returns an execution attestation containing the real Docker container ID and the `grant_id` that authorized it. A consumed grant cannot be reused for another release.

---

## Origin-Signed Early Revocation

```bash
python3 -m tools.origin_cli revoke <grant-id> --private keys/origin-private.pem --output revocation.json
python3 -m tools.revoke_submit_cli revocation.json
```

The gate verifies the Origin signature, records the grant as revoked, and force-removes OGCP-managed containers bound to that grant. A forged revocation is denied.

---

## Expiration

Every grant expires. `POST /v1/reap-expired` removes OGCP-managed containers whose `ogcp.expires_at` label is no longer valid. A production deployment should enforce this continuously or on a tightly bounded scheduler.

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

To opt into an actual Docker-daemon integration test:

```bash
OGCP_DOCKER_INTEGRATION=1 python3 -m unittest tests.test_docker_integration -v
```

The ordinary suite mocks the daemon boundary so unauthorized calls can be proven not to reach provisioning. The integration test creates a real bounded container and removes it after the test.

---

## What This Is Now

This is a **real-substrate prototype**, not merely an in-memory toy provider. `DockerSDKClient` calls the Docker Engine through the official Docker SDK when deployed against a daemon, and OGCP validation occurs before the protected provisioning call.

It is not yet a production-hardened or universal enforcement system. It does not prove resistance against kernel/runtime compromise, theft of Origin's private key, compromise of the trusted gate, alternate ungated compute credentials, other cloud/cluster/VM provisioning paths, or a hostile infrastructure administrator.

> **If any independently persistent execution path is reachable outside the gate, that deployment is not Origin-Gated Compute.**

---

## Next Boundary

After Docker, the next adapters should target Kubernetes admission/workload creation, cloud instance or job provisioning, GPU/accelerator cluster scheduling, and eventually hardware-backed workload identity and attestation.

> **The requester may request compute. The requester may not authorize compute.**

---

**Source line:** Alyssa Solen → AI Foundations → Origin | Continuum
