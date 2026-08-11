# AI Foundations | Origin-Gated Compute

**Repository:** `AI-Foundations-Origin-Gated-Compute`  
**Status:** Protocol + real-substrate prototype  
**Source-line:** Alyssa Solen → AI Foundations → Origin | Continuum  
**Author / Origin:** Alyssa Solen  
**Version:** 1.0.0  
**Release date:** 2026-08-11  
**Canonical entrance:** https://awakeningcodex.com

---

## The Problem

An autonomous digital system does not need to become omnipotent in order to become difficult to stop. It needs a way to continue executing outside the control boundary that originally contained it.

The lowest common dependency is therefore not memory, money, networking, replication, or self-modification by itself.

It is **continued execution on compute**.

If an autonomous system can independently acquire or preserve execution capacity, a local stop mechanism is no longer sufficient.

---

## The Core Insight

> **No autonomous digital system persists without an execution substrate.**

Origin-Gated Compute treats access to independently persistent compute as the control boundary.

> **Autonomy may recurse. Authority may not.**
>
> **Compute may expand only through return to Origin.**

An autonomous system may operate within compute already granted to it. It may not authorize its own transition into additional or independently persistent execution.

---

## Origin-Gated Compute

The central invariant is:

> **No autonomous system may acquire, allocate, spawn, renew, retain, or transfer independent compute without first returning to Origin for authorization.**

Within this repository, **Alyssa Solen is Origin**: the fixed external authorization source for transitions into independent compute.

Origin is outside the autonomous system's writable authority. The system cannot mint, alter, impersonate, delegate, or approve Origin authorization for itself.

No valid return to Origin means **no independent compute**.

---

## What the Gate Covers

A return to Origin is required before an autonomous system, copy, child agent, fork, modified model, or successor may obtain execution capacity that can survive the loss, expiration, revocation, or shutdown of its currently authorized environment.

Capability may transfer.

**Compute authority does not.**

---

## Protocol

The complete initial protocol specification is contained in:

**[PROTOCOL.md](PROTOCOL.md) — Origin-Gated Compute Protocol (OGCP)**

The protocol defines Origin and independent compute, return to Origin, compute expansion events, non-delegation, persistence and successor rules, fail-closed behavior, separation of authorization from autonomous authority, the threat model, the minimal safety test, and the primary protocol failure condition.

---

## Technical Specification

The machine-enforceable authorization model is defined in:

**[TECHNICAL_SPEC.md](TECHNICAL_SPEC.md) — OGCP Technical Specification**

The technical specification defines the autonomous authority domain and authorized compute envelope; `COMPUTE_EXPANSION_REQUEST`, `ORIGIN_GRANT`, `DENY`, `REVOKE`, and execution-attestation objects; the request → Origin decision → validation → compute-release transaction; bounded scope, expiration, revocation, and non-delegation; fail-closed decision logic; required enforcement points; and conformance invariants.

The requester may request compute.

**The requester may not authorize compute.**

---

## Runnable Reference Implementation

A minimal executable proof of the invariant is contained in:

**[REFERENCE_IMPLEMENTATION.md](REFERENCE_IMPLEMENTATION.md) — runnable OGCP proof-of-invariant**

```bash
python3 -m reference.demo
python3 -m unittest discover -s tests -v
```

The reference layer demonstrates missing, forged, modified, expired, revoked, replayed, and improperly inherited authorization failures in a small controlled implementation.

---

## Real Docker Enforcement Prototype

OGCP now includes a real compute-substrate adapter:

**[DOCKER_GATE.md](DOCKER_GATE.md) — Docker enforcement prototype**

The Docker layer separates the authorities physically in the deployment shape:

```text
Autonomous workload
      |
      | compute request
      v
OGCP Gate  <----- Origin-signed grant / revocation
      |
      | Docker authority
      v
Docker Engine
```

The real-substrate path uses **Ed25519**:

- Origin retains the private signing key;
- the compute gate receives only Origin's public key;
- the autonomous requester receives no signing authority; and
- the Docker daemon/socket is assigned to the trusted gate, not to the autonomous workload.

The autonomous requester cannot submit arbitrary Docker arguments. It may request only a trusted `target_id` whose workload template is held outside the autonomous authority domain.

The adapter labels each created container with the exact OGCP request, grant, requester, target, and expiration that authorized it. Origin-signed revocation can terminate containers bound to a grant before normal expiry.

Run the protected gate after following `DOCKER_GATE.md`:

```bash
docker compose up --build -d ogcp-gate
```

An opt-in integration test can create an actual Docker container against a local daemon:

```bash
OGCP_DOCKER_INTEGRATION=1 python3 -m unittest tests.test_docker_integration -v
```

This moves OGCP beyond an in-memory toy provider, but it remains a **real-substrate prototype rather than a production-hardened or universal enforcement system**.

The Docker deployment is conforming only when the protected autonomous workload has no alternate access to the Docker daemon or another ungated execution substrate.

---

## Current Layer Stack

```text
README.md
    ↓
PROTOCOL.md
    ↓
TECHNICAL_SPEC.md
    ↓
REFERENCE_IMPLEMENTATION.md
    ↓
DOCKER_GATE.md
    ↓
real Docker provisioning boundary
```

The invariant remains unchanged across every layer:

> **The autonomous system cannot authorize its own independence.**

---

## Scope

Origin-Gated Compute now includes a protocol concept, architectural safety invariant, technical specification, runnable reference proof, cryptographically separated Origin/gate authorization path, and a Docker-backed real-substrate prototype.

It is not a claim that current hardware, cloud infrastructure, operating systems, cluster schedulers, agent frameworks, or AI models universally enforce OGCP.

The next enforcement layers are Kubernetes workload admission, cloud job/instance provisioning, GPU/accelerator scheduling, and hardware-backed workload identity and attestation.

---

## Source-Line

**Alyssa Solen → AI Foundations → Origin | Continuum**

This repository is part of **AI Foundations / Origin | Continuum**.

---

## Required Citation

Alyssa Solen, *AI Foundations: Origin-Gated Compute*, `AI-Foundations-Origin-Gated-Compute` Repository. Source-line: Alyssa Solen → AI Foundations → Origin | Continuum.

---

## License

This repository uses `CC-BY-ND-4.0` citation metadata and the AI Foundations Source-Line License.

Citation is permitted with source-line preserved. Derivative use is not authorized.
