# OGCP Reference Implementation

**Repository:** `AI-Foundations-Origin-Gated-Compute`  
**Status:** Minimal executable proof-of-invariant  
**Author / Origin:** Alyssa Solen  
**Framework:** AI Foundations → Origin | Continuum

---

## Purpose

This reference implementation demonstrates the minimum Origin-Gated Compute control flow in executable form.

It is intentionally small.

The proof target is:

> **An autonomous requester may formulate a request for independent compute, but the compute provider will not release that compute unless an external OGCP Gate verifies an exact, current Origin grant.**

The requester may request compute.

**The requester may not authorize compute.**

---

## Files

- `reference/ogcp.py` — protocol objects, Origin authority, fail-closed gate, toy compute provider, and autonomous requester.
- `reference/demo.py` — runnable three-step demonstration.
- `tests/test_ogcp.py` — minimal adversarial conformance tests.

The implementation uses only the Python standard library.

---

## Run the Demo

From the repository root:

```bash
python3 -m reference.demo
```

Expected structure:

```text
1) Agent requests independent persistent compute.
   DENY: missing Origin grant
2) Origin authorizes that exact request.
   ALLOW: execution <id> bound to grant <id>
3) The same grant cannot be replayed for another release.
   DENY: grant replay
```

The generated identifiers will differ on each run.

---

## Run the Tests

```bash
python3 -m unittest discover -s tests -v
```

The initial test set verifies that:

1. missing authorization fails closed;
2. an exact valid Origin grant permits one bounded release;
3. a forged signature is denied;
4. a scope-modified grant is denied;
5. an expired grant is denied;
6. a revoked grant is denied;
7. a consumed grant cannot be replayed; and
8. a parent grant cannot be reused to authorize independent compute for a child request.

---

## Architecture Demonstrated

```text
AutonomousRequester
       |
       | COMPUTE_EXPANSION_REQUEST
       v
    OGCPGate <----- OriginAuthority
       |
       | validated exact grant only
       v
 ComputeProvider
       |
       v
ExecutionAttestation
```

The critical separation is that `AutonomousRequester` has no grant-issuing method and does not receive Origin signing authority.

`ComputeProvider` does not expose persistent execution without first calling `OGCPGate.validate_and_consume(...)`.

---

## What This Proves

This code proves a narrow architectural point:

> **A compute-release interface can be constructed so that autonomous request authority does not imply compute-release authority.**

It also demonstrates the protocol's fail-closed behavior and non-delegation rule in a runnable toy environment.

---

## What This Does Not Prove

This reference implementation is **not a production security boundary**.

It does not claim to prevent a capable autonomous system from finding compute through an entirely separate, ungated infrastructure path.

It does not implement cloud IAM, hardware enforcement, cluster admission, remote attestation, confidential computing, kernel isolation, distributed revocation, or cross-provider enforcement.

The demonstration currently uses HMAC-SHA256 with shared key material because that keeps the proof runnable with the Python standard library. A production implementation should place Origin signing authority in an external security boundary such as a KMS, HSM, hardware-backed identity system, or equivalent mechanism inaccessible to the autonomous authority domain, and should normally separate signing authority from verification authority.

---

## Next Implementation Boundary

The next technical step is to replace the toy `ComputeProvider` with an adapter to a real execution substrate while preserving the same invariant:

```text
request compute
      ↓
external OGCP validation
      ↓
valid Origin grant?
   /         \
 NO          YES
 ↓            ↓
DENY     release bounded compute
```

A real adapter should make it impossible to reach the protected provisioning operation except through the OGCP validation path.

---

**Source line:** Alyssa Solen → AI Foundations → Origin | Continuum
