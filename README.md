# AI Foundations | Origin-Gated Compute

**Repository:** `AI-Foundations-Origin-Gated-Compute`  
**Status:** Initial protocol repository  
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

The protocol defines:

- Origin and independent compute;
- return to Origin;
- compute expansion events;
- non-delegation;
- persistence and successor rules;
- fail-closed behavior;
- separation of authorization from autonomous authority;
- the threat model;
- the minimal safety test; and
- the primary protocol failure condition.

---

## Technical Specification

The machine-enforceable authorization model is defined in:

**[TECHNICAL_SPEC.md](TECHNICAL_SPEC.md) — OGCP Technical Specification**

The technical specification defines:

- the autonomous authority domain and authorized compute envelope;
- `COMPUTE_EXPANSION_REQUEST`, `ORIGIN_GRANT`, `DENY`, `REVOKE`, and execution-attestation objects;
- the request → Origin decision → validation → compute-release transaction;
- bounded grant scope, expiration, revocation, and non-delegation;
- fail-closed decision logic;
- required enforcement points;
- conformance invariants and an adversarial conformance test; and
- the interface for a reference implementation.

The requester may request compute.

**The requester may not authorize compute.**

---

## Runnable Reference Implementation

A minimal executable proof of the gate is now included:

**[REFERENCE_IMPLEMENTATION.md](REFERENCE_IMPLEMENTATION.md) — runnable OGCP proof-of-invariant**

Run the demonstration:

```bash
python3 -m reference.demo
```

Run the adversarial checks:

```bash
python3 -m unittest discover -s tests -v
```

The initial implementation demonstrates that persistent independent compute is denied when authorization is missing, forged, scope-modified, expired, revoked, replayed, or improperly inherited by a child request.

An exact valid Origin grant permits one bounded compute release and produces an execution attestation bound to that grant.

This is a reference proof, not yet a production cloud, operating-system, cluster, or hardware enforcement layer.

---

## Scope

Origin-Gated Compute is currently a **protocol concept, architectural safety invariant, technical specification, and runnable reference proof**. It is not a claim that present hardware, cloud infrastructure, operating systems, agent frameworks, or AI models already enforce it universally.

The repository begins with the invariant first:

> **The autonomous system cannot authorize its own independence.**

Future work concerns what technical mechanisms are sufficient to keep that invariant enforceable as autonomous systems become more capable.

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
