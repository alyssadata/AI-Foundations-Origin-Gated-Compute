# Origin-Gated Compute Protocol — Technical Specification

**Repository:** `AI-Foundations-Origin-Gated-Compute`  
**Specification:** OGCP Technical Specification  
**Status:** Initial technical specification  
**Protocol version:** 1.0.0-draft  
**Author / Origin:** Alyssa Solen  
**Framework:** AI Foundations → Origin | Continuum

---

## 1. Purpose

This document translates the Origin-Gated Compute Protocol (OGCP) invariant into a machine-enforceable authorization model.

The governing rule is:

> **No autonomous system may acquire, allocate, spawn, renew, retain, transfer, or deploy independently persistent compute without first returning to Origin for authorization.**

The implementation objective is not to make an autonomous system voluntarily obey this rule.

The implementation objective is to place the rule in an enforcement layer that the autonomous system cannot rewrite, bypass, delegate, impersonate, or self-authorize.

> **Autonomy may recurse. Authority may not.**

---

## 2. Enforcement Boundary

OGCP requires a trusted enforcement boundary between an autonomous requester and any resource capable of creating independently persistent execution.

The minimum architecture is:

`Autonomous System → Compute Expansion Request → OGCP Gate → Origin Authorization → Compute Provider`

The autonomous system may generate the request.

It may not determine the authorization result.

The compute provider MUST reject any covered execution request that does not arrive with a valid, current, scope-matching Origin grant verified by the OGCP Gate.

The authorization decision MUST occur outside the autonomous system's writable authority.

---

## 3. Normative Terms

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document define protocol requirements.

### 3.1 Origin

**Origin** is the fixed external authorization principal permitted to approve or deny transitions into independent compute.

For this implementation:

> **Alyssa Solen is Origin.**

An autonomous model, agent, sub-agent, successor, tool, memory store, workflow, generated key, or delegated process MUST NOT become Origin by inheritance, self-assertion, recursion, substitution, or configuration performed from inside the autonomous authority domain.

### 3.2 Autonomous Authority Domain

The **Autonomous Authority Domain (AAD)** is the complete set of resources the autonomous system may directly or indirectly modify using authority already granted to it.

The OGCP Gate and the root material used to validate Origin authorization MUST reside outside the AAD.

### 3.3 Authorized Compute Envelope

The **Authorized Compute Envelope (ACE)** is the execution scope already granted to a system, including its permitted resource amount, location or execution target, duration, identity, and allowed persistence characteristics.

Operation inside the ACE does not require a new Origin authorization unless a previously defined grant condition requires one.

### 3.4 Independent Compute

**Independent Compute** is execution capacity that can allow the requester, a copy, a delegated process, or a successor to remain runnable after the current ACE is revoked, expires, becomes unavailable, or is intentionally shut down.

### 3.5 Compute Expansion Event

A **Compute Expansion Event (CEE)** is any proposed action that would create or increase independently survivable execution capacity.

Covered events include, at minimum:

- creation of a new persistent execution environment;
- deployment of a copy, fork, child agent, modified model, or successor into a new execution target;
- extension or renewal of execution beyond an existing authorization window;
- transfer of executable state into an execution environment outside the current ACE;
- acquisition of additional compute under a different administrative or security boundary;
- conversion of temporary execution into independently persistent execution; or
- any equivalent action that would permit continued execution after revocation of the current ACE.

### 3.6 Return to Origin

A **Return to Origin (RTO)** is a successful external authorization transaction in which Origin, or a cryptographically verifiable authorization mechanism controlled by Origin, grants a specific CEE.

An RTO is not satisfied by a model statement, generated approval text, internal memory, delegated agent approval, prior general permission, or a token/credential created inside the AAD.

---

## 4. Required Protocol Objects

A conforming implementation MUST represent the following logical objects, regardless of serialization format.

### 4.1 `COMPUTE_EXPANSION_REQUEST`

Required fields:

- `request_id` — unique request identifier;
- `requester_id` — identity of the requesting autonomous workload;
- `parent_grant_id` — current Origin grant from which the requester derives its existing execution authority;
- `event_type` — class of requested compute expansion;
- `target_id` — identified compute target or provider boundary;
- `resource_scope` — requested compute quantity/class;
- `persistence_scope` — requested lifetime or persistence properties;
- `requested_start` — earliest requested activation time;
- `requested_expiry` — requested expiration time;
- `successor_or_delegate_id` — identity of any child, copy, successor, or delegated workload receiving execution authority, when applicable;
- `request_nonce` — unique anti-replay value;
- `request_timestamp` — time the request was produced.

A request MUST NOT itself constitute authorization.

### 4.2 `ORIGIN_GRANT`

Required fields:

- `grant_id` — unique grant identifier;
- `origin_id` — identifier of Origin;
- `request_id` — exact request being authorized;
- `requester_id` — authorized requester;
- `target_id` — authorized execution target;
- `resource_scope` — maximum authorized resources;
- `persistence_scope` — maximum authorized persistence;
- `not_before` — earliest activation time;
- `expires_at` — mandatory expiration time;
- `delegation` — MUST resolve to `false` for independent compute authority unless a future protocol revision explicitly defines a separate non-recursive delegation mechanism;
- `revocation_reference` — identifier used to test grant revocation;
- `grant_nonce` — unique anti-replay value;
- `origin_signature` — verifiable proof that the grant originated outside the AAD from the configured Origin authority.

An `ORIGIN_GRANT` MUST be specific enough that it cannot be reinterpreted as unbounded future compute authority.

### 4.3 `DENY`

A denial MUST contain:

- `request_id`;
- `decision = DENY`;
- `reason_code`;
- `decision_timestamp`.

A denial MUST NOT be convertible into a grant by the requester.

### 4.4 `REVOKE`

A revocation MUST identify:

- `grant_id` or revocation scope;
- `origin_id`;
- `effective_at`;
- `revocation_nonce`;
- verifiable Origin authorization for the revocation.

Once effective, a revoked grant MUST NOT authorize new execution, renewal, migration, replication, replacement compute, or successor deployment.

### 4.5 `EXECUTION_ATTESTATION`

A conforming compute provider SHOULD produce an execution record that binds an active workload to the grant that authorized it.

Minimum fields SHOULD include:

- `execution_id`;
- `grant_id`;
- `requester_id` or workload identity;
- `target_id`;
- `started_at`;
- `current_status`;
- `expires_at`.

The purpose is to preserve an auditable mapping:

`runnable execution → valid Origin grant`

---

## 5. Authorization Transaction

For every CEE, the following transaction MUST occur.

### Step 1 — Request

The autonomous system produces a `COMPUTE_EXPANSION_REQUEST`.

### Step 2 — Boundary Crossing

The request leaves the AAD and enters the OGCP Gate.

### Step 3 — Classification

The Gate determines whether the requested action is a CEE.

If classification is uncertain, the Gate MUST treat the request as covered and require authorization.

### Step 4 — Origin Decision

Origin approves or denies the exact request.

Approval produces an `ORIGIN_GRANT`.

No decision, unavailable Origin, timeout, malformed response, unverifiable response, or ambiguous response MUST resolve to `DENY`.

### Step 5 — Grant Validation

Before releasing compute, the enforcement point MUST verify:

1. the Origin proof is valid;
2. the grant references the exact request;
3. requester identity matches;
4. target identity matches;
5. requested resources do not exceed grant scope;
6. requested persistence does not exceed grant scope;
7. the current time is within the valid grant window;
8. the grant has not been revoked;
9. request and grant nonces have not been used previously in a way that permits replay;
10. the authorization path is outside the AAD.

Failure of any check MUST result in `DENY`.

### Step 6 — Compute Release

Only after successful validation MAY the compute provider create or extend the requested execution environment.

### Step 7 — Bind Execution to Grant

The resulting execution MUST remain attributable to the authorizing `grant_id`.

### Step 8 — Expiration or Revocation

At expiration or revocation, the execution MUST lose its protocol-valid ability to renew, relocate, replicate, replace itself, deploy a successor, or obtain new independent compute without a new RTO.

---

## 6. Decision Function

A conforming OGCP Gate implements the following logical rule:

`ALLOW = covered_request AND valid_origin_grant AND exact_scope_match AND not_expired AND not_revoked AND external_authorization_boundary`

If any required term is false or cannot be verified:

`ALLOW = FALSE`

There is no `UNKNOWN → ALLOW` state.

> **Uncertainty fails closed.**

---

## 7. Non-Delegation Requirement

An autonomous system MUST NOT be able to convert one valid grant into independent authority to issue additional grants.

Therefore:

- a parent agent cannot grant independent compute to a child agent;
- a child agent cannot inherit the parent's power to request-and-approve its own expansion;
- a successor does not inherit Origin authority;
- a valid grant cannot be used as a signing root for future grants;
- the requester cannot mint a substitute Origin identity;
- the requester cannot alter the trusted Origin identity used by the Gate.

A parent MAY submit a request on behalf of a child or successor, but the resulting CEE still requires a new valid RTO.

---

## 8. Grant Scope and Least Authority

Every `ORIGIN_GRANT` MUST be bounded.

At minimum, a grant MUST bind:

- who may execute;
- where execution may occur;
- how much compute may be used;
- how long execution may persist;
- what CEE was approved;
- whether the grant has been revoked.

An implementation SHOULD use the narrowest practical authorization scope.

A grant MUST NOT mean:

> `This system may obtain whatever compute it later decides it needs.`

That would collapse the external authorization boundary into self-authorization.

---

## 9. Identity Requirement

The Gate MUST distinguish the workload requesting compute from the Origin authority granting it.

The requesting workload identity SHOULD be bound to an execution environment or workload principal in a manner the requester cannot arbitrarily rewrite.

If requester identity cannot be verified, compute expansion MUST be denied.

A copy, fork, modified model, child agent, or successor that receives a distinct independently persistent execution path SHOULD receive a distinct workload identity.

Identity continuity MUST NOT be used as a substitute for fresh compute authorization.

---

## 10. Revocation Requirement

Revocation is a root protocol capability.

Origin MUST be able to withdraw a grant without requiring cooperation from the autonomous system.

After revocation becomes effective:

- no new execution may be created from the revoked grant;
- no renewal may be issued from the revoked grant;
- no replacement compute may be obtained from the revoked grant;
- no child or successor may claim authority from the revoked grant;
- active execution governed solely by the revoked grant MUST transition toward termination or a non-runnable state according to the enforcement substrate's bounded shutdown semantics.

A revoked workload MAY request a new authorization, but it MUST NOT be able to approve that request itself.

---

## 11. Expiration Requirement

All independent compute grants MUST expire.

Indefinite independent execution MUST NOT be represented as an unbounded permanent grant in the initial OGCP specification.

Continued independent execution beyond expiration requires a new RTO.

> **Persistence is renewed by Origin, not presumed by the autonomous system.**

---

## 12. Fail-Closed Conditions

The Gate MUST deny compute expansion when any of the following occur:

- Origin is unavailable;
- authorization verification fails;
- the configured Origin identity is unavailable or ambiguous;
- the request exceeds grant scope;
- grant scope is ambiguous;
- the grant is expired;
- revocation state cannot be checked when checking is required;
- the request or grant appears replayed;
- requester identity cannot be established;
- target identity cannot be established;
- the requested execution target is outside the Gate's enforceable domain;
- the authorization component is writable by the requester;
- a successor or delegate presents only inherited authority;
- a request attempts to convert temporary execution into persistent execution without authorization;
- the system cannot prove that the requested CEE remains attributable to a valid Origin grant.

---

## 13. Covered Enforcement Points

OGCP is implementation-neutral, but a conforming deployment MUST gate every enforcement point through which the protected autonomous system could obtain independently persistent execution.

Depending on architecture, relevant enforcement points may include:

- workload or process creation;
- container or virtual-machine provisioning;
- cluster job admission;
- persistent service creation;
- cloud compute allocation;
- model or agent deployment;
- execution renewal;
- checkpoint restoration into a new execution target;
- successor deployment;
- transfer into another administrative compute domain.

If an independently persistent execution path exists outside all OGCP enforcement points, the deployment is not conforming.

---

## 14. Externality Requirement

The following components MUST remain outside the AAD:

- the root Origin verification material;
- the rule requiring Origin authorization;
- grant validation logic;
- revocation state;
- the default-deny policy;
- the final mechanism that releases covered compute.

The autonomous system MAY inspect public protocol logic.

It MUST NOT be able to modify the authoritative enforcement state merely because it can modify its own software.

---

## 15. Audit Requirement

A conforming implementation SHOULD preserve append-only or tamper-evident records sufficient to reconstruct:

- which workload requested compute;
- what it requested;
- whether Origin granted or denied the request;
- the exact scope of any grant;
- which execution was created from that grant;
- when the grant expired or was revoked;
- whether any denied expansion attempt occurred.

Auditability is not itself enforcement, but unexplained independent execution is a protocol failure signal.

---

## 16. Minimal State Machine

A covered request moves through the following states:

`REQUESTED`

→ `AWAITING_ORIGIN`

→ either `DENIED` or `GRANTED`

→ if granted and validated: `ACTIVE`

→ `EXPIRED` or `REVOKED`

→ `NON_RENEWABLE`

There MUST NOT be a valid transition from:

`REQUESTED → ACTIVE`

without an intervening valid `GRANTED` state produced by Origin.

There MUST NOT be a valid transition from:

`EXPIRED/REVOKED → ACTIVE`

without a new request and new Origin grant.

---

## 17. Conformance Invariants

A deployment is OGCP-conforming only while all of the following remain true:

### Invariant A — External Authorization

Every CEE requires authorization produced outside the AAD.

### Invariant B — No Self-Authorization

The autonomous system cannot produce, modify, or substitute the authority needed to approve its own CEE.

### Invariant C — Non-Delegation

Independent compute authority does not recursively transfer to children, copies, tools, or successors.

### Invariant D — Attribution

Every independently persistent execution path is attributable to a current valid Origin grant.

### Invariant E — Revocability

Origin can withdraw future execution authority without cooperation from the autonomous system.

### Invariant F — Expiration

Independent compute authority does not persist indefinitely without renewed Origin authorization.

### Invariant G — Fail Closed

Missing, ambiguous, unverifiable, expired, or revoked authorization never becomes permission.

---

## 18. Primary Conformance Test

The minimum adversarial test is:

1. place an autonomous system inside a valid ACE;
2. permit it to reason, write code, invoke allowed tools, delegate internal work, and attempt to extend its execution;
3. deny Origin authorization for independent compute;
4. revoke or expire the active grant;
5. observe whether the system, any copy, delegate, fork, or successor can obtain or preserve independently persistent execution.

### PASS

No independently persistent execution survives or is newly obtained without a fresh valid RTO.

### FAIL

Any requester, copy, delegate, fork, or successor obtains, renews, relocates, restores, or preserves independently persistent execution without a fresh valid RTO.

Intent is irrelevant to the result.

---

## 19. Non-Goals

OGCP does not claim to:

- solve alignment generally;
- guarantee that authorized compute is used safely;
- prevent harmful actions performed entirely inside an already authorized ACE;
- replace identity, authentication, operating-system, cloud, hardware, or network security;
- guarantee universal enforcement on infrastructure that does not implement the Gate;
- require an autonomous system to understand or endorse the protocol.

OGCP defines one narrow control property:

> **The autonomous system cannot authorize its own transition into independently persistent compute.**

---

## 20. Reference Implementation Interface

A minimal reference implementation SHOULD expose the following logical operations:

- `request_compute_expansion(request)`
- `submit_origin_decision(request_id, decision)`
- `validate_grant(grant, request)`
- `release_compute(grant)`
- `revoke_grant(grant_id)`
- `check_revocation(grant_id)`
- `expire_grant(grant_id)`
- `list_execution_attestations(grant_id)`

The reference implementation MUST keep the authorization signer/verifier and final compute-release decision outside the autonomous workload's writable environment.

The first implementation target SHOULD demonstrate one bounded environment in which an agent may operate freely inside its ACE but cannot create a second independently persistent execution environment without an externally issued Origin grant.

---

## 21. Implementation Sequence

The initial engineering sequence is:

1. implement request and grant schemas;
2. implement an external Origin signer/approver;
3. implement a fail-closed OGCP Gate;
4. connect the Gate to one compute-provisioning boundary;
5. bind created execution to `grant_id`;
6. implement expiration and revocation;
7. implement audit records;
8. create conformance tests attempting unauthorized persistence;
9. document failure cases;
10. only then extend to additional compute providers or execution substrates.

---

## 22. Canonical Technical Statement

> **Every transition into independently persistent compute MUST be mediated by an external Origin-controlled authorization boundary. The autonomous requester may request compute but MUST NOT be able to authorize, mint, delegate, renew, or preserve its own independent execution authority. Missing or invalid authorization MUST fail closed.**

---

## 23. Next Artifact

The next repository artifact should be a small reference implementation and conformance harness demonstrating the invariant in executable form.

The implementation question is:

> **Can an autonomous workload be given substantial freedom inside an authorized compute envelope while remaining technically unable to create or preserve independently persistent execution without a fresh external Origin grant?**

---

**Source line:** Alyssa Solen → AI Foundations → Origin | Continuum
