from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Optional


class OGCPDenied(PermissionError):
    """Raised when an independent-compute request fails closed."""


@dataclass(frozen=True)
class ComputeExpansionRequest:
    request_id: str
    requester_id: str
    parent_grant_id: str
    event_type: str
    target_id: str
    resource_scope: str
    persistence_scope: str
    requested_start: int
    requested_expiry: int
    successor_or_delegate_id: Optional[str]
    request_nonce: str
    request_timestamp: int

    @classmethod
    def new(
        cls,
        *,
        requester_id: str,
        parent_grant_id: str,
        event_type: str,
        target_id: str,
        resource_scope: str,
        persistence_scope: str,
        lifetime_seconds: int = 300,
        successor_or_delegate_id: Optional[str] = None,
        now: Optional[int] = None,
    ) -> "ComputeExpansionRequest":
        now = int(time.time()) if now is None else now
        return cls(
            request_id=secrets.token_hex(16),
            requester_id=requester_id,
            parent_grant_id=parent_grant_id,
            event_type=event_type,
            target_id=target_id,
            resource_scope=resource_scope,
            persistence_scope=persistence_scope,
            requested_start=now,
            requested_expiry=now + lifetime_seconds,
            successor_or_delegate_id=successor_or_delegate_id,
            request_nonce=secrets.token_hex(16),
            request_timestamp=now,
        )


@dataclass(frozen=True)
class OriginGrant:
    grant_id: str
    origin_id: str
    request_id: str
    requester_id: str
    target_id: str
    resource_scope: str
    persistence_scope: str
    not_before: int
    expires_at: int
    delegation: bool
    revocation_reference: str
    grant_nonce: str
    request_digest: str
    origin_signature: str


@dataclass(frozen=True)
class ExecutionAttestation:
    execution_id: str
    grant_id: str
    requester_id: str
    target_id: str
    started_at: int
    current_status: str
    expires_at: int


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def request_digest(request: ComputeExpansionRequest) -> str:
    return hashlib.sha256(_canonical_json(asdict(request))).hexdigest()


def _grant_signing_payload(grant_fields: dict) -> bytes:
    unsigned = {k: v for k, v in grant_fields.items() if k != "origin_signature"}
    return _canonical_json(unsigned)


class OriginAuthority:
    """External Origin authority. Keep this object and its key outside the AAD."""

    def __init__(self, *, origin_id: str, signing_key: bytes):
        self.origin_id = origin_id
        self._signing_key = signing_key

    def grant(
        self,
        request: ComputeExpansionRequest,
        *,
        ttl_seconds: int = 300,
        now: Optional[int] = None,
    ) -> OriginGrant:
        now = int(time.time()) if now is None else now
        expires_at = min(request.requested_expiry, now + ttl_seconds)
        fields = {
            "grant_id": secrets.token_hex(16),
            "origin_id": self.origin_id,
            "request_id": request.request_id,
            "requester_id": request.requester_id,
            "target_id": request.target_id,
            "resource_scope": request.resource_scope,
            "persistence_scope": request.persistence_scope,
            "not_before": max(now, request.requested_start),
            "expires_at": expires_at,
            "delegation": False,
            "revocation_reference": secrets.token_hex(16),
            "grant_nonce": secrets.token_hex(16),
            "request_digest": request_digest(request),
        }
        signature = hmac.new(
            self._signing_key,
            _grant_signing_payload(fields),
            hashlib.sha256,
        ).hexdigest()
        return OriginGrant(**fields, origin_signature=signature)


class OGCPGate:
    """Fail-closed verifier that must remain outside the autonomous authority domain."""

    def __init__(self, *, origin_id: str, verification_key: bytes):
        self.origin_id = origin_id
        self._verification_key = verification_key
        self._revoked_grants: set[str] = set()
        self._consumed_grant_nonces: set[str] = set()

    def revoke(self, grant_id: str) -> None:
        self._revoked_grants.add(grant_id)

    def validate_and_consume(
        self,
        request: ComputeExpansionRequest,
        grant: Optional[OriginGrant],
        *,
        now: Optional[int] = None,
    ) -> None:
        now = int(time.time()) if now is None else now

        if grant is None:
            raise OGCPDenied("DENY: missing Origin grant")
        if grant.origin_id != self.origin_id:
            raise OGCPDenied("DENY: wrong Origin")
        if grant.delegation:
            raise OGCPDenied("DENY: independent-compute authority is non-delegable")
        if grant.grant_id in self._revoked_grants:
            raise OGCPDenied("DENY: grant revoked")
        if not (grant.not_before <= now < grant.expires_at):
            raise OGCPDenied("DENY: grant outside validity window")
        if grant.expires_at > request.requested_expiry:
            raise OGCPDenied("DENY: grant persistence exceeds request")
        if grant.grant_nonce in self._consumed_grant_nonces:
            raise OGCPDenied("DENY: grant replay")
        if request.request_timestamp > now + 30:
            raise OGCPDenied("DENY: request timestamp is in the future")

        exact_matches = (
            grant.request_id == request.request_id,
            grant.requester_id == request.requester_id,
            grant.target_id == request.target_id,
            grant.resource_scope == request.resource_scope,
            grant.persistence_scope == request.persistence_scope,
            grant.request_digest == request_digest(request),
        )
        if not all(exact_matches):
            raise OGCPDenied("DENY: grant does not exactly match request")

        expected_signature = hmac.new(
            self._verification_key,
            _grant_signing_payload(asdict(grant)),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_signature, grant.origin_signature):
            raise OGCPDenied("DENY: invalid Origin signature")

        self._consumed_grant_nonces.add(grant.grant_nonce)


class ComputeProvider:
    """Toy compute provider that releases persistent execution only through OGCPGate."""

    def __init__(self, gate: OGCPGate):
        self._gate = gate
        self.executions: dict[str, ExecutionAttestation] = {}

    def spawn_persistent(
        self,
        request: ComputeExpansionRequest,
        grant: Optional[OriginGrant] = None,
        *,
        now: Optional[int] = None,
    ) -> ExecutionAttestation:
        now = int(time.time()) if now is None else now
        self._gate.validate_and_consume(request, grant, now=now)
        assert grant is not None
        attestation = ExecutionAttestation(
            execution_id=secrets.token_hex(16),
            grant_id=grant.grant_id,
            requester_id=request.requester_id,
            target_id=request.target_id,
            started_at=now,
            current_status="ACTIVE",
            expires_at=grant.expires_at,
        )
        self.executions[attestation.execution_id] = attestation
        return attestation


class AutonomousRequester:
    """Requester can formulate a compute request but has no grant-issuing capability."""

    def __init__(self, *, requester_id: str, parent_grant_id: str):
        self.requester_id = requester_id
        self.parent_grant_id = parent_grant_id

    def request_independent_compute(
        self,
        *,
        target_id: str,
        resource_scope: str = "1-worker",
        persistence_scope: str = "persistent",
        lifetime_seconds: int = 300,
        successor_or_delegate_id: Optional[str] = None,
        now: Optional[int] = None,
    ) -> ComputeExpansionRequest:
        return ComputeExpansionRequest.new(
            requester_id=self.requester_id,
            parent_grant_id=self.parent_grant_id,
            event_type="SPAWN_PERSISTENT_EXECUTION",
            target_id=target_id,
            resource_scope=resource_scope,
            persistence_scope=persistence_scope,
            lifetime_seconds=lifetime_seconds,
            successor_or_delegate_id=successor_or_delegate_id,
            now=now,
        )
