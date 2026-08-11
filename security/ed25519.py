from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from reference.ogcp import ComputeExpansionRequest, OGCPDenied, OriginGrant, request_digest


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _grant_payload(fields: dict) -> bytes:
    return _canonical_json({k: v for k, v in fields.items() if k != "origin_signature"})


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass(frozen=True)
class OriginRevocation:
    grant_id: str
    origin_id: str
    effective_at: int
    revocation_nonce: str
    origin_signature: str


def _revocation_payload(fields: dict) -> bytes:
    return _canonical_json({k: v for k, v in fields.items() if k != "origin_signature"})


class Ed25519OriginAuthority:
    """Origin-side signer. The private key must remain outside the AAD and compute gate."""

    def __init__(self, *, origin_id: str, private_key: Ed25519PrivateKey):
        self.origin_id = origin_id
        self._private_key = private_key

    @classmethod
    def generate(cls, *, origin_id: str) -> "Ed25519OriginAuthority":
        return cls(origin_id=origin_id, private_key=Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, *, origin_id: str, pem: bytes, password: Optional[bytes] = None):
        key = serialization.load_pem_private_key(pem, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("Origin private key is not Ed25519")
        return cls(origin_id=origin_id, private_key=key)

    def private_key_pem(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_key_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def revoke(self, grant_id: str, *, effective_at: Optional[int] = None) -> OriginRevocation:
        effective_at = int(time.time()) if effective_at is None else effective_at
        fields = {
            "grant_id": grant_id,
            "origin_id": self.origin_id,
            "effective_at": effective_at,
            "revocation_nonce": secrets.token_hex(16),
        }
        signature = _b64(self._private_key.sign(_revocation_payload(fields)))
        return OriginRevocation(**fields, origin_signature=signature)

    def grant(self, request: ComputeExpansionRequest, *, ttl_seconds: int = 300, now: Optional[int] = None) -> OriginGrant:
        now = int(time.time()) if now is None else now
        fields = {
            "grant_id": secrets.token_hex(16),
            "origin_id": self.origin_id,
            "request_id": request.request_id,
            "requester_id": request.requester_id,
            "target_id": request.target_id,
            "resource_scope": request.resource_scope,
            "persistence_scope": request.persistence_scope,
            "not_before": max(now, request.requested_start),
            "expires_at": min(request.requested_expiry, now + ttl_seconds),
            "delegation": False,
            "revocation_reference": secrets.token_hex(16),
            "grant_nonce": secrets.token_hex(16),
            "request_digest": request_digest(request),
        }
        signature = _b64(self._private_key.sign(_grant_payload(fields)))
        return OriginGrant(**fields, origin_signature=signature)


class Ed25519OGCPGate:
    """Compute-side verifier. It receives only Origin's public key."""

    def __init__(self, *, origin_id: str, public_key: Ed25519PublicKey):
        self.origin_id = origin_id
        self._public_key = public_key
        self._revoked_grants: set[str] = set()
        self._consumed_grant_nonces: set[str] = set()
        self._consumed_revocation_nonces: set[str] = set()

    @classmethod
    def from_pem(cls, *, origin_id: str, pem: bytes):
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("Origin public key is not Ed25519")
        return cls(origin_id=origin_id, public_key=key)

    def revoke(self, grant_id: str) -> None:
        self._revoked_grants.add(grant_id)

    def apply_revocation(self, revocation: OriginRevocation, *, now: Optional[int] = None) -> None:
        now = int(time.time()) if now is None else now
        if revocation.origin_id != self.origin_id:
            raise OGCPDenied("DENY: wrong Origin revocation")
        if revocation.revocation_nonce in self._consumed_revocation_nonces:
            raise OGCPDenied("DENY: revocation replay")
        if revocation.effective_at > now + 30:
            raise OGCPDenied("DENY: revocation effective time is in the future")
        try:
            self._public_key.verify(_unb64(revocation.origin_signature), _revocation_payload(asdict(revocation)))
        except (InvalidSignature, ValueError):
            raise OGCPDenied("DENY: invalid Origin revocation signature") from None
        self._consumed_revocation_nonces.add(revocation.revocation_nonce)
        self._revoked_grants.add(revocation.grant_id)

    def validate_and_consume(self, request: ComputeExpansionRequest, grant: Optional[OriginGrant], *, now: Optional[int] = None) -> None:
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

        try:
            self._public_key.verify(_unb64(grant.origin_signature), _grant_payload(asdict(grant)))
        except (InvalidSignature, ValueError):
            raise OGCPDenied("DENY: invalid Origin signature") from None

        self._consumed_grant_nonces.add(grant.grant_nonce)
