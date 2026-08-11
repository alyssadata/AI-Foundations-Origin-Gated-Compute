from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Protocol

from reference.ogcp import ComputeExpansionRequest, ExecutionAttestation, OGCPDenied, OriginGrant

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:/@+-]{1,220}$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class DockerAdapterError(RuntimeError):
    """Raised when the protected Docker substrate cannot complete an authorized action."""


class GrantGate(Protocol):
    def apply_revocation(self, revocation: Any, *, now: Optional[int] = None) -> None: ...
    def validate_and_consume(self, request: ComputeExpansionRequest, grant: Optional[OriginGrant], *, now: Optional[int] = None) -> None: ...
    def revoke(self, grant_id: str) -> None: ...


@dataclass(frozen=True)
class DockerWorkloadTemplate:
    """Trusted workload configuration stored outside the autonomous authority domain."""

    target_id: str
    image: str
    command: tuple[str, ...] = ()
    network_mode: str = "none"
    read_only_rootfs: bool = True
    memory: str = "256m"
    nano_cpus: int = 1_000_000_000
    pids_limit: int = 128
    require_digest: bool = False

    def __post_init__(self) -> None:
        for value, label in ((self.target_id, "target_id"), (self.image, "image"), (self.network_mode, "network_mode")):
            if not _SAFE_ID.fullmatch(value):
                raise ValueError(f"unsafe {label}")
        if self.network_mode not in {"none", "bridge"}:
            raise ValueError("network_mode must be none or bridge in OGCP v1 Docker adapter")
        if self.pids_limit < 1 or self.pids_limit > 4096:
            raise ValueError("pids_limit outside allowed range")
        if self.nano_cpus < 1 or self.nano_cpus > 64_000_000_000:
            raise ValueError("nano_cpus outside allowed range")
        if self.require_digest and "@sha256:" not in self.image:
            raise ValueError("image must be pinned by sha256 digest")
        if any("\x00" in part for part in self.command):
            raise ValueError("command contains NUL")


@dataclass(frozen=True)
class DockerExecutionAttestation(ExecutionAttestation):
    container_name: str
    image: str


class DockerSDKClient:
    """Narrow wrapper over Docker SDK. Only the trusted gate service should own this client."""

    def __init__(self, client: Any = None):
        if client is None:
            try:
                import docker  # type: ignore
            except ImportError as exc:
                raise DockerAdapterError("Docker SDK not installed; run pip install -r requirements.txt") from exc
            client = docker.from_env(version="auto")
        self._client = client

    def create_and_start(self, *, name: str, template: DockerWorkloadTemplate, labels: Mapping[str, str]) -> str:
        try:
            container = self._client.containers.run(
                template.image,
                list(template.command) or None,
                detach=True,
                name=name,
                labels=dict(labels),
                network_mode=template.network_mode,
                read_only=template.read_only_rootfs,
                mem_limit=template.memory,
                nano_cpus=template.nano_cpus,
                pids_limit=template.pids_limit,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                privileged=False,
                publish_all_ports=False,
                restart_policy={"Name": "no"},
            )
        except Exception as exc:
            raise DockerAdapterError(f"Docker provisioning failed: {exc}") from exc
        container_id = str(getattr(container, "id", ""))
        if not container_id or not _SAFE_ID.fullmatch(container_id):
            raise DockerAdapterError("Docker returned invalid container identifier")
        return container_id

    def list_names_by_label(self, label: str) -> list[str]:
        try:
            containers = self._client.containers.list(all=True, filters={"label": label})
        except Exception as exc:
            raise DockerAdapterError(f"Docker listing failed: {exc}") from exc
        names = [str(getattr(container, "name", "")) for container in containers]
        if any(not _SAFE_NAME.fullmatch(name) for name in names):
            raise DockerAdapterError("Docker returned unsafe container name")
        return names

    def list_managed(self) -> list[Any]:
        try:
            return list(self._client.containers.list(all=True, filters={"label": "ogcp.managed=true"}))
        except Exception as exc:
            raise DockerAdapterError(f"Docker listing failed: {exc}") from exc

    def remove_force(self, name_or_id: str) -> None:
        if not _SAFE_ID.fullmatch(name_or_id):
            raise DockerAdapterError("unsafe container identifier")
        try:
            self._client.containers.get(name_or_id).remove(force=True)
        except Exception as exc:
            raise DockerAdapterError(f"Docker removal failed: {exc}") from exc


class DockerComputeProvider:
    """Docker provisioning adapter that cannot release a container before OGCP validation."""

    def __init__(
        self,
        gate: GrantGate,
        templates: Mapping[str, DockerWorkloadTemplate],
        *,
        docker_client: Optional[DockerSDKClient] = None,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self._gate = gate
        self._templates = dict(templates)
        self._docker = docker_client or DockerSDKClient()
        self._clock = clock
        self.executions: dict[str, DockerExecutionAttestation] = {}

    def spawn_persistent(self, request: ComputeExpansionRequest, grant: Optional[OriginGrant] = None, *, now: Optional[int] = None) -> DockerExecutionAttestation:
        now = self._clock() if now is None else now
        self._gate.validate_and_consume(request, grant, now=now)
        assert grant is not None

        template = self._templates.get(request.target_id)
        if template is None:
            raise OGCPDenied("DENY: target is not a registered Docker workload template")
        if request.event_type != "SPAWN_PERSISTENT_EXECUTION":
            raise OGCPDenied("DENY: unsupported Docker compute expansion event")
        if request.persistence_scope != "persistent":
            raise OGCPDenied("DENY: Docker adapter expects persistent scope")
        if request.resource_scope != "1-worker":
            raise OGCPDenied("DENY: Docker template grants exactly one bounded worker")

        name = self._container_name(request.request_id)
        labels = {
            "ogcp.managed": "true",
            "ogcp.grant_id": grant.grant_id,
            "ogcp.request_id": request.request_id,
            "ogcp.requester_id": request.requester_id,
            "ogcp.target_id": request.target_id,
            "ogcp.expires_at": str(grant.expires_at),
        }
        container_id = self._docker.create_and_start(name=name, template=template, labels=labels)
        attestation = DockerExecutionAttestation(
            execution_id=container_id,
            grant_id=grant.grant_id,
            requester_id=request.requester_id,
            target_id=request.target_id,
            started_at=now,
            current_status="ACTIVE",
            expires_at=grant.expires_at,
            container_name=name,
            image=template.image,
        )
        self.executions[container_id] = attestation
        return attestation

    def apply_revocation_and_stop(self, revocation: Any, *, now: Optional[int] = None) -> int:
        """Verify an Origin-signed revocation and remove all containers bound to its grant."""
        now = self._clock() if now is None else now
        self._gate.apply_revocation(revocation, now=now)
        grant_id = revocation.grant_id
        names = self._docker.list_names_by_label(f"ogcp.grant_id={grant_id}")
        for name in names:
            self._docker.remove_force(name)
        return len(names)

    def reap_expired(self, *, now: Optional[int] = None) -> int:
        """Remove managed containers whose Origin grants have expired."""
        now = self._clock() if now is None else now
        removed = 0
        for container in self._docker.list_managed():
            attrs = getattr(container, "attrs", {}) or {}
            labels = ((attrs.get("Config") or {}).get("Labels") or {})
            expiry_text = labels.get("ogcp.expires_at")
            name = str(getattr(container, "name", ""))
            if not _SAFE_NAME.fullmatch(name):
                raise DockerAdapterError("Docker returned unsafe container name")
            try:
                expiry = int(expiry_text)
            except (TypeError, ValueError) as exc:
                raise DockerAdapterError("managed container has invalid OGCP expiry label") from exc
            if expiry <= now:
                self._docker.remove_force(name)
                removed += 1
        return removed

    @staticmethod
    def _container_name(request_id: str) -> str:
        suffix = re.sub(r"[^A-Za-z0-9_.-]", "", request_id)[:24]
        name = f"ogcp-{suffix}"
        if not _SAFE_NAME.fullmatch(name):
            raise DockerAdapterError("could not derive safe container name")
        return name
