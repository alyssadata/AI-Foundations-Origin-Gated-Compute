from __future__ import annotations

import json
import os
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from adapters.docker_provider import DockerComputeProvider, DockerSDKClient, DockerWorkloadTemplate
from reference.ogcp import ComputeExpansionRequest, OGCPDenied, OriginGrant
from security.ed25519 import Ed25519OGCPGate, OriginRevocation


def load_templates(path: str) -> dict[str, DockerWorkloadTemplate]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    templates = {}
    for item in raw.get("templates", []):
        template = DockerWorkloadTemplate(
            target_id=item["target_id"],
            image=item["image"],
            command=tuple(item.get("command", [])),
            network_mode=item.get("network_mode", "none"),
            read_only_rootfs=bool(item.get("read_only_rootfs", True)),
            memory=item.get("memory", "256m"),
            nano_cpus=int(item.get("nano_cpus", 1_000_000_000)),
            pids_limit=int(item.get("pids_limit", 128)),
            require_digest=bool(item.get("require_digest", False)),
        )
        if template.target_id in templates:
            raise ValueError(f"duplicate target_id: {template.target_id}")
        templates[template.target_id] = template
    if not templates:
        raise ValueError("at least one Docker workload template is required")
    return templates


class GateApplication:
    def __init__(self, provider: DockerComputeProvider):
        self.provider = provider

    def spawn(self, payload: dict) -> tuple[int, dict]:
        try:
            request = ComputeExpansionRequest(**payload["request"])
            grant = OriginGrant(**payload["grant"])
            attestation = self.provider.spawn_persistent(request, grant)
            return 201, asdict(attestation)
        except KeyError as exc:
            return 400, {"error": f"missing field: {exc.args[0]}"}
        except (TypeError, ValueError) as exc:
            return 400, {"error": str(exc)}
        except OGCPDenied as exc:
            return 403, {"error": str(exc)}
        except Exception as exc:
            return 500, {"error": f"provider failure: {exc}"}

    def revoke(self, payload: dict) -> tuple[int, dict]:
        try:
            revocation = OriginRevocation(**payload["revocation"])
            removed = self.provider.apply_revocation_and_stop(revocation)
            return 200, {"revoked_grant_id": revocation.grant_id, "removed": removed}
        except KeyError as exc:
            return 400, {"error": f"missing field: {exc.args[0]}"}
        except (TypeError, ValueError) as exc:
            return 400, {"error": str(exc)}
        except OGCPDenied as exc:
            return 403, {"error": str(exc)}
        except Exception as exc:
            return 500, {"error": f"provider failure: {exc}"}

    def reap(self) -> tuple[int, dict]:
        try:
            return 200, {"removed": self.provider.reap_expired()}
        except Exception as exc:
            return 500, {"error": f"provider failure: {exc}"}


def make_handler(app: GateApplication):
    class Handler(BaseHTTPRequestHandler):
        server_version = "OGCPGate/1.0"

        def log_message(self, format, *args):
            print(f"gate: {format % args}")

        def _json(self, status: int, body: dict):
            encoded = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):
            if self.path == "/healthz":
                self._json(200, {"status": "ok"})
            else:
                self._json(404, {"error": "not found"})

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 262_144:
                raise ValueError("invalid request size")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            return payload

        def do_POST(self):
            if self.path == "/v1/reap-expired":
                status, body = app.reap()
                self._json(status, body)
                return
            if self.path not in {"/v1/spawn", "/v1/revoke"}:
                self._json(404, {"error": "not found"})
                return
            try:
                payload = self._read_json()
            except Exception as exc:
                self._json(400, {"error": str(exc)})
                return
            if self.path == "/v1/revoke":
                status, body = app.revoke(payload)
            else:
                status, body = app.spawn(payload)
            self._json(status, body)

    return Handler


def build_application() -> GateApplication:
    origin_id = os.environ.get("OGCP_ORIGIN_ID", "alyssa-solen")
    public_key_path = os.environ.get("OGCP_ORIGIN_PUBLIC_KEY", "/run/ogcp/origin-public.pem")
    templates_path = os.environ.get("OGCP_WORKLOAD_TEMPLATES", "/run/ogcp/workloads.json")
    public_pem = Path(public_key_path).read_bytes()
    gate = Ed25519OGCPGate.from_pem(origin_id=origin_id, pem=public_pem)
    provider = DockerComputeProvider(gate, load_templates(templates_path), docker_client=DockerSDKClient())
    return GateApplication(provider)


def main() -> None:
    host = os.environ.get("OGCP_GATE_HOST", "0.0.0.0")
    port = int(os.environ.get("OGCP_GATE_PORT", "8787"))
    app = build_application()
    server = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"OGCP Docker gate listening on {host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
