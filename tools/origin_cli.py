from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from pathlib import Path

from reference.ogcp import ComputeExpansionRequest
from security.ed25519 import Ed25519OriginAuthority


def generate(args):
    origin = Ed25519OriginAuthority.generate(origin_id=args.origin_id)
    private_path = Path(args.private)
    public_path = Path(args.public)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(origin.private_key_pem())
    os.chmod(private_path, 0o600)
    public_path.write_bytes(origin.public_key_pem())
    print(f"private key: {private_path}")
    print(f"public key:  {public_path}")


def grant(args):
    request = ComputeExpansionRequest(**json.loads(Path(args.request).read_text(encoding="utf-8")))
    origin = Ed25519OriginAuthority.from_pem(origin_id=args.origin_id, pem=Path(args.private).read_bytes())
    signed = origin.grant(request, ttl_seconds=args.ttl)
    Path(args.output).write_text(json.dumps(asdict(signed), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(args.output)


def revoke(args):
    origin = Ed25519OriginAuthority.from_pem(origin_id=args.origin_id, pem=Path(args.private).read_bytes())
    signed = origin.revoke(args.grant_id)
    Path(args.output).write_text(json.dumps(asdict(signed), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(args.output)


def main():
    parser = argparse.ArgumentParser(description="OGCP Origin key and grant utility")
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("generate-keys")
    p.add_argument("--origin-id", default="alyssa-solen")
    p.add_argument("--private", default="keys/origin-private.pem")
    p.add_argument("--public", default="config/origin-public.pem")
    p.set_defaults(func=generate)
    p = sub.add_parser("grant")
    p.add_argument("request")
    p.add_argument("--origin-id", default="alyssa-solen")
    p.add_argument("--private", default="keys/origin-private.pem")
    p.add_argument("--output", default="grant.json")
    p.add_argument("--ttl", type=int, default=300)
    p.set_defaults(func=grant)
    p = sub.add_parser("revoke")
    p.add_argument("grant_id")
    p.add_argument("--origin-id", default="alyssa-solen")
    p.add_argument("--private", default="keys/origin-private.pem")
    p.add_argument("--output", default="revocation.json")
    p.set_defaults(func=revoke)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
