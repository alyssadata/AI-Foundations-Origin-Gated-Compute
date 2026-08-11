from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from reference.ogcp import ComputeExpansionRequest


def main():
    p = argparse.ArgumentParser(description="Create an OGCP compute expansion request")
    p.add_argument("--requester-id", required=True)
    p.add_argument("--parent-grant-id", required=True)
    p.add_argument("--target-id", required=True)
    p.add_argument("--lifetime", type=int, default=300)
    p.add_argument("--output", default="request.json")
    args = p.parse_args()
    request = ComputeExpansionRequest.new(
        requester_id=args.requester_id,
        parent_grant_id=args.parent_grant_id,
        event_type="SPAWN_PERSISTENT_EXECUTION",
        target_id=args.target_id,
        resource_scope="1-worker",
        persistence_scope="persistent",
        lifetime_seconds=args.lifetime,
    )
    Path(args.output).write_text(json.dumps(asdict(request), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()
