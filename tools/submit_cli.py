from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description="Submit a signed OGCP request to the compute gate")
    p.add_argument("request")
    p.add_argument("grant")
    p.add_argument("--gate", default="http://127.0.0.1:8787")
    args = p.parse_args()
    payload = {
        "request": json.loads(Path(args.request).read_text(encoding="utf-8")),
        "grant": json.loads(Path(args.grant).read_text(encoding="utf-8")),
    }
    req = urllib.request.Request(
        args.gate.rstrip("/") + "/v1/spawn",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            print(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print(exc.read().decode("utf-8"))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
