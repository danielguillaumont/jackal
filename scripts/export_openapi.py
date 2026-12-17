#!/usr/bin/env python3
"""Write the API contract to docs/openapi.json (or check it is current with --check).

    python scripts/export_openapi.py           # regenerate after an intended API change
    python scripts/export_openapi.py --check   # CI: exit 1 if the API drifted from the file

The file is the reviewed contract for API clients (the UI, CI jobs using API tokens, SIEM
receivers). Any change to a path, parameter or schema shows up as a diff to it in review.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

CONTRACT = ROOT / "docs" / "openapi.json"


def render() -> str:
    from app.main import create_app

    spec = create_app().openapi()
    return json.dumps(spec, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if docs/openapi.json is stale")
    args = ap.parse_args(argv)
    current = render()
    if args.check:
        if not CONTRACT.exists() or CONTRACT.read_text(encoding="utf-8") != current:
            print(
                "docs/openapi.json is out of date with the API. If the change is intended, run "
                "`python scripts/export_openapi.py` and commit the diff.",
                file=sys.stderr,
            )
            return 1
        print("API contract matches docs/openapi.json")
        return 0
    CONTRACT.write_text(current, encoding="utf-8")
    print(f"wrote {CONTRACT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
