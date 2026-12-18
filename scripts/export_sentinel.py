#!/usr/bin/env python3
"""Write the Microsoft Sentinel analytics rules to deploy/sentinel/ (or check they are current).

    python scripts/export_sentinel.py           # regenerate after changing a detection
    python scripts/export_sentinel.py --check   # CI: exit 1 if the committed rules are stale

The committed templates are what the README's "Deploy to Azure" button and
`az deployment group create` deploy, so they must match the detections exactly. They are
generated with default settings: the hosting-ASN rule ships disabled until a tenant sets its own
watchlist (JACKAL_HOSTING_ASNS) and re-exports, or the detection pack is downloaded from Jackal.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

OUT = ROOT / "deploy"


def render() -> dict[Path, str]:
    from app.modules.bianca import sentinel

    return {OUT / path: text for path, text in sentinel.files().items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if deploy/sentinel/ is stale")
    args = ap.parse_args(argv)
    files = render()
    existing = set((OUT / "sentinel").rglob("*.json")) if (OUT / "sentinel").exists() else set()
    if args.check:
        stale = [p for p, t in files.items() if not p.exists() or p.read_text("utf-8") != t]
        stale += sorted(existing - set(files))
        if stale:
            for p in stale:
                print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
            print(
                "Run `python scripts/export_sentinel.py` and commit deploy/sentinel/.",
                file=sys.stderr,
            )
            return 1
        print("deploy/sentinel/ matches the detections")
        return 0
    for p in existing - set(files):
        p.unlink()
    for p, text in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    print(f"wrote {len(files)} files to deploy/sentinel/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
