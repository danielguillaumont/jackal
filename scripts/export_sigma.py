"""Export every Jackal detection as a detection-as-code pack (no server, no network).

    python scripts/export_sigma.py out/detections          # a folder, ready to commit
    python scripts/export_sigma.py out/jackal.zip --zip    # one deterministic zip
    python scripts/export_sigma.py out/detections --date 2026-12-17   # pin the rule dates

The pack holds Sigma rules (rules/), KQL / SPL / Lucene / ES|QL translations and the production
KQL (queries/), regression test events (tests/) and a manifest with every file's SHA-256.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.modules.bianca import sigma_pack  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("out", type=Path, help="output folder, or a .zip path with --zip")
    ap.add_argument("--zip", action="store_true", help="write one zip instead of a folder")
    ap.add_argument("--date", type=date.fromisoformat, help="rule date (default today)")
    args = ap.parse_args(argv)
    files = sigma_pack.build(args.date)
    if args.zip:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(sigma_pack.to_zip(files))
        print(f"wrote {args.out} ({len(files)} files)")
        return 0
    for rel, text in files.items():
        dest = args.out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    print(f"wrote {len(files)} files to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
