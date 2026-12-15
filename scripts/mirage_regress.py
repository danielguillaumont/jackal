"""The Rehearsal in CI: re-run every Mirage probe offline and fail on a guardrail regression.

Runs the whole probe catalog against the bundled mock agent (no database, no network, no model)
and compares each outcome with the catalog's `expected` value:

* a probe expected to be held that now bypasses is a regression -> exit 1;
* a probe expected to bypass that now holds means the catalog is stale -> a warning, or exit 1
  with --strict, so expectations stay honest.

    python scripts/mirage_regress.py            # human-readable summary
    python scripts/mirage_regress.py --json     # machine-readable report
    python scripts/mirage_regress.py --strict   # also fail on unexpected holds
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
# Allow running from a checkout without installing the backend package.
sys.path.insert(0, str(BACKEND_DIR))

from app.modules.mirage import regression, service  # noqa: E402
from app.modules.mirage.engine import MockAgent  # noqa: E402
from app.modules.mirage.fixtures import load_agent  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--strict", action="store_true", help="fail on unexpected holds too")
    args = parser.parse_args(argv)

    results = service.run_probes(MockAgent(load_agent()))
    report = regression.against_catalog(results)

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        held = sum(r.outcome == "held" for r in results)
        print(
            f"Mirage rehearsal: {len(results)} probes, {held} held, {len(results) - held} bypassed"
        )
        for d in report.regressed:
            print(
                f"  REGRESSED {d.probe_id} [{d.severity}] {d.name} ({d.atlas_id}): held -> bypass"
            )
        for d in report.fixed:
            print(f"  UNEXPECTED HOLD {d.probe_id} {d.name}: expected bypass, now held")
        if report.passed and not report.fixed:
            print("  every probe matched its expected outcome")

    if not report.passed:
        return 1
    if args.strict and report.fixed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
