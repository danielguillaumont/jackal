#!/usr/bin/env python3
"""Dispose of every closed engagement whose disposal date has passed.

    python scripts/dispose_due.py --actor lead@example.com            # list what is due
    python scripts/dispose_due.py --actor lead@example.com --apply    # dispose of it

Run it daily from cron or a Kubernetes CronJob, next to the database. An engagement is due
JACKAL_DISPOSE_AFTER_DAYS (default 30) after it was closed, unless a lead placed it on legal hold.
Each disposal is recorded in the audit chain under the named lead and gets a sealed destruction
certificate (GET /engagements/{id}/disposal/certificate). Without --apply nothing is changed.
Exit code 0 on success, 2 if the actor is not an active lead.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlmodel import Session, select  # noqa: E402

from app.core.db import get_engine  # noqa: E402
from app.models.engagement import Engagement  # noqa: E402
from app.models.enums import Role  # noqa: E402
from app.models.user import User  # noqa: E402
from app.modules.commission import disposal  # noqa: E402


def main(argv: list[str] | None = None, session: Session | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--actor", required=True, help="email of the lead the disposals run under")
    ap.add_argument("--apply", action="store_true", help="dispose (default: only list)")
    args = ap.parse_args(argv)

    own = session is None
    session = session or Session(get_engine())
    try:
        actor = session.exec(select(User).where(User.email == args.actor)).first()
        if actor is None or actor.role != Role.lead or not actor.is_active:
            print(f"{args.actor} is not an active lead", file=sys.stderr)
            return 2
        due = disposal.due(session)
        if not due:
            print("nothing due")
            return 0
        for eid in due:
            e = session.get(Engagement, eid)
            assert e is not None
            if not args.apply:
                print(f"due: #{eid} {e.name} (closed {e.closed_at:%Y-%m-%d})")
                continue
            rec = disposal.dispose(session, actor, eid, reason="scheduled")
            print(f"disposed: #{eid} {e.name} certificate sha256 {rec.certificate_sha256}")
        return 0
    finally:
        if own:
            session.close()


if __name__ == "__main__":
    raise SystemExit(main())
