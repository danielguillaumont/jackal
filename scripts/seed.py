"""Load the fictional "Grey Holdings" engagement into the database for the demo.

Populated in later milestones; M0 only verifies that the database is reachable.
"""

from __future__ import annotations


def main() -> None:
    from app.core.db import init_db

    init_db()
    print("seed: database ready (no fixtures yet)")


if __name__ == "__main__":
    main()
