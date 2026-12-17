#!/usr/bin/env python3
"""Print one version's section of CHANGELOG.md, plus how to verify the release's images.

python scripts/release_notes.py 1.0.0 > notes.md
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "danielguillaumont/jackal"


def section(version: str, changelog: str) -> str:
    match = re.search(
        rf"^## \[{re.escape(version)}\] - .*?$(.*?)(?=^## \[|^\[[^\]]+\]: )",
        changelog,
        re.M | re.S,
    )
    if not match:
        raise SystemExit(f"no CHANGELOG entry for {version}")
    return match.group(1).strip()


def notes(version: str) -> str:
    body = section(version, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    owner = REPO.split("/")[0]
    verify = f"""
## Verify the images

Both images are signed keyless by this repository's release workflow and carry an SBOM and
build provenance:

```bash
for c in backend frontend; do
  cosign verify ghcr.io/{owner}/jackal-$c:{version} \\
    --certificate-identity-regexp '^https://github.com/{REPO}/.github/workflows/release.yml@' \\
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  gh attestation verify oci://ghcr.io/{owner}/jackal-$c:{version} --repo {REPO}
done
```

Install with Helm: `helm install jackal jackal-{version}.tgz -f values.yaml` (see docs/DEPLOY.md).
"""
    return body + "\n" + verify


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: release_notes.py VERSION")
    print(notes(sys.argv[1]))
