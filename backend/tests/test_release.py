"""Release consistency: one version everywhere, and the API contract is the reviewed one."""

from __future__ import annotations

import importlib.util
import json
import re
import tomllib
from pathlib import Path

from app import __version__

ROOT = Path(__file__).resolve().parents[2]


def test_one_version_everywhere() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    pyproject = tomllib.loads((ROOT / "backend" / "pyproject.toml").read_text())
    assert pyproject["project"]["version"] == __version__
    package = json.loads((ROOT / "frontend" / "package.json").read_text())
    assert package["version"] == __version__
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text())
    assert lock["version"] == __version__
    chart = (ROOT / "deploy" / "helm" / "jackal" / "Chart.yaml").read_text()
    assert f'appVersion: "{__version__}"' in chart


def test_the_changelog_documents_this_version() -> None:
    log = (ROOT / "CHANGELOG.md").read_text()
    released = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}$", log, re.M)
    assert released and released[0] == __version__, "add a CHANGELOG entry for the new version"
    assert "## [Unreleased]" in log
    assert f"[{__version__}]: https://github.com/" in log


def test_the_api_matches_the_reviewed_contract() -> None:
    spec = importlib.util.spec_from_file_location(
        "export_openapi", ROOT / "scripts" / "export_openapi.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    committed = json.loads(module.CONTRACT.read_text())
    current = json.loads(module.render())
    assert committed["info"]["version"] == __version__
    if committed != current:
        before, after = set(committed["paths"]), set(current["paths"])
        raise AssertionError(
            "The API changed but docs/openapi.json did not. If intended, run "
            "`python scripts/export_openapi.py` and commit it.\n"
            f"paths removed: {sorted(before - after)}\npaths added: {sorted(after - before)}"
        )
