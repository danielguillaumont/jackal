"""Modern-vector detections added in Phase 2.1: RMM-install/TOAD (T1219) and SEO-poisoning
fake-installer (T1608.006). Each must load, carry a Sigma rule, and compile to every backend."""

from __future__ import annotations

import pytest

from app.modules.bianca import translate
from app.modules.bianca.catalog import load_catalog


@pytest.mark.parametrize(
    ("attack_id", "keyword"),
    [
        ("T1219", "AnyDesk"),
        ("T1608.006", "setup.exe"),
    ],
)
def test_new_detection_loads_and_compiles(attack_id: str, keyword: str) -> None:
    entry = load_catalog().by_id().get(attack_id)
    assert entry is not None, f"{attack_id} missing from the catalog"
    assert entry.awareness_lesson, "every technique needs an awareness lesson"
    assert entry.sigma_rule is not None, f"{attack_id} should ship a Sigma rule"
    rule = entry.sigma_rule.model_dump()
    assert keyword in str(rule)
    tr = translate.translate(rule)
    # Compiles to all three backends with no 'unsupported' note.
    assert tr.kql and tr.splunk and tr.elastic
    assert tr.note is None


def test_rmm_detection_is_toad_endgame() -> None:
    entry = load_catalog().by_id().get("T1219")
    assert entry is not None
    assert entry.tactic == "command-and-control"
    # The tell is a remote-access binary parented by a browser/mail client.
    rule = entry.sigma_rule.model_dump() if entry.sigma_rule else {}
    parent = rule["detection"]["selection_parent"]["ParentImage|endswith"]
    assert any("chrome" in p or "outlook" in p for p in parent)


def test_seo_detection_flags_unsigned_download_installer() -> None:
    entry = load_catalog().by_id().get("T1608.006")
    assert entry is not None and entry.sigma_rule is not None
    det = entry.sigma_rule.model_dump()["detection"]
    assert "not filter_signed" in det["condition"]
    assert any("Downloads" in p for p in det["selection_path"]["Image|contains"])
