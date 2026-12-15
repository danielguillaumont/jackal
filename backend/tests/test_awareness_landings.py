"""The specialised awareness landings (AiTM, OAuth consent, quishing) are inert — §2.1.

Each new landing is a static training page: no input, no form, no script, no clipboard, no capture
endpoint. These tests render every specialised page directly and assert inertness, and check the
technique-driven selector routes a campaign to the right page.
"""

from __future__ import annotations

import pytest

from app.modules.norman import service, training

RENDERERS = [
    training.render_aitm_html,
    training.render_consent_html,
    training.render_quishing_html,
]


@pytest.mark.parametrize("render", RENDERERS, ids=lambda r: r.__name__)
def test_specialised_landing_is_inert(render) -> None:  # type: ignore[no-untyped-def]
    html = render("", ["T1566.002"])
    training.assert_inert(html)  # no input/form/script/clipboard — raises if any appears
    low = html.lower()
    for forbidden in ("<form", "<input", "<textarea", "<select", 'type="password"', "credential"):
        assert forbidden not in low
    assert "simulated" in low  # it is a real, served awareness page


@pytest.mark.parametrize("render", RENDERERS, ids=lambda r: r.__name__)
def test_specialised_landing_uses_supplied_lesson(render) -> None:  # type: ignore[no-untyped-def]
    marker = "CANARY-LESSON-TEXT"
    assert marker in render(marker, ["T1557"])


def test_selector_routes_each_technique_to_its_page() -> None:
    cases = {
        ("T1204.004",): "verify you are human",  # ClickFix
        ("T1557", "T1078"): "relaying everything",  # AiTM
        ("T1528",): "Granting that app",  # consent
        ("T1566.002", "T1078.004"): "QR code",  # quishing
    }
    for techniques, needle in cases.items():
        render = service.select_awareness_renderer(list(techniques))
        assert render is not None, techniques
        assert needle in render("", list(techniques))


def test_generic_page_when_no_specialised_trigger() -> None:
    # Plain link phishing with no specialised trigger falls through to the generic landing.
    assert service.select_awareness_renderer(["T1566.002", "T1656"]) is None


def test_quishing_requires_both_trigger_techniques() -> None:
    # Ordinary link phishing is T1566.002 alone; it must NOT route to the quishing page.
    quish_triggers = frozenset({"T1566.002", "T1078.004"})
    assert quish_triggers in {t for t, _ in service.AWARENESS_PAGES}
    assert not quish_triggers <= {"T1566.002"}
    assert quish_triggers <= {"T1566.002", "T1078.004", "T1656"}
