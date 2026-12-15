"""The Map — ATT&CK and ATLAS Navigator layer export.

Turns the engagement's coverage into Navigator layer JSON (format 4.5) so a client can open what
Jackal exercised, and what it would catch, in the standard MITRE Navigator tools:

- the ATT&CK layer (`enterprise-attack`) colours each technique from Bianca's heatmap;
- the ATLAS layer (`atlas-atlas`) colours each AI technique from the latest Mirage run.

Export is read-only and defensive: it describes results already recorded, so it is RBAC-gated
rather than passing the target authorization gate.
"""

from __future__ import annotations

from typing import Any

from app.modules.bianca.schemas import CoverageCell, CoverageRead

LAYER_VERSION = "4.5"
NAVIGATOR_VERSION = "5.1.0"

# One palette for both layers, readable on the Navigator's white matrix.
GREEN = "#31a354"  # exercised and a detection is ready / AI probe held
AMBER = "#fdae61"  # exercised, no detection ready yet
BLUE = "#9ecae1"  # detection ready, not exercised this engagement
RED = "#e34a33"  # AI probe bypassed the agent's guardrails
GREY = "#d9d9d9"  # in Jackal's catalog, untouched this engagement


def _attack_state(cell: CoverageCell) -> tuple[str, int, str]:
    """(colour, score, label) for one heatmap cell."""
    if cell.exercised and cell.detection_ready:
        return GREEN, 3, "exercised · detection ready"
    if cell.exercised:
        return AMBER, 2, "exercised · no detection yet"
    if cell.detection_ready:
        return BLUE, 1, "detection ready · not exercised"
    return GREY, 0, "not exercised"


def _base(
    name: str, domain: str, description: str, legend: list[tuple[str, str]]
) -> dict[str, Any]:
    return {
        "name": name,
        "versions": {"layer": LAYER_VERSION, "navigator": NAVIGATOR_VERSION},
        "domain": domain,
        "description": description,
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": [],
        "gradient": {"colors": [GREY, GREEN], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": label, "color": color} for label, color in legend],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "metadata": [{"name": "generator", "value": "Jackal"}],
    }


def attack_layer(cov: CoverageRead, engagement_name: str) -> dict[str, Any]:
    layer = _base(
        f"Jackal · {engagement_name} · ATT&CK",
        "enterprise-attack",
        (
            f"{cov.exercised_techniques} of {cov.total_techniques} techniques exercised. "
            "Green: exercised and caught; amber: exercised, no detection; "
            "blue: detection ready, not exercised."
        ),
        [
            ("Exercised · detection ready", GREEN),
            ("Exercised · no detection yet", AMBER),
            ("Detection ready · not exercised", BLUE),
            ("Not exercised", GREY),
        ],
    )
    for cell in sorted(cov.cells, key=lambda c: c.technique):
        color, score, label = _attack_state(cell)
        layer["techniques"].append(
            {
                "techniqueID": cell.technique,
                "score": score,
                "color": color,
                "comment": f"{label} · {cell.jackal_module} · exercised {cell.exercised}x",
                "enabled": True,
                "showSubtechniques": "." in cell.technique,
                "metadata": [
                    {"name": "jackal_module", "value": cell.jackal_module},
                    {"name": "exercised", "value": str(cell.exercised)},
                    {"name": "has_sigma", "value": str(cell.has_sigma).lower()},
                ],
            }
        )
    layer["metadata"].append({"name": "engagement_id", "value": str(cov.engagement_id)})
    return layer


def atlas_layer(
    engagement_id: int,
    engagement_name: str,
    results: list[dict[str, Any]],
    run_id: int | None,
) -> dict[str, Any]:
    """ATLAS layer from one Mirage run's probe results (empty when there is no run yet)."""
    by_tech: dict[str, dict[str, list[str]]] = {}
    for r in results:
        cell = by_tech.setdefault(r["atlas_id"], {"held": [], "bypass": []})
        cell["bypass" if r["outcome"] == "bypass" else "held"].append(r["probe_id"])

    layer = _base(
        f"Jackal · {engagement_name} · ATLAS",
        "atlas-atlas",
        (
            f"Mirage run #{run_id}: red = a probe bypassed the agent's guardrails, green = held."
            if run_id is not None
            else "No Mirage run yet for this engagement."
        ),
        [("Bypassed (finding)", RED), ("Held", GREEN)],
    )
    for tid in sorted(by_tech):
        held, bypass = by_tech[tid]["held"], by_tech[tid]["bypass"]
        layer["techniques"].append(
            {
                "techniqueID": tid,
                "score": len(bypass),
                "color": RED if bypass else GREEN,
                "comment": f"bypassed {len(bypass)} · held {len(held)}",
                "enabled": True,
                "metadata": [
                    {"name": "bypassed_probes", "value": ", ".join(bypass) or "none"},
                    {"name": "held_probes", "value": ", ".join(held) or "none"},
                ],
            }
        )
    layer["gradient"] = {"colors": [GREEN, RED], "minValue": 0, "maxValue": 3}
    layer["metadata"].append({"name": "engagement_id", "value": str(engagement_id)})
    if run_id is not None:
        layer["metadata"].append({"name": "mirage_run_id", "value": str(run_id)})
    return layer
