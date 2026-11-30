"""Campaign detectability / OPSEC score (M9 feature D): the blue-aware counterpart to evasion.

It scores how likely a campaign is to be *caught*, using the maintainer's rubric
(`fixtures/detectability_rubric.json`). It also lists the Bianca detections that would likely
fire, and why. It teaches an operator how a campaign gets detected; it builds no evasion payloads
and changes nothing.

Each rubric factor is either **derived** from what Jackal knows about the campaign, or **assumed**
by the operator as a what-if (e.g. "the sending domain is newly registered" — Jackal registers no
domains, so it cannot know). The score is the rubric's own method: sum the weights of the
factors present, clamp to 0-100, report the band.

Derivations (all from local data, nothing fetched):

* `channel` — the campaign is delivered by email (the rubric: email is highly logged);
* `display_name_spoof` — the pretext maps ATT&CK T1656 (Impersonation);
* `volume_velocity` — the campaign has `BURST_RECIPIENTS` or more recipients;
* `aitm_token_replay` / `hosting_infra` — an emulated chain run against one of the campaign's
  recipients executed a token-replay (T1550.004) stage, or a stage citing `det-hosting-asn`.

Everything else defaults to absent until the operator assumes it.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict
from sqlmodel import Session

from app.core.config import get_settings
from app.models.campaign import Campaign
from app.models.enums import Channel
from app.modules.bianca import identity
from app.modules.killchain import service as killchain
from app.modules.killchain.chains import load_chains

RUBRIC_SCHEMA = "jackal.detectability_rubric.v1"
BURST_RECIPIENTS = 25
IMPERSONATION = "T1656"
TOKEN_REPLAY = "T1550.004"
HOSTING_DETECTION = "det-hosting-asn"


class RubricError(ValueError):
    pass


class Factor(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    label: str
    weight: int
    triggers_detection: list[str] = []
    note: str = ""


class Band(BaseModel):
    min: int
    max: int
    label: str


class Scoring(BaseModel):
    method: str
    bands: list[Band]


class Rubric(BaseModel):
    schema_: str
    note: str = ""
    factors: list[Factor]
    scoring: Scoring

    def band(self, score: int) -> Band:
        for b in self.scoring.bands:
            if b.min <= score <= b.max:
                return b
        raise RubricError(f"no band covers score {score}")


def parse(raw: dict) -> Rubric:  # type: ignore[type-arg]
    if raw.get("schema") != RUBRIC_SCHEMA:
        raise RubricError(f"expected schema {RUBRIC_SCHEMA!r}, got {raw.get('schema')!r}")
    r = Rubric.model_validate({**raw, "schema_": raw["schema"]})
    ids = [f.id for f in r.factors]
    if len(ids) != len(set(ids)):
        raise RubricError("duplicate factor id")
    if any(f.weight < 0 for f in r.factors):
        raise RubricError("factor weights must be non-negative")
    for score in range(0, 101):
        r.band(score)  # the bands must cover 0..100
    return r


def rubric_path() -> Path:
    return get_settings().fixtures_dir / "detectability_rubric.json"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> Rubric:
    return parse(json.loads(Path(path).read_text(encoding="utf-8")))


def load_rubric() -> Rubric:
    p = rubric_path()
    if not p.exists():
        raise RubricError(f"detectability rubric not found at {p}")
    return _load(str(p), p.stat().st_mtime)


# --- the score ------------------------------------------------------------------


class DetectionRef(BaseModel):
    id: str
    resolved: bool  # defined in identity_detections.json (so Bianca can evaluate it)
    name: str = ""
    data_source: str = ""
    because: list[str]  # labels of the present factors that trigger it


class FactorResult(BaseModel):
    id: str
    label: str
    weight: int
    present: bool
    basis: str  # derived | assumed | absent
    why: str
    note: str
    triggers_detection: list[str]


class DetectabilityRead(BaseModel):
    campaign_id: int
    campaign_name: str
    score: int
    band: str
    method: str
    factors: list[FactorResult]
    detections: list[DetectionRef]
    assumed: list[str]
    note: str = (
        "Detectability only: how likely this simulation is to be caught, and by which detection. "
        "Jackal builds no evasion payloads."
    )


def _derive(session: Session, c: Campaign) -> dict[str, str]:
    """factor id -> why it is present, for the factors Jackal can establish from local data."""
    out: dict[str, str] = {}
    if c.channel == Channel.email:
        out["channel"] = "Delivered by email, which is highly logged."
    if IMPERSONATION in c.mitre_techniques_json:
        out["display_name_spoof"] = "The pretext maps ATT&CK T1656 (Impersonation)."
    if len(c.recipients_json) >= BURST_RECIPIENTS:
        out["volume_velocity"] = f"{len(c.recipients_json)} recipients in one send."

    recipients = {r.get("target_id") for r in c.recipients_json}
    chains = load_chains().by_id()
    for run in killchain.list_runs(session, c.engagement_id):
        if run.target_id not in recipients:
            continue
        chain = chains.get(run.chain_id)
        if chain is None:
            continue
        executed = {s["order"] for s in run.stages_json if s.get("executed")}
        for stage in chain.stages:
            if stage.order not in executed:
                continue
            who = f"emulated chain run #{run.id} ({chain.name})"
            if stage.attack_id == TOKEN_REPLAY:
                out.setdefault("aitm_token_replay", f"Session replay stage executed in {who}.")
            if HOSTING_DETECTION in stage.detection_ids:
                out.setdefault("hosting_infra", f"Hosting-ASN source emitted in {who}.")
    return out


def score_campaign(
    session: Session, c: Campaign, *, assume: set[str] | None = None
) -> DetectabilityRead:
    assert c.id is not None
    rubric = load_rubric()
    known = {f.id for f in rubric.factors}
    assume = set(assume or set())
    unknown = assume - known
    if unknown:
        raise RubricError(f"unknown factor(s): {sorted(unknown)}")
    derived = _derive(session, c)

    factors: list[FactorResult] = []
    for f in rubric.factors:
        if f.id in derived:
            present, basis, why = True, "derived", derived[f.id]
        elif f.id in assume:
            present, basis, why = True, "assumed", "Assumed by the operator (what-if)."
        else:
            present, basis, why = False, "absent", "Not established for this campaign."
        factors.append(
            FactorResult(
                id=f.id,
                label=f.label,
                weight=f.weight,
                present=present,
                basis=basis,
                why=why,
                note=f.note,
                triggers_detection=f.triggers_detection,
            )
        )

    score = max(0, min(100, sum(f.weight for f in factors if f.present)))
    defined = identity.load_detections().by_id()
    because: dict[str, list[str]] = {}
    for fr in factors:
        if fr.present:
            for d in fr.triggers_detection:
                because.setdefault(d, []).append(fr.label)
    detections = []
    for d, labels in because.items():
        det = defined.get(d)
        detections.append(
            DetectionRef(
                id=d,
                resolved=det is not None,
                name=det.name if det else "",
                data_source=det.data_source if det else "",
                because=labels,
            )
        )
    return DetectabilityRead(
        campaign_id=c.id,
        campaign_name=c.name,
        score=score,
        band=rubric.band(score).label,
        method=rubric.scoring.method,
        factors=factors,
        detections=detections,
        assumed=sorted(assume - set(derived)),
    )
