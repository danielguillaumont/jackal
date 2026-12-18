"""SQLModel tables. Importing this package registers every table on the shared metadata."""

from app.models.api_token import ApiToken
from app.models.audit import AuditCheckpoint, AuditEvent
from app.models.audit_sink import AuditSink
from app.models.auth_state import LoginThrottleState, SsoReplay
from app.models.campaign import Campaign, PretextTemplate, SimEvent
from app.models.debrief import DebriefReport
from app.models.detection import DetectionArtifact, TrainerAttempt
from app.models.disposal import Disposal, EngagementKey
from app.models.dossier import DossierItem
from app.models.engagement import Commission, Engagement, Target
from app.models.killchain import ChainRun, Drill, SyntheticLogEvent
from app.models.ledger import LedgerEntry
from app.models.membership import EngagementMembership
from app.models.mirage import MirageRun
from app.models.persona import Persona
from app.models.remediation import RemediationItem
from app.models.tabletop import TabletopSession
from app.models.testfire import TestFireRun
from app.models.user import User

__all__ = [
    "ApiToken",
    "AuditCheckpoint",
    "AuditEvent",
    "AuditSink",
    "Campaign",
    "ChainRun",
    "Drill",
    "Disposal",
    "DossierItem",
    "EngagementKey",
    "EngagementMembership",
    "LedgerEntry",
    "LoginThrottleState",
    "MirageRun",
    "Persona",
    "PretextTemplate",
    "RemediationItem",
    "SimEvent",
    "SsoReplay",
    "Commission",
    "DebriefReport",
    "DetectionArtifact",
    "Engagement",
    "SyntheticLogEvent",
    "TabletopSession",
    "Target",
    "TestFireRun",
    "TrainerAttempt",
    "User",
]
