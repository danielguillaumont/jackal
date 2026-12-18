"""Sign-in state shared by every API replica: the login throttle and the SSO replay cache.

Both used to live in one process's memory, which meant a second replica had its own counters
(an attacker could spread guesses across replicas) and its own replay cache (a captured ID token
could be redeemed once per replica). Keys are stored as SHA-256 digests, so neither table holds
an email address or a token nonce.
"""

from sqlmodel import Field, SQLModel


class LoginThrottleState(SQLModel, table=True):
    __tablename__ = "loginthrottle"

    key: str = Field(primary_key=True, max_length=64)
    failures: int = 0
    window_started: float = 0.0
    locked_until: float = 0.0


class SsoReplay(SQLModel, table=True):
    __tablename__ = "ssoreplay"

    key: str = Field(primary_key=True, max_length=64)
    expires: float = Field(index=True)
