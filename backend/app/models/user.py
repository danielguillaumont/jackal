from sqlmodel import Field, SQLModel

from app.models.enums import Role


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(index=True, unique=True)
    display_name: str = ""
    hashed_password: str
    role: Role = Field(default=Role.operator)
    # Account disable and token revocation (SECURITY_REVIEW §1.4). A token carries the
    # token_version it was minted with; bumping this column invalidates every token for the user
    # (logout-everywhere / compromise response). is_active=False blocks the account immediately.
    is_active: bool = True
    token_version: int = 0
