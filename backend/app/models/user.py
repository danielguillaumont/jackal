from sqlmodel import Field, SQLModel

from app.models.enums import Role


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(index=True, unique=True)
    display_name: str = ""
    hashed_password: str
    role: Role = Field(default=Role.operator)
