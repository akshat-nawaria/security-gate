from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(unique=True)
    hashed_password: str
    is_admin: bool = False


class UserSignup(SQLModel):
    email: str
    password: str
    is_admin: bool = False


class NoteBase(SQLModel):
    title: str
    body: str = ""


class NoteCreate(NoteBase):
    pass


class Note(NoteBase, table=True):
    id: int | None = Field(default=None, primary_key=True)
    owner_id: int = Field(foreign_key="user.id")


class ProjectCreate(SQLModel):
    name: str
    owner_id: int | None = None


class Project(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    owner_id: int = Field(foreign_key="user.id")


class Tag(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    label: str
