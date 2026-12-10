from fastapi import APIRouter
from sqlmodel import select

from app.deps import CurrentUser, SessionDep
from app.models import Project, ProjectCreate

router = APIRouter(prefix="/projects", tags=["projects"])


@router.post("/")
def create_project(project_in: ProjectCreate, session: SessionDep, current_user: CurrentUser):
    project = Project.model_validate(project_in)
    if project.owner_id is None:
        project.owner_id = current_user.id
    session.add(project)
    session.commit()
    return project


@router.get("/{project_id}")
def read_project(project_id: int, session: SessionDep, current_user: CurrentUser):
    stmt = select(Project).where(Project.id == project_id, Project.owner_id == current_user.id)
    return session.exec(stmt).first()
