import json
from typing import Annotated

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.audit import audit
from app.auth import Admin, CurrentUser, Maintainer, new_ci_token
from app.db import DB
from app.ingest import current_policy
from app.models import Decision, Policy, Repository, Scan, User
from app.policy import DEFAULT_TEMPLATE, MAX_POLICY_BYTES, PolicyDocument, parse_yaml, templates
from app.queries import PageParams, get_or_404, latest_scans, paginate, scan_fields
from app.schemas import (
    CITokenOut,
    Outcome,
    Page,
    PolicyOut,
    PolicySummary,
    PolicyTemplate,
    PolicyValidation,
    PolicyVersion,
    RepositoryCreate,
    RepositoryOut,
    RepositorySettings,
    ScanOut,
    ScanType,
)

YAML_TYPES = {"application/yaml", "application/x-yaml", "text/yaml"}

router = APIRouter(prefix="/api/repositories", tags=["repositories"])


def _repository_out(repo: Repository, **latest) -> RepositoryOut:
    return RepositoryOut(id=repo.id, github_repo_id=repo.github_repo_id, full_name=repo.full_name,
                         default_branch=repo.default_branch, has_ci_token=repo.ci_token_hash is not None,
                         app_installed=repo.installation_id is not None,
                         retention_days=(repo.settings_json or {}).get("retention_days"), **latest)


@router.get("", response_model=Page[RepositoryOut])
def list_repositories(db: DB, user: CurrentUser, params: PageParams,
                      q: Annotated[str | None, Query(max_length=255, description="Name contains (any case)")] = None):
    latest = latest_scans()
    stmt = (select(Repository, latest.c.scan_id, latest.c.outcome, latest.c.risk_score, latest.c.started_at)
            .outerjoin(latest, latest.c.repository_id == Repository.id)
            .order_by(Repository.full_name))
    if q:
        stmt = stmt.where(Repository.full_name.icontains(q, autoescape=True))
    return paginate(db, stmt, params, lambda r: _repository_out(
        r.Repository, latest_scan_id=r.scan_id, latest_outcome=r.outcome,
        latest_risk_score=r.risk_score, latest_scan_at=r.started_at))


@router.get("/{repository_id}", response_model=RepositoryOut)
def get_repository(repository_id: int, db: DB, user: CurrentUser):
    latest = latest_scans()
    row = db.execute(select(Repository, latest.c.scan_id, latest.c.outcome, latest.c.risk_score, latest.c.started_at)
                     .outerjoin(latest, latest.c.repository_id == Repository.id)
                     .where(Repository.id == repository_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Repository {repository_id} not found")
    return _repository_out(row.Repository, latest_scan_id=row.scan_id, latest_outcome=row.outcome,
                           latest_risk_score=row.risk_score, latest_scan_at=row.started_at)


@router.post("", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def create_repository(body: RepositoryCreate, db: DB, admin: Admin):
    repo = Repository(**body.model_dump())
    db.add(repo)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Repository already registered") from None
    audit(db, admin.id, "repository.created", "repository", repo.id, full_name=repo.full_name)
    db.commit()
    return _repository_out(repo)


@router.post("/{repository_id}/ci-token", response_model=CITokenOut)
def rotate_ci_token(repository_id: int, db: DB, admin: Admin, response: Response):
    """Issue a new CI upload token (the old one stops working). Only its SHA-256 is stored."""
    repo = get_or_404(db, Repository, repository_id)
    token, repo.ci_token_hash = new_ci_token()
    audit(db, admin.id, "repository.ci_token_rotated", "repository", repo.id)
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return CITokenOut(repository_id=repo.id, token=token)


@router.get("/{repository_id}/scans", response_model=Page[ScanOut])
def list_scans(repository_id: int, db: DB, user: CurrentUser, params: PageParams,
               scan_type: ScanType | None = None, outcome: Outcome | None = None,
               pr_number: Annotated[int | None, Query(ge=1)] = None,
               branch: Annotated[str | None, Query(max_length=255)] = None):
    get_or_404(db, Repository, repository_id)
    stmt = (select(Scan, Decision.outcome, Decision.risk_score)
            .outerjoin(Decision, Decision.scan_id == Scan.id)
            .where(Scan.repository_id == repository_id)
            .order_by(Scan.started_at.desc(), Scan.id.desc()))
    for column, value in ((Scan.scan_type, scan_type), (Decision.outcome, outcome), (Scan.pr_number, pr_number),
                          (Scan.branch, branch)):
        if value is not None:
            stmt = stmt.where(column == value)
    return paginate(db, stmt, params, lambda r: ScanOut(**scan_fields(r.Scan), outcome=r.outcome,
                                                        risk_score=r.risk_score))


def _policy_out(repository_id: int, policy: PolicyDocument, row: Policy | None) -> PolicyOut:
    return PolicyOut(repository_id=repository_id, version=row.version if row else 0, is_default=row is None,
                     policy_hash=policy.sha256(), policy=policy, policy_yaml=policy.to_yaml(),
                     created_by=row.created_by if row else None, created_at=row.created_at if row else None)


def parse_policy(raw: bytes, is_yaml: bool) -> tuple[PolicyDocument | None, list[dict]]:
    """(policy, []) or (None, errors). Errors carry locations and messages only, never the input."""
    try:
        return PolicyDocument.model_validate(parse_yaml(raw) if is_yaml else json.loads(raw)), []
    except ValidationError as exc:
        return None, [{"loc": ("body", *e["loc"]), "msg": e["msg"], "type": e["type"]}
                      for e in exc.errors(include_input=False)]
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        return None, [{"loc": ("body",), "type": "parse_error", "msg": f"Invalid YAML{where}: {exc.problem}"}]
    except (yaml.YAMLError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, yaml.YAMLError) and "aliases" in str(exc) else ""
        return None, [{"loc": ("body",), "type": "parse_error",
                       "msg": detail or f"Body is not valid {'YAML' if is_yaml else 'JSON'}"}]


async def policy_source(request: Request) -> tuple[bytes, bool]:
    raw = await request.body()
    if len(raw) > MAX_POLICY_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Policy exceeds {MAX_POLICY_BYTES} bytes")
    return raw, request.headers.get("content-type", "").split(";")[0].strip() in YAML_TYPES


async def policy_body(source: Annotated[tuple[bytes, bool], Depends(policy_source)]) -> PolicyDocument:
    """PUT body as YAML (Content-Type: application/yaml) or JSON. Validated against PolicyDocument."""
    policy, errors = parse_policy(*source)
    if errors:
        raise RequestValidationError(errors)
    return policy


@router.get("/{repository_id}/policy", response_model=PolicyOut)
def get_policy(repository_id: int, db: DB, user: Maintainer):
    get_or_404(db, Repository, repository_id)
    return _policy_out(repository_id, *current_policy(db, repository_id))


@router.put("/{repository_id}/policy", response_model=PolicyOut, openapi_extra={"requestBody": {
    "required": True,
    "content": {
        "application/json": {"schema": {"$ref": "#/components/schemas/PolicyDocument"}},
        "application/yaml": {"schema": {"type": "string", "description": "A policy file like policies/strict.yml"}},
    },
}})
def put_policy(repository_id: int, user: Maintainer, db: DB,  # auth before body parsing: 401/403 beat 422
               policy: Annotated[PolicyDocument, Depends(policy_body)]):
    """Save a new policy version (YAML or JSON). Versions are immutable and hashed; every decision
    records the policy name, version and hash it was judged by."""
    get_or_404(db, Repository, repository_id)
    _, current = current_policy(db, repository_id)
    if current and current.policy_hash == policy.sha256():
        return _policy_out(repository_id, policy, current)  # unchanged: no new version
    row = Policy(repository_id=repository_id, version=(current.version if current else 0) + 1,
                 policy_json=policy.model_dump(mode="json"), policy_hash=policy.sha256(), created_by=user.id)
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Policy changed concurrently; reload and retry") from None
    audit(db, user.id, "policy.updated", "repository", repository_id, name=policy.name, version=row.version,
          policy_hash=row.policy_hash, previous_hash=current.policy_hash if current else None)
    db.commit()
    db.refresh(row)
    return _policy_out(repository_id, policy, row)


@router.get("/{repository_id}/policy/versions", response_model=list[PolicyVersion])
def policy_versions(repository_id: int, db: DB, user: Maintainer):
    """Every saved version, newest first, ending with version 0 (the strict template the repo started on)."""
    get_or_404(db, Repository, repository_id)
    rows = db.execute(select(Policy, User.name).outerjoin(User, User.id == Policy.created_by)
                      .where(Policy.repository_id == repository_id).order_by(Policy.version.desc())).all()
    versions = [PolicyVersion(version=p.version, name=p.policy_json.get("name", "?"), policy_hash=p.policy_hash,
                              policy_yaml=PolicyDocument.model_validate(p.policy_json).to_yaml(),
                              created_by_name=name, created_at=p.created_at) for p, name in rows]
    default = templates()[DEFAULT_TEMPLATE]
    return [*versions, PolicyVersion(version=0, name=default.name, policy_hash=default.sha256(),
                                     policy_yaml=default.to_yaml(), created_by_name=None, created_at=None)]


@router.get("/{repository_id}/policy/summary", response_model=PolicySummary)
def policy_summary(repository_id: int, db: DB, user: CurrentUser):
    """What the current policy does, readable by every signed-in user (editing stays maintainer+)."""
    get_or_404(db, Repository, repository_id)
    policy, row = current_policy(db, repository_id)
    return PolicySummary(repository_id=repository_id, name=policy.name, version=row.version if row else 0,
                         is_default=row is None, policy_hash=policy.sha256(),
                         protected_branches=policy.protected_branches, fail_open=policy.fail_open,
                         exceptions_can_waive=policy.exceptions_can_waive,
                         actions=policy.actions.model_dump(mode="json"))


@router.patch("/{repository_id}/settings", response_model=RepositoryOut)
def update_settings(repository_id: int, body: RepositorySettings, db: DB, admin: Admin):
    repo = get_or_404(db, Repository, repository_id)
    previous = (repo.settings_json or {}).get("retention_days")
    settings_json = {k: v for k, v in (repo.settings_json or {}).items() if k != "retention_days"}
    if body.retention_days is not None:
        settings_json["retention_days"] = body.retention_days
    repo.settings_json = settings_json  # reassign so SQLAlchemy sees the JSONB change
    audit(db, admin.id, "repository.settings_changed", "repository", repo.id,
          retention_days=body.retention_days, previous=previous)
    db.commit()
    return _repository_out(repo)


templates_router = APIRouter(prefix="/api/policies", tags=["repositories"])


@templates_router.post("/validate", response_model=PolicyValidation, openapi_extra={"requestBody": {
    "required": True, "content": {"application/yaml": {"schema": {"type": "string"}},
                                  "application/json": {"schema": {"type": "object"}}}}})
def validate_policy(user: Maintainer, source: Annotated[tuple[bytes, bool], Depends(policy_source)]):
    """Dry run for the policy editor: validates without saving and returns the hash it would get."""
    policy, errors = parse_policy(*source)
    return PolicyValidation(valid=policy is not None, policy_hash=policy.sha256() if policy else None, errors=errors)


@templates_router.get("/templates", response_model=list[PolicyTemplate])
def list_templates(user: CurrentUser):
    """The YAML policies shipped in /policies. Repositories without a saved policy use 'strict'."""
    return [PolicyTemplate(name=name, policy_hash=doc.sha256(), policy=doc, policy_yaml=doc.to_yaml())
            for name, doc in templates().items()]
