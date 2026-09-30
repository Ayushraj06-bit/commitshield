"""Time-limited exceptions for individual findings.

Anyone signed in can request one (with a justification and an expiry of at most 90 days). A reviewer or above
approves or rejects it; the requester can never approve their own. Exceptions for high or critical findings
need a second, different approver. The policy engine applies an exception only while it is approved and
unexpired, and only when the policy allows waiving that rule, so expiry needs no clean-up job."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, aliased

from app.audit import audit
from app.auth import ROLE_RANK, CurrentUser, Reviewer
from app.db import DB
from app.models import Finding, PolicyException, Scan, User
from app.queries import PageParams, get_or_404, paginate
from app.schemas import ExceptionCreate, ExceptionOut, Page

router = APIRouter(prefix="/api", tags=["exceptions"])

MAX_DAYS = 90
TWO_APPROVER_SEVERITIES = {"critical", "high"}
State = Literal["pending", "awaiting_second_approval", "active", "expired", "rejected", "revoked"]
Requester, Approver, SecondApprover = aliased(User), aliased(User), aliased(User)


def state_of(e: PolicyException, now: datetime) -> str:
    if e.status == "pending":
        return "awaiting_second_approval" if e.approved_by else "pending"
    if e.status == "approved":
        return "active" if e.expires_at > now else "expired"
    return e.status


def exception_out(e: PolicyException, requester: str, approver: str | None, second: str | None) -> ExceptionOut:
    now = datetime.now(UTC)
    state = state_of(e, now)
    return ExceptionOut(
        id=e.id, fingerprint=e.fingerprint, repository_id=e.repository_id, summary=e.summary, reason=e.reason,
        severity=e.severity, status=e.status, state=state, active=state == "active",
        required_approvals=e.required_approvals,
        approvals=sum(x is not None for x in (e.approved_by, e.second_approver_id)),
        requested_by=e.requested_by, requested_by_name=requester, approved_by=e.approved_by,
        approved_by_name=approver, second_approver_id=e.second_approver_id, second_approver_name=second,
        expires_at=e.expires_at, created_at=e.created_at, decided_at=e.decided_at)


def _with_names():
    return (select(PolicyException, Requester.name, Approver.name, SecondApprover.name)
            .join(Requester, Requester.id == PolicyException.requested_by)
            .outerjoin(Approver, Approver.id == PolicyException.approved_by)
            .outerjoin(SecondApprover, SecondApprover.id == PolicyException.second_approver_id))


def load(db: Session, exception_id: int) -> ExceptionOut:
    row = db.execute(_with_names().where(PolicyException.id == exception_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Exception {exception_id} not found")
    return exception_out(*row)


def latest_for(db: Session, repository_id: int, fingerprint: str, track_key: str | None) -> ExceptionOut | None:
    """The newest exception for this finding, matched like the policy engine does: same fingerprint, or same
    tracking key (the finding's code moved since the exception was requested)."""
    match = PolicyException.fingerprint == fingerprint
    if track_key:
        match = or_(match, PolicyException.track_key == track_key)
    row = db.execute(_with_names().where(PolicyException.repository_id == repository_id, match)
                     .order_by(PolicyException.id.desc()).limit(1)).first()
    return exception_out(*row) if row else None


@router.post("/findings/{finding_id}/exceptions", response_model=ExceptionOut, status_code=status.HTTP_201_CREATED)
def request_exception(finding_id: int, body: ExceptionCreate, db: DB, user: CurrentUser):
    """Ask for this finding (by fingerprint, in this repository) to be waived until `expires_at`."""
    row = db.execute(select(Finding, Scan.repository_id).join(Scan, Scan.id == Finding.scan_id)
                     .where(Finding.id == finding_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Finding {finding_id} not found")
    finding, repository_id = row
    now = datetime.now(UTC)
    if body.expires_at.tzinfo is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "expires_at needs a timezone")
    if not now < body.expires_at <= now + timedelta(days=MAX_DAYS):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"expires_at must be within the next {MAX_DAYS} days")
    open_one = db.scalar(select(PolicyException.id).where(
        PolicyException.repository_id == repository_id,
        or_(PolicyException.fingerprint == finding.fingerprint, PolicyException.track_key == finding.track_key),
        or_(PolicyException.status == "pending",
            and_(PolicyException.status == "approved", PolicyException.expires_at > now))))
    if open_one:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Exception {open_one} is already pending or active")
    where = f"{finding.package} {finding.package_version}" if finding.package else f"{finding.file_path}:{finding.line_start}"
    exc = PolicyException(
        fingerprint=finding.fingerprint, track_key=finding.track_key, repository_id=repository_id,
        reason=body.reason, requested_by=user.id,
        expires_at=body.expires_at, status="pending", summary=f"{finding.rule_id} at {where}"[:500],
        severity=finding.severity, required_approvals=2 if finding.severity in TWO_APPROVER_SEVERITIES else 1)
    db.add(exc)
    db.flush()
    audit(db, user.id, "exception.requested", "exception", exc.id, finding_id=finding.id, severity=finding.severity,
          required_approvals=exc.required_approvals, expires_at=body.expires_at.isoformat())
    db.commit()
    return load(db, exc.id)


STATE_FILTERS = {
    "pending": lambda now: and_(PolicyException.status == "pending", PolicyException.approved_by.is_(None)),
    "awaiting_second_approval": lambda now: and_(PolicyException.status == "pending",
                                                 PolicyException.approved_by.is_not(None)),
    "active": lambda now: and_(PolicyException.status == "approved", PolicyException.expires_at > now),
    "expired": lambda now: and_(PolicyException.status == "approved", PolicyException.expires_at <= now),
    "rejected": lambda now: PolicyException.status == "rejected",
    "revoked": lambda now: PolicyException.status == "revoked",
}


@router.get("/exceptions", response_model=Page[ExceptionOut])
def list_exceptions(db: DB, user: CurrentUser, params: PageParams, repository_id: int | None = None,
                    state: Annotated[State | None, Query()] = None):
    stmt = _with_names().order_by(PolicyException.id.desc())
    if repository_id is not None:
        stmt = stmt.where(PolicyException.repository_id == repository_id)
    if state:
        stmt = stmt.where(STATE_FILTERS[state](datetime.now(UTC)))
    return paginate(db, stmt, params, lambda r: exception_out(*r))


@router.post("/exceptions/{exception_id}/approve", response_model=ExceptionOut)
def approve(exception_id: int, db: DB, user: Reviewer):
    """Reviewer or above, never the requester. High/critical need two different approvers; the exception
    becomes active only with the last required approval. The database enforces these rules too."""
    exc = get_or_404(db, PolicyException, exception_id)
    now = datetime.now(UTC)
    if exc.status != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Exception is {exc.status}")
    if exc.requested_by == user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot approve your own exception request")
    if exc.approved_by == user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "A second, different approver is required")
    if exc.expires_at <= now:
        raise HTTPException(status.HTTP_409_CONFLICT, "Exception already expired")
    if exc.approved_by is None:
        exc.approved_by = user.id
        step = 1
    else:
        exc.second_approver_id = user.id
        step = 2
    if step == exc.required_approvals:
        exc.status, exc.decided_at = "approved", now
    audit(db, user.id, "exception.approved", "exception", exc.id, approval=f"{step}/{exc.required_approvals}",
          active=exc.status == "approved", fingerprint=exc.fingerprint)
    db.commit()
    return load(db, exc.id)


def _close(db: Session, exception_id: int, user: User, allowed_from: set[str], new_status: str, event: str):
    exc = get_or_404(db, PolicyException, exception_id)
    if exc.status not in allowed_from:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Exception is {exc.status}")
    previous, exc.status, exc.decided_at = exc.status, new_status, datetime.now(UTC)
    audit(db, user.id, event, "exception", exc.id, previous=previous, fingerprint=exc.fingerprint)
    db.commit()
    return load(db, exc.id)


@router.post("/exceptions/{exception_id}/reject", response_model=ExceptionOut)
def reject(exception_id: int, db: DB, user: Reviewer):
    exc = get_or_404(db, PolicyException, exception_id)
    if exc.requested_by == user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Withdraw your own request with revoke instead")
    return _close(db, exception_id, user, {"pending"}, "rejected", "exception.rejected")


@router.post("/exceptions/{exception_id}/revoke", response_model=ExceptionOut)
def revoke(exception_id: int, db: DB, user: CurrentUser):
    """Reviewers can revoke any exception; the requester can withdraw their own."""
    exc = get_or_404(db, PolicyException, exception_id)
    if exc.requested_by != user.id and ROLE_RANK[user.role] < ROLE_RANK["reviewer"]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the requester or a reviewer can revoke")
    return _close(db, exception_id, user, {"pending", "approved"}, "revoked", "exception.revoked")
