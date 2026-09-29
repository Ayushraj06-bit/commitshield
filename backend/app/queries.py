"""Query helpers shared by the read routes."""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Query, status
from sqlalchemy import Select, case, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.models import Decision, Finding, Scan
from app.normalize.schema import Severity
from app.schemas import Page, ScanOut


SEVERITY_SORT = case({s.value: rank for rank, s in enumerate(Severity)}, value=Finding.severity)  # critical first


def pagination(
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> tuple[int, int]:
    return page, page_size


PageParams = Annotated[tuple[int, int], Depends(pagination)]


def paginate(db: Session, stmt: Select, params: tuple[int, int], to_item: Callable[[Any], Any]) -> Page:
    page, page_size = params
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    rows = db.execute(stmt.limit(page_size).offset((page - 1) * page_size)).all()
    return Page(items=[to_item(r) for r in rows], total=total, page=page, page_size=page_size)


def get_or_404(db: Session, model, object_id: int):
    obj = db.get(model, object_id)
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{model.__name__} {object_id} not found")
    return obj


def latest_scans():
    """Subquery: each repository's most recent scan with its decision."""
    return (
        select(Scan.id.label("scan_id"), Scan.repository_id, Scan.started_at, Decision.outcome, Decision.risk_score)
        .outerjoin(Decision, Decision.scan_id == Scan.id)
        .where(Scan.status != "superseded")
        .ext(distinct_on(Scan.repository_id))
        .order_by(Scan.repository_id, Scan.started_at.desc(), Scan.id.desc())
        .subquery()
    )


def scan_fields(scan: Scan) -> dict[str, Any]:
    """Scan columns that ScanOut exposes (outcome/risk_score come from the decision)."""
    return {name: getattr(scan, name) for name in ScanOut.model_fields if name not in ("outcome", "risk_score")}
