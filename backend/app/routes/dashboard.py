from datetime import UTC, datetime, time, timedelta

from fastapi import APIRouter
from sqlalchemy import func, select

from app.auth import CurrentUser
from app.db import DB
from app.models import Decision, Finding, Repository, Scan
from app.normalize.schema import Severity
from app.queries import latest_scans
from app.schemas import DashboardSummary, RiskyRepo, TrendPoint

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

DAYS = 30
OUTCOMES = ("PASS", "WARN", "BLOCK")


@router.get("/summary", response_model=DashboardSummary)
def summary(db: DB, user: CurrentUser):
    today = datetime.now(UTC).date()
    first_day = today - timedelta(days=DAYS - 1)
    since = datetime.combine(first_day, time.min, UTC)
    latest = latest_scans()

    def count(stmt) -> int:
        return db.scalar(select(func.count()).select_from(stmt.subquery()))

    totals = {
        "repositories": count(select(Repository.id)),
        "scans": count(select(Scan.id)),
        "scans_30d": count(select(Scan.id).where(Scan.started_at >= since)),
        "open_findings_latest": count(select(Finding.id).join(latest, latest.c.scan_id == Finding.scan_id)
                                      .where(Finding.status == "open")),
        "blocked_repositories": count(select(latest.c.scan_id).where(latest.c.outcome == "BLOCK")),
    }

    day = func.date(func.timezone("UTC", Scan.started_at))
    trend = {first_day + timedelta(days=i): {s.value: 0 for s in Severity} for i in range(DAYS)}
    for d, severity, n in db.execute(
        select(day, Finding.severity, func.count()).join(Scan, Scan.id == Finding.scan_id)
        .where(Scan.started_at >= since).group_by(day, Finding.severity)
    ):
        trend[d][severity] = n

    found = dict(db.execute(select(Decision.outcome, func.count()).join(Scan, Scan.id == Decision.scan_id)
                            .where(Scan.started_at >= since).group_by(Decision.outcome)).all())
    outcomes = {o: found.get(o, 0) for o in OUTCOMES}
    total = sum(outcomes.values())

    top = db.execute(
        select(latest.c.repository_id, Repository.full_name, latest.c.scan_id, latest.c.outcome, latest.c.risk_score)
        .join(Repository, Repository.id == latest.c.repository_id)
        .where(latest.c.outcome.is_not(None))
        .order_by(latest.c.risk_score.desc(), Repository.full_name)
        .limit(5)
    ).all()

    return DashboardSummary(
        totals=totals,
        severity_trend=[TrendPoint(date=d.isoformat(), counts=c) for d, c in trend.items()],
        outcomes_30d=outcomes,
        outcome_ratio_30d={o: round(n / total, 3) if total else 0.0 for o, n in outcomes.items()},
        top_risky_repos=[RiskyRepo(repository_id=r.repository_id, full_name=r.full_name, scan_id=r.scan_id,
                                   outcome=r.outcome, risk_score=r.risk_score) for r in top],
    )
