import time
from datetime import UTC, datetime, timedelta
from datetime import time as clock

from fastapi import APIRouter
from sqlalchemy import Integer, cast, func, select, true
from sqlalchemy.dialects.postgresql import distinct_on

from app.auth import CurrentUser
from app.db import DB
from app.models import Decision, Finding, Repository, Scan
from app.normalize.schema import Severity
from app.queries import latest_scans, scan_fields
from app.schemas import DashboardSummary, RecentScan, RiskyRepo, Totals, TrendPoint

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

DAYS = 30
OUTCOMES = ("PASS", "WARN", "BLOCK")
RECENT = 8
LIVE = Scan.status != "superseded"


CACHE_SECONDS = 30
_cache: dict = {"key": None, "at": 0.0, "value": None}


def _freshness_key(db) -> tuple:
    """Changes whenever the summary can: a new scan (upload or re-run), a new repository, a new day. Two
    index-only lookups. Retention purges are caught by the TTL."""
    return (datetime.now(UTC).date(), db.scalar(select(func.max(Scan.id))), db.scalar(select(func.max(Repository.id))))


@router.get("/summary", response_model=DashboardSummary)
def summary(db: DB, user: CurrentUser):
    """Same for every signed-in user, so one cached copy is shared until the data it depends on changes."""
    key = _freshness_key(db)
    if _cache["key"] == key and time.monotonic() - _cache["at"] < CACHE_SECONDS:
        return _cache["value"]
    value = build_summary(db)
    _cache.update(key=key, at=time.monotonic(), value=value)
    return value


def build_summary(db) -> DashboardSummary:
    today = datetime.now(UTC).date()
    first_day = today - timedelta(days=DAYS - 1)
    since = datetime.combine(first_day, clock.min, UTC)
    latest = latest_scans()

    def count(stmt) -> int:
        return db.scalar(select(func.count()).select_from(stmt.subquery()))

    open_in_latest = select(Finding.id).join(latest, latest.c.scan_id == Finding.scan_id).where(Finding.status == "open")
    latest_per_pr = (select(Scan.id, Decision.outcome).join(Decision, Decision.scan_id == Scan.id)
                     .where(LIVE, Scan.pr_number.is_not(None))
                     .ext(distinct_on(Scan.repository_id, Scan.pr_number))
                     .order_by(Scan.repository_id, Scan.pr_number, Scan.started_at.desc(), Scan.id.desc())
                     .subquery())

    found = dict(db.execute(select(Decision.outcome, func.count()).join(Scan, Scan.id == Decision.scan_id)
                            .where(LIVE, Scan.started_at >= since).group_by(Decision.outcome)).all())
    outcomes = {o: found.get(o, 0) for o in OUTCOMES}
    decided = sum(outcomes.values())

    totals = Totals(
        repositories=count(select(Repository.id)),
        scans=count(select(Scan.id).where(LIVE)),
        scans_30d=count(select(Scan.id).where(LIVE, Scan.started_at >= since)),
        blocked_prs=count(select(latest_per_pr.c.id).where(latest_per_pr.c.outcome == "BLOCK")),
        open_criticals=count(open_in_latest.where(Finding.severity == "critical")),
        open_findings=count(open_in_latest),
        pass_rate_30d=round(outcomes["PASS"] / decided, 3) if decided else 0.0,
    )

    # Sum each scan's stored counts_by_severity (one row per scan) instead of counting finding rows: the same
    # numbers (every finding row is one judged finding), without reading every finding of the last 30 days.
    day = func.date(func.timezone("UTC", Scan.started_at))
    per_severity = func.jsonb_each_text(Decision.counts_by_severity).table_valued("key", "value")
    trend = {first_day + timedelta(days=i): {s.value: 0 for s in Severity} for i in range(DAYS)}
    for d, severity, n in db.execute(
        select(day, per_severity.c.key, func.sum(cast(per_severity.c.value, Integer)))
        .select_from(Scan).join(Decision, Decision.scan_id == Scan.id).join(per_severity, true())
        .where(LIVE, Scan.started_at >= since).group_by(day, per_severity.c.key)
    ):
        if severity in trend[d]:
            trend[d][severity] = int(n)

    recent = db.execute(
        select(Scan, Repository.full_name, Decision.outcome, Decision.risk_score)
        .join(Repository, Repository.id == Scan.repository_id).outerjoin(Decision, Decision.scan_id == Scan.id)
        .where(LIVE).order_by(Scan.started_at.desc(), Scan.id.desc()).limit(RECENT)
    ).all()

    top = db.execute(
        select(latest.c.repository_id, Repository.full_name, latest.c.scan_id, latest.c.outcome, latest.c.risk_score)
        .join(Repository, Repository.id == latest.c.repository_id)
        .where(latest.c.outcome.is_not(None))
        .order_by(latest.c.risk_score.desc(), Repository.full_name)
        .limit(5)
    ).all()

    return DashboardSummary(
        totals=totals,
        recent_scans=[RecentScan(**scan_fields(r.Scan), outcome=r.outcome, risk_score=r.risk_score,
                                 repository=r.full_name) for r in recent],
        severity_trend=[TrendPoint(date=d.isoformat(), counts=c) for d, c in trend.items()],
        outcomes_30d=outcomes,
        outcome_ratio_30d={o: round(n / decided, 3) if decided else 0.0 for o, n in outcomes.items()},
        top_risky_repos=[RiskyRepo(repository_id=r.repository_id, full_name=r.full_name, scan_id=r.scan_id,
                                   outcome=r.outcome, risk_score=r.risk_score) for r in top],
    )
