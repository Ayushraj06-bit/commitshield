"""Scan reports as JSON, CSV or PDF. Every text field is redacted again on the way out."""

import csv
import io
import json

from fastapi import HTTPException, status
from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ingest import decision_doc
from app.models import Decision, Finding, Repository, Scan
from app.queries import SEVERITY_SORT
from app.redact import redact, redact_obj

CSV_COLUMNS = ["id", "severity", "original_severity", "source_tool", "rule_id", "file_path", "line_start",
               "package", "package_version", "advisory_id", "fixed_version", "status", "message_redacted",
               "remediation", "fingerprint", "first_seen", "last_seen"]


def collect(db: Session, scan_id: int) -> dict:
    row = db.execute(select(Scan, Repository.full_name).join(Repository).where(Scan.id == scan_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    scan, repository = row
    decision = db.scalar(select(Decision).where(Decision.scan_id == scan_id))
    findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(SEVERITY_SORT, Finding.id)).all()
    return redact_obj({
        "scan": {"id": scan.id, "repository": repository, "commit_sha": scan.commit_sha, "scan_type": scan.scan_type,
                 "branch": scan.branch, "base_branch": scan.base_branch, "pr_number": scan.pr_number,
                 "status": scan.status, "started_at": scan.started_at.isoformat(),
                 "tool_versions": scan.tool_versions_json},
        "decision": decision_doc(decision, scan, repository).model_dump(mode="json") if decision else None,
        "findings": [{c: (getattr(f, c).isoformat() if c in ("first_seen", "last_seen") else getattr(f, c))
                      for c in CSV_COLUMNS} for f in findings],
    })


def to_json(data: dict) -> bytes:
    return json.dumps(data, indent=2).encode()


def _csv_safe(value) -> str:
    """Stop spreadsheet formula injection: a cell starting with = + - @ (or tab/CR) is prefixed with '."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(data: dict) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    for f in data["findings"]:
        writer.writerow([_csv_safe(f[c]) for c in CSV_COLUMNS])
    return out.getvalue().encode("utf-8-sig")  # BOM so Excel reads UTF-8


def _latin1(text) -> str:
    # The built-in PDF fonts are Latin-1; replace anything else instead of failing.
    return redact(str(text)).encode("latin-1", "replace").decode("latin-1")


def to_pdf(data: dict) -> bytes:
    scan, decision, findings = data["scan"], data["decision"], data["findings"]
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_title(f"CommitShield scan {scan['id']}")
    pdf.add_page()

    def heading(text: str, size: int = 13) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", size)
        pdf.cell(0, 8, _latin1(text), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)

    def line(text: str) -> None:
        pdf.multi_cell(0, 5, _latin1(text), new_x="LMARGIN", new_y="NEXT")

    heading(f"CommitShield scan report #{scan['id']}", 16)
    line(f"Repository: {scan['repository']}    Commit: {scan['commit_sha']}")
    pr = f"PR #{scan['pr_number']} into {scan['base_branch']}" if scan["pr_number"] else scan["scan_type"]
    line(f"Branch: {scan['branch']} ({pr})    Scanned: {scan['started_at']}")

    heading("Decision")
    if decision:
        pdf.set_font("Helvetica", "B", 12)
        colour = {"PASS": (22, 163, 74), "WARN": (217, 119, 6), "BLOCK": (220, 38, 38)}[decision["decision"]]
        pdf.set_text_color(*colour)
        pdf.cell(0, 7, _latin1(decision["decision"] + (f"  (decided by {decision['decisive_rule']})"
                                                       if decision["decisive_rule"] else "")),
                 new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "", 9)
        line(f"Policy {decision['policy_name']} v{decision['policy_version']} (sha256 {decision['policy_hash'][:16]}...), "
             f"risk score {decision['risk_score']}, evaluated {decision['evaluated_at']}")
        line("Counts: " + ", ".join(f"{k} {v}" for k, v in decision["counts_by_severity"].items()))
        heading("Why this decision", 11)
        for r in decision["decision_reasons"]:
            line(f"[{r['effect']}] {r['rule']}: {r['explanation']}")
        heading("Scanners", 11)
        for s in decision["scanner_statuses"]:
            line(f"{s['tool']} {s.get('version') or '?'}: {s['status']}")
    else:
        line("No decision recorded.")

    heading(f"Findings ({len(findings)})")
    if findings:
        with pdf.table(col_widths=(14, 14, 50, 45, 77), text_align="LEFT", line_height=4.5) as table:
            table.row(["Severity", "Tool", "Rule", "Location", "Message"])
            for f in findings:
                where = f"{f['package']} {f['package_version']}" if f["package"] else f"{f['file_path']}:{f['line_start']}"
                table.row([_latin1(v)[:300] for v in (f["severity"], f["source_tool"], f["rule_id"], where,
                                                      f["message_redacted"])])
    else:
        line("None.")
    return bytes(pdf.output())
