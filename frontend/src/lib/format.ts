import type { Finding, Severity } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info", "unknown"];

export const shortSha = (sha: string) => sha.slice(0, 7);

const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31_536_000], ["month", 2_592_000], ["week", 604_800], ["day", 86_400], ["hour", 3_600], ["minute", 60],
];
const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "never";
  const seconds = (new Date(value).getTime() - Date.now()) / 1000;
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit);
  }
  return "just now";
}

export const dateTime = (value: string | null | undefined) =>
  value ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "-";

export const location = (f: Pick<Finding, "package" | "package_version" | "file_path" | "line_start">) =>
  f.package ? `${f.package}@${f.package_version}` : f.line_start ? `${f.file_path}:${f.line_start}` : (f.file_path ?? "-");

export const ruleName = (rule: string) => rule.split(".").at(-1) ?? rule;

export const pct = (ratio: number) => `${Math.round(ratio * 100)}%`;

export const RULE_LABELS: Record<string, string> = {
  "scanner.completeness": "Scanner completeness",
  secret: "Committed secret",
  "severity.critical": "Critical findings",
  "severity.high": "High findings",
  "severity.medium": "Medium findings",
  "severity.low": "Low findings",
  "severity.info": "Informational findings",
  exceptions: "Approved exceptions",
  risk_score: "Risk score",
  pass: "All clear",
};
