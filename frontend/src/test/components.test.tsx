import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { DataTable } from "../components/DataTable";
import { DecisionBadge } from "../components/DecisionBadge";
import { Pipeline } from "../components/Pipeline";
import { CountUp, FilterChips, OutcomePill, SeverityBadge, Tabs } from "../components/ui";
import { diffLines } from "../lib/diff";

describe("DecisionBadge", () => {
  it.each([
    ["PASS", "Passed"],
    ["WARN", "Passed with warnings"],
    ["BLOCK", "Blocked"],
  ] as const)("labels %s for screen readers", (outcome, label) => {
    render(<DecisionBadge outcome={outcome} />);
    expect(screen.getByRole("img", { name: `Decision: ${outcome} (${label})` })).toBeInTheDocument();
    expect(screen.getByText(outcome)).toBeInTheDocument();
  });

  it("draws a checkmark only for PASS and a cross for BLOCK", () => {
    const { container, rerender } = render(<DecisionBadge outcome="PASS" />);
    expect(container.querySelectorAll("path")).toHaveLength(3); // fill + outline + check
    rerender(<DecisionBadge outcome="BLOCK" />);
    expect(container.querySelectorAll("line")).toHaveLength(2);
  });
});

describe("Pipeline", () => {
  it("reports each scanner's status and the decision", () => {
    render(<Pipeline scanners={{ semgrep: "ok", gitleaks: "ok", "osv-scanner": "missing" }} decision="BLOCK" replay={false} />);
    expect(screen.getByRole("img", { name: /OSV-Scanner missing; decision BLOCK/ })).toBeInTheDocument();
    expect(screen.getByText("OSV-Scanner: missing")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument(); // the OSV node's subtitle
    expect(screen.getByRole("img", { name: /Decision: BLOCK/ })).toBeInTheDocument(); // shield revealed
  });

  it("shows 'awaiting results' until there is a decision", () => {
    render(<Pipeline scanners={{}} decision={null} replay={false} />);
    expect(screen.getByText("awaiting results")).toBeInTheDocument();
  });
});

describe("FilterChips", () => {
  it("toggles several options with aria-pressed", async () => {
    const onChange = vi.fn();
    const { rerender } = render(<FilterChips label="Severity" options={["high", "low"]} selected={[]} onChange={onChange} />);
    await userEvent.click(screen.getByRole("button", { name: "high" }));
    expect(onChange).toHaveBeenLastCalledWith(["high"]);
    rerender(<FilterChips label="Severity" options={["high", "low"]} selected={["high"]} onChange={onChange} />);
    expect(screen.getByRole("button", { name: "high" })).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(screen.getByRole("button", { name: "low" }));
    expect(onChange).toHaveBeenLastCalledWith(["high", "low"]);
  });

  it("keeps at most one option in single mode", async () => {
    const onChange = vi.fn();
    render(<FilterChips label="Tool" options={["semgrep", "gitleaks"]} selected={["semgrep"]} multiple={false} onChange={onChange} />);
    await userEvent.click(screen.getByRole("button", { name: "gitleaks" }));
    expect(onChange).toHaveBeenLastCalledWith(["gitleaks"]);
    await userEvent.click(screen.getByRole("button", { name: "semgrep" }));
    expect(onChange).toHaveBeenLastCalledWith([]);
  });
});

describe("Tabs", () => {
  it("marks the active tab and reports clicks", async () => {
    const onChange = vi.fn();
    render(<Tabs label="Views" value="a" onChange={onChange} tabs={[{ id: "a", label: "Alpha" }, { id: "b", label: "Beta" }]} />);
    expect(screen.getByRole("tab", { name: "Alpha" })).toHaveAttribute("aria-selected", "true");
    await userEvent.click(screen.getByRole("tab", { name: "Beta" }));
    expect(onChange).toHaveBeenCalledWith("b");
  });
});

describe("DataTable", () => {
  const rows = [{ id: 1, name: "one" }, { id: 2, name: "two" }];

  it("activates rows with the keyboard", async () => {
    const onRowClick = vi.fn();
    render(<DataTable caption="Things" rows={rows} rowKey={(r) => r.id} onRowClick={onRowClick}
                      columns={[{ header: "Name", cell: (r) => r.name }]} />);
    const row = screen.getByText("two").closest("tr")!;
    row.focus();
    await userEvent.keyboard("{Enter}");
    expect(onRowClick).toHaveBeenCalledWith(rows[1]);
    expect(screen.getByRole("table", { name: "Things" })).toBeInTheDocument();
  });

  it("paginates", async () => {
    const onPage = vi.fn();
    render(<DataTable caption="Things" rows={rows} rowKey={(r) => r.id} columns={[{ header: "Name", cell: (r) => r.name }]}
                      page={{ page: 1, pageSize: 2, total: 5, onPage }} />);
    expect(screen.getByText("1–2 of 5")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(onPage).toHaveBeenCalledWith(2);
  });
});

describe("small pieces", () => {
  it("CountUp exposes the final value to assistive tech", () => {
    render(<CountUp value={1234} />);
    expect(screen.getByLabelText("1,234")).toBeInTheDocument();
  });

  it("badges show their text", () => {
    render(<><OutcomePill outcome="WARN" /><SeverityBadge severity="critical" /><OutcomePill outcome={null} /></>);
    expect(screen.getByText("WARN")).toBeInTheDocument();
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("no decision")).toBeInTheDocument();
  });
});

describe("diffLines", () => {
  it("finds added, removed and unchanged lines", () => {
    const rows = diffLines("a\nb\nc", "a\nc\nd");
    expect(rows.map((r) => [r.kind, r.text])).toEqual([
      ["same", "a"], ["removed", "b"], ["same", "c"], ["added", "d"],
    ]);
  });

  it("numbers lines on each side", () => {
    const rows = diffLines("x\ny", "x\nz\ny");
    expect(rows[1]).toEqual({ kind: "added", right: 2, text: "z" });
    expect(rows[2]).toEqual({ kind: "same", left: 2, right: 3, text: "y" });
  });

  it("reports identical text as unchanged", () => {
    expect(diffLines("same", "same").every((r) => r.kind === "same")).toBe(true);
  });
});
