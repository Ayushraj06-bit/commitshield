import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "../components/AppShell";
import { DataTable } from "../components/DataTable";
import { DecisionBadge } from "../components/DecisionBadge";
import { Pipeline } from "../components/Pipeline";
import { RawOutput } from "../components/RawOutput";
import { ToastProvider } from "../components/Toast";
import { CountUp, FilterChips, OutcomePill, SeverityBadge, Tabs } from "../components/ui";
import { diffLines } from "../lib/diff";
import { formatOutput, jsonTokens } from "../lib/output";
import type { RawScannerOutput } from "../lib/types";
import { Login } from "../pages/Login";

/** Answers every API call with `body` (status 200) and records the requests. */
function stubApi(body: unknown, status = 200) {
  const fetch = vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

function withProviders(ui: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}><ToastProvider><MemoryRouter>{ui}</MemoryRouter></ToastProvider></QueryClientProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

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

describe("theme toggle", () => {
  afterEach(() => { localStorage.clear(); document.documentElement.classList.add("dark"); });

  it("switches theme and remembers only an explicit choice", async () => {
    stubApi({ detail: "Not signed in" }, 401);
    document.documentElement.classList.add("dark");
    withProviders(<AppShell>page</AppShell>);
    expect(localStorage.getItem("cs-theme")).toBeNull(); // first visit keeps following the OS preference

    await userEvent.click(screen.getByRole("button", { name: "Switch to light mode" }));
    expect(document.documentElement).not.toHaveClass("dark");
    expect(localStorage.getItem("cs-theme")).toBe("light");

    await userEvent.click(screen.getByRole("button", { name: "Switch to dark mode" }));
    expect(document.documentElement).toHaveClass("dark");
    expect(localStorage.getItem("cs-theme")).toBe("dark");
  });

  it("is on the sign-in page too, which follows the theme", async () => {
    document.documentElement.classList.add("dark");
    const { container } = withProviders(<Login />);
    expect(container.querySelector("main")).not.toHaveClass("dark"); // no longer forced dark
    await userEvent.click(screen.getByRole("button", { name: "Switch to light mode" }));
    expect(document.documentElement).not.toHaveClass("dark");
    expect(localStorage.getItem("cs-theme")).toBe("light");
  });
});

describe("raw output helpers", () => {
  it("pretty-prints JSON and keeps anything else exactly as printed", () => {
    expect(formatOutput('{"a":[1,true]}')).toEqual({ kind: "json", text: '{\n  "a": [\n    1,\n    true\n  ]\n}' });
    expect(formatOutput('{"errors": [{"message"')).toEqual({ kind: "text", text: '{"errors": [{"message"' }); // partial
    expect(formatOutput("true")).toEqual({ kind: "text", text: "true" });
    expect(formatOutput("  \n")).toEqual({ kind: "empty", text: "" });
    expect(formatOutput(null).kind).toBe("empty");
  });

  it("tokenizes JSON without touching text inside strings", () => {
    const json = '{\n  "id": "GHSA-1 true 42",\n  "n": -1.5e3,\n  "ok": false,\n  "q": "say \\"hi\\""\n}';
    const tokens = jsonTokens(json);
    expect(tokens.map((t) => t.text).join("")).toBe(json);
    expect(tokens.filter((t) => t.kind).map((t) => [t.kind, t.text])).toEqual([
      ["key", '"id"'], ["string", '"GHSA-1 true 42"'], ["key", '"n"'], ["number", "-1.5e3"],
      ["key", '"ok"'], ["literal", "false"], ["key", '"q"'], ["string", '"say \\"hi\\""'],
    ]);
  });
});

describe("RawOutput", () => {
  const output = (o: Partial<RawScannerOutput>): RawScannerOutput =>
    ({ tool: "semgrep", status: "ok", exit_code: 0, stdout: null, stderr: null, ...o });

  it("is collapsed by default and only fetches when opened", async () => {
    const fetch = stubApi([output({ stdout: '{"results":[]}' })]);
    withProviders(<RawOutput scanId={7} />);
    const toggle = screen.getByRole("button", { name: "Raw scanner output" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(fetch).not.toHaveBeenCalled();
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByLabelText("stdout output")).toHaveTextContent('"results": []');
    expect(fetch).toHaveBeenCalledWith("/api/scans/7/raw-output", expect.anything());
  });

  it("highlights JSON, labels stderr separately and shows each scanner's exit code", async () => {
    stubApi([output({ stdout: '{"results":[{"line":3}]}', stderr: "warning: 1 rule skipped" }),
             output({ tool: "osv-scanner", exit_code: 1, stdout: '{"results":[]}' })]);
    withProviders(<RawOutput scanId={7} />);
    await userEvent.click(screen.getByRole("button", { name: "Raw scanner output" }));
    const stdout = await screen.findByLabelText("stdout output");
    expect(within(stdout).getByText('"results"')).toHaveClass("text-code-key");
    expect(within(stdout).getByText("3")).toHaveClass("text-code-number");
    expect(screen.getByLabelText("stderr output")).toHaveTextContent("warning: 1 rule skipped");
    expect(screen.getByText("exit code").textContent).toContain("0");

    await userEvent.click(screen.getByRole("tab", { name: "osv-scanner" }));
    expect(screen.getByText("exit code").textContent).toContain("1");
    expect(screen.getByText("Nothing on stderr.")).toBeInTheDocument();
  });

  it("renders output as text, never as markup", async () => {
    const hostile = '<img src=x onerror="alert(1)"><script>alert(2)</script>';
    stubApi([output({ stdout: hostile, stderr: '{"x": "<b>bold</b>"}' })]);
    const { container } = withProviders(<RawOutput scanId={7} />);
    await userEvent.click(screen.getByRole("button", { name: "Raw scanner output" }));
    expect(await screen.findByLabelText("stdout output")).toHaveTextContent(hostile);
    expect(container.querySelector("img, script, b")).toBeNull();
  });

  it("shows what a failed scanner left behind, falling back to text for partial JSON", async () => {
    stubApi([output({ status: "failed", exit_code: 2, stdout: '{"errors": [{"message"', stderr: "Fatal: invalid rule" })]);
    withProviders(<RawOutput scanId={7} />);
    await userEvent.click(screen.getByRole("button", { name: "Raw scanner output" }));
    expect(await screen.findByRole("tab", { name: "semgrep (failed)" })).toBeInTheDocument();
    expect(screen.getByLabelText("stdout output")).toHaveTextContent('{"errors": [{"message"');
    expect(screen.getByText("exit code").textContent).toContain("2");
  });

  it("copies the raw text, not the pretty-printed view", async () => {
    const raw = '{"results":[]}';
    stubApi([output({ stdout: raw })]);
    const user = userEvent.setup(); // installs a clipboard jsdom lacks
    withProviders(<RawOutput scanId={7} />);
    await user.click(screen.getByRole("button", { name: "Raw scanner output" }));
    await user.click(await screen.findByRole("button", { name: "Copy stdout" }));
    expect(await screen.findByText("stdout copied")).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(raw);
  });

  it("previews large output and shows the rest on request", async () => {
    const big = Array.from({ length: 30_000 }, (_, i) => `line ${i}`).join("\n"); // ~260 KB of text
    stubApi([output({ stdout: big })]);
    withProviders(<RawOutput scanId={7} />);
    await userEvent.click(screen.getByRole("button", { name: "Raw scanner output" }));
    const shown = await screen.findByLabelText("stdout output");
    expect(shown.textContent!.length).toBeLessThanOrEqual(100_000);
    await userEvent.click(screen.getByRole("button", { name: "Show full output" }));
    expect(shown.textContent).toBe(big);
  });

  it("explains empty output and scans from before raw output was kept", async () => {
    stubApi([]);
    withProviders(<RawOutput scanId={7} />);
    await userEvent.click(screen.getByRole("button", { name: "Raw scanner output" }));
    expect(await screen.findByText("No raw output for this scan")).toBeInTheDocument();
  });
});
