// Side-by-side line diff (LCS). Policies are short, so O(n*m) is fine.
export type DiffRow =
  | { kind: "same"; left: number; right: number; text: string }
  | { kind: "removed"; left: number; text: string }
  | { kind: "added"; right: number; text: string };

export function diffLines(before: string, after: string): DiffRow[] {
  const a = before.split("\n");
  const b = after.split("\n");
  // lcs[i][j] = length of the longest common subsequence of a[i..] and b[j..]
  const lcs = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  const rows: DiffRow[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) rows.push({ kind: "same", left: ++i, right: ++j, text: a[i - 1] });
    else if (j < b.length && (i === a.length || lcs[i][j + 1] >= lcs[i + 1][j])) rows.push({ kind: "added", right: ++j, text: b[j - 1] });
    else rows.push({ kind: "removed", left: ++i, text: a[i - 1] });
  }
  return rows;
}
