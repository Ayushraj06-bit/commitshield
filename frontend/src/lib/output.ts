// Raw scanner output: pretty-printed when it is JSON, otherwise kept exactly as the scanner printed it.
// Everything here returns plain strings; React renders them as text, so output can never become markup.
export type OutputKind = "empty" | "json" | "text";

export function formatOutput(raw: string | null | undefined): { kind: OutputKind; text: string } {
  if (!raw?.trim()) return { kind: "empty", text: "" };
  if (/^\s*[[{]/.test(raw)) { // only objects/arrays: plain text such as "1" or "true" stays text
    try {
      return { kind: "json", text: JSON.stringify(JSON.parse(raw), null, 2) };
    } catch {
      /* partial or invalid JSON (e.g. a scanner that died mid-write): show it as text */
    }
  }
  return { kind: "text", text: raw };
}

export type TokenKind = "key" | "string" | "number" | "literal";

// A string (a key when a colon follows), a number, or true/false/null. Strings are matched first, so digits
// and words inside them are never highlighted on their own.
const TOKEN = /("(?:[^"\\]|\\.)*")(\s*:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g;

/** Splits JSON text into highlightable tokens. Joining every token's text gives back the input. */
export function jsonTokens(json: string): { text: string; kind?: TokenKind }[] {
  const tokens: { text: string; kind?: TokenKind }[] = [];
  let last = 0;
  for (const m of json.matchAll(TOKEN)) {
    if (m.index > last) tokens.push({ text: json.slice(last, m.index) });
    const [whole, str, colon] = m;
    if (str) {
      tokens.push({ text: str, kind: colon ? "key" : "string" });
      if (colon) tokens.push({ text: colon });
    } else {
      tokens.push({ text: whole, kind: /^[-\d]/.test(whole) ? "number" : "literal" });
    }
    last = m.index + whole.length;
  }
  if (last < json.length) tokens.push({ text: json.slice(last) });
  return tokens;
}
