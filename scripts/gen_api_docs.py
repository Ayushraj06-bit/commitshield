"""Generate docs/api.md from docs/openapi.json (regenerate that first, see README).

    python scripts/gen_api_docs.py
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
SCHEMAS = SPEC["components"]["schemas"]

AUTH = {
    ("get", "/api/health"): "none",
    ("get", "/api/auth/github/login"): "none",
    ("get", "/api/auth/github/callback"): "OAuth state cookie",
    ("post", "/api/webhooks/github"): "HMAC `X-Hub-Signature-256`",
    ("post", "/api/scans/results"): "GitHub OIDC token (or CI token `Bearer cst_…`)",
}
ROLE_HINTS = {  # from the route dependencies (tests/test_security.py enforces these)
    "admin": ["/api/users", "/ci-token", "/settings", "/retention/run", ("post", "/api/repositories")],
    "maintainer": ["/policy", "/api/policies/validate"],
    "reviewer": ["/api/audit-events", "/approve", "/reject"],
}


def ref_name(schema: dict) -> str:
    if "$ref" in schema:
        return schema["$ref"].rsplit("/", 1)[1]
    if schema.get("type") == "array" and "items" in schema:
        return f"list[{ref_name(schema['items'])}]"
    if "anyOf" in schema:
        return " | ".join(ref_name(s) for s in schema["anyOf"])
    return schema.get("type", "object")


def auth_for(method: str, path: str) -> str:
    if (method, path) in AUTH:
        return AUTH[(method, path)]
    if path.endswith("/policy/summary") or path == "/api/policies/templates":
        return "session"
    for role, needles in ROLE_HINTS.items():
        for needle in needles:
            if (isinstance(needle, tuple) and needle == (method, path)) or (isinstance(needle, str) and needle in path):
                return f"session, {role}+"
    return "session"


def fields(name: str) -> list[str]:
    schema = SCHEMAS.get(name, {})
    required = set(schema.get("required", []))
    rows = []
    for field, spec in schema.get("properties", {}).items():
        desc = (spec.get("description") or "").replace("\n", " ")
        rows.append(f"| `{field}` | {ref_name(spec)} | {'yes' if field in required else ''} | {desc} |")
    return rows


def main() -> None:
    out = ["# CommitShield API reference", "",
           f"Generated from `docs/openapi.json` (API {SPEC['info']['version']}) by `scripts/gen_api_docs.py`. "
           "Interactive docs: `http://localhost:8000/docs`.", "",
           SPEC["info"].get("description", ""), "",
           "Auth column: **session** = GitHub sign-in cookie or `Authorization: Bearer <session JWT>`; "
           "**role+** = that role or higher (admin > maintainer > reviewer > developer).", ""]
    by_tag: dict[str, list] = {}
    for path, ops in SPEC["paths"].items():
        for method, op in ops.items():
            by_tag.setdefault((op.get("tags") or ["other"])[0], []).append((path, method, op))

    out += ["| Method | Path | Auth | Summary |", "|---|---|---|---|"]
    for tag, ops in by_tag.items():
        for path, method, op in ops:
            out.append(f"| {method.upper()} | [`{path}`](#{method}-{path.strip('/').replace('/', '-').replace('{', '').replace('}', '')}) "
                       f"| {auth_for(method, path)} | {op.get('summary', '')} |")
    out.append("")

    used: set[str] = set()
    for tag, ops in by_tag.items():
        out += [f"## {tag.capitalize()}", ""]
        for path, method, op in ops:
            anchor = f"{method}-{path.strip('/').replace('/', '-').replace('{', '').replace('}', '')}"
            out += [f'<a id="{anchor}"></a>', f"### `{method.upper()} {path}`", "",
                    f"**Auth:** {auth_for(method, path)}", ""]
            if op.get("description"):
                out += [op["description"].strip(), ""]
            params = [p for p in op.get("parameters", []) if p["in"] in ("path", "query")]
            if params:
                out += ["| Parameter | In | Type | Required | Notes |", "|---|---|---|---|---|"]
                for p in params:
                    out.append(f"| `{p['name']}` | {p['in']} | {ref_name(p.get('schema', {}))} | "
                               f"{'yes' if p.get('required') else ''} | {(p.get('description') or '').replace(chr(10), ' ')} |")
                out.append("")
            body = op.get("requestBody", {}).get("content", {})
            for media, spec in body.items():
                name = ref_name(spec.get("schema", {}))
                out.append(f"**Body** (`{media}`): `{name}`")
                used.add(name)
            if body:
                out.append("")
            responses = [f"`{code}` {ref_name(r.get('content', {}).get('application/json', {}).get('schema', {})) if r.get('content', {}).get('application/json') else ''} {r.get('description', '')}".strip()
                         for code, r in op.get("responses", {}).items()]
            out += ["**Responses:** " + "; ".join(responses), ""]
            for r in op.get("responses", {}).values():
                schema = r.get("content", {}).get("application/json", {}).get("schema", {})
                used.add(ref_name(schema).removeprefix("list[").removesuffix("]"))

    out += ["## Schemas", ""]
    for name in sorted(n for n in used if n in SCHEMAS):
        rows = fields(name)
        if rows:
            out += [f"### {name}", "", "| Field | Type | Required | Notes |", "|---|---|---|---|", *rows, ""]
    (ROOT / "docs" / "api.md").write_text("\n".join(out), encoding="utf-8")
    print(f"wrote docs/api.md ({sum(len(o) for o in by_tag.values())} operations)")


if __name__ == "__main__":
    main()
