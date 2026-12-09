#!/usr/bin/env python3
"""preflight: the checks a Supabase project should pass before it ships.

Reads the repository, never a live database or a URL. It runs on code you own,
in CI or on your machine:

    python3 preflight.py [repo]

What it checks, from supabase/migrations and supabase/functions:

  rls         Every table in a schema the API serves has row level security on.
  views       Every view in those schemas runs as the caller (security_invoker),
              and no materialized view sits there, since those cannot have RLS.
  definer     Every SECURITY DEFINER function pins its search_path.
  open        Every edge function with verify_jwt = false is declared in
              .preflight.toml with the reason it is safe.
  webhooks    Every open function that receives webhooks verifies the sender's
              signature in its own code.

Exceptions live in .preflight.toml at the repository root, each with a reason.
Exit code 1 if anything fails.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_API_SCHEMAS = ["public", "graphql_public"]

# What a webhook's own code must contain to count as verifying its sender.
WEBHOOK_MARKERS = {
    "paypal": [r"verify-webhook-signature"],
    "stripe": [r"constructEvent(Async)?\s*\("],
    "apple": [r"\bx5c\b"],
    "svix": [r"\bsvix\b", r"svix-signature"],
    "github": [r"x-hub-signature-256"],
    "hmac": [r"\bcreateHmac\b|crypto\.subtle\.(verify|sign)\s*\(\s*['\"]HMAC"],
}
WEBHOOK_NAME = re.compile(r"webhook|notification|callback|hook", re.I)


@dataclass
class Finding:
    check: str
    file: str
    line: int
    message: str


# ── SQL ─────────────────────────────────────────────────────────────────────


def blank_non_code(sql: str) -> str:
    """Blank out comments, string literals and dollar-quoted bodies, keeping
    every newline so line numbers still match the file."""
    out = []
    i, n = 0, len(sql)

    def keep_lines(s: str) -> str:
        return re.sub(r"[^\n]", " ", s)

    while i < n:
        c = sql[i]
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j == -1 else j
            out.append(keep_lines(sql[i:j]))
            i = j
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(keep_lines(sql[i:j]))
            i = j
        elif c == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'" and j + 1 < n and sql[j + 1] == "'":
                    j += 2
                elif sql[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(keep_lines(sql[i:j]))
            i = j
        elif c == '"':
            j = sql.find('"', i + 1)
            j = n if j == -1 else j + 1
            out.append(sql[i:j])
            i = j
        elif c == "$":
            m = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if m:
                tag = m.group(0)
                j = sql.find(tag, i + len(tag))
                j = n if j == -1 else j + len(tag)
                out.append(keep_lines(sql[i:j]))
                i = j
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


IDENT = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
QNAME = rf"({IDENT}(?:\s*\.\s*{IDENT})?)"


def norm(name: str) -> str:
    parts = [p.strip() for p in re.split(r"\s*\.\s*(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", name)]
    parts = [p[1:-1] if p.startswith('"') else p.lower() for p in parts]
    if len(parts) == 1:
        parts.insert(0, "public")
    return ".".join(parts)


def statements(path: Path):
    raw = path.read_text(encoding="utf-8", errors="replace")
    code = blank_non_code(raw)
    start = 0
    for m in re.finditer(r";", code + ";"):
        stmt = code[start : m.start()]
        if stmt.strip():
            lead = len(stmt) - len(stmt.lstrip())
            line = code.count("\n", 0, start + lead) + 1
            yield " ".join(stmt.split()), line
        start = m.end()


def check_sql(root: Path, schemas: list[str], allow: dict) -> list[Finding]:
    mig = root / "supabase" / "migrations"
    if not mig.is_dir():
        return []
    tables: dict[str, dict] = {}
    views: dict[str, dict] = {}
    funcs: dict[str, dict] = {}

    for f in sorted(mig.glob("*.sql")):
        rel = str(f.relative_to(root))
        for s, line in statements(f):
            low = s.lower()
            where = {"file": rel, "line": line}

            m = re.match(rf"create (?:unlogged )?table (?:if not exists )?{QNAME}", s, re.I)
            if m and " partition of " not in low:
                name = norm(m.group(1))
                if name not in tables or "if not exists" not in low:
                    tables[name] = {**where, "rls": False}
                continue

            m = re.match(rf"alter table (?:if exists )?(?:only )?{QNAME} (.*)", s, re.I)
            if m:
                name, rest = norm(m.group(1)), m.group(2).lower()
                t = tables.get(name)
                if t is not None:
                    if re.search(r"\benable row level security\b", rest):
                        t["rls"] = True
                    if re.search(r"\bdisable row level security\b", rest):
                        t["rls"] = False
                        t.update(where)
                    r = re.match(rf"rename to {QNAME}", m.group(2), re.I)
                    if r:
                        new = norm(name.split(".")[0] + "." + norm(r.group(1)).split(".")[1])
                        tables[new] = tables.pop(name)
                    r = re.match(rf"set schema {QNAME}", m.group(2), re.I)
                    if r:
                        new = r.group(1).strip('"').lower() + "." + name.split(".")[1]
                        tables[new] = tables.pop(name)
                continue

            m = re.match(r"drop table (?:if exists )?(.*?)(?: cascade| restrict)?$", s, re.I)
            if m:
                for part in m.group(1).split(","):
                    tables.pop(norm(part.strip()), None)
                continue

            m = re.match(
                rf"create (?:or replace )?(?:(?:temp|temporary|recursive) )*(materialized )?view (?:if not exists )?{QNAME}(.*)",
                s,
                re.I,
            )
            if m:
                name, opts = norm(m.group(2)), m.group(3).lower()
                head = opts.split(" as ", 1)[0]
                invoker = bool(re.search(r"security_invoker\s*=\s*(true|on|1)\b", head))
                views[name] = {**where, "materialized": bool(m.group(1)), "invoker": invoker}
                continue

            m = re.match(rf"alter (?:materialized )?view (?:if exists )?{QNAME} (.*)", s, re.I)
            if m:
                v = views.get(norm(m.group(1)))
                rest = m.group(2).lower()
                if v is not None:
                    if re.search(r"security_invoker\s*=\s*(true|on|1)\b", rest):
                        v["invoker"] = True
                    elif re.search(r"security_invoker\s*=\s*(false|off|0)\b", rest):
                        v["invoker"] = False
                    r = re.match(rf"rename to {QNAME}", m.group(2), re.I)
                    if r:
                        name = norm(m.group(1))
                        views[name.split(".")[0] + "." + norm(r.group(1)).split(".")[1]] = views.pop(name)
                continue

            m = re.match(r"drop (?:materialized )?view (?:if exists )?(.*?)(?: cascade| restrict)?$", s, re.I)
            if m:
                for part in m.group(1).split(","):
                    views.pop(norm(part.strip()), None)
                continue

            m = re.match(rf"create (?:or replace )?function {QNAME}\s*\(", s, re.I)
            if m:
                name = norm(m.group(1))
                funcs[name] = {
                    **where,
                    "definer": " security definer" in low,
                    "pinned": bool(re.search(r"\bset search_path\b", low)),
                }
                continue

            m = re.match(rf"alter function {QNAME}\s*(?:\(.*?\))?\s*(.*)", s, re.I)
            if m:
                fn = funcs.get(norm(m.group(1)))
                rest = m.group(2).lower()
                if fn is not None:
                    if "set search_path" in rest:
                        fn["pinned"] = True
                    if "reset search_path" in rest or "reset all" in rest:
                        fn["pinned"] = False
                    if "security definer" in rest:
                        fn["definer"] = True
                    if "security invoker" in rest:
                        fn["definer"] = False
                continue

            m = re.match(rf"drop function (?:if exists )?{QNAME}", s, re.I)
            if m:
                funcs.pop(norm(m.group(1)), None)

    found: list[Finding] = []
    allowed_tables = allow.get("tables", {})
    allowed_views = allow.get("views", {})
    allowed_funcs = allow.get("functions", {})

    for name, t in sorted(tables.items()):
        if name.split(".")[0] in schemas and not t["rls"] and name not in allowed_tables:
            found.append(Finding("rls", t["file"], t["line"],
                f"{name} is served by the API without row level security. "
                f"With Supabase's default grants, anyone holding the public anon key can "
                f"read and write every row."))
    for name, v in sorted(views.items()):
        if name.split(".")[0] not in schemas or name in allowed_views:
            continue
        if v["materialized"]:
            found.append(Finding("views", v["file"], v["line"],
                f"{name} is a materialized view the API serves. It cannot have row level "
                f"security, so every row is readable. Move it out of the API's schemas."))
        elif not v["invoker"]:
            found.append(Finding("views", v["file"], v["line"],
                f"{name} runs as its owner, which skips row level security on the tables "
                f"it reads. Create it WITH (security_invoker = true)."))
    for name, fn in sorted(funcs.items()):
        if fn["definer"] and not fn["pinned"] and name not in allowed_funcs:
            found.append(Finding("definer", fn["file"], fn["line"],
                f"{name} is SECURITY DEFINER without a fixed search_path, so a caller "
                f"can make it run their objects with its rights. Add SET search_path = ''."))
    for kind, table in (("tables", allowed_tables), ("views", allowed_views), ("functions", allowed_funcs)):
        for name, reason in table.items():
            if not str(reason).strip():
                found.append(Finding("config", ".preflight.toml", 1,
                    f"allow.{kind} lists {name} without a reason."))
    return found


# ── Edge functions ──────────────────────────────────────────────────────────


def function_code(fdir: Path, seen: set[Path] | None = None) -> str:
    """The function's own files plus whatever they import from _shared."""
    seen = seen or set()
    text = []
    queue = [p for p in fdir.rglob("*") if p.suffix in (".ts", ".js", ".mjs", ".tsx")]
    while queue:
        p = queue.pop().resolve()
        if p in seen or not p.is_file():
            continue
        seen.add(p)
        src = p.read_text(encoding="utf-8", errors="replace")
        # A marker in a comment proves nothing: drop /* */ blocks, whole-line
        # // comments and trailing ones. "https://" survives, since its // is
        # not preceded by whitespace.
        code = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
        code = re.sub(r"(?m)(^|(?<=\s))//.*$", "", code)
        text.append(code)
        for imp in re.findall(r"""from\s+['"](\.{1,2}/[^'"]+)['"]""", src):
            queue.append((p.parent / imp).resolve())
    return "\n".join(text)


def check_functions(root: Path, config: dict, declared: dict) -> list[Finding]:
    fn_root = root / "supabase" / "functions"
    cfg_path = "supabase/config.toml"
    open_fns = {
        name: spec
        for name, spec in (config.get("functions") or {}).items()
        if isinstance(spec, dict) and spec.get("verify_jwt") is False
    }
    found: list[Finding] = []

    for name in sorted(open_fns):
        entry = declared.get(name)
        if not entry or not str(entry.get("reason", "")).strip():
            found.append(Finding("open", cfg_path, line_of(root / cfg_path, f"[functions.{name}]"),
                f"{name} accepts calls with no signed-in user (verify_jwt = false). "
                f"Declare it in .preflight.toml with the reason that is safe."))
            continue
        kind = entry.get("webhook")
        if not kind and WEBHOOK_NAME.search(name):
            found.append(Finding("webhooks", ".preflight.toml", 1,
                f"{name} looks like a webhook. Set webhook = \"<provider>\" "
                f"({', '.join(sorted(WEBHOOK_MARKERS))}), or webhook = \"none\" with a reason."))
            continue
        if kind and kind != "none":
            markers = WEBHOOK_MARKERS.get(kind)
            if markers is None:
                found.append(Finding("webhooks", ".preflight.toml", 1,
                    f"{name}: unknown webhook provider \"{kind}\"."))
                continue
            fdir = fn_root / name
            code = function_code(fdir) if fdir.is_dir() else ""
            if not any(re.search(m, code) for m in markers):
                found.append(Finding("webhooks", f"supabase/functions/{name}/index.ts", 1,
                    f"{name} receives {kind} webhooks but its code never verifies "
                    f"{kind}'s signature. Anyone could post a fake event."))

    for name in sorted(declared):
        if name not in open_fns:
            found.append(Finding("config", ".preflight.toml", 1,
                f"functions.{name} is declared open but config.toml no longer opens it. "
                f"Remove the entry."))
    return found


def line_of(path: Path, needle: str) -> int:
    try:
        for i, line in enumerate(path.read_text().splitlines(), 1):
            if needle in line:
                return i
    except OSError:
        pass
    return 1


# ── Main ────────────────────────────────────────────────────────────────────


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else ".").resolve()
    supa = root / "supabase"
    if not supa.is_dir():
        print(f"preflight: no supabase/ folder in {root}, nothing to check.")
        return 0

    config = {}
    if (supa / "config.toml").is_file():
        config = tomllib.loads((supa / "config.toml").read_text())
    settings = {}
    if (root / ".preflight.toml").is_file():
        settings = tomllib.loads((root / ".preflight.toml").read_text())

    schemas = (config.get("api") or {}).get("schemas") or DEFAULT_API_SCHEMAS
    found = check_sql(root, schemas, settings.get("allow", {}))
    found += check_functions(root, config, settings.get("functions", {}))

    gh = os.environ.get("GITHUB_ACTIONS") == "true"
    for f in found:
        if gh:
            print(f"::error file={f.file},line={f.line},title=preflight {f.check}::{f.message}")
        else:
            print(f"{f.file}:{f.line}  [{f.check}]  {f.message}")

    n_mig = len(list((supa / "migrations").glob("*.sql"))) if (supa / "migrations").is_dir() else 0
    print(f"preflight: {n_mig} migrations, API schemas {', '.join(schemas)}: "
          f"{'no problems' if not found else str(len(found)) + ' problem(s)'}.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
