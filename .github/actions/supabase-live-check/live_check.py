"""Live check: what Supabase says about the database that is running now.

preflight reads the repository. This reads the live project, so it catches
what the repository cannot show: a change made in the dashboard, a migration
that never ran, a setting nobody turned on.

Two checks:

1. Supabase's own security advisors (the Security Advisor in the dashboard).
   Every WARN or ERROR must be listed in the config with a reason. INFO is
   reported, never fatal.
2. Migration history. Every migration in supabase/migrations must be applied
   on the live project, and the live project must have none the repository
   lacks. Turn it off with `migrations = false` and a reason.

The config is TOML, `.live-check.toml` at the repository root by default:

    migrations = true

    [allow.authenticated_security_definer_function_executable]
    "public.create_house" = "App RPC. Checks auth.uid() itself."

    [allow.auth_leaked_password_protection]
    "*" = "Why the whole lint is accepted."

The script never prints a secret. The Supabase CLI reads
SUPABASE_ACCESS_TOKEN from the environment.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from dataclasses import dataclass

FATAL = {"WARN", "ERROR"}
IN_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"


@dataclass(frozen=True)
class Finding:
    lint: str
    obj: str  # "schema.name", or "*" when the lint is about the project
    level: str
    title: str
    detail: str
    remediation: str


@dataclass(frozen=True)
class Problem:
    message: str


def load_config(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def config_errors(config: dict) -> list[Problem]:
    """A config is only as good as its reasons, so an empty one is an error."""
    problems = []
    if "migrations" in config and not isinstance(config["migrations"], bool):
        problems.append(Problem("`migrations` must be true or false."))
    if config.get("migrations") is False and not str(
        config.get("migrations_reason", "")
    ).strip():
        problems.append(
            Problem("`migrations = false` needs a `migrations_reason` saying why.")
        )
    allow = config.get("allow", {})
    if not isinstance(allow, dict):
        return problems + [Problem("`allow` must be a table of lints.")]
    for lint, objects in allow.items():
        if not isinstance(objects, dict):
            problems.append(
                Problem(f"[allow.{lint}] must map objects to reasons.")
            )
            continue
        for obj, reason in objects.items():
            if not isinstance(reason, str) or not reason.strip():
                problems.append(
                    Problem(f'[allow.{lint}] "{obj}" needs a reason.')
                )
    return problems


def parse_advisors(raw: str) -> list[Finding]:
    data = json.loads(raw)
    findings = []
    for r in data.get("results", []):
        meta = r.get("metadata") or {}
        name = meta.get("name")
        obj = f"{meta.get('schema') or 'public'}.{name}" if name else "*"
        findings.append(
            Finding(
                lint=r.get("name", "?"),
                obj=obj,
                level=str(r.get("level", "")).upper(),
                title=r.get("title", ""),
                detail=r.get("detail", ""),
                remediation=r.get("remediation", ""),
            )
        )
    return findings


def judge_advisors(
    findings: list[Finding], config: dict
) -> tuple[list[Finding], list[Finding], list[str]]:
    """Split findings into (unreviewed, informational) and list stale allows."""
    allow = config.get("allow", {}) or {}
    used: set[tuple[str, str]] = set()
    unreviewed, info = [], []
    for f in findings:
        listed = allow.get(f.lint, {}) or {}
        key = f.obj if f.obj in listed else ("*" if "*" in listed else None)
        if key is not None:
            used.add((f.lint, key))
            continue
        if f.level in FATAL:
            unreviewed.append(f)
        else:
            info.append(f)
    stale = [
        f"{lint} {obj}"
        for lint, objects in allow.items()
        if isinstance(objects, dict)
        for obj in objects
        if (lint, obj) not in used
    ]
    return unreviewed, info, stale


def parse_migrations(raw: str) -> list[str]:
    """Migrations that are local only or remote only."""
    data = json.loads(raw)
    drift = []
    for m in data.get("migrations", []):
        local, remote = m.get("local") or "", m.get("remote") or ""
        if local and not remote:
            drift.append(f"{local} is in the repository but not applied live.")
        elif remote and not local:
            drift.append(
                f"{remote} is applied live but missing from the repository."
            )
        elif local != remote:
            drift.append(f"{local} and {remote} disagree.")
    return drift


def supabase(args: list[str], workdir: str) -> str:
    cmd = ["supabase", *args, "--workdir", workdir, "--agent", "no",
           "--output-format", "json"]
    done = subprocess.run(cmd, capture_output=True, text=True)
    if done.returncode != 0:
        # stderr is the CLI's own message. It does not echo the token.
        sys.stderr.write(done.stderr)
        raise SystemExit(f"supabase {' '.join(args[:2])} failed.")
    return done.stdout


def error(message: str) -> None:
    print(f"::error::{message}" if IN_ACTIONS else f"ERROR {message}")


def notice(message: str) -> None:
    print(f"::notice::{message}" if IN_ACTIONS else f"NOTE  {message}")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: live_check.py <project-ref> <repo-root> <config>")
        return 2
    ref, root, config_path = argv[1], argv[2], argv[3]
    if not os.environ.get("SUPABASE_ACCESS_TOKEN"):
        error(
            "SUPABASE_ACCESS_TOKEN is not set. Add it as a repository secret "
            "and pass it to this step's env."
        )
        return 1

    config = load_config(os.path.join(root, config_path))
    failed = False
    for p in config_errors(config):
        error(f"{config_path}: {p.message}")
        failed = True
    if failed:
        return 1

    raw = supabase(
        ["db", "advisors", "--linked", "--project-ref", ref,
         "--type", "security", "--level", "info"],
        root,
    )
    findings = parse_advisors(raw)
    unreviewed, info, stale = judge_advisors(findings, config)
    print(f"Security advisors: {len(findings)} finding(s), "
          f"{len(unreviewed)} not reviewed.")
    for f in unreviewed:
        error(f"{f.level} {f.lint} {f.obj}: {f.detail or f.title} "
              f"({f.remediation})")
    for f in info:
        print(f"INFO  {f.lint} {f.obj}")
    for s in stale:
        notice(f"{config_path} still allows {s}, but Supabase no longer "
               "reports it. Remove the entry.")
    failed = bool(unreviewed)

    if config.get("migrations", True):
        drift = parse_migrations(
            supabase(["migration", "list", "--linked", "--project-ref", ref],
                     root)
        )
        print(f"Migrations: {'in step' if not drift else 'drifted'}.")
        for d in drift:
            error(f"Migration {d}")
        failed = failed or bool(drift)
    else:
        print(f"Migrations: not checked. {config['migrations_reason']}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
