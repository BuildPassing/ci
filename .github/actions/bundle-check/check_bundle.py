"""Fail if a built browser bundle contains a server-side secret.

Prints the file, the kind of secret and the first six characters only, so a
finding never puts the whole secret in a CI log.
"""
import base64
import json
import os
import re
import sys

PATTERNS = {
    "Supabase secret key": re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,}"),
    "Stripe secret or restricted key": re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    "Stripe webhook secret": re.compile(r"\bwhsec_[A-Za-z0-9]{20,}"),
    "Resend API key": re.compile(r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{12,}"),
    "Anthropic API key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI API key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}"),
    "Private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")
PUBLIC_ROLES = {"anon", "authenticated"}
EXTENSIONS = (".js", ".mjs", ".css", ".html", ".json", ".map", ".txt", ".webmanifest", ".xml", ".svg")


def jwt_role(payload):
    payload += "=" * (-len(payload) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(payload)).get("role")
    except Exception:
        return None


def main(root):
    if not os.path.isdir(root):
        print(f"::error::{root} does not exist. Run the build before this check.")
        return 1
    findings, scanned = [], 0
    for folder, _, files in os.walk(root):
        for name in files:
            if not name.endswith(EXTENSIONS):
                continue
            path = os.path.join(folder, name)
            scanned += 1
            with open(path, encoding="utf-8", errors="ignore") as handle:
                text = handle.read()
            for kind, pattern in PATTERNS.items():
                for match in pattern.finditer(text):
                    findings.append((path, kind, match.group(0)[:6]))
            for match in JWT.finditer(text):
                role = jwt_role(match.group(1))
                if role not in PUBLIC_ROLES:
                    findings.append((path, f"JWT with role {role!r}", match.group(0)[:6]))
    for path, kind, start in findings:
        print(f"::error file={path}::{kind} in the browser bundle (starts {start}...)")
    if findings:
        return 1
    print(f"Checked {scanned} files in {root}: nothing private in the bundle.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "dist/client"))
