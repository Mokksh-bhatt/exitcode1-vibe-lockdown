"""vibe_check.py — Zero-dependency self-audit CLI for your own AI-built app.

Checks:
1. Built JS bundles (dist/, build/, .next/, out/) for exposed Supabase service_role or sb_secret_ keys.
2. SQL migrations (*.sql) for CREATE TABLE statements missing ENABLE ROW LEVEL SECURITY.
3. Permissive RLS policies using USING (true) or WITH CHECK (true).
4. Optional --url + --anon-key check to verify logged-out queries fail on your own staging endpoint.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request
from typing import Any

SECRET_KEY_RE = re.compile(
    r"(sb_secret_[A-Za-z0-9_-]{8,}|SERVICE_ROLE_KEY\s*[:=]\s*['\"][^'\"]+['\"]|['\"]service_role['\"])"
)
JWT_ROLE_SERVICE_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*(?:c2VydmljZV9yb2xl|InNlcnZpY2Vfcm9sZSI)[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+")
CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"`]+)", re.IGNORECASE)
ENABLE_RLS_RE = re.compile(r"ALTER\s+TABLE\s+(?:ONLY\s+)?([A-Za-z0-9_.\"`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
PERMISSIVE_POLICY_RE = re.compile(r"(USING\s*\(\s*true\s*\)|WITH\s+CHECK\s*\(\s*true\s*\))", re.IGNORECASE)

BUNDLE_DIRS = {"dist", "build", ".next", "out", "public"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}


def normalize_table(name: str) -> str:
    return name.strip().replace('"', "").replace("`", "").split(".")[-1].lower()


def scan_project(root: pathlib.Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    tables_created: dict[str, str] = {}
    tables_with_rls: set[str] = set()

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in ("node_modules", ".git", "__pycache__") for part in path.parts):
            continue

        if path.suffix.lower() in JS_EXTS and (
            any(part in BUNDLE_DIRS for part in path.parts) or path.suffix.lower() in {".js", ".mjs", ".cjs"}
        ):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern, label in (
                (SECRET_KEY_RE, "exposed_secret_key"),
                (JWT_ROLE_SERVICE_RE, "exposed_service_role_jwt"),
            ):
                for m in pattern.finditer(text):
                    findings.append({
                        "severity": "CRITICAL",
                        "kind": label,
                        "file": rel,
                        "detail": f"Found secret key pattern in client-accessible JS: {m.group(0)[:28]}...",
                    })

        if path.suffix.lower() == ".sql":
            raw_sql = path.read_text(encoding="utf-8", errors="ignore")
            sql = re.sub(r"/\*.*?\*/", " ", raw_sql, flags=re.DOTALL)
            sql = re.sub(r"--[^\r\n]*", " ", sql)
            for m in CREATE_TABLE_RE.finditer(sql):
                t = normalize_table(m.group(1))
                tables_created[t] = rel
            for m in ENABLE_RLS_RE.finditer(sql):
                tables_with_rls.add(normalize_table(m.group(1)))
            for m in PERMISSIVE_POLICY_RE.finditer(sql):
                findings.append({
                    "severity": "CRITICAL",
                    "kind": "permissive_rls_true",
                    "file": rel,
                    "detail": f"Permissive policy '{m.group(1)}' lets every user read or write rows.",
                })

    for table, rel in sorted(tables_created.items()):
        if table not in tables_with_rls:
            findings.append({
                "severity": "HIGH",
                "kind": "missing_rls_enable",
                "file": rel,
                "detail": f"Table '{table}' is created without ENABLE ROW LEVEL SECURITY.",
            })
    return findings


def probe_own_endpoint(url: str, anon_key: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    req = urllib.request.Request(
        url,
        headers={"apikey": anon_key, "Authorization": f"Bearer {anon_key}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            if resp.status == 200:
                try:
                    data: Any = json.loads(body)
                except json.JSONDecodeError:
                    data = body
                if isinstance(data, list) and len(data) > 0:
                    findings.append({
                        "severity": "CRITICAL",
                        "kind": "logged_out_data_leak",
                        "file": url,
                        "detail": f"Logged-out GET returned HTTP 200 with {len(data)} rows.",
                    })
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return findings
        findings.append({
            "severity": "WARN",
            "kind": "unexpected_http_status",
            "file": url,
            "detail": f"Endpoint returned HTTP {exc.code} instead of 401/403.",
        })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Self-check your own AI-built app for Supabase RLS and key leaks.")
    parser.add_argument("path", nargs="?", default=".", help="Project root folder to scan (default: current directory)")
    parser.add_argument("--url", help="Your own staging PostgREST URL to test logged-out (e.g. https://.../rest/v1/profiles?select=*)")
    parser.add_argument("--anon-key", help="Your own publishable/anon key paired with --url")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    root = pathlib.Path(args.path).resolve()
    findings = scan_project(root)
    if args.url and args.anon_key:
        findings.extend(probe_own_endpoint(args.url, args.anon_key))

    if args.json:
        print(json.dumps({"root": str(root), "findings": findings, "count": len(findings)}, indent=2))
    else:
        if not findings:
            print(f"[PASS] 0 leak findings in {root}")
        else:
            print(f"[FAIL] {len(findings)} security issue(s) found in {root}:")
            for idx, f in enumerate(findings, 1):
                print(f"  {idx}. [{f['severity']}] {f['kind']} ({f['file']}): {f['detail']}")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
