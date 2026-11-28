"""
SecureCloud - Post-deploy smoke test for a live deployment.

Usage:
    python scripts/smoke_live.py https://securecloud-xur0.onrender.com [--expect-commit <sha>] [--wait 900]

Uses only unauthenticated requests, so it needs no credentials and never creates
accounts or data on production. With --expect-commit it first waits (handling
Render free-tier cold starts) until /health reports that exact commit, which
proves the build that CI tested is the one serving traffic.

Exit code 0 = all checks passed, 1 = a check failed, 2 = deploy never became ready.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import uuid


def fetch(url, method="GET", body=None, timeout=90):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "User-Agent": "securecloud-smoke/1.0",
        **({"Content-Type": "application/json"} if data else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def lower_headers(h):
    return {k.lower(): v for k, v in h.items()}


def wait_for_deploy(base, expect_commit, wait_seconds):
    deadline = time.time() + wait_seconds
    last = "no response"
    while time.time() < deadline:
        try:
            status, _, body = fetch(f"{base}/health", timeout=120)
            if status == 200:
                health = json.loads(body)
                live = str(health.get("commit", ""))
                if not expect_commit or (live and expect_commit.startswith(live[:7]) and live.startswith(expect_commit[:7])):
                    print(f"Live: version={health.get('version')} commit={live[:12]} platform={health.get('platform')}")
                    return health
                last = f"serving commit {live[:12]}, waiting for {expect_commit[:12]}"
            else:
                last = f"/health returned {status}"
        except Exception as exc:  # cold start / deploy in progress
            last = f"{type(exc).__name__}: {exc}"
        print(f"  ...not ready yet ({last})")
        time.sleep(20)
    print(f"Deploy did not become ready within {wait_seconds}s: {last}")
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base_url")
    parser.add_argument("--expect-commit", default="")
    parser.add_argument("--wait", type=int, default=900)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    health = wait_for_deploy(base, args.expect_commit, args.wait)
    if health is None:
        return 2

    results = []

    def check(name, cond, detail=""):
        results.append(bool(cond))
        print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not cond else ""))

    check("health: database available", health.get("database") == "AVAILABLE", health.get("database"))
    check("health: ML model loaded", health.get("ml") == "AVAILABLE", health.get("ml"))
    check("health: running in production mode", health.get("environment") == "production", health.get("environment"))

    status, headers, body = fetch(f"{base}/")
    h = lower_headers(headers)
    html = body.decode("utf-8", "replace")
    check("SPA served", status == 200 and '<div id="root">' in html, f"HTTP {status}")
    check("strict CSP on SPA", "script-src 'self'" in h.get("content-security-policy", ""))
    check("HSTS enabled", "max-age=" in h.get("strict-transport-security", ""))
    check("nosniff header", h.get("x-content-type-options") == "nosniff")
    check("no Tailwind CDN at runtime", "cdn.tailwindcss.com" not in html)

    assets = [part for part in html.split('"') if part.startswith("/assets/") and part.endswith((".js", ".css"))]
    check("bundle assets referenced", len(assets) >= 2, str(assets))
    for asset in assets:
        a_status, _, _ = fetch(f"{base}{asset}")
        check(f"asset {asset} loads", a_status == 200, f"HTTP {a_status}")

    status, _, _ = fetch(f"{base}/api/auth/me")
    check("API requires auth (/api/auth/me -> 401)", status == 401, f"HTTP {status}")
    fake = uuid.uuid4()
    status, _, _ = fetch(f"{base}/api/files/{fake}/stream")
    check("file streams require auth or signed link (401)", status == 401, f"HTTP {status}")
    status, _, _ = fetch(f"{base}/api/soc/users")
    check("SOC endpoints require auth (401)", status == 401, f"HTTP {status}")
    status, _, body = fetch(f"{base}/api/auth/config")
    cfg = json.loads(body) if status == 200 else {}
    check("admin self-registration disabled", cfg.get("admin_self_registration") is False, str(cfg))
    status, _, _ = fetch(f"{base}/api/does-not-exist")
    check("unknown API route -> 404", status == 404, f"HTTP {status}")
    status, _, _ = fetch(f"{base}/some/client/route")
    check("SPA deep link falls back to index", status == 200, f"HTTP {status}")

    passed = sum(results)
    print(f"\n{passed}/{len(results)} live checks passed against {base}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
