#!/usr/bin/env python3
"""
Safe detection-only checker for the December 2026 Next.js advisories.

What it does (a few normal requests only):
  1. Fetches the homepage and notes Next.js markers / hosting headers.
  2. Optionally checks the image optimizer with a normal same-origin image.
  3. Checks whether the image optimizer refuses an arbitrary remote image.
  4. Optionally sends ONE HEAD request to a streaming/events path.
  5. Optionally checks duplicate query parameters on an auth path (no login).

What it never does:
  - No crafted TIFF/PNG, no upload, no flooding, no exploit payload.
  - It cannot prove the exact Next.js version remotely. Confirm the version
    from package.json / Wappalyzer / the client. Affected: 16.0.0-16.5.1
    (fixed in 16.5.2) and the 15.x line fixed in 15.5.31.

Use only on systems you own or are authorised to test.
"""

import argparse
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "nextjs-safe-checker/1.0 (detection only)"


def request(url, method="GET", timeout=10, read_limit=200_000):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(read_limit) if method != "HEAD" else b""
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        body = e.read(read_limit) if method != "HEAD" else b""
        return e.code, dict(e.headers), body
    except Exception as e:  # DNS, TLS, timeout, etc.
        return None, {}, str(e).encode()


def line(tag, msg):
    print(f"[{tag}] {msg}")


def main():
    p = argparse.ArgumentParser(description="Safe detection-only Next.js advisory checker")
    p.add_argument("base_url", help="e.g. https://staging.example.com")
    p.add_argument("--image-path", help="normal same-origin image path, e.g. /auth/backdrop.webp")
    p.add_argument("--events-path", help="streaming/events path for one HEAD check, e.g. /api/v1/runs/123/events")
    p.add_argument("--auth-path", help="auth path for duplicate-parameter check, e.g. /api/auth/me")
    args = p.parse_args()

    base = args.base_url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        print("Base URL must start with http:// or https://")
        return 2

    print(f"Target: {base}")
    print("Mode: detection only - no crafted files, no uploads, no flooding\n")

    # 1. Homepage markers
    status, headers, body = request(base + "/")
    if status is None:
        line("ERROR", f"Homepage request failed: {body.decode(errors='replace')}")
        return 1
    text = body.decode(errors="replace")
    lower = {k.lower(): v for k, v in headers.items()}
    line("INFO", f"Homepage status: {status}")
    line("INFO", f"Server header: {lower.get('server', '(none)')}")
    line("INFO", f"X-Powered-By: {lower.get('x-powered-by', '(none)')}")
    if "_next/static" in text or "x-powered-by" in lower and "next" in lower["x-powered-by"].lower():
        line("INFO", "Next.js markers found on homepage. Confirm exact version manually (package.json/Wappalyzer).")
    else:
        line("INFO", "No clear Next.js marker on homepage. Confirm stack/version manually.")
    if any(k.startswith("x-vercel") for k in lower):
        line("INFO", "Vercel headers present - check GHSA-4f2j-f7g9-g3gf preconditions carefully.")
    else:
        line("PASS?", "No Vercel headers seen - GHSA-4f2j credential disclosure likely not applicable as tested.")
    if "fonts.googleapis.com" in text:
        line("INFO", "fonts.googleapis.com referenced in homepage HTML.")
    else:
        line("INFO", "No fonts.googleapis.com reference in homepage HTML (build-time font issue still needs client confirmation).")

    # 2. Image optimizer, normal same-origin image
    if args.image_path:
        q = urllib.parse.urlencode({"url": args.image_path, "w": 640, "q": 75})
        status, headers, _ = request(f"{base}/_next/image?{q}", method="HEAD")
        ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
        if status == 200 and ctype.startswith("image/"):
            line("RISK", f"Image optimizer ENABLED (same-origin {args.image_path} -> 200 {ctype}). "
                         "If Next.js <=16.5.1, upgrade to 16.5.2; TIFF/PNG DoS needs upload-route + permission check.")
        else:
            line("INFO", f"Image optimizer same-origin check -> {status} {ctype}. Inconclusive; verify image path.")
    else:
        line("SKIP", "No --image-path given, optimizer-enabled check skipped.")

    # 3. Image optimizer, arbitrary remote image (must be refused)
    q = urllib.parse.urlencode({"url": "https://example.com/test.png", "w": 640, "q": 75})
    status, _, _ = request(f"{base}/_next/image?{q}", method="HEAD")
    if status and 400 <= status < 500:
        line("PASS?", f"Remote image refused by optimizer ({status}) - arbitrary remote PNG route not open as tested.")
    elif status == 200:
        line("RISK", "Remote image ACCEPTED by optimizer (200) - check images.remotePatterns and upgrade Next.js.")
    else:
        line("INFO", f"Remote image check -> {status}. Inconclusive.")

    # 4. One HEAD to streaming/events path
    if args.events_path:
        path = args.events_path if args.events_path.startswith("/") else "/" + args.events_path
        status, headers, _ = request(base + path, method="HEAD", timeout=10)
        allow = {k.lower(): v for k, v in headers.items()}.get("allow", "")
        if status in (401, 403, 404, 405):
            line("PASS?", f"HEAD {path} -> {status} Allow:{allow or '(none)'} - no hanging HEAD handling as tested.")
        else:
            line("INFO", f"HEAD {path} -> {status} Allow:{allow or '(none)'}. Review manually; do not flood.")
    else:
        line("SKIP", "No --events-path given, HEAD streaming check skipped.")

    # 5. Duplicate query parameters on auth path (unauthenticated)
    if args.auth_path:
        path = args.auth_path if args.auth_path.startswith("/") else "/" + args.auth_path
        for qs in ("role=admin&role=user", "admin=true&admin=false"):
            status, _, _ = request(f"{base}{path}?{qs}")
            if status in (401, 403):
                line("PASS?", f"Duplicate params {path}?{qs} -> {status} - auth still enforced as tested.")
            else:
                line("INFO", f"Duplicate params {path}?{qs} -> {status}. Review manually.")
    else:
        line("SKIP", "No --auth-path given, duplicate-parameter check skipped.")

    print("\nReminder: this checker proves preconditions only. Exact version + upgrade decision:")
    print("  Affected 16.0.0-16.5.1 -> upgrade to Next.js 16.5.2 or later (15.x -> 15.5.31).")
    print("  Never send crafted TIFF/PNG or flood HEAD without written client permission.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
