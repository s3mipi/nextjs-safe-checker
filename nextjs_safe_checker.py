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
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "nextjs-safe-checker/1.1 (detection only)"

# --- friendly terminal output (a little colour, auto-off when piped) ---
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
if os.name == "nt":
    os.system("")  # enable ANSI colours in Windows terminals

C = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "cyan": "\033[36m", "green": "\033[32m", "yellow": "\033[33m",
    "red": "\033[31m", "gray": "\033[90m",
}
COUNTS = {"RISK": 0, "PASS?": 0, "SKIP": 0}


def paint(text, colour):
    return f"{C[colour]}{text}{C['reset']}" if USE_COLOR else text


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
    if tag in COUNTS:
        COUNTS[tag] += 1
    symbol, colour = {
        "RISK": ("⚠", "yellow"), "PASS?": ("✓", "green"),
        "INFO": ("·", "gray"), "SKIP": ("–", "gray"),
        "ERROR": ("✗", "red"),
    }.get(tag, ("·", "gray"))
    label = {"PASS?": "Pass", "RISK": "Risk", "INFO": "Info",
             "SKIP": "Skip", "ERROR": "Error"}.get(tag, tag)
    print(f"  {paint(symbol, colour)} {paint(f'{label:<5}', colour)} {msg}")


def section(title):
    print(f"\n{paint(title, 'cyan')}")


def main():
    p = argparse.ArgumentParser(description="Safe detection-only Next.js advisory checker")
    p.add_argument("base_url", help="e.g. https://staging.example.com")
    p.add_argument("--image-path", help="normal same-origin image path, e.g. /auth/backdrop.webp")
    p.add_argument("--events-path", help="streaming/events path for one HEAD check, e.g. /api/v1/runs/123/events")
    p.add_argument("--auth-path", help="auth path for duplicate-parameter check, e.g. /api/auth/me")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    args = p.parse_args()
    if args.no_color:
        globals()["USE_COLOR"] = False

    base = args.base_url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        print("Base URL must start with http:// or https://")
        return 2

    print(paint("🛡  Next.js Safe Detection Checker", "bold"))
    print(f"   Target : {base}")
    print(f"   Mode   : {paint('detection only', 'green')} — no crafted files, no uploads, no flooding")

    # 1. Homepage markers
    section("Homepage")
    status, headers, body = request(base + "/")
    if status is None:
        line("ERROR", f"Homepage request failed: {body.decode(errors='replace')}")
        return 1
    text = body.decode(errors="replace")
    lower = {k.lower(): v for k, v in headers.items()}
    line("INFO", f"Homepage loaded fine (status {status})")
    line("INFO", f"Server: {lower.get('server', '(not shown)')}")
    line("INFO", f"Powered by: {lower.get('x-powered-by', '(not shown)')}")
    if "_next/static" in text or "x-powered-by" in lower and "next" in lower["x-powered-by"].lower():
        line("INFO", "This looks like a Next.js site. Confirm the exact version in package.json or Wappalyzer.")
    else:
        line("INFO", "No clear Next.js sign on the homepage. Confirm the stack and version manually.")
    if any(k.startswith("x-vercel") for k in lower):
        line("INFO", "Vercel headers found — check the credential-disclosure advisory (GHSA-4f2j) carefully.")
    else:
        line("PASS?", "No Vercel headers — credential-disclosure advisory likely does not apply here.")
    if "fonts.googleapis.com" in text:
        line("INFO", "Google Fonts is referenced on the homepage.")
    else:
        line("INFO", "No Google Fonts request on the homepage (build-time font issue still needs owner confirmation).")

    # 2. Image optimizer, normal same-origin image
    section("Image optimizer")
    if args.image_path:
        q = urllib.parse.urlencode({"url": args.image_path, "w": 640, "q": 75})
        status, headers, _ = request(f"{base}/_next/image?{q}", method="HEAD")
        ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
        if status == 200 and ctype.startswith("image/"):
            line("RISK", f"Image optimizer is ON (your image {args.image_path} loaded as {ctype}).")
            print(f"         {paint('If Next.js is 16.5.1 or older, upgrade to 16.5.2.', 'dim')}")
            print(f"         {paint('TIFF/PNG crash check needs an upload route + written permission.', 'dim')}")
        else:
            line("INFO", f"Could not confirm the optimizer (got {status}). Check that the image path is correct.")
    else:
        line("SKIP", "Optimizer check skipped — add --image-path with a real image from the site.")

    # 3. Image optimizer, arbitrary remote image (must be refused)
    q = urllib.parse.urlencode({"url": "https://example.com/test.png", "w": 640, "q": 75})
    status, _, _ = request(f"{base}/_next/image?{q}", method="HEAD")
    if status and 400 <= status < 500:
        line("PASS?", f"Remote images are refused ({status}) — outside PNG files cannot be loaded this way.")
    elif status == 200:
        line("RISK", "Remote images are ACCEPTED — check images.remotePatterns and upgrade Next.js.")
    else:
        line("INFO", f"Remote image check was inconclusive (got {status}).")

    # 4. One HEAD to streaming/events path
    section("Streaming & login protection")
    if args.events_path:
        path = args.events_path if args.events_path.startswith("/") else "/" + args.events_path
        status, headers, _ = request(base + path, method="HEAD", timeout=10)
        allow = {k.lower(): v for k, v in headers.items()}.get("allow", "")
        if status in (401, 403, 404, 405):
            line("PASS?", f"Streaming endpoint rejects HEAD safely ({status}, Allow: {allow or 'none'}) — no hanging.")
        else:
            line("INFO", f"Streaming HEAD check needs a manual look (got {status}). Do not repeat it many times.")
    else:
        line("SKIP", "Streaming check skipped — add --events-path if the site has one.")

    # 5. Duplicate query parameters on auth path (unauthenticated)
    if args.auth_path:
        path = args.auth_path if args.auth_path.startswith("/") else "/" + args.auth_path
        for qs in ("role=admin&role=user", "admin=true&admin=false"):
            status, _, _ = request(f"{base}{path}?{qs}")
            if status in (401, 403):
                line("PASS?", f"Repeated login parameters still blocked ({status}) for ?{qs}")
            else:
                line("INFO", f"Repeated-parameter check needs a manual look (got {status}) for ?{qs}")
    else:
        line("SKIP", "Login-protection check skipped — add --auth-path with a protected API path.")

    section("Summary")
    print(f"   {paint(str(COUNTS['RISK']) + ' risk', 'yellow' if COUNTS['RISK'] else 'green')}"
          f"  ·  {paint(str(COUNTS['PASS?']) + ' pass', 'green')}"
          f"  ·  {paint(str(COUNTS['SKIP']) + ' skipped', 'gray')}")
    if COUNTS["RISK"]:
        print(f"   Next step: confirm the Next.js version. If it is 16.5.1 or older,")
        print(f"              upgrade to {paint('16.5.2 or later', 'bold')} (15.x → 15.5.31).")
    else:
        print("   No risky precondition found in these checks. Still confirm the version")
        print("   and upgrade if it is 16.5.1 or older (15.x → 15.5.31).")
    print(f"   {paint('Reminder: this checks preconditions only — it never crashes anything.', 'dim')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
