<div align="center">

# 🛡️ Next.js Safe Detection Checker

**Check the preconditions for the December 2026 Next.js security advisories — safely, without exploiting anything.**

[![Python 3](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)
[![Detection Only](https://img.shields.io/badge/Mode-Detection%20Only-green.svg)](#-what-it-checks)
[![No Exploit](https://img.shields.io/badge/Exploit-None-success.svg)](#-safety)
[![Dependencies](https://img.shields.io/badge/Dependencies-None-lightgrey.svg)](#-quick-start)

</div>

> [!NOTE]
> Affected: **Next.js 16.0.0 – 16.5.1** → upgrade to **16.5.2 or later**
> Maintenance line: **15.x** → upgrade to **15.5.31 or later**

This tool sends only a few normal requests. It does **not** send crafted
TIFF/PNG files, upload anything, flood HEAD requests, or crash a server.
It answers one question: *are the risky preconditions present on a site I am
allowed to test?*

---

## 📑 Contents

- [What it checks](#-what-it-checks)
- [Quick start](#-quick-start)
- [Example output](#-example-output)
- [Reading the results](#-reading-the-results)
- [Advisories covered](#-advisories-covered)
- [Safety](#-safety)
- [Limitations](#-limitations)
- [Fix](#-fix)

---

## 🔍 What it checks

| # | Check | How (safe) | Risky result |
|---|-------|------------|--------------|
| 1 | Next.js markers & hosting | `GET /`, reads `Server` / `X-Powered-By` / Vercel headers | Vercel headers present |
| 2 | Image optimizer enabled | `HEAD /_next/image` with a **normal** same-origin image | `200 image/...` |
| 3 | Remote images refused | `HEAD /_next/image` with an arbitrary remote image URL | `200` (accepted) |
| 4 | Streaming HEAD handling | **One** `HEAD` request to an events/streaming path | Hanging / `200` streaming |
| 5 | Duplicate-parameter auth bypass | Unauthenticated `GET` with repeated query parameters | Anything other than `401/403` |

Checks 2, 4 and 5 need paths from your own site and are optional.
Skipped checks are reported as `Skip`, never as a pass.

---

## 🚀 Quick start

No installation and no dependencies — just Python 3.

```bash
# 1. Download nextjs_safe_checker.py from this repository

# 2. Run it against a site you own or are authorised to test
python3 nextjs_safe_checker.py https://your-site.example.com \
  --image-path /images/hero.webp \
  --events-path /api/v1/runs/123/events \
  --auth-path /api/auth/me
```

| Option | Meaning |
|--------|---------|
| `base_url` | Site to check, e.g. `https://your-site.example.com` |
| `--image-path` | A normal image that already exists on the site, e.g. `/images/hero.webp` |
| `--events-path` | A streaming / server-sent-events path, if the site has one |
| `--auth-path` | An authenticated API path, checked **without** any login |

See all options:

```bash
python3 nextjs_safe_checker.py --help
```

Output is lightly coloured in a terminal (cyan headings, green passes,
yellow risks). Add `--no-color` for plain text, e.g. when saving to a file.

---

## 🖥️ Example output

```text
🛡  Next.js Safe Detection Checker
   Target : https://your-site.example.com
   Mode   : detection only — no crafted files, no uploads, no flooding

Homepage
  · Info  Homepage loaded fine (status 200)
  · Info  Server: nginx
  · Info  Powered by: Next.js
  ✓ Pass  No Vercel headers — credential-disclosure advisory likely does not apply here.

Image optimizer
  ⚠ Risk  Image optimizer is ON (your image /images/hero.webp loaded as image/jpeg).
  ✓ Pass  Remote images are refused (400) — outside PNG files cannot be loaded this way.

Streaming & login protection
  ✓ Pass  Streaming endpoint rejects HEAD safely (405, Allow: GET) — no hanging.
  ✓ Pass  Repeated login parameters still blocked (401) for ?role=admin&role=user

Summary
   1 risk  ·  5 pass  ·  0 skipped
   Next step: confirm the Next.js version. If it is 16.5.1 or older,
              upgrade to 16.5.2 or later (15.x → 15.5.31).
```

---

## 📊 Reading the results

| Tag | Meaning |
|-----|---------|
| 🟡 `⚠ Risk` | A risky precondition is present. Confirm the exact Next.js version, then upgrade. |
| 🟢 `✓ Pass` | Not exploitable **as tested** by that one safe check. Not a full guarantee. |
| ⚪ `· Info` | Observation only — review manually. |
| ⚪ `– Skip` | Check not run because no path was given. |

---

## 🧾 Advisories covered

| Advisory | Issue | Checker coverage |
|----------|-------|------------------|
| [GHSA-4f2j-f7g9-g3gf](https://github.com/vercel/next.js/security/advisories/GHSA-4f2j-f7g9-g3gf) | Platform credential disclosure via Server Action redirects (Vercel) | Vercel header check |
| [GHSA-rq6j-fh97-5944](https://github.com/vercel/next.js/security/advisories/GHSA-rq6j-fh97-5944) | Unsafe `distDir` exposes build artifacts | Manual — confirm `next.config` |
| [GHSA-88fg-wmqf-r2vf](https://github.com/vercel/next.js/security/advisories/GHSA-88fg-wmqf-r2vf) | DoS in automatic HEAD handling of streaming handlers | One HEAD check |
| [GHSA-8887-pcm3-cj28](https://github.com/vercel/next.js/security/advisories/GHSA-8887-pcm3-cj28) | Image Optimization DoS via crafted TIFF | Optimizer-enabled check only |
| [GHSA-7v27-pfr2-q832](https://github.com/vercel/next.js/security/advisories/GHSA-7v27-pfr2-q832) | Image Optimization DoS via extreme-aspect-ratio PNG | Remote-image refusal check |
| [GHSA-v7pf-f7p7-pj9g](https://github.com/vercel/next.js/security/advisories/GHSA-v7pf-f7p7-pj9g) | XSS via cross-origin Link prefetch | Manual — check user-controlled links |
| [GHSA-v3w4-h9c5-whmh](https://github.com/vercel/next.js/security/advisories/GHSA-v3w4-h9c5-whmh) | Middleware authorization bypass via duplicate parameters | Duplicate-parameter check |
| [GHSA-ccxq-p9j9-rxm5](https://github.com/vercel/next.js/security/advisories/GHSA-ccxq-p9j9-rxm5) | Turbopack font fetching trusts compromised CAs (build-time) | Runtime font reference check |

---

## ⚠️ Safety

> [!WARNING]
> Use this tool **only** on systems you own or are authorised to test.

- ✅ A few normal `GET` / `HEAD` requests only
- ✅ No login, no credentials, no uploads
- ❌ No crafted TIFF/PNG files
- ❌ No repeated HEAD requests or flooding
- ❌ No exploit payload of any kind

Proving a denial-of-service by actually crashing a server needs **written
permission and an agreed testing window** — this tool deliberately never
does that.

---

## 📌 Limitations

- The exact Next.js version **cannot be proven remotely**. Confirm it from
  `package.json`, Wappalyzer, or the site owner.
- `✓ Pass` means *not exploitable as tested*, not *proven safe*.
- Upload routes (whether TIFF/PNG uploads are accepted and served from the
  same origin) are **not** tested — check them manually, with permission.
- Build-time issues (`distDir`, Turbopack fonts) need config/code review.

---

## 🔧 Fix

Upgrade Next.js — there is no complete workaround for the image
optimization issues:

```bash
npm install next@16.5.2
# or, on the maintenance line:
npm install next@15.5.31
```

Then re-run this checker and confirm the version in `package.json`.

---

<div align="center">

**Detection, not exploitation.** 🛡️

</div>
