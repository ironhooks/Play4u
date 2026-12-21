#!/usr/bin/env python3
"""
play4u.org embed page -> direct HLS (.m3u8) stream link.

Single-file Playwright scraper. Runs locally or on GitHub Actions.

  python scrape.py https://play4u.org/tt27988879 --quality best

Exit codes: 0 = link found, 1 = not found.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from urllib.parse import urljoin

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
window.chrome = window.chrome || {runtime: {}};
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
"""

# page ke andar theke unsealed stream url gulo tule ana
JS_COLLECT = """
() => {
  const out = [];
  try {
    const p = window.__PA_PLAY__ || {};
    const it = p.item || {};
    if (it.video_url) out.push(it.video_url);
    (p.streams || []).forEach(s => { if (s && s.m3u8_url) out.push(s.m3u8_url); });
  } catch (e) {}
  try {
    const v = document.getElementById('video');
    if (v && v.currentSrc && v.currentSrc.includes('.m3u8')) out.push(v.currentSrc);
  } catch (e) {}
  return out;
}
"""

M3U8_MARK = ".m3u8"


def log(msg: str) -> None:
    print(f"[scrape] {msg}", file=sys.stderr, flush=True)


def build_headers(embed_url: str) -> dict:
    origin = re.match(r"^https?://[^/]+", embed_url)
    return {
        "User-Agent": USER_AGENT,
        "Referer": embed_url,
        "Origin": origin.group(0) if origin else "",
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }


def parse_variants(text: str, base: str) -> list:
    lines = [ln.strip() for ln in text.replace("\r", "").split("\n")]
    out = []
    for i, line in enumerate(lines):
        if not line.startswith("#EXT-X-STREAM-INF"):
            continue
        bw = re.search(r"BANDWIDTH=(\d+)", line)
        res = re.search(r"RESOLUTION=(\d+)x(\d+)", line)
        j = i + 1
        while j < len(lines) and (not lines[j] or lines[j].startswith("#")):
            j += 1
        if j >= len(lines):
            continue
        out.append(
            {
                "url": urljoin(base, lines[j]),
                "bandwidth": int(bw.group(1)) if bw else 0,
                "resolution": f"{res.group(1)}x{res.group(2)}" if res else "",
            }
        )
    return out


def attempt(browser, embed_url: str, wait: int) -> dict:
    """Ek dafa pura try. Found hole dict return kore, na hole empty."""
    ctx = browser.new_context(
        user_agent=USER_AGENT,
        viewport={"width": 1366, "height": 768},
        locale="en-US",
        extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
    )
    ctx.add_init_script(STEALTH_JS)
    page = ctx.new_page()

    found: dict = {}

    def add(url: str, source: str) -> None:
        if not url or M3U8_MARK not in url.lower():
            return
        try:
            full = urljoin(page.url or embed_url, url.strip())
        except Exception:
            return
        if full.startswith("blob:"):
            return
        found.setdefault(full, source)

    page.on("request", lambda r: add(r.url, "network"))
    page.on("response", lambda r: add(r.url, "network"))

    deadline = time.time() + wait
    blocked = False
    title = ""

    try:
        page.goto(embed_url, wait_until="domcontentloaded", timeout=60000)
    except Exception as exc:
        log(f"goto failed: {exc}")

    while time.time() < deadline and not found:
        page.wait_for_timeout(400)
        try:
            for u in page.evaluate(JS_COLLECT) or []:
                add(u, "dom")
        except Exception:
            pass
        try:
            blocked = bool(page.evaluate("!!window.__PA_GUARD_BLOCKED__"))
            title = title or (page.title() or "")
        except Exception:
            pass
        if blocked and not found:
            log("guard blocked the page, retrying")

    # page HTML er moddhe thakle setao dekhi
    try:
        html = page.content()
        for m in re.findall(r"https?://[^\s\"'<>]+\.m3u8[^\s\"'<>]*", html):
            add(m, "html")
    except Exception:
        pass

    result = {
        "ok": bool(found),
        "embed_url": embed_url,
        "page_url": page.url,
        "title": title,
        "guard_blocked": blocked,
        "candidates": [{"url": u, "source": s} for u, s in found.items()],
    }

    # manifest fetch kore variant ber kori (browser context use kori, TLS match kore)
    if found:
        headers = build_headers(embed_url)
        for url in list(found):
            try:
                resp = page.request.get(url, headers=headers, timeout=30000)
                if not resp.ok:
                    log(f"manifest {resp.status}: {url}")
                    continue
                text = resp.text()
            except Exception as exc:
                log(f"manifest fetch failed: {exc}")
                continue
            result["direct_url"] = url
            result["master_status"] = resp.status
            result["headers"] = headers
            result["variants"] = parse_variants(text, url)
            result["is_master"] = "#EXT-X-STREAM-INF" in text
            break

    ctx.close()
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("embed_url", help="embed page URL")
    ap.add_argument("--quality", default="best", choices=["best", "worst", "auto"])
    ap.add_argument("--wait", type=int, default=30, help="seconds to wait for the stream")
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--json", dest="json_out", default="")
    args = ap.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log("playwright missing: pip install playwright && python -m playwright install chromium")
        return 1

    result = {"ok": False}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--autoplay-policy=no-user-gesture-required",
            ],
        )
        for i in range(args.retries):
            log(f"attempt {i + 1}/{args.retries}")
            result = attempt(browser, args.embed_url, args.wait)
            if result.get("ok"):
                break
        browser.close()

    if not result.get("ok"):
        result["error"] = "no .m3u8 request observed"
    else:
        variants = result.get("variants") or []
        if variants and args.quality != "auto":
            pick = max if args.quality == "best" else min
            chosen = pick(variants, key=lambda v: v["bandwidth"])
            result["chosen"] = chosen
            result["direct_url"] = chosen["url"]

    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")

    print(out)

    if not result.get("ok"):
        return 1

    link = result.get("direct_url") or (result.get("candidates") or [{}])[0].get("url", "")
    print("\n=== DIRECT LINK ===", file=sys.stderr)
    print(link, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
