#!/usr/bin/env python3
"""
Embed page recon + stream extraction (play4u and similar players).

Captures ALL network traffic, page state, console output and screenshots,
then writes a triage report telling you what the page is doing and what to
try next. Nothing is filtered to .m3u8 only.

  python recon.py https://play4u.org/tt27988879
  python recon.py URL --version 2 --lang hi --quality 1080
  python recon.py URL --version dab --quality worst --timeout 60

Exit: 0 stream resolved, 2 recon only, 1 crash.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
STEALTH = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
window.chrome = window.chrome || {runtime: {}};
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
Object.defineProperty(navigator, 'plugins', {get: () => [1, 2, 3, 4, 5]});
"""

STREAM_EXT = (".m3u8", ".mpd", ".mp4", ".m4s", ".ts", ".key", ".vtt", ".srt", ".aac", ".m4a")
STREAM_HINT = ("/hls/", "/dash/", "playlist", "manifest", "master.", "chunklist", "/seg", "segment", "/range/")
TEXTY_MIME = ("json", "javascript", "ecmascript", "mpegurl", "dash+xml", "text/plain", "xml")
BODY_LIMIT = 400_000
MAX_ENTRIES = 4000

PROBE_JS = """
() => {
  const p = window.__PA_PLAY__ || {};
  const it = p.item || {};
  const v = document.getElementById('video') || {};
  const err = document.getElementById('playerError') || {};
  const clean = s => String(s || '');
  return {
    guard_blocked: !!window.__PA_GUARD_BLOCKED__,
    guard_ok: !!window.__PA_GUARD_OK__,
    dev_ok: !!window.__PA_DEV_OK__,
    lock_pending: !!window.__PA_LOCK_PENDING__,
    has_play: !!window.__PA_PLAY__,
    has_envelope: !!p.k,
    seal_key: clean(window.__PA_SEAL_KEY__),
    unseal_fn: typeof window.__PA_UNSEAL__,
    start_fn: typeof window.__PA_START__,
    stream_count: Array.isArray(p.streams) ? p.streams.length : 0,
    video_url: clean(it.video_url),
    streams: (Array.isArray(p.streams) ? p.streams : []).map(s => ({
      id: s && s.id, slug: s && s.version_slug, label: s && s.label,
      m3u8: clean(s && s.m3u8_url),
      langs: ((s && s.languages) || []).map(l => l.code),
      quals: ((s && s.qualities) || []).map(q => q.slug)
    })),
    item_langs: ((it.languages) || []).map(l => l.code),
    hls: !!window.Hls,
    hls_ver: window.Hls ? clean(window.Hls.version) : '',
    video_src: clean(v.currentSrc),
    video_ready: v.readyState,
    player_err: clean(err.textContent),
    body_class: document.body ? document.body.className : '',
    scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 50),
    storage: Object.keys(localStorage || {}).slice(0, 50),
    iframes: [...document.querySelectorAll('iframe')].map(f => f.src).slice(0, 20)
  };
}
"""


def log(msg: str) -> None:
    print(f"[recon] {msg}", file=sys.stderr, flush=True)


def with_params(url: str, version: str, lang: str, quality: str) -> str:
    if not (version or lang or quality):
        return url
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query))
    if version:
        q["stream"] = version
    if lang:
        q["lang"] = lang
    if quality:
        q["quality"] = quality
    return urlunparse(parts._replace(query=urlencode(q)))


def classify(url: str, rtype: str, mime: str) -> str:
    low = url.lower().split("?")[0]
    if low.endswith(".m3u8") or "mpegurl" in mime:
        return "hls"
    if low.endswith(".mpd") or "dash+xml" in mime:
        return "dash"
    if low.endswith(".key"):
        return "key"
    if low.endswith((".ts", ".m4s")) or "video/mp2t" in mime:
        return "segment"
    if low.endswith((".vtt", ".srt")):
        return "subtitle"
    if low.endswith((".mp4", ".m4a", ".aac")) or "video/mp4" in mime or "audio/" in mime:
        return "progressive"
    if rtype in ("xhr", "fetch") or "json" in mime:
        return "api"
    if rtype == "websocket":
        return "websocket"
    if rtype == "document":
        return "document"
    if rtype in ("script", "stylesheet", "image", "font", "media", "manifest"):
        return rtype
    return "other"


def score(entry: dict) -> int:
    kind = entry.get("kind")
    url = entry["url"].lower()
    if kind == "hls":
        return 100
    if kind == "dash":
        return 92
    if kind == "progressive":
        return 70
    if kind == "key":
        return 20
    if kind == "subtitle":
        return 25
    if kind == "segment":
        return 15
    if kind == "api":
        s = 30
        if any(h in url for h in ("stream", "play", "source", "manifest", "video", "media", "resolve")):
            s += 25
        return s
    if any(h in url for h in STREAM_HINT):
        return 45
    return 0


def safe_name(i: int, url: str) -> str:
    tail = re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("?")[0][-60:])
    return f"{i:03d}_{tail}"


def run(args) -> int:
    from playwright.sync_api import sync_playwright

    out = Path(args.outdir)
    bodies = out / "bodies"
    shots = out / "shots"
    for d in (out, bodies, shots):
        d.mkdir(parents=True, exist_ok=True)

    target = with_params(args.url, args.version, args.lang, args.quality)
    entries: list[dict] = []
    by_url: dict[str, dict] = {}
    console: list[dict] = []
    errors: list[dict] = []
    ws_frames: list[dict] = []
    initiators: dict[str, dict] = {}
    states: list[dict] = []
    started = time.time()

    def add(url: str, rtype: str, **extra) -> dict | None:
        if not url or url.startswith(("data:", "blob:")) or len(entries) >= MAX_ENTRIES:
            return None
        try:
            url = urljoin(target, url)
        except Exception:
            return None
        if url in by_url:
            return by_url[url]
        e = {
            "ts": round(time.time() - started, 3),
            "url": url,
            "host": urlparse(url).netloc,
            "resource_type": rtype,
            "kind": "other",
            "mime": "",
            "status": None,
            "size": None,
            "initiator": initiators.get(url, {}),
        }
        e["kind"] = classify(url, rtype, "")
        e["score"] = score(e)
        entries.append(e)
        by_url[url] = e
        return e

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=not args.headed,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--autoplay-policy=no-user-gesture-required",
                "--mute-audio",
            ],
        )
        ctx = browser.new_context(
            user_agent=args.ua,
            viewport={"width": 1366, "height": 768},
            locale="en-US",
            extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
        )
        ctx.add_init_script(STEALTH)
        page = ctx.new_page()

        try:
            cdp = ctx.new_cdp_session(page)
            cdp.send("Network.enable")

            def on_will_send(params):
                ini = params.get("initiator") or {}
                frame = ((ini.get("stack") or {}).get("callFrames") or [{}])[0]
                initiators[params["request"]["url"]] = {
                    "type": ini.get("type", ""),
                    "from": frame.get("url", ini.get("url", "")),
                    "line": frame.get("lineNumber"),
                }

            cdp.on("Network.requestWillBeSent", on_will_send)
        except Exception as exc:
            log(f"cdp unavailable: {exc}")

        page.on("request", lambda r: add(r.url, r.resource_type))
        page.on(
            "response",
            lambda r: (lambda e: e and e.update(
                status=r.status,
                mime=(r.headers or {}).get("content-type", ""),
                size=(r.headers or {}).get("content-length"),
            ))(by_url.get(r.url) or add(r.url, r.request.resource_type)),
        )
        page.on(
            "requestfailed",
            lambda r: (lambda e: e and e.update(
                status=0, failure=(r.failure or "failed")
            ))(by_url.get(r.url) or add(r.url, r.request.resource_type)),
        )
        page.on(
            "console",
            lambda m: console.append({"ts": round(time.time() - started, 2), "type": m.type, "text": m.text[:600]}),
        )
        page.on("pageerror", lambda e: errors.append({"ts": round(time.time() - started, 2), "error": str(e)[:600]}))
        page.on("websocket", lambda ws: (
            ws_frames.append({"event": "open", "url": ws.url}),
            ws.on("framesent", lambda p: ws_frames.append({"event": "sent", "data": str(p)[:300]})),
            ws.on("framereceived", lambda p: ws_frames.append({"event": "recv", "data": str(p)[:300]})),
        ))

        nav_error = ""
        try:
            page.goto(target, wait_until="domcontentloaded", timeout=args.timeout * 1000)
        except Exception as exc:
            nav_error = str(exc)[:400]
            log(f"navigation issue: {nav_error}")

        deadline = started + args.timeout
        shot_at = {3, 8, 15, 25}
        taken = set()
        while time.time() < deadline:
            page.wait_for_timeout(500)
            elapsed = int(time.time() - started)
            for mark in shot_at - taken:
                if elapsed >= mark:
                    taken.add(mark)
                    try:
                        page.screenshot(path=str(shots / f"t{mark:02d}.png"))
                    except Exception:
                        pass
            try:
                state = page.evaluate(PROBE_JS)
                state["ts"] = round(time.time() - started, 2)
                states.append(state)
                if state.get("video_url") and not by_url.get(state["video_url"]):
                    add(state["video_url"], "media")
            except Exception:
                pass
            if any(e["kind"] in ("hls", "dash") for e in entries):
                if elapsed > 6:
                    break
        try:
            page.screenshot(path=str(shots / "final.png"), full_page=False)
        except Exception:
            pass

        # response body theke texty jinish (manifest / api payload) name
        saved = 0
        for e in sorted(entries, key=lambda x: -x["score"]):
            if saved >= args.bodies:
                break
            if e["kind"] not in ("hls", "dash", "api") and "json" not in (e["mime"] or ""):
                continue
            if not any(t in (e["mime"] or "") for t in TEXTY_MIME):
                continue
            try:
                resp = page.request.get(e["url"], headers={"Referer": target, "User-Agent": args.ua}, timeout=20000)
                if not resp.ok:
                    continue
                body = resp.text()[:BODY_LIMIT]
            except Exception:
                continue
            path = bodies / safe_name(saved, e["url"])
            path.write_text(f"# {e['url']}\n\n{body}", encoding="utf-8")
            e["body_file"] = str(path)
            saved += 1

        page_html = ""
        try:
            page_html = page.content()
        except Exception:
            pass
        page_url = page.url
        page_title = ""
        try:
            page_title = page.title()
        except Exception:
            pass
        ctx.close()
        browser.close()

    html_hits = sorted(set(re.findall(r"https?://[^\s\"'<>\\]+\.(?:m3u8|mpd|mp4)[^\s\"'<>\\]*", page_html)))
    for hit in html_hits[:60]:
        add(hit, "html")

    streams: list[dict] = []
    langs: list[str] = []
    for s in states:
        if s.get("streams"):
            streams = s["streams"]
        if s.get("item_langs"):
            langs = s["item_langs"]
        if s.get("video_url") and not langs:
            pass
    last = states[-1] if states else {}

    candidates = sorted([e for e in entries if e["score"] >= 15], key=lambda x: -x["score"])
    hls = [e for e in candidates if e["kind"] == "hls"]
    dash = [e for e in candidates if e["kind"] == "dash"]
    apis = sorted([e for e in entries if e["kind"] == "api"], key=lambda x: -x["score"])
    hosts = {}
    for e in entries:
        hosts[e["host"]] = hosts.get(e["host"], 0) + 1
    bad = [e for e in entries if e["status"] in (403, 401, 429) or e.get("status") == 0]

    direct = ""
    if hls:
        direct = hls[0]["url"]
    elif dash:
        direct = dash[0]["url"]

    verdict = "stream found" if direct else "no stream url observed"

    findings: list[str] = []
    if direct:
        findings.append(f"STREAM: {direct}")
    if last.get("guard_blocked"):
        findings.append("Guard blocked the page (anti-devtools tripped) — headless/bot detection likely.")
    if not last.get("has_play"):
        findings.append("window.__PA_PLAY__ missing — payload never injected or page replaced.")
    if last.get("has_envelope") and last.get("stream_count") and not any(s.get("m3u8") for s in streams):
        findings.append("Sealed envelope present but stream URLs still empty — unseal step did not run.")
    if last.get("player_err"):
        findings.append(f"Player error text: {last['player_err'][:200]}")
    if last.get("unseal_fn") == "undefined":
        findings.append("__PA_UNSEAL__ absent — seal/guard script not loaded.")
    if dash and not hls:
        findings.append("Only DASH observed, no HLS.")
    for e in bad[:10]:
        findings.append(f"HTTP {e['status']} on {e['host']} ({e['kind']})")
    if streams:
        findings.append(f"{len(streams)} stream variant(s) declared in payload.")
    if len(langs) > 1:
        findings.append(f"{len(langs)} audio languages declared: {', '.join(langs)}")

    steps: list[str] = []
    if direct:
        steps.append("Use the stream URL with the Referer/Origin headers in report.json.")
        if len(streams) > 1:
            steps.append("Multiple variants exist: re-run with --version <slug|index> to pick one.")
        if len(langs) > 1:
            steps.append("Multiple audio tracks exist: re-run with --lang <code>.")
    else:
        if last.get("guard_blocked"):
            steps.append("Retry with a residential/mobile IP, or patch window.__PA_GUARD_OK__ / DisableDevtool.")
        if last.get("has_envelope") and not any(s.get("m3u8") for s in streams):
            steps.append("Call window.__PA_START__() manually or wait for guard pass, then re-read __PA_PLAY__.")
        if dash:
            steps.append("Feed the MPD into yt-dlp / mpd parsing path.")
        if apis:
            steps.append(f"Inspect the {len(apis)} API call(s) in bodies/ for a resolve endpoint.")
        if not apis and not candidates:
            steps.append("Almost no traffic — page may be blocking scripts; try --headed and longer --timeout.")

    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "input_url": args.url,
        "target_url": target,
        "page_url": page_url,
        "title": page_title,
        "verdict": verdict,
        "nav_error": nav_error,
        "selection": {"version": args.version, "lang": args.lang, "quality": args.quality},
        "direct_url": direct,
        "headers": {"User-Agent": args.ua, "Referer": target, "Origin": f"{urlparse(target).scheme}://{urlparse(target).netloc}"},
        "streams_declared": streams,
        "languages_declared": langs,
        "findings": findings,
        "next_steps": steps,
        "state": last,
        "counts": {"requests": len(entries), "candidates": len(candidates), "api": len(apis), "failed": len(bad)},
        "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:40]),
        "candidates": candidates[:120],
        "api": apis[:80],
        "console": console[-200:],
        "errors": errors[-50:],
        "websocket": ws_frames[:120],
        "html_hits": html_hits[:60],
        "shots": sorted(p.name for p in shots.iterdir()) if shots.exists() else [],
        "network": entries[:1200],
    }
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md = [
        "# Recon report",
        "",
        f"- verdict: **{verdict}**",
        f"- input: `{args.url}`",
        f"- final url: `{page_url}`",
        f"- title: {page_title or '(none)'}",
        f"- requests: {len(entries)} | candidates: {len(candidates)} | api: {len(apis)} | failed: {len(bad)}",
        f"- selection: version={args.version or '-'} lang={args.lang or '-'} quality={args.quality or '-'}",
        "",
        "## Findings",
        *([f"- {f}" for f in findings] or ["- nothing notable"]),
        "",
        "## Next steps",
        *([f"- {s}" for s in steps] or ["- none"]),
        "",
        "## Stream candidates",
        "| score | kind | status | mime | url |",
        "|---|---|---|---|---|",
        *[f"| {c['score']} | {c['kind']} | {c['status']} | {c['mime'][:40]} | `{c['url'][:180]}` |" for c in candidates[:60]],
        "",
        "## API / XHR",
        "| status | mime | initiator | url |",
        "|---|---|---|---|",
        *[f"| {a['status']} | {a['mime'][:30]} | {(a['initiator'] or {}).get('from', '')[-60:]} | `{a['url'][:170]}` |" for a in apis[:40]],
        "",
        "## Declared variants",
        *([f"- id={s.get('id')} slug={s.get('slug')} label={s.get('label')} langs={','.join(s.get('langs') or [])} quals={','.join(s.get('quals') or [])} m3u8={'yes' if s.get('m3u8') else 'empty'}" for s in streams] or ["- none"]),
        "",
        "## Player state",
        "```json",
        json.dumps({k: v for k, v in last.items() if k not in ("scripts",)}, indent=2)[:3000],
        "```",
        "",
        "## Console (tail)",
        "```",
        *[f"{c['ts']}s {c['type']}: {c['text']}" for c in console[-60:]],
        "```",
        "",
        "## Page errors",
        "```",
        *[f"{e['ts']}s {e['error']}" for e in errors[-20:]],
        "```",
        "",
        "## Hosts",
        *[f"- {h}: {n}" for h, n in report["hosts"].items()],
        "",
        "## Screenshots",
        *[f"- shots/{s}" for s in report["shots"]],
        "",
    ]
    (out / "report.md").write_text("\n".join(md), encoding="utf-8")

    print(f"verdict: {verdict}")
    for f in findings:
        print(f"  ! {f}")
    if direct:
        print(f"DIRECT: {direct}")
    print(f"report: {out / 'report.md'}")
    print(f"json:   {out / 'report.json'}")

    if direct:
        return 0
    return 2


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--version", default="", help="stream slug / id / index")
    ap.add_argument("--lang", default="", help="audio language code, e.g. hi, en, multi")
    ap.add_argument("--quality", default="", help="best | worst | 480 | 720 | 1080")
    ap.add_argument("--timeout", type=int, default=40)
    ap.add_argument("--outdir", default="out")
    ap.add_argument("--bodies", type=int, default=25, help="max response bodies to save")
    ap.add_argument("--ua", default=UA)
    ap.add_argument("--headed", action="store_true")
    args = ap.parse_args()
    try:
        return run(args)
    except ImportError:
        log("playwright missing: pip install playwright && python -m playwright install chromium")
        return 1


if __name__ == "__main__":
    sys.exit(main())
