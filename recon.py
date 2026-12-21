#!/usr/bin/env python3
"""
Embed page recon + stream extraction (play4u and similar players).

Captures all network traffic, page state, console output and screenshots,
writes a triage report, and extracts the direct stream URL.

Guard handling:
  * sets the bypass cookie (playarchive_adev) -> DisableDevtool is skipped
  * neutralises window.DisableDevtool as a second line of defence
  * watchdog: if the guard redirects to "/", navigates back to the target
  * forces window.__PA_START__() if the guard still has not passed
  * extracts unsealed URLs straight from window.__PA_PLAY__ (network = backup)

  python recon.py https://play4u.org/tt27988879
  python recon.py URL --version 1 --lang hi --quality 1080 --download

Exit: 0 stream resolved, 2 recon only, 1 crash.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import traceback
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
try {
  Object.defineProperty(window, 'DisableDevtool', {
    configurable: true, get: () => undefined
  });
} catch (e) {}
try { document.cookie = 'playarchive_adev=1; path=/'; } catch (e) {}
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
    adev_cookie: /(?:^|;\\s*)playarchive_adev=/.test(document.cookie || ''),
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


def parse_variants(text: str, base: str) -> list:
    lines = [ln.strip() for ln in text.replace("\r", "").split("\n")]
    out = []
    for i, line in enumerate(lines):
        if not line.startswith("#EXT-X-STREAM-INF"):
            continue
        bw = re.search(r"BANDWIDTH=(\d+)", line)
        res = re.search(r"RESOLUTION=(\d+)x(\d+)", line)
        aud = re.search(r'AUDIO="([^"]+)"', line)
        j = i + 1
        while j < len(lines) and (not lines[j] or lines[j].startswith("#")):
            j += 1
        if j >= len(lines):
            continue
        out.append({
            "url": urljoin(base, lines[j]),
            "bandwidth": int(bw.group(1)) if bw else 0,
            "height": int(res.group(2)) if res else 0,
            "audio_group": aud.group(1) if aud else "",
        })
    return out


def parse_audio_groups(text: str) -> dict:
    out: dict[str, list] = {}
    for line in text.replace("\r", "").split("\n"):
        if not line.startswith("#EXT-X-MEDIA"):
            continue
        gid = re.search(r'GROUP-ID="([^"]+)"', line)
        lang = re.search(r'LANGUAGE="([^"]+)"', line)
        name = re.search(r'NAME="([^"]+)"', line)
        if gid:
            out.setdefault(gid.group(1), []).append(
                {"lang": (lang.group(1) if lang else "").lower(), "name": name.group(1) if name else ""}
            )
    return out


def safe_name(i: int, url: str) -> str:
    tail = re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("?")[0][-60:])
    return f"{i:03d}_{tail}"


def fetch_text(url: str, headers: dict, timeout: int = 30000) -> str | None:
    """Manifest text fetch (browser request context, TLS fingerprint matches)."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    try:
        with sync_playwright() as pw:
            req = pw.request.new_context(extra_http_headers=headers)
            resp = req.get(url, timeout=timeout)
            text = resp.text() if resp.ok else None
            req.dispose()
            return text
    except Exception as exc:
        log(f"manifest fetch failed: {exc}")
        return None


def run(args) -> int:
    out = Path(args.outdir)
    bodies, shots = out / "bodies", out / "shots"
    for d in (out, bodies, shots):
        d.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    target = with_params(args.url, args.version, args.lang, args.quality)
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.netloc

    entries: list[dict] = []
    by_url: dict[str, dict] = {}
    console: list[dict] = []
    errors: list[dict] = []
    ws_frames: list[dict] = []
    initiators: dict[str, dict] = {}
    states: list[dict] = []
    started = time.time()
    redirects = 0
    forced = 0

    def add(url: str, rtype: str) -> dict | None:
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
            "kind": "other", "mime": "", "status": None, "size": None,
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
        if args.devok:
            for dom in {host, "." + host}:
                try:
                    ctx.add_cookies([{"name": "playarchive_adev", "value": "1",
                                      "domain": dom, "path": "/"}])
                except Exception as exc:
                    log(f"cookie {dom}: {exc}")
        page = ctx.new_page()

        try:
            cdp = ctx.new_cdp_session(page)
            cdp.send("Network.enable")

            def on_will_send(params):
                try:
                    ini = params.get("initiator") or {}
                    frame = ((ini.get("stack") or {}).get("callFrames") or [{}])[0]
                    initiators[params["request"]["url"]] = {
                        "type": ini.get("type", ""),
                        "from": frame.get("url", ini.get("url", "")),
                        "line": frame.get("lineNumber"),
                    }
                except Exception:
                    pass

            cdp.on("Network.requestWillBeSent", on_will_send)
        except Exception as exc:
            log(f"cdp unavailable: {exc}")

        page.on("request", lambda r: add(r.url, r.resource_type))
        page.on("response", lambda r: (lambda e: e and e.update(
            status=r.status, mime=(r.headers or {}).get("content-type", ""),
            size=(r.headers or {}).get("content-length"),
        ))(by_url.get(r.url) or add(r.url, r.request.resource_type)))
        page.on("requestfailed", lambda r: (lambda e: e and e.update(
            status=0, failure=(r.failure or "failed"),
        ))(by_url.get(r.url) or add(r.url, r.request.resource_type)))
        page.on("console", lambda m: console.append(
            {"ts": round(time.time() - started, 2), "type": m.type, "text": m.text[:600]}))
        page.on("pageerror", lambda e: errors.append(
            {"ts": round(time.time() - started, 2), "error": str(e)[:600]}))
        page.on("websocket", lambda ws: (
            ws_frames.append({"event": "open", "url": ws.url}),
            ws.on("framesent", lambda p: ws_frames.append({"event": "sent", "data": str(p)[:300]})),
            ws.on("framereceived", lambda p: ws_frames.append({"event": "recv", "data": str(p)[:300]})),
        ))

        def goto(url: str) -> None:
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=args.timeout * 1000)
            except Exception as exc:
                log(f"navigation issue: {str(exc)[:200]}")

        goto(target)

        deadline = started + args.timeout
        shot_at = {3, 8, 15, 25}
        taken: set = set()
        state: dict = {}
        while time.time() < deadline:
            page.wait_for_timeout(400)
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
                state["url"] = page.url
                states.append(state)
            except Exception:
                state = {}

            cur = page.url or ""
            if args.follow and redirects < 3 and not state.get("has_play"):
                if cur.rstrip("/") == origin.rstrip("/") and target.rstrip("/") != origin.rstrip("/"):
                    redirects += 1
                    log(f"guard redirected to {cur}, going back (try {redirects})")
                    goto(target)
                    continue

            if (args.devok and not state.get("guard_ok") and state.get("has_play")
                    and state.get("start_fn") == "function" and forced < 2
                    and elapsed >= args.force_after):
                forced += 1
                try:
                    page.evaluate("window.__PA_START__ && window.__PA_START__()")
                    log("forced __PA_START__()")
                except Exception as exc:
                    log(f"force failed: {exc}")

            if state.get("video_url") or any(s.get("m3u8") for s in state.get("streams") or []):
                break
            if any(e["kind"] in ("hls", "dash") for e in entries) and elapsed > 6:
                break

        try:
            page.screenshot(path=str(shots / "final.png"))
        except Exception:
            pass

        final_state = state or {}
        unsealed: list[str] = []
        if final_state.get("video_url"):
            unsealed.append(final_state["video_url"])
        for s in final_state.get("streams") or []:
            if s.get("m3u8"):
                unsealed.append(s["m3u8"])
        for u in unsealed:
            add(u, "media")
            if u in by_url:
                by_url[u]["kind"] = "hls"
                by_url[u]["score"] = 100
                by_url[u]["source"] = "unsealed"

        saved = 0
        for e in sorted(entries, key=lambda x: -x["score"]):
            if saved >= args.bodies or e["kind"] not in ("hls", "dash", "api"):
                continue
            if not any(t in (e["mime"] or "") for t in TEXTY_MIME):
                continue
            try:
                resp = page.request.get(
                    e["url"], headers={"Referer": target, "User-Agent": args.ua}, timeout=20000)
                if not resp.ok:
                    continue
                body = resp.text()[:BODY_LIMIT]
            except Exception:
                continue
            path = bodies / safe_name(saved, e["url"])
            path.write_text(f"# {e['url']}\n\n{body}", encoding="utf-8")
            e["body_file"] = str(path)
            saved += 1

        html = ""
        try:
            html = page.content()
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

    for hit in sorted(set(re.findall(r"https?://[^\s\"'<>\\]+\.(?:m3u8|mpd|mp4)[^\s\"'<>\\]*", html)))[:60]:
        add(hit, "html")

    streams = final_state.get("streams") or []
    langs = final_state.get("item_langs") or []
    candidates = sorted([e for e in entries if e["score"] >= 15], key=lambda x: -x["score"])
    hls = [e for e in candidates if e["kind"] == "hls"]
    dash = [e for e in candidates if e["kind"] == "dash"]
    apis = sorted([e for e in entries if e["kind"] == "api"], key=lambda x: -x["score"])
    hosts: dict[str, int] = {}
    for e in entries:
        hosts[e["host"]] = hosts.get(e["host"], 0) + 1
    bad = [e for e in entries if e["status"] in (401, 403, 429) or e.get("status") == 0]

    headers = {"Referer": target, "Origin": origin, "User-Agent": args.ua, "Accept": "*/*"}
    pool = list(unsealed) or [e["url"] for e in hls]
    chosen = ""
    master = ""
    variants: list[dict] = []
    audio_groups: dict = {}

    if args.version:
        key = args.version.lower()
        for i, s in enumerate(streams):
            if (str(s.get("id")) == key or str(s.get("slug") or "").lower() == key or str(i) == key):
                if s.get("m3u8"):
                    pool = [s["m3u8"]]
                break
    if args.lang:
        want = args.lang.lower()
        filt = [s["m3u8"] for s in streams
                if s.get("m3u8") and want in [x.lower() for x in s.get("langs") or []]]
        if filt:
            pool = filt

    if pool:
        chosen = pool[0]
        master = chosen
        text = fetch_text(chosen, headers)
        if text:
            (out / "master.m3u8").write_text(text, encoding="utf-8")
            variants = parse_variants(text, chosen)
            audio_groups = parse_audio_groups(text)
            if variants and args.quality not in ("", "auto"):
                if args.quality == "worst":
                    pick = min(variants, key=lambda v: v["bandwidth"])
                elif args.quality == "best":
                    pick = max(variants, key=lambda v: v["bandwidth"])
                else:
                    want = int(re.sub(r"\D", "", args.quality) or 0)
                    pick = min(variants, key=lambda v: abs(v["height"] - want))
                chosen = pick["url"]
            if args.download and chosen != master:
                vtext = fetch_text(chosen, headers)
                if vtext:
                    (out / "variant.m3u8").write_text(vtext, encoding="utf-8")

    direct = chosen
    verdict = "stream found" if direct else "no stream url observed"

    findings: list[str] = []
    if direct:
        findings.append(f"STREAM: {direct}")
    if final_state.get("guard_ok"):
        findings.append("Guard passed (bypass active).")
    if final_state.get("guard_blocked"):
        findings.append("Guard BLOCKED the page.")
    if final_state.get("adev_cookie"):
        findings.append("Bypass cookie playarchive_adev present.")
    if not final_state.get("has_play"):
        findings.append("window.__PA_PLAY__ missing — payload never injected or page replaced.")
    if final_state.get("has_envelope") and streams and not any(s.get("m3u8") for s in streams):
        findings.append("Sealed envelope present but URLs still empty — unseal did not run.")
    if final_state.get("player_err"):
        findings.append(f"Player error: {final_state['player_err'][:200]}")
    if dash and not hls:
        findings.append("Only DASH observed, no HLS.")
    if streams:
        findings.append(f"{len(streams)} variant(s) declared, "
                        f"{sum(1 for s in streams if s.get('m3u8'))} with URL.")
    if len(langs) > 1:
        findings.append(f"{len(langs)} audio languages: {', '.join(langs)}")
    if redirects:
        findings.append(f"Guard redirected to home {redirects}x — recovered.")
    for e in bad[:10]:
        findings.append(f"HTTP {e['status']} on {e['host']} ({e['kind']})")

    steps: list[str] = []
    if direct:
        steps.append("Use direct_url with the headers in report.json.")
        if len(streams) > 1:
            steps.append("Re-run with --version <index|slug> to choose a variant.")
        if len(langs) > 1:
            steps.append("Re-run with --lang <code> to choose audio.")
    else:
        if final_state.get("guard_blocked"):
            steps.append("Bypass failed: try --headed, residential IP, or patch __PA_GUARD_OK__.")
        if final_state.get("has_envelope") and not any(s.get("m3u8") for s in streams):
            steps.append("Call __PA_START__() manually / raise --force-after.")
        if apis:
            steps.append(f"Inspect {len(apis)} API call(s) in bodies/.")
        if not candidates:
            steps.append("Almost no traffic — extend --timeout, try --headed.")

    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "input_url": args.url, "target_url": target,
        "page_url": page_url, "title": page_title,
        "verdict": verdict, "direct_url": direct, "master_url": master,
        "bypass": {"devok": args.devok, "redirects_recovered": redirects, "forced_start": forced},
        "selection": {"version": args.version, "lang": args.lang, "quality": args.quality},
        "headers": headers,
        "streams_declared": streams, "languages_declared": langs,
        "variants": variants, "audio_groups": audio_groups,
        "findings": findings, "next_steps": steps, "state": final_state,
        "counts": {"requests": len(entries), "candidates": len(candidates),
                   "api": len(apis), "failed": len(bad)},
        "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:40]),
        "candidates": candidates[:120], "api": apis[:80],
        "console": console[-200:], "errors": errors[-50:], "websocket": ws_frames[:120],
        "shots": sorted(p.name for p in shots.iterdir()) if shots.exists() else [],
        "network": entries[:1200],
    }
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md = [
        "# Recon report", "",
        f"- verdict: **{verdict}**", f"- input: `{args.url}`", f"- final url: `{page_url}`",
        f"- title: {page_title or '(none)'}",
        f"- requests: {len(entries)} | candidates: {len(candidates)} | api: {len(apis)} | failed: {len(bad)}",
        f"- bypass: devok={args.devok} redirects={redirects} forced={forced}",
        f"- selection: version={args.version or '-'} lang={args.lang or '-'} quality={args.quality or '-'}",
        "", "## Findings", *([f"- {f}" for f in findings] or ["- nothing notable"]),
        "", "## Next steps", *([f"- {s}" for s in steps] or ["- none"]),
        "", "## Direct link", f"`{direct or '-'}`", "",
        "## Variants", *([f"- {v['height']}p bw={v['bandwidth']} `{v['url'][:150]}`" for v in variants] or ["- none"]),
        "", "## Stream candidates", "| score | kind | status | mime | url |", "|---|---|---|---|---|",
        *[f"| {c['score']} | {c['kind']} | {c['status']} | {c['mime'][:40]} | `{c['url'][:180]}` |"
          for c in candidates[:60]],
        "", "## API / XHR", "| status | mime | url |", "|---|---|---|",
        *[f"| {a['status']} | {a['mime'][:30]} | `{a['url'][:170]}` |" for a in apis[:40]],
        "", "## Declared variants",
        *([f"- id={s.get('id')} slug={s.get('slug')} label={s.get('label')} "
           f"langs={','.join(s.get('langs') or [])} m3u8={'yes' if s.get('m3u8') else 'empty'}"
           for s in streams] or ["- none"]),
        "", "## Player state", "```json",
        json.dumps({k: v for k, v in final_state.items() if k != "scripts"}, indent=2)[:3000], "```",
        "", "## Console (tail)", "```",
        *[f"{c['ts']}s {c['type']}: {c['text']}" for c in console[-60:]], "```",
        "", "## Page errors", "```", *[f"{e['ts']}s {e['error']}" for e in errors[-20:]], "```",
        "", "## Hosts", *[f"- {h}: {n}" for h, n in report["hosts"].items()],
        "", "## Screenshots", *[f"- shots/{s}" for s in report["shots"]], "",
    ]
    (out / "report.md").write_text("\n".join(md), encoding="utf-8")

    print(f"verdict: {verdict}")
    for f in findings:
        print(f"  ! {f}")
    if direct:
        print(f"DIRECT: {direct}")
    print(f"report: {out / 'report.md'}")
    return 0 if direct else 2


def _env_state() -> str:
    lines = [f"python: {sys.version.split()[0]}"]
    for cmd in (["-m", "pip", "show", "playwright"], ["-m", "playwright", "--version"]):
        try:
            r = subprocess.run([sys.executable] + cmd, capture_output=True, text=True, timeout=60)
            lines.append(f"$ {' '.join(cmd)} -> {r.returncode}")
            lines.append((r.stdout + r.stderr).strip()[:1200])
        except Exception as exc:
            lines.append(f"$ {' '.join(cmd)} -> {exc}")
    return "\n".join(lines)


def _minimal_report(out: Path, args, reason: str) -> None:
    payload = {
        "verdict": "crash", "input_url": args.url, "error": reason,
        "counts": {"requests": 0, "candidates": 0, "api": 0, "failed": 0},
        "findings": [f"CRASH: {reason}"],
        "next_steps": ["Open out/crash.txt and the recon step log."],
        "headers": {}, "candidates": [], "api": [], "console": [], "errors": [],
        "network": [], "streams_declared": [], "variants": [],
    }
    (out / "report.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (out / "report.md").write_text(
        f"# Recon report\n\n- verdict: **crash**\n- reason: `{reason}`\n\nSee `crash.txt`.\n",
        encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--version", default="", help="stream index / id / slug")
    ap.add_argument("--lang", default="", help="audio language code, e.g. hi, en, multi")
    ap.add_argument("--quality", default="", help="best | worst | 480 | 720 | 1080")
    ap.add_argument("--timeout", type=int, default=40)
    ap.add_argument("--force-after", type=float, default=3.0)
    ap.add_argument("--outdir", default="out")
    ap.add_argument("--bodies", type=int, default=25)
    ap.add_argument("--ua", default=UA)
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--no-devok", dest="devok", action="store_false")
    ap.add_argument("--no-follow", dest="follow", action="store_false")
    args = ap.parse_args()

    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    try:
        return run(args)
    except ImportError as exc:
        reason = f"playwright missing: {exc}"
        log(reason)
        (out / "crash.txt").write_text(reason + "\n\n" + _env_state(), encoding="utf-8")
        _minimal_report(out, args, reason)
        return 1
    except Exception:
        tb = traceback.format_exc()
        log(tb)
        (out / "crash.txt").write_text(tb + "\n\n" + _env_state(), encoding="utf-8")
        _minimal_report(out, args, tb.strip().splitlines()[-1])
        return 1


if __name__ == "__main__":
    sys.exit(main())
