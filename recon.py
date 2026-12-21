#!/usr/bin/env python3
"""
Embed page recon + stream extraction (play4u and similar players).

Bypass: guard cookie (playarchive_adev) + DisableDevtool stub + redirect
watchdog + forced __PA_START__(). Extracts unsealed URLs from
window.__PA_PLAY__, resolves HLS audio renditions (#EXT-X-MEDIA) for
language selection, verifies the variant really is a media playlist, and
writes ready-to-run player commands.

  python recon.py https://play4u.org/tt27988879
  python recon.py URL --lang hi --quality 1080
  python recon.py URL --quality master --lang ta

Exit: 0 verified stream, 2 unverified/recon only, 1 crash.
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

STREAM_HINT = ("/hls/", "/dash/", "playlist", "manifest", "master.", "chunklist", "/seg", "segment", "/range/")
TEXTY_MIME = ("json", "javascript", "ecmascript", "mpegurl", "dash+xml", "text/plain", "xml", "text/html")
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
    adev_cookie: /(?:^|;\\s*)playarchive_adev=/.test(document.cookie || ''),
    has_play: !!window.__PA_PLAY__,
    has_envelope: !!p.k,
    unseal_fn: typeof window.__PA_UNSEAL__,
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
    video_src: clean(v.currentSrc),
    video_ready: v.readyState,
    player_err: clean(err.textContent),
    body_class: document.body ? document.body.className : '',
    scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 50),
    storage: Object.keys(localStorage || {}).slice(0, 50)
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
    if quality and quality not in ("master", "auto"):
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
    if kind == "subtitle":
        return 25
    if kind == "key":
        return 20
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


def parse_audio(text: str, base: str) -> list:
    """#EXT-X-MEDIA audio renditions -> [{group, lang, name, url}]."""
    out = []
    for line in text.replace("\r", "").split("\n"):
        if not line.startswith("#EXT-X-MEDIA"):
            continue
        if 'TYPE=AUDIO' not in line:
            continue
        gid = re.search(r'GROUP-ID="([^"]+)"', line)
        lang = re.search(r'LANGUAGE="([^"]+)"', line)
        name = re.search(r'NAME="([^"]+)"', line)
        uri = re.search(r'URI="([^"]+)"', line)
        out.append({
            "group": gid.group(1) if gid else "",
            "lang": (lang.group(1) if lang else "").lower(),
            "name": name.group(1) if name else "",
            "url": urljoin(base, uri.group(1)) if uri else "",
        })
    return out


def safe_name(i: int, url: str) -> str:
    tail = re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("?")[0][-60:])
    return f"{i:03d}_{tail}"


def fetch_text(url: str, headers: dict, timeout: int = 30000):
    """(status, text) via browser request context."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return 0, ""
    try:
        with sync_playwright() as pw:
            req = pw.request.new_context(extra_http_headers=headers)
            resp = req.get(url, timeout=timeout)
            status = resp.status
            text = resp.text() if resp.ok else ""
            req.dispose()
            return status, text
    except Exception as exc:
        log(f"fetch failed ({url[:60]}): {exc}")
        return 0, ""


def commands_for(video: str, audio: str, master: str, headers: dict) -> str:
    ref, origin, ua = headers["Referer"], headers["Origin"], headers["User-Agent"]
    lines = [
        "# play4u / HLS extraction",
        f"# referer: {ref}",
        f"# origin : {origin}",
        "",
        "# --- yt-dlp (easiest, keeps audio switching) ---",
        f'yt-dlp --referer "{ref}" --add-header "Origin:{origin}" '
        f'--add-header "User-Agent:{ua}" "{master}"',
        "",
        "# --- ffmpeg, video + chosen audio, stream copy ---",
    ]
    if video and audio:
        lines += [
            f'ffmpeg -headers "Referer: {ref}\r\nOrigin: {origin}\r\nUser-Agent: {ua}\r\n" -i "{video}" \\',
            f'       -headers "Referer: {ref}\r\nOrigin: {origin}\r\nUser-Agent: {ua}\r\n" -i "{audio}" \\',
            '       -map 0:v:0 -map 1:a:0 -c copy -f mpegts out.ts',
        ]
    else:
        lines += [
            f'ffmpeg -headers "Referer: {ref}\r\nOrigin: {origin}\r\nUser-Agent: {ua}\r\n" '
            f'-i "{video or master}" -c copy -f mpegts out.ts',
        ]
    lines += [
        "",
        "# --- VLC ---",
        f'vlc --http-referrer "{ref}" --http-user-agent "{ua}" "{video or master}"',
        "",
        "# --- ffprobe check ---",
        f'ffprobe -headers "Referer: {ref}\r\nOrigin: {origin}\r\n" -v error '
        f'-show_entries format=duration -of csv=p=0 "{video or master}"',
    ]
    return "\n".join(lines) + "\n"


def run(args) -> int:
    out = Path(args.outdir)
    bodies, shots = out / "bodies", out / "shots"
    for d in (out, bodies, shots):
        d.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    target = with_params(args.url, args.version, args.lang, "")
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.netloc

    entries: list[dict] = []
    by_url: dict[str, dict] = {}
    console: list[dict] = []
    errors: list[dict] = []
    states: list[dict] = []
    started = time.time()
    redirects = 0
    forced = 0

    def add(url: str, rtype: str):
        if not url or url.startswith(("data:", "blob:")) or len(entries) >= MAX_ENTRIES:
            return None
        try:
            url = urljoin(target, url)
        except Exception:
            return None
        if url in by_url:
            return by_url[url]
        e = {"ts": round(time.time() - started, 3), "url": url,
             "host": urlparse(url).netloc, "resource_type": rtype,
             "kind": "other", "mime": "", "status": None, "size": None}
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
                except Exception:
                    pass
        page = ctx.new_page()

        page.on("request", lambda r: add(r.url, r.resource_type))
        page.on("response", lambda r: (lambda e: e and e.update(
            status=r.status, mime=(r.headers or {}).get("content-type", ""),
        ))(by_url.get(r.url) or add(r.url, r.request.resource_type)))
        page.on("requestfailed", lambda r: (lambda e: e and e.update(
            status=0, failure=(r.failure or "failed"),
        ))(by_url.get(r.url) or add(r.url, r.request.resource_type)))
        page.on("console", lambda m: console.append(
            {"ts": round(time.time() - started, 2), "type": m.type, "text": m.text[:600]}))
        page.on("pageerror", lambda e: errors.append(
            {"ts": round(time.time() - started, 2), "error": str(e)[:600]}))

        def goto(url: str) -> None:
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=args.timeout * 1000)
            except Exception as exc:
                log(f"navigation issue: {str(exc)[:200]}")

        goto(target)

        deadline = started + args.timeout
        state: dict = {}
        while time.time() < deadline:
            page.wait_for_timeout(400)
            elapsed = time.time() - started
            try:
                state = page.evaluate(PROBE_JS)
                state["ts"] = round(elapsed, 2)
                state["url"] = page.url
                states.append(state)
            except Exception:
                state = {}

            cur = page.url or ""
            if args.follow and redirects < 3 and not state.get("has_play"):
                if cur.rstrip("/") == origin.rstrip("/") and target.rstrip("/") != origin.rstrip("/"):
                    redirects += 1
                    log(f"redirected to {cur}, going back ({redirects})")
                    goto(target)
                    continue

            if (args.devok and not state.get("guard_ok") and state.get("has_play")
                    and state.get("unseal_fn") == "function" and forced < 2
                    and elapsed >= args.force_after):
                forced += 1
                try:
                    page.evaluate("window.__PA_START__ && window.__PA_START__()")
                    log("forced __PA_START__()")
                except Exception:
                    pass

            have_url = bool(state.get("video_url")) or any(
                s.get("m3u8") for s in state.get("streams") or [])
            if have_url and (elapsed >= args.settle or (state.get("video_ready") or 0) >= 1):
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

    for hit in sorted(set(re.findall(r"https?://[^\s\"'<>\\]+\.(?:m3u8|mpd)[^\s\"'<>\\]*", html)))[:60]:
        add(hit, "html")

    streams = final_state.get("streams") or []
    langs = final_state.get("item_langs") or []
    candidates = sorted([e for e in entries if e["score"] >= 15], key=lambda x: -x["score"])
    hls = [e for e in candidates if e["kind"] == "hls"]
    apis = sorted([e for e in entries if e["kind"] == "api"], key=lambda x: -x["score"])
    hosts: dict[str, int] = {}
    for e in entries:
        hosts[e["host"]] = hosts.get(e["host"], 0) + 1

    headers = {"Referer": target, "Origin": origin, "User-Agent": args.ua, "Accept": "*/*"}

    # --- master selection ---
    pool = list(unsealed) or [e["url"] for e in hls]
    if args.version:
        key = args.version.lower()
        for i, s in enumerate(streams):
            if str(s.get("id")) == key or str(s.get("slug") or "").lower() == key or str(i) == key:
                if s.get("m3u8"):
                    pool = [s["m3u8"]]
                break
    master = pool[0] if pool else ""

    variants: list[dict] = []
    audio: list[dict] = []
    audio_pick: dict = {}
    chosen = ""
    verified = False

    if master:
        status, text = fetch_text(master, headers)
        if text:
            (out / "master.m3u8").write_text(text, encoding="utf-8")
            variants = parse_variants(text, master)
            audio = parse_audio(text, master)

            if args.lang:
                want = args.lang.lower()
                hit = next((a for a in audio if a["lang"] == want or a["name"].lower() == want), None)
                if hit:
                    audio_pick = hit
                    group = hit["group"]
                    same = [v for v in variants if v["audio_group"] == group]
                    if same:
                        variants = same
                else:
                    log(f"lang {want} not found in audio renditions")

            if variants:
                if args.quality == "worst":
                    pick = min(variants, key=lambda v: v["bandwidth"])
                elif args.quality == "master":
                    pick = None
                else:
                    want = int(re.sub(r"\D", "", args.quality or "") or 0)
                    pick = (min(variants, key=lambda v: abs(v["height"] - want))
                            if want else max(variants, key=lambda v: v["bandwidth"]))
                chosen = pick["url"] if pick else master
            else:
                chosen = master

            if chosen:
                vstatus, vtext = fetch_text(chosen, headers)
                if vtext and "#EXTINF" in vtext:
                    verified = True
                    if chosen != master:
                        (out / "variant.m3u8").write_text(vtext, encoding="utf-8")
                    seg = next((ln.strip() for ln in vtext.split("\n")
                                if ln.strip() and not ln.startswith("#")), "")
                    if seg:
                        sstatus, _ = fetch_text(urljoin(chosen, seg), headers)
                        log(f"first segment status: {sstatus}")

            for a in audio:
                if not a["url"]:
                    continue
                astatus, atext = fetch_text(a["url"], headers)
                if atext:
                    (out / f"audio-{a['lang'] or a['name'] or 'track'}.m3u8").write_text(
                        atext, encoding="utf-8")

    direct = chosen
    verdict = ("stream verified" if verified else
               "stream unverified" if direct else "no stream url observed")

    if direct:
        (out / "commands.txt").write_text(
            commands_for(chosen, audio_pick.get("url", ""), master, headers), encoding="utf-8")

    findings: list[str] = []
    if verified:
        findings.append(f"VERIFIED: {direct}")
    elif direct:
        findings.append(f"UNVERIFIED: {direct}")
    if final_state.get("guard_ok"):
        findings.append("Guard passed (bypass active).")
    if final_state.get("guard_blocked"):
        findings.append("Guard BLOCKED the page.")
    if not final_state.get("has_play"):
        findings.append("window.__PA_PLAY__ missing.")
    if final_state.get("player_err"):
        findings.append(f"Player error: {final_state['player_err'][:200]}")
    if variants:
        findings.append(f"{len(variants)} video variant(s) in master.")
    if audio:
        findings.append(f"{len(audio)} audio rendition(s): "
                        f"{', '.join(sorted({a['lang'] or a['name'] for a in audio}))}")
    if audio_pick:
        findings.append(f"Audio locked to {audio_pick['lang'] or audio_pick['name']}.")

    steps: list[str] = []
    if verified:
        steps.append("commands.txt has ready yt-dlp / ffmpeg / vlc lines.")
        if len(variants) > 1:
            steps.append("Other qualities: --quality worst|<height>|master.")
        if len({a["lang"] for a in audio}) > 1:
            steps.append("Other audio: --lang ta|te|ml|kn.")
    elif direct:
        steps.append("Variant did not return #EXTINF — try --quality master.")
    else:
        if final_state.get("guard_blocked"):
            steps.append("Bypass failed — try --headed or residential IP.")
        if final_state.get("has_envelope"):
            steps.append("Envelope not unsealed — raise --force-after / --timeout.")
        if apis:
            steps.append(f"Inspect {len(apis)} API call(s).")

    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "input_url": args.url, "target_url": target, "page_url": page_url,
        "title": page_title, "verdict": verdict, "verified": verified,
        "direct_url": direct, "master_url": master,
        "audio_url": audio_pick.get("url", ""),
        "bypass": {"devok": args.devok, "redirects": redirects, "forced": forced},
        "selection": {"version": args.version, "lang": args.lang, "quality": args.quality},
        "headers": headers, "variants": variants, "audio_renditions": audio,
        "streams_declared": streams, "languages_declared": langs,
        "findings": findings, "next_steps": steps, "state": final_state,
        "counts": {"requests": len(entries), "candidates": len(candidates), "api": len(apis)},
        "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:40]),
        "candidates": candidates[:80], "api": apis[:40],
        "console": console[-150:], "errors": errors[-30:],
        "network": entries[:800],
    }
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md = [
        "# Extraction report", "",
        f"- verdict: **{verdict}**", f"- input: `{args.url}`",
        f"- selection: version={args.version or '-'} lang={args.lang or '-'} quality={args.quality}",
        f"- bypass: devok={args.devok} redirects={redirects} forced={forced}",
        "", "## Findings", *([f"- {f}" for f in findings] or ["- nothing"]),
        "", "## Next steps", *([f"- {s}" for s in steps] or ["- none"]),
        "", "## Video", f"`{direct or '-'}`", "", "## Audio", f"`{audio_pick.get('url', '-')}`",
        "", "## Master", f"`{master or '-'}`",
        "", "## Variants",
        *([f"- {v['height']}p bw={v['bandwidth']} audio={v['audio_group']} `{v['url'][:140]}`"
           for v in variants] or ["- none"]),
        "", "## Audio renditions",
        *([f"- {a['lang'] or a['name']} group={a['group']} `{a['url'][:140]}`" for a in audio] or ["- none"]),
        "", "## Player state", "```json",
        json.dumps({k: v for k, v in final_state.items() if k != "scripts"}, indent=2)[:2500], "```",
        "", "## Console (tail)", "```",
        *[f"{c['ts']}s {c['type']}: {c['text']}" for c in console[-40:]], "```",
        "",
    ]
    (out / "report.md").write_text("\n".join(md), encoding="utf-8")

    print(f"verdict: {verdict}")
    for f in findings:
        print(f"  ! {f}")
    if direct:
        print(f"VIDEO: {direct}")
    if audio_pick.get("url"):
        print(f"AUDIO: {audio_pick['url']}")
    print(f"files: {out}")
    return 0 if verified else 2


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
        "counts": {"requests": 0, "candidates": 0, "api": 0},
        "findings": [f"CRASH: {reason}"],
        "next_steps": ["Open out/crash.txt and the recon step log."],
        "headers": {}, "candidates": [], "api": [], "console": [], "errors": [],
        "network": [], "streams_declared": [], "variants": [], "audio_renditions": [],
    }
    (out / "report.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (out / "report.md").write_text(
        f"# Extraction report\n\n- verdict: **crash**\n- reason: `{reason}`\n\nSee `crash.txt`.\n",
        encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--version", default="", help="stream index / id / slug")
    ap.add_argument("--lang", default="", help="audio language code: hi, ta, te, ml, kn")
    ap.add_argument("--quality", default="best", help="best | worst | <height> | master")
    ap.add_argument("--timeout", type=int, default=40)
    ap.add_argument("--settle", type=float, default=4.0,
                    help="seconds to let the player start before extracting")
    ap.add_argument("--force-after", type=float, default=3.0)
    ap.add_argument("--outdir", default="out")
    ap.add_argument("--ua", default=UA)
    ap.add_argument("--headed", action="store_true")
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
