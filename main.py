from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from urllib.parse import quote, urlparse
from collections import defaultdict
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import time
import httpx
import yt_dlp
from pytubefix import YouTube

app = FastAPI(title="ReelGrabo Universal Downloader API")

ALLOWED_ORIGINS = [
    "https://reelgrabo.blogspot.com",
    "https://reelgrabo.blogspot.in",
    "https://snapfetch-downloader.blogspot.com",
    "https://snapfetch-downloader.blogspot.in",
    "https://www.blogger.com",
    "https://draft.blogger.com",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
    expose_headers=["Content-Range", "Accept-Ranges", "Content-Length"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if not path.startswith(("/api/proxy-download", "/api/merge-download", "/api/audio-extract", "/api/hls-download")):
        response.headers["X-Frame-Options"] = "DENY"
    if path.startswith(("/admin", "/api/admin")):
        response.headers["Cache-Control"] = "no-store"
    return response

INVIDIOUS_INSTANCES = [
    "https://yt.chocolatemoo53.com",
    "https://inv.nadeko.net",
    "https://invidious.nerdvpn.de",
]

PIPED_INSTANCES = [
    "https://api.piped.private.coffee",
    "https://pipedapi.ducks.party",
]

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
}

_rate_buckets: dict[str, list[float]] = defaultdict(list)
_active_nodes: dict[str, dict] = {}
_info_cache: dict[str, tuple[float, dict]] = {}
_user_quotas: dict[str, list[float]] = defaultdict(list)
_quota_config = {"limit": 5, "window_hours": 72}
_runtime_vips: set[str] = {
    v.strip().lower() for v in os.getenv("VIP_USERS", "").split(",") if v.strip()
}
_pending_vip_requests: dict[str, float] = {}
_vip_profiles: dict[str, dict] = {}
_FALLBACK_SIGNING_SECRET = secrets.token_hex(32)
_stats = defaultdict(int)
FFMPEG_SEMAPHORE = asyncio.Semaphore(3)
COOKIE_FILE_PATH = "/tmp/cookies.txt"


def _get_signing_secret() -> bytes:
    return (os.getenv("NODE_SECRET") or _FALLBACK_SIGNING_SECRET).encode("utf-8")


def sign_vip_session(email: str, ttl_seconds: int = 30 * 86400) -> str:
    clean = email.strip().lower()
    exp = int(time.time()) + ttl_seconds
    b64 = base64.urlsafe_b64encode(clean.encode("utf-8")).decode("ascii").rstrip("=")
    payload = f"v1.{b64}.{exp}"
    sig = hmac.new(_get_signing_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_vip_session(token: str) -> str | None:
    parts = (token or "").strip().split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return None
    _, b64, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError:
        return None
    if int(time.time()) >= exp:
        return None
    payload = f"v1.{b64}.{exp_str}"
    expected = hmac.new(_get_signing_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(b64) % 4)
        email = base64.urlsafe_b64decode(b64 + pad).decode("utf-8").strip().lower()
    except Exception:
        return None
    if email and email in _runtime_vips:
        return email
    return None


def is_vip_user(vip: str) -> bool:
    raw = (vip or "").strip()
    if not raw:
        return False
    if raw.startswith("v1."):
        return verify_vip_session(raw) is not None
    clean = raw.lower()
    # Prevent Gmail spoofing when Google Sign-In is enabled: emails must use signed Google session
    if os.getenv("GOOGLE_CLIENT_ID", "").strip() and "@" in clean:
        return False
    return clean in _runtime_vips


def check_and_consume_quota(ip: str, is_metered: bool, vip: str) -> dict:
    if not is_metered:
        return {"unlimited": True, "quota_remaining": None, "quota_limit": None}
    if is_vip_user(vip):
        return {"unlimited": True, "quota_remaining": None, "quota_limit": None, "vip_active": True}

    limit = max(1, int(_quota_config["limit"]))
    win_sec = max(1, int(_quota_config["window_hours"])) * 3600
    now = time.monotonic()
    recent = [t for t in _user_quotas[ip] if now - t < win_sec]
    if len(recent) >= limit:
        _user_quotas[ip] = recent
        oldest = recent[0]
        hrs_left = max(1, int((win_sec - (now - oldest)) // 3600) + 1)
        raise HTTPException(
            status_code=429,
            detail=f"You can download up to {limit} YouTube & Instagram videos every {_quota_config['window_hours'] // 24} days per device. Free limit reached — renews in ~{hrs_left}h, or unlock unlimited access on our VIP Access page.",
        )
    recent.append(now)
    _user_quotas[ip] = recent
    return {"unlimited": False, "quota_remaining": limit - len(recent), "quota_limit": limit}


def verify_admin_token(token: str) -> None:
    secret = os.getenv("NODE_SECRET", "")
    if not secret or not hmac.compare_digest(token or "", secret):
        raise HTTPException(status_code=403, detail="Invalid Admin Key.")


def get_rapidapi_keys() -> list[str]:
    raw = os.getenv("RAPIDAPI_KEYS", "") or os.getenv("RAPIDAPI_KEY", "")
    return [k.strip() for k in raw.split(",") if k.strip()]


def get_warp_proxy() -> str | None:
    return None

if os.getenv("SITE_COOKIES"):
    try:
        with open(COOKIE_FILE_PATH, "w", encoding="utf-8") as cf:
            cf.write(os.environ["SITE_COOKIES"])
    except Exception:
        pass


def get_client_ip(request: Request) -> str:
    # Prefer Cloudflare edge header or rightmost proxy-appended XFF to prevent spoofing
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.client.host if request.client else "unknown"


def check_rate_limit(request: Request, bucket: str, limit: int, window_sec: int = 60) -> None:
    ip = get_client_ip(request)
    key = f"{bucket}:{ip}"
    now = time.monotonic()
    # Prune stale buckets periodically to prevent unbounded memory growth
    if len(_rate_buckets) > 2000:
        stale = [k for k, ts in _rate_buckets.items() if not ts or now - ts[-1] >= window_sec]
        for k in stale:
            del _rate_buckets[k]

    recent = [t for t in _rate_buckets[key] if now - t < window_sec]
    if len(recent) >= limit:
        _rate_buckets[key] = recent
        raise HTTPException(status_code=429, detail="Too many requests. Please wait a minute before trying again.")
    recent.append(now)
    _rate_buckets[key] = recent


def sanitize_filename(name: str, default: str = "download.mp4") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (name or "").strip())
    return cleaned[:80] or default


def ensure_mp3_formats(audio_formats: list[dict], source_url: str | None) -> list[dict]:
    """Prepend universal 320/192/128kbps MP3 options so every video has playable MP3 audio."""
    if not source_url:
        return audio_formats
    has_mp3 = any((a.get("ext") or "").lower() == "mp3" for a in audio_formats)
    if has_mp3:
        return audio_formats
    mp3_opts = [
        {
            "format_id": f"mp3-{br}",
            "label": f"{br}kbps (MP3)",
            "abr": br,
            "ext": "mp3",
            "url": f"/api/audio-extract?url={quote(source_url, safe='')}&bitrate={br}k",
            "is_api_path": True,
        }
        for br in (320, 192, 128)
    ]
    return mp3_opts + audio_formats


def validate_http_url(url: str) -> str:
    u = url.strip()
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Invalid URL. Please enter a valid http/https link.")
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise HTTPException(status_code=400, detail="Forbidden target host.")
    # SSRF protection: block private, loopback, link-local, and reserved IPs
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                raise HTTPException(status_code=400, detail="Forbidden target address.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Could not resolve URL host.")
    return u


@app.get("/")
def health_check():
    return {"status": "online", "service": "ReelGrabo API"}


@app.post("/api/register-node")
def register_node(
    request: Request,
    role: str = Query(..., description="laptop or phone"),
    url: str = Query(..., description="Public HTTPS tunnel URL"),
    token: str = Query(..., description="Shared NODE_SECRET"),
):
    secret = os.getenv("NODE_SECRET", "")
    if not secret or not hmac.compare_digest(token, secret):
        raise HTTPException(status_code=403, detail="Unauthorized node token.")
    if role not in ("laptop", "phone"):
        raise HTTPException(status_code=400, detail="Role must be laptop or phone.")
    clean_url = validate_http_url(url).rstrip("/")
    if not clean_url.startswith("https://"):
        raise HTTPException(status_code=400, detail="Node URL must use HTTPS.")
    _active_nodes[role] = {"url": clean_url, "ts": time.monotonic()}
    return {"status": "registered", "role": role, "url": clean_url}


@app.get("/api/nodes")
def list_active_nodes():
    now = time.monotonic()
    nodes = []
    for role in ("laptop", "phone"):
        entry = _active_nodes.get(role)
        if entry and (now - entry["ts"] < 120):
            nodes.append(entry["url"])
    return {"nodes": nodes}


def extract_youtube_id(url: str) -> str | None:
    patterns = [
        r"(?:v=|/v/|youtu\.be/|/shorts/|/live/|/embed/)([A-Za-z0-9_-]{11})",
    ]
    for p in patterns:
        m = re.search(p, url)
        if m:
            return m.group(1)
    return None


def is_tiktok_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return "tiktok.com" in host


async def fetch_youtube_free(vid: str) -> dict | None:
    video_formats = []
    audio_formats = []
    seen_v = set()
    seen_a = set()
    title = "YouTube Video"
    thumbnail = f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
    duration = None
    uploader = None
    preview_url = None

    warp = get_warp_proxy()
    client_kwargs = {"follow_redirects": True, "timeout": 6.0, "headers": BROWSER_HEADERS}
    if warp:
        client_kwargs["proxy"] = warp
    async with httpx.AsyncClient(**client_kwargs) as client:
        async def get_piped():
            for base in PIPED_INSTANCES:
                try:
                    r = await client.get(f"{base}/streams/{vid}")
                    if r.status_code == 200:
                        d = r.json()
                        if d.get("videoStreams") or d.get("audioStreams"):
                            return base, d
                except Exception:
                    continue
            return None, None

        async def get_invidious():
            for base in INVIDIOUS_INSTANCES:
                try:
                    r = await client.get(f"{base}/api/v1/videos/{vid}")
                    if r.status_code == 200:
                        d = r.json()
                        if d.get("adaptiveFormats") or d.get("formatStreams"):
                            return base, d
                except Exception:
                    continue
            return None, None

        (p_base, p_data), (i_base, i_data) = await asyncio.gather(get_piped(), get_invidious())

        if p_data:
            title = p_data.get("title") or title
            thumbnail = p_data.get("thumbnailUrl") or thumbnail
            duration = p_data.get("duration") or duration
            uploader = p_data.get("uploader") or uploader
            best_piped_audio = None
            for a in p_data.get("audioStreams", []):
                if a.get("url"):
                    abr = int((a.get("bitrate") or 0) / 1000)
                    ext = "m4a" if "M4A" in str(a.get("format", "")).upper() else "webm"
                    label = f"{abr}kbps ({ext.upper()})" if abr else ext.upper()
                    if label not in seen_a:
                        seen_a.add(label)
                        audio_formats.append({
                            "format_id": str(abr),
                            "label": label,
                            "abr": abr,
                            "ext": ext,
                            "url": a["url"],
                        })
                    if not best_piped_audio:
                        best_piped_audio = a["url"]

            for v in p_data.get("videoStreams", []):
                if not v.get("url") or v.get("format") == "HLS":
                    continue
                q = v.get("quality") or "Video"
                h = int(re.sub(r"\D", "", q) or 360)
                ext = "mp4" if "MP4" in str(v.get("format", "")).upper() else "webm"
                if not v.get("videoOnly"):
                    label = f"{q} ({ext.upper()})"
                    if label not in seen_v:
                        seen_v.add(label)
                        video_formats.append({
                            "format_id": q,
                            "label": label,
                            "height": h,
                            "ext": ext,
                            "url": v["url"],
                        })
                        if not preview_url and "odycdn.com" not in v["url"]:
                            preview_url = v["url"]
                elif best_piped_audio and 360 <= h <= 1080:
                    label = f"{q} (MP4 HD)"
                    if label not in seen_v:
                        seen_v.add(label)
                        merge_path = f"/api/merge-download?vurl={quote(v['url'], safe='')}&aurl={quote(best_piped_audio, safe='')}"
                        video_formats.append({
                            "format_id": q,
                            "label": label,
                            "height": h,
                            "ext": "mp4",
                            "url": merge_path,
                            "is_api_path": True,
                        })

        if i_data and i_base:
            title = i_data.get("title") or title
            duration = i_data.get("lengthSeconds") or duration
            uploader = i_data.get("author") or uploader
            thumbs = i_data.get("videoThumbnails") or []
            if thumbs:
                thumbnail = thumbs[0].get("url") or thumbnail

            for f in i_data.get("formatStreams", []):
                itag = f.get("itag")
                qlabel = f.get("qualityLabel") or "360p"
                if itag:
                    proxy_u = f"{i_base}/latest_version?id={vid}&itag={itag}&local=true"
                    h = int(re.sub(r"\D", "", qlabel) or 360)
                    label = f"{qlabel} (MP4)"
                    if label not in seen_v:
                        seen_v.add(label)
                        video_formats.append({
                            "format_id": str(itag),
                            "label": label,
                            "height": h,
                            "ext": "mp4",
                            "url": proxy_u,
                        })
                        if not preview_url:
                            preview_url = proxy_u

            best_audio_proxy = None
            for f in i_data.get("adaptiveFormats", []):
                ftype = f.get("type", "")
                itag = f.get("itag")
                if not itag:
                    continue
                proxy_u = f"{i_base}/latest_version?id={vid}&itag={itag}&local=true"

                if ftype.startswith("audio/"):
                    abr = int((f.get("bitrate") or 0) / 1000)
                    ext = "m4a" if "mp4" in ftype else "webm"
                    label = f"{abr}kbps ({ext.upper()})" if abr else ext.upper()
                    if label not in seen_a:
                        seen_a.add(label)
                        audio_formats.append({
                            "format_id": str(itag),
                            "label": label,
                            "abr": abr,
                            "ext": ext,
                            "url": proxy_u,
                        })
                    if ext == "m4a" and not best_audio_proxy:
                        best_audio_proxy = proxy_u

            if best_audio_proxy:
                for f in i_data.get("adaptiveFormats", []):
                    ftype = f.get("type", "")
                    itag = f.get("itag")
                    qlabel = f.get("qualityLabel") or ""
                    if ftype.startswith("video/mp4") and itag and qlabel:
                        h = int(re.sub(r"\D", "", qlabel) or 0)
                        if 480 <= h <= 1080:
                            label = f"{h}p (MP4 HD)"
                            if label not in seen_v:
                                seen_v.add(label)
                                v_proxy = f"{i_base}/latest_version?id={vid}&itag={itag}&local=true"
                                merge_path = f"/api/merge-download?vurl={quote(v_proxy, safe='')}&aurl={quote(best_audio_proxy, safe='')}"
                                video_formats.append({
                                    "format_id": str(itag),
                                    "label": label,
                                    "height": h,
                                    "ext": "mp4",
                                    "url": merge_path,
                                    "is_api_path": True,
                                })

    if not video_formats and not audio_formats:
        return None

    if not video_formats:
        for f in formats:
            vcodec = f.get("vcodec") or "unknown"
            acodec = f.get("acodec") or "unknown"
            proto = f.get("protocol") or ""
            direct_url = f.get("url")
            if not direct_url:
                continue
            if proto.startswith("m3u8") and vcodec != "none":
                height = f.get("height") or 0
                label = f"{height}p (MP4)" if height else "Stream (MP4)"
                if label not in seen_v:
                    seen_v.add(label)
                    video_formats.append({
                        "format_id": f.get("format_id"),
                        "label": label,
                        "height": height or 720,
                        "ext": "mp4",
                        "url": f"/api/hls-download?url={quote(direct_url, safe='')}",
                        "is_api_path": True,
                    })
            elif vcodec != "none" and acodec == "none" and not proto.startswith("m3u8"):
                height = f.get("height") or 0
                ext = f.get("ext") or "mp4"
                label = f"{height}p ({ext.upper()})" if height else f"Video ({ext.upper()})"
                if label not in seen_v:
                    seen_v.add(label)
                    video_formats.append({
                        "format_id": f.get("format_id"),
                        "label": label,
                        "height": height or 720,
                        "ext": ext,
                        "url": direct_url,
                    })

    video_formats.sort(key=lambda x: x["height"], reverse=True)
    audio_formats.sort(key=lambda x: x["abr"], reverse=True)
    if not preview_url and video_formats:
        for vf in video_formats:
            if not vf.get("is_api_path"):
                preview_url = vf["url"]
                break

    audio_source = audio_formats[0]["url"] if audio_formats and not audio_formats[0].get("is_api_path") else preview_url
    audio_formats = ensure_mp3_formats(audio_formats, audio_source)
    stream_preview = f"/api/proxy-download?inline=1&url={quote(preview_url, safe='')}" if preview_url else None

    return {
        "title": title,
        "thumbnail": thumbnail,
        "duration": duration,
        "uploader": uploader,
        "platform": "YouTube",
        "preview_url": stream_preview,
        "video_formats": video_formats,
        "audio_formats": audio_formats,
    }


async def fetch_tiktok_free(url: str) -> dict | None:
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0, headers=BROWSER_HEADERS) as client:
            r = await client.post("https://www.tikwm.com/api/", data={"url": url, "hd": 1})
            if r.status_code != 200:
                return None
            payload = r.json()
            if payload.get("code") != 0 or not payload.get("data"):
                return None
            d = payload["data"]
            video_formats = []
            if d.get("hdplay"):
                video_formats.append({"format_id": "hd", "label": "HD No Watermark (MP4)", "height": 1080, "ext": "mp4", "url": d["hdplay"]})
            if d.get("play"):
                video_formats.append({"format_id": "sd", "label": "Standard No Watermark (MP4)", "height": 720, "ext": "mp4", "url": d["play"]})
            audio_formats = []
            if d.get("music"):
                audio_formats.append({"format_id": "mp3", "label": "Original Audio (MP3)", "abr": 128, "ext": "mp3", "url": d["music"]})

            return {
                "title": d.get("title") or "TikTok Video",
                "thumbnail": d.get("cover"),
                "duration": d.get("duration"),
                "uploader": (d.get("author") or {}).get("nickname"),
                "platform": "TikTok",
                "preview_url": d.get("play") or d.get("hdplay"),
                "video_formats": video_formats,
                "audio_formats": audio_formats,
            }
    except Exception:
        return None


def fetch_ytdlp_sync(url: str) -> dict:
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": 8,
        "http_headers": BROWSER_HEADERS,
    }
    if os.path.exists(COOKIE_FILE_PATH):
        ydl_opts["cookiefile"] = COOKIE_FILE_PATH
    warp = get_warp_proxy()
    if warp:
        ydl_opts["proxy"] = warp
    try:
        import curl_cffi  # noqa: F401
        from yt_dlp.networking.impersonate import ImpersonateTarget
        ydl_opts["impersonate"] = ImpersonateTarget("chrome")
    except Exception:
        pass

    with yt_dlp.YoutubeDL(ydl_opts) as ydl:
        info = ydl.extract_info(url, download=False)

    formats = info.get("formats", [])
    video_formats = []
    audio_formats = []
    seen_v = set()
    seen_a = set()

    for f in formats:
        vcodec = f.get("vcodec") or "unknown"
        acodec = f.get("acodec") or "unknown"
        ext = f.get("ext") or "mp4"
        direct_url = f.get("url")
        proto = f.get("protocol") or ""
        if not direct_url or proto.startswith("m3u8"):
            continue

        if vcodec != "none" and acodec != "none":
            height = f.get("height") or 0
            if height:
                label = f"{height}p ({ext.upper()})"
            else:
                note = str(f.get("format_note") or f.get("format_id") or "Video").upper()
                label = f"{note} ({ext.upper()})"
                height = 720 if "HD" in note else 360
            if label not in seen_v:
                seen_v.add(label)
                video_formats.append({
                    "format_id": f.get("format_id"),
                    "label": label,
                    "height": height,
                    "ext": ext,
                    "url": direct_url,
                })
        elif vcodec == "none" and acodec != "none":
            abr = int(f.get("abr") or 0)
            label = f"{abr}kbps ({ext.upper()})" if abr else ext.upper()
            if label not in seen_a:
                seen_a.add(label)
                audio_formats.append({
                    "format_id": f.get("format_id"),
                    "label": label,
                    "abr": abr,
                    "ext": ext,
                    "url": direct_url,
                })

    if not video_formats and audio_formats:
        audio_formats.sort(key=lambda x: x["abr"], reverse=True)
        best_a = audio_formats[0]["url"]
        for f in formats:
            vcodec = f.get("vcodec") or "unknown"
            acodec = f.get("acodec") or "unknown"
            proto = f.get("protocol") or ""
            if vcodec != "none" and acodec == "none" and f.get("url") and not proto.startswith("m3u8"):
                height = f.get("height") or 0
                note = str(f.get("format_note") or f.get("format_id") or "HD").upper()
                if height == 0 or (240 <= height <= 1080):
                    label = f"{height}p (MP4 HD)" if height else f"{note} (MP4)"
                    if label not in seen_v:
                        seen_v.add(label)
                        merge_path = f"/api/merge-download?vurl={quote(f['url'], safe='')}&aurl={quote(best_a, safe='')}"
                        video_formats.append({
                            "format_id": f.get("format_id"),
                            "label": label,
                            "height": height or 720,
                            "ext": "mp4",
                            "url": merge_path,
                            "is_api_path": True,
                        })

    if not video_formats:
        for f in formats:
            vcodec = f.get("vcodec") or "unknown"
            acodec = f.get("acodec") or "unknown"
            proto = f.get("protocol") or ""
            direct_url = f.get("url")
            if not direct_url:
                continue
            if proto.startswith("m3u8") and vcodec != "none":
                height = f.get("height") or 0
                label = f"{height}p (MP4)" if height else "Stream (MP4)"
                if label not in seen_v:
                    seen_v.add(label)
                    video_formats.append({
                        "format_id": f.get("format_id"),
                        "label": label,
                        "height": height or 720,
                        "ext": "mp4",
                        "url": f"/api/hls-download?url={quote(direct_url, safe='')}",
                        "is_api_path": True,
                    })
            elif vcodec != "none" and acodec == "none" and not proto.startswith("m3u8"):
                height = f.get("height") or 0
                ext = f.get("ext") or "mp4"
                label = f"{height}p ({ext.upper()})" if height else f"Video ({ext.upper()})"
                if label not in seen_v:
                    seen_v.add(label)
                    video_formats.append({
                        "format_id": f.get("format_id"),
                        "label": label,
                        "height": height or 720,
                        "ext": ext,
                        "url": direct_url,
                    })

    video_formats.sort(key=lambda x: x["height"], reverse=True)
    audio_formats.sort(key=lambda x: x["abr"], reverse=True)

    preview_url = None
    for vf in video_formats:
        if not vf.get("is_api_path"):
            preview_url = vf["url"]
            break

    audio_source = audio_formats[0]["url"] if audio_formats and not audio_formats[0].get("is_api_path") else preview_url
    audio_formats = ensure_mp3_formats(audio_formats, audio_source)
    stream_preview = f"/api/proxy-download?inline=1&url={quote(preview_url, safe='')}" if preview_url else None

    return {
        "title": info.get("title", "Video"),
        "thumbnail": info.get("thumbnail"),
        "duration": info.get("duration"),
        "uploader": info.get("uploader"),
        "platform": info.get("extractor_key"),
        "preview_url": stream_preview,
        "video_formats": video_formats,
        "audio_formats": audio_formats,
    }


def fetch_youtube_pytubefix_sync(url: str) -> dict | None:
    warp = get_warp_proxy()
    proxies = {"http": warp, "https": warp} if warp else None
    for client_name in ("ANDROID_VR",):
        try:
            yt = YouTube(url, client=client_name, proxies=proxies) if proxies else YouTube(url, client=client_name)
            streams = yt.streams
            if not streams:
                continue

            video_formats = []
            audio_formats = []
            seen_v = set()
            seen_a = set()
            preview_url = None

            # Progressive streams (video + audio)
            for s in streams.filter(progressive=True).order_by("resolution").desc():
                res = s.resolution or "360p"
                h = int(re.sub(r"\D", "", res) or 360)
                ext = s.subtype or "mp4"
                label = f"{res} ({ext.upper()})"
                if label not in seen_v and s.url:
                    seen_v.add(label)
                    video_formats.append({
                        "format_id": str(s.itag),
                        "label": label,
                        "height": h,
                        "ext": ext,
                        "url": s.url,
                    })
                    if not preview_url and ext == "mp4":
                        preview_url = f"/api/proxy-download?inline=1&url={quote(s.url, safe='')}"

            # Audio-only streams
            best_audio_url = None
            for s in streams.filter(only_audio=True).order_by("abr").desc():
                if not s.url:
                    continue
                abr_str = s.abr or "128kbps"
                abr = int(re.sub(r"\D", "", abr_str) or 128)
                raw_ext = (s.subtype or "m4a").lower()
                ext = "m4a" if raw_ext == "mp4" else raw_ext
                label = f"{abr}kbps ({ext.upper()})"
                if label not in seen_a:
                    seen_a.add(label)
                    audio_formats.append({
                        "format_id": str(s.itag),
                        "label": label,
                        "abr": abr,
                        "ext": ext,
                        "url": s.url,
                    })
                if ext == "m4a" or not best_audio_url:
                    if not best_audio_url:
                        best_audio_url = s.url

            # Adaptive HD video-only streams merged with best audio
            if best_audio_url:
                for s in streams.filter(only_video=True, file_extension="mp4").order_by("resolution").desc():
                    if not s.url or not s.resolution:
                        continue
                    h = int(re.sub(r"\D", "", s.resolution) or 0)
                    if 480 <= h <= 2160:
                        label = f"{h}p (MP4 HD)"
                        if label not in seen_v:
                            seen_v.add(label)
                            merge_path = f"/api/merge-download?vurl={quote(s.url, safe='')}&aurl={quote(best_audio_url, safe='')}"
                            video_formats.append({
                                "format_id": str(s.itag),
                                "label": label,
                                "height": h,
                                "ext": "mp4",
                                "url": merge_path,
                                "is_api_path": True,
                            })

            if not video_formats and not audio_formats:
                continue

            video_formats.sort(key=lambda x: x["height"], reverse=True)
            audio_formats.sort(key=lambda x: x["abr"], reverse=True)
            audio_source = best_audio_url or (video_formats[0]["url"] if video_formats and not video_formats[0].get("is_api_path") else None)
            audio_formats = ensure_mp3_formats(audio_formats, audio_source)

            return {
                "title": yt.title or "YouTube Video",
                "thumbnail": yt.thumbnail_url,
                "duration": yt.length,
                "uploader": yt.author,
                "platform": "YouTube",
                "preview_url": preview_url,
                "video_formats": video_formats,
                "audio_formats": audio_formats,
            }
        except Exception:
            continue
    return None


async def fetch_rapidapi_fallback(url: str) -> dict | None:
    keys = get_rapidapi_keys()
    if not keys:
        return None
    async with httpx.AsyncClient(timeout=15.0) as client:
        for key in keys:
            try:
                r = await client.post(
                    "https://social-download-all-in-one.p.rapidapi.com/v1/social/autolink",
                    json={"url": url},
                    headers={
                        "x-rapidapi-key": key,
                        "x-rapidapi-host": "social-download-all-in-one.p.rapidapi.com",
                        "Content-Type": "application/json",
                    },
                )
                if r.status_code != 200:
                    continue
                d = r.json()
                medias = d.get("medias") or []
                if not medias:
                    continue
                video_formats = []
                audio_formats = []
                seen_v = set()
                seen_a = set()
                for m in medias:
                    mu = m.get("url")
                    if not mu:
                        continue
                    ext = (m.get("extension") or "mp4").lower()
                    q = str(m.get("quality") or ext.upper())
                    if m.get("type") == "audio" or ext in ("mp3", "m4a", "opus"):
                        lbl = f"{q} ({ext.upper()})"
                        if lbl not in seen_a:
                            seen_a.add(lbl)
                            audio_formats.append({"format_id": q, "label": lbl, "abr": 192, "ext": ext, "url": mu})
                    else:
                        h = int(re.sub(r"\D", "", q) or 720)
                        lbl = f"{q} ({ext.upper()})"
                        if lbl not in seen_v:
                            seen_v.add(lbl)
                            video_formats.append({"format_id": q, "label": lbl, "height": h, "ext": ext, "url": mu})
                preview = video_formats[0]["url"] if video_formats else None
                stream_preview = f"/api/proxy-download?inline=1&url={quote(preview, safe='')}" if preview else None
                audio_source = audio_formats[0]["url"] if audio_formats else preview
                audio_formats = ensure_mp3_formats(audio_formats, audio_source)
                return {
                    "title": d.get("title") or "Video",
                    "thumbnail": d.get("thumbnail"),
                    "duration": d.get("duration"),
                    "uploader": d.get("author"),
                    "platform": d.get("source") or "Web",
                    "preview_url": stream_preview,
                    "video_formats": video_formats,
                    "audio_formats": audio_formats,
                }
            except Exception:
                continue
    return None


async def fetch_ig_rapidapi(url: str) -> dict | None:
    """1,000 free/mo Instagram, TikTok, Facebook, X, Pinterest downloader."""
    keys = get_rapidapi_keys()
    if not keys:
        return None
    host = "instagram-downloader-download-instagram-videos-stories1.p.rapidapi.com"
    async with httpx.AsyncClient(timeout=15.0) as client:
        for key in keys:
            try:
                r = await client.get(
                    f"https://{host}/fetch",
                    params={"url": url},
                    headers={"x-rapidapi-key": key, "x-rapidapi-host": host},
                )
                if r.status_code != 200:
                    continue
                d = r.json()
                items = []
                if isinstance(d.get("result"), list):
                    items = d["result"]
                elif isinstance(d.get("medias"), list):
                    items = d["medias"]
                elif isinstance(d.get("data"), dict) and d["data"].get("url"):
                    items = [d["data"]]
                elif isinstance(d.get("data"), list):
                    items = d["data"]
                elif d.get("url"):
                    items = [d]

                video_formats = []
                seen_v = set()
                thumb = None
                for idx, item in enumerate(items):
                    if not isinstance(item, dict):
                        continue
                    u = item.get("url") or item.get("download_url") or item.get("video_url")
                    thumb = thumb or item.get("thumbnail_url") or item.get("thumb") or item.get("thumbnail")
                    if not u:
                        continue
                    itype = str(item.get("type") or "video").lower()
                    if "image" in itype or ".jpg" in u.lower() or ".png" in u.lower():
                        continue
                    lbl = f"HD Video {idx + 1} (MP4)" if len(items) > 1 else "HD (MP4)"
                    if lbl not in seen_v:
                        seen_v.add(lbl)
                        video_formats.append({"format_id": f"ig-{idx}", "label": lbl, "height": 1080, "ext": "mp4", "url": u})
                if not video_formats:
                    continue
                preview = video_formats[0]["url"]
                stream_preview = f"/api/proxy-download?inline=1&url={quote(preview, safe='')}"
                audio_formats = ensure_mp3_formats([], preview)
                return {
                    "title": (d.get("data") or {}).get("caption") if isinstance(d.get("data"), dict) else "Social Video",
                    "thumbnail": thumb,
                    "duration": None,
                    "uploader": None,
                    "platform": "Instagram",
                    "preview_url": stream_preview,
                    "video_formats": video_formats,
                    "audio_formats": audio_formats,
                }
            except Exception:
                continue
    return None


async def fetch_yt_rapidapi(vid: str) -> dict | None:
    """Cycles YT-API (300/mo), YTStream (300/mo), and YouTube Media Downloader (100/mo)."""
    keys = get_rapidapi_keys()
    if not keys:
        return None
    async with httpx.AsyncClient(timeout=15.0) as client:
        for host in ("yt-api.p.rapidapi.com", "ytstream-download-youtube-videos.p.rapidapi.com"):
            for key in keys:
                try:
                    r = await client.get(
                        f"https://{host}/dl",
                        params={"id": vid},
                        headers={"x-rapidapi-key": key, "x-rapidapi-host": host},
                    )
                    if r.status_code != 200:
                        continue
                    d = r.json()
                    if d.get("status") == "fail" or (not d.get("formats") and not d.get("adaptiveFormats")):
                        continue

                    video_formats = []
                    audio_formats = []
                    seen_v = set()
                    seen_a = set()
                    preview_raw = None

                    for f in d.get("formats") or []:
                        u = f.get("url")
                        if not u:
                            continue
                        q = f.get("qualityLabel") or "360p"
                        h = int(re.sub(r"\D", "", str(q)) or 360)
                        mime = str(f.get("mimeType") or "")
                        ext = "webm" if "webm" in mime else "mp4"
                        label = f"{q} ({ext.upper()})"
                        if label not in seen_v:
                            seen_v.add(label)
                            video_formats.append({"format_id": str(f.get("itag") or q), "label": label, "height": h, "ext": ext, "url": u, "direct": True})
                            if not preview_raw and ext == "mp4":
                                preview_raw = u

                    for f in d.get("adaptiveFormats") or []:
                        u = f.get("url")
                        mime = str(f.get("mimeType") or "")
                        if not u:
                            continue
                        if mime.startswith("audio/"):
                            abr = int((f.get("bitrate") or 128000) / 1000)
                            ext = "m4a" if "mp4" in mime else "webm"
                            label = f"{abr}kbps ({ext.upper()} Audio)"
                            if label not in seen_a:
                                seen_a.add(label)
                                audio_formats.append({"format_id": str(f.get("itag") or abr), "label": label, "abr": abr, "ext": ext, "url": u, "direct": True})

                    video_formats.sort(key=lambda x: x["height"], reverse=True)
                    audio_formats.sort(key=lambda x: x["abr"], reverse=True)
                    thumbs = d.get("thumbnail") or []
                    thumb_url = thumbs[-1].get("url") if isinstance(thumbs, list) and thumbs else f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"

                    return {
                        "title": d.get("title") or "YouTube Video",
                        "thumbnail": thumb_url,
                        "duration": int(d.get("lengthSeconds") or 0) or None,
                        "uploader": d.get("channelTitle"),
                        "platform": "YouTube",
                        "preview_url": preview_raw,
                        "video_formats": video_formats,
                        "audio_formats": audio_formats,
                    }
                except Exception:
                    continue

        # Backup #3: YouTube Media Downloader
        ym_host = "youtube-media-downloader.p.rapidapi.com"
        for key in keys:
            try:
                r = await client.get(
                    f"https://{ym_host}/v2/video/details",
                    params={"videoId": vid, "videos": "auto", "audios": "auto"},
                    headers={"x-rapidapi-key": key, "x-rapidapi-host": ym_host},
                )
                if r.status_code != 200:
                    continue
                d = r.json()
                v_items = (d.get("videos") or {}).get("items") or []
                a_items = (d.get("audios") or {}).get("items") or []
                if not v_items and not a_items:
                    continue
                video_formats = []
                audio_formats = []
                seen_v = set()
                seen_a = set()
                preview_raw = None
                for v in v_items:
                    u = v.get("url")
                    if not u:
                        continue
                    q = str(v.get("quality") or "360p")
                    h = int(re.sub(r"\D", "", q) or 360)
                    ext = (v.get("extension") or "mp4").lower()
                    lbl = f"{q} ({ext.upper()})"
                    if lbl not in seen_v:
                        seen_v.add(lbl)
                        video_formats.append({"format_id": q, "label": lbl, "height": h, "ext": ext, "url": u, "direct": True})
                        if not preview_raw and ext == "mp4":
                            preview_raw = u
                for a in a_items:
                    u = a.get("url")
                    if not u:
                        continue
                    q = str(a.get("quality") or "128kbps")
                    abr = int(re.sub(r"\D", "", q) or 128)
                    ext = (a.get("extension") or "m4a").lower()
                    lbl = f"{abr}kbps ({ext.upper()} Audio)"
                    if lbl not in seen_a:
                        seen_a.add(lbl)
                        audio_formats.append({"format_id": q, "label": lbl, "abr": abr, "ext": ext, "url": u, "direct": True})
                video_formats.sort(key=lambda x: x["height"], reverse=True)
                audio_formats.sort(key=lambda x: x["abr"], reverse=True)
                return {
                    "title": d.get("title") or "YouTube Video",
                    "thumbnail": d.get("thumbnail") or f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg",
                    "duration": d.get("duration"),
                    "uploader": (d.get("channel") or {}).get("name") if isinstance(d.get("channel"), dict) else None,
                    "platform": "YouTube",
                    "preview_url": preview_raw,
                    "video_formats": video_formats,
                    "audio_formats": audio_formats,
                }
            except Exception:
                continue
    return None


@app.get("/api/info")
async def get_video_info(
    request: Request,
    url: str = Query(..., description="Video URL from any platform"),
    vip: str = Query("", description="Optional VIP email or access code"),
):
    check_rate_limit(request, "info", limit=12, window_sec=60)
    url = validate_http_url(url)
    host = (urlparse(url).hostname or "").lower()
    vid = extract_youtube_id(url)
    is_metered = bool(vid or "instagram.com" in host)
    client_ip = get_client_ip(request)
    vip_key = vip or request.headers.get("x-vip-key", "")

    _stats["total_requests"] += 1
    now_m = time.monotonic()
    cached = _info_cache.get(url)
    if cached and (now_m - cached[0] < 1800):
        _stats["cache_hits"] += 1
        q_info = check_and_consume_quota(client_ip, is_metered, vip_key)
        return {**cached[1], **q_info}
    if len(_info_cache) > 500:
        _info_cache.clear()

    def _cache_ret(res: dict) -> dict:
        plat = str(res.get("platform") or "Other").lower()
        _stats[f"plat_{plat}"] += 1
        _info_cache[url] = (time.monotonic(), res)
        q_info = check_and_consume_quota(client_ip, is_metered, vip_key)
        return {**res, **q_info}

    # Check quota BEFORE calling paid-tier RapidAPI so blocked users don't spend API tokens
    if is_metered and not is_vip_user(vip_key):
        limit = max(1, int(_quota_config["limit"]))
        win_sec = max(1, int(_quota_config["window_hours"])) * 3600
        recent = [t for t in _user_quotas[client_ip] if now_m - t < win_sec]
        if len(recent) >= limit:
            hrs_left = max(1, int((win_sec - (now_m - recent[0])) // 3600) + 1)
            raise HTTPException(
                status_code=429,
                detail=f"You can download up to {limit} YouTube & Instagram videos every {_quota_config['window_hours'] // 24} days per device. Free limit reached — renews in ~{hrs_left}h, or unlock unlimited access on our VIP Access page.",
            )

    if vid:
        if get_rapidapi_keys():
            yt_rapi = await fetch_yt_rapidapi(vid)
            if yt_rapi:
                return _cache_ret(yt_rapi)
            r_res = await fetch_rapidapi_fallback(url)
            if r_res:
                return _cache_ret(r_res)
        pt_res = await asyncio.to_thread(fetch_youtube_pytubefix_sync, f"https://www.youtube.com/watch?v={vid}")
        if pt_res:
            return _cache_ret(pt_res)
        yt_res = await fetch_youtube_free(vid)
        if yt_res:
            return _cache_ret(yt_res)

    if "instagram.com" in host and get_rapidapi_keys():
        ig_rapi = await fetch_ig_rapidapi(url)
        if ig_rapi:
            return _cache_ret(ig_rapi)
        r_res = await fetch_rapidapi_fallback(url)
        if r_res:
            return _cache_ret(r_res)

    if is_tiktok_url(url):
        tt_res = await fetch_tiktok_free(url)
        if tt_res:
            return _cache_ret(tt_res)

    try:
        return _cache_ret(await asyncio.to_thread(fetch_ytdlp_sync, url))
    except Exception as e:
        if "instagram.com" not in host:
            ig_rapi = await fetch_ig_rapidapi(url)
            if ig_rapi:
                return _cache_ret(ig_rapi)
            r_res = await fetch_rapidapi_fallback(url)
            if r_res:
                return _cache_ret(r_res)
        raise HTTPException(status_code=400, detail=f"Could not fetch video: {str(e)}")


@app.get("/api/vip/config")
def vip_config():
    return {"google_client_id": os.getenv("GOOGLE_CLIENT_ID", "").strip()}


@app.get("/api/vip/status")
def vip_status(vip: str = Query("")):
    raw = (vip or "").strip()
    if raw.startswith("v1."):
        email = verify_vip_session(raw)
        prof = _vip_profiles.get(email, {}) if email else {}
        return {"active": email is not None, "email": email, "name": prof.get("name", ""), "bio": prof.get("bio", ""), "method": "google"}
    if is_vip_user(raw):
        clean = raw.lower()
        prof = _vip_profiles.get(clean, {})
        return {"active": True, "email": clean, "name": prof.get("name", ""), "bio": prof.get("bio", ""), "method": "code"}
    return {"active": False, "email": None}


@app.post("/api/vip/gmail-login")
async def vip_gmail_login(request: Request, payload: dict = Body(...)):
    check_rate_limit(request, "viplogin", limit=15, window_sec=60)
    email = str((payload or {}).get("email") or "").strip().lower()
    name = str((payload or {}).get("name") or "").strip()[:60]
    bio = str((payload or {}).get("bio") or "").strip()[:140]
    if not email:
        raise HTTPException(status_code=400, detail="Please enter your Gmail or VIP Access Code.")
    if email not in _runtime_vips:
        if len(_pending_vip_requests) > 200:
            _pending_vip_requests.clear()
        _pending_vip_requests[email] = time.time()
        return {
            "approved": False,
            "email": email,
            "message": f"{email} does not have VIP permission yet. Request sent to Admin for approval.",
        }
    _pending_vip_requests.pop(email, None)
    if name or bio:
        prev = _vip_profiles.get(email, {})
        _vip_profiles[email] = {"name": name or prev.get("name", ""), "bio": bio or prev.get("bio", "")}
    prof = _vip_profiles.get(email, {})
    return {
        "approved": True,
        "email": email,
        "name": prof.get("name", name),
        "bio": prof.get("bio", bio),
        "token": sign_vip_session(email),
        "expires_days": 30,
        "message": f"VIP access active for {email} (30-day session saved).",
    }


@app.post("/api/vip/profile")
def vip_save_profile(request: Request, payload: dict = Body(...)):
    check_rate_limit(request, "vipprof", limit=20, window_sec=60)
    token = str((payload or {}).get("token") or "").strip()
    email = verify_vip_session(token) if token.startswith("v1.") else (token.lower() if is_vip_user(token) else None)
    if not email:
        raise HTTPException(status_code=401, detail="Please log in with an approved VIP account first.")
    name = str((payload or {}).get("name") or "").strip()[:60]
    bio = str((payload or {}).get("bio") or "").strip()[:140]
    _vip_profiles[email] = {"name": name, "bio": bio}
    return {"ok": True, "email": email, "name": name, "bio": bio}


@app.post("/api/vip/google-login")
async def vip_google_login(request: Request, payload: dict = Body(...)):
    check_rate_limit(request, "viplogin", limit=15, window_sec=60)
    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not client_id:
        raise HTTPException(status_code=503, detail="Google Sign-In is not configured on the server yet.")
    credential = str((payload or {}).get("credential") or "").strip()
    if not credential:
        raise HTTPException(status_code=400, detail="Missing Google credential.")

    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get("https://oauth2.googleapis.com/tokeninfo", params={"id_token": credential})
    if r.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid or expired Google sign-in token.")
    info = r.json()
    if info.get("aud") != client_id:
        raise HTTPException(status_code=401, detail="Google token audience mismatch.")
    if str(info.get("email_verified", "")).lower() != "true":
        raise HTTPException(status_code=401, detail="Google account email is not verified.")

    email = str(info.get("email") or "").strip().lower()
    g_name = str(info.get("name") or "").strip()[:60]
    g_pic = str(info.get("picture") or "").strip()
    if not email:
        raise HTTPException(status_code=401, detail="Could not read email from Google account.")

    if email not in _runtime_vips:
        if len(_pending_vip_requests) > 200:
            _pending_vip_requests.clear()
        _pending_vip_requests[email] = time.time()
        return {
            "approved": False,
            "email": email,
            "name": g_name,
            "picture": g_pic,
            "message": f"Signed in as {email}, but VIP permission has not been granted by the admin yet.",
        }

    _pending_vip_requests.pop(email, None)
    if g_name and email not in _vip_profiles:
        _vip_profiles[email] = {"name": g_name, "bio": ""}
    prof = _vip_profiles.get(email, {})
    session_token = sign_vip_session(email)
    return {
        "approved": True,
        "email": email,
        "name": prof.get("name", g_name),
        "bio": prof.get("bio", ""),
        "picture": g_pic,
        "token": session_token,
        "expires_days": 30,
        "message": f"VIP access active for {email} (30-day session saved).",
    }


@app.get("/api/admin/state")
def admin_state(token: str = Query(...)):
    verify_admin_token(token)
    now = time.monotonic()
    win_sec = max(1, int(_quota_config["window_hours"])) * 3600
    active_users = sum(1 for ts in _user_quotas.values() if any(now - t < win_sec for t in ts))
    pending = [e for e in sorted(_pending_vip_requests.keys()) if e not in _runtime_vips]
    return {
        "stats": dict(_stats),
        "quota_config": _quota_config,
        "vips": sorted(_runtime_vips),
        "pending_vips": pending,
        "vip_env_backup": ",".join(sorted(_runtime_vips)),
        "google_signin_configured": bool(os.getenv("GOOGLE_CLIENT_ID", "").strip()),
        "active_users_in_window": active_users,
        "cache_size": len(_info_cache),
    }


@app.post("/api/admin/vip")
def admin_vip(token: str = Query(...), email: str = Query(...), action: str = Query("add")):
    verify_admin_token(token)
    clean = email.strip().lower()
    if not clean:
        raise HTTPException(status_code=400, detail="Email or code cannot be empty.")
    if action == "remove":
        _runtime_vips.discard(clean)
    else:
        _runtime_vips.add(clean)
        _pending_vip_requests.pop(clean, None)
    pending = [e for e in sorted(_pending_vip_requests.keys()) if e not in _runtime_vips]
    return {"vips": sorted(_runtime_vips), "pending_vips": pending, "vip_env_backup": ",".join(sorted(_runtime_vips))}


@app.post("/api/admin/settings")
def admin_settings(token: str = Query(...), limit: int = Query(5), days: int = Query(3)):
    verify_admin_token(token)
    _quota_config["limit"] = max(1, min(100, limit))
    _quota_config["window_hours"] = max(1, min(30, days)) * 24
    return _quota_config


@app.post("/api/admin/reset")
def admin_reset(token: str = Query(...), target: str = Query("quotas")):
    verify_admin_token(token)
    if target == "cache":
        _info_cache.clear()
    else:
        _user_quotas.clear()
    return {"status": "cleared", "target": target}


@app.get("/admin", response_class=HTMLResponse)
def admin_panel():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ReelGrabo Control Panel</title>
<style>
  body{font-family:system-ui,sans-serif;background:#070b14;color:#f8fafc;margin:0;padding:24px;}
  .wrap{max-width:860px;margin:0 auto;}
  .card{background:#111827;border:1px solid #273452;border-radius:16px;padding:22px;margin-bottom:20px;}
  h1,h2{margin:0 0 12px;}
  input,button{padding:10px 14px;border-radius:10px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:14px;}
  button{background:#6366f1;border:none;font-weight:600;cursor:pointer;}
  button.danger{background:#ef4444;}
  button.green{background:#10b981;}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:12px;}
  .stat{background:#1e293b;padding:14px;border-radius:12px;text-align:center;}
  .stat b{display:block;font-size:22px;color:#818cf8;}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:10px;}
  .vip-item{display:flex;justify-content:space-between;align-items:center;background:#1e293b;padding:8px 12px;border-radius:8px;margin-top:6px;}
  code{background:#0b0f19;padding:6px 10px;border-radius:8px;display:block;margin-top:8px;word-break:break-all;color:#34d399;}
</style>
</head>
<body>
<div class="wrap">
  <h1>ReelGrabo Control Panel</h1>
  <div class="card" id="loginCard">
    <h2>Admin Login</h2>
    <div class="row">
      <input id="admKey" type="password" placeholder="Enter Admin / Node Secret Key" style="flex:1;min-width:220px;">
      <button onclick="loadPanel()">Unlock Panel</button>
    </div>
    <p id="loginErr" style="color:#fca5a5;"></p>
  </div>

  <div id="dash" style="display:none;">
    <div class="card">
      <h2>Live Traffic &amp; Stats</h2>
      <div class="grid" id="statsGrid"></div>
      <div class="row" style="margin-top:14px;">
        <button onclick="loadPanel()">Refresh</button>
        <button class="danger" onclick="resetTarget('quotas')">Reset All 3-Day User Quotas</button>
        <button class="danger" onclick="resetTarget('cache')">Clear Video Cache</button>
      </div>
    </div>

    <div class="card">
      <h2>Free User Quota Limit (YouTube &amp; Instagram)</h2>
      <div class="row">
        <label>Max Videos: <input id="qLimit" type="number" min="1" max="100" style="width:80px;"></label>
        <label>Renew Every (Days): <input id="qDays" type="number" min="1" max="30" style="width:80px;"></label>
        <button class="green" onclick="saveSettings()">Save Quota</button>
      </div>
    </div>

    <div class="card">
      <h2>VIP Unlimited Access Users (No Limit)</h2>
      <div class="row">
        <input id="vipInput" type="text" placeholder="Enter Gmail or VIP Access Code (e.g. user@gmail.com)" style="flex:1;min-width:240px;">
        <button class="green" onclick="modVip('add')">Add Unlimited VIP</button>
      </div>
      <div id="vipList" style="margin-top:12px;"></div>
      <div id="pendingBox" style="margin-top:14px;display:none;">
        <h3 style="font-size:14px;color:#fbbf24;margin:0 0 6px;">Recent Google Sign-Ins Waiting for Approval</h3>
        <div id="pendingList"></div>
      </div>
      <p style="font-size:12px;color:#94a3b8;margin-top:12px;">To keep VIPs permanently across server restarts, copy this into Render Env Variable <b>VIP_USERS</b>:</p>
      <code id="vipBackup"></code>
    </div>
  </div>
</div>
<script>
let KEY = "";
async function loadPanel() {
  KEY = document.getElementById("admKey").value.trim() || KEY;
  const r = await fetch("/api/admin/state?token=" + encodeURIComponent(KEY));
  if (!r.ok) { document.getElementById("loginErr").textContent = "Invalid key."; return; }
  const d = await r.json();
  document.getElementById("loginCard").style.display = "none";
  document.getElementById("dash").style.display = "block";
  const s = d.stats || {};
  document.getElementById("statsGrid").innerHTML = `
    <div class="stat"><b>${s.total_requests||0}</b>Total Requests</div>
    <div class="stat"><b>${s.cache_hits||0}</b>Cache Hits (Saved)</div>
    <div class="stat"><b>${s.plat_youtube||0}</b>YouTube</div>
    <div class="stat"><b>${s.plat_instagram||0}</b>Instagram</div>
    <div class="stat"><b>${s.plat_facebook||0}</b>Facebook</div>
    <div class="stat"><b>${s.plat_tiktok||0}</b>TikTok</div>
    <div class="stat"><b>${d.active_users_in_window||0}</b>Active Users (3d)</div>
    <div class="stat"><b>${d.cache_size||0}</b>Cached Videos</div>
  `;
  document.getElementById("qLimit").value = d.quota_config.limit;
  document.getElementById("qDays").value = Math.round(d.quota_config.window_hours / 24);
  renderVips(d.vips, d.vip_env_backup, d.pending_vips || []);
}
function renderVips(vips, backup, pending) {
  const el = document.getElementById("vipList");
  el.innerHTML = vips.length ? "" : "<p style='color:#94a3b8;'>No VIP users added yet.</p>";
  vips.forEach(v => {
    const row = document.createElement("div");
    row.className = "vip-item";
    const sp = document.createElement("span");
    sp.textContent = v;
    const btn = document.createElement("button");
    btn.className = "danger";
    btn.textContent = "Remove";
    btn.onclick = () => modVip("remove", v);
    row.appendChild(sp);
    row.appendChild(btn);
    el.appendChild(row);
  });
  const pBox = document.getElementById("pendingBox");
  const pList = document.getElementById("pendingList");
  pList.innerHTML = "";
  if (pending && pending.length) {
    pBox.style.display = "block";
    pending.forEach(p => {
      const row = document.createElement("div");
      row.className = "vip-item";
      const sp = document.createElement("span");
      sp.textContent = p;
      const btn = document.createElement("button");
      btn.className = "green";
      btn.textContent = "Approve VIP";
      btn.onclick = () => modVip("add", p);
      row.appendChild(sp);
      row.appendChild(btn);
      pList.appendChild(row);
    });
  } else {
    pBox.style.display = "none";
  }
  document.getElementById("vipBackup").textContent = backup || "(none)";
}
async function modVip(action, val) {
  const email = val || document.getElementById("vipInput").value.trim();
  if (!email) return;
  const r = await fetch(`/api/admin/vip?token=${encodeURIComponent(KEY)}&email=${encodeURIComponent(email)}&action=${action}`, {method:"POST"});
  const d = await r.json();
  if (!val) document.getElementById("vipInput").value = "";
  renderVips(d.vips, d.vip_env_backup, d.pending_vips || []);
}
async function saveSettings() {
  const limit = document.getElementById("qLimit").value;
  const days = document.getElementById("qDays").value;
  await fetch(`/api/admin/settings?token=${encodeURIComponent(KEY)}&limit=${limit}&days=${days}`, {method:"POST"});
  alert("Quota settings updated!");
}
async function resetTarget(target) {
  await fetch(`/api/admin/reset?token=${encodeURIComponent(KEY)}&target=${target}`, {method:"POST"});
  loadPanel();
}
</script>
</body></html>"""


@app.get("/api/proxy-download")
async def proxy_download(
    request: Request,
    url: str = Query(...),
    filename: str = Query("download.mp4"),
    inline: int = Query(0),
):
    check_rate_limit(request, "stream" if inline else "dl", limit=80 if inline else 20, window_sec=60)
    url = validate_http_url(url)
    safe_name = sanitize_filename(filename, "download.mp4")

    req_headers = dict(BROWSER_HEADERS)
    range_hdr = request.headers.get("range")
    if inline and range_hdr:
        req_headers["Range"] = range_hdr

    warp = get_warp_proxy() if "googlevideo.com" in url else None
    client_kwargs = {"follow_redirects": True, "timeout": 60.0}
    if warp:
        client_kwargs["proxy"] = warp

    if inline:
        client = httpx.AsyncClient(**client_kwargs)
        req = client.build_request("GET", url, headers=req_headers)
        resp = await client.send(req, stream=True)
        resp_headers = {
            "Accept-Ranges": "bytes",
            "Content-Disposition": f'inline; filename="{safe_name}"',
        }
        for h_name in ("content-range", "content-length"):
            if h_name in resp.headers:
                resp_headers[h_name.title()] = resp.headers[h_name]
        media_ct = resp.headers.get("content-type", "video/mp4")

        async def stream_inline():
            try:
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    yield chunk
            finally:
                await resp.aclose()
                await client.aclose()

        return StreamingResponse(
            stream_inline(),
            status_code=resp.status_code,
            media_type=media_ct,
            headers=resp_headers,
        )

    client = httpx.AsyncClient(**client_kwargs)
    req = client.build_request("GET", url, headers=req_headers)
    resp = await client.send(req, stream=True)
    if resp.status_code >= 400:
        code = resp.status_code
        await resp.aclose()
        await client.aclose()
        raise HTTPException(status_code=502, detail=f"Upstream media source returned HTTP {code}. Please re-fetch the link.")

    async def stream_file():
        try:
            async for chunk in resp.aiter_bytes(chunk_size=65536):
                yield chunk
        finally:
            await resp.aclose()
            await client.aclose()

    return StreamingResponse(
        stream_file(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.get("/api/merge-download")
async def merge_download(
    request: Request,
    vurl: str = Query(...),
    aurl: str = Query(...),
    filename: str = Query("video_hd.mp4"),
):
    check_rate_limit(request, "dl", limit=20, window_sec=60)
    vurl = validate_http_url(vurl)
    aurl = validate_http_url(aurl)
    safe_name = sanitize_filename(filename, "video_hd.mp4")

    cmd = [
        "ffmpeg",
        "-y",
        "-loglevel", "error",
        "-i", vurl,
        "-i", aurl,
        "-c:v", "copy",
        "-c:a", "aac",
        "-movflags", "frag_keyframe+empty_moov",
        "-f", "mp4",
        "pipe:1",
    ]
    await FFMPEG_SEMAPHORE.acquire()
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    async def stream_merged():
        try:
            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            if proc.returncode is None:
                proc.kill()
            FFMPEG_SEMAPHORE.release()

    return StreamingResponse(
        stream_merged(),
        media_type="video/mp4",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.get("/api/audio-extract")
async def audio_extract(
    request: Request,
    url: str = Query(...),
    bitrate: str = Query("192k"),
    filename: str = Query("audio.mp3"),
):
    check_rate_limit(request, "dl", limit=20, window_sec=60)
    url = validate_http_url(url)
    safe_name = sanitize_filename(filename, "audio.mp3")
    safe_bitrate = bitrate if bitrate in ("128k", "192k", "320k") else "192k"

    cmd = [
        "ffmpeg",
        "-y",
        "-loglevel", "error",
        "-i", url,
        "-vn",
        "-acodec", "libmp3lame",
        "-ab", safe_bitrate,
        "-f", "mp3",
        "pipe:1",
    ]
    await FFMPEG_SEMAPHORE.acquire()
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    async def stream_audio():
        try:
            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            if proc.returncode is None:
                proc.kill()
            FFMPEG_SEMAPHORE.release()

    return StreamingResponse(
        stream_audio(),
        media_type="audio/mpeg",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.get("/api/hls-download")
async def hls_download(
    request: Request,
    url: str = Query(...),
    filename: str = Query("stream.mp4"),
):
    check_rate_limit(request, "dl", limit=20, window_sec=60)
    url = validate_http_url(url)
    safe_name = sanitize_filename(filename, "stream.mp4")

    cmd = [
        "ffmpeg",
        "-y",
        "-loglevel", "error",
        "-i", url,
        "-c", "copy",
        "-bsf:a", "aac_adtstoasc",
        "-movflags", "frag_keyframe+empty_moov",
        "-f", "mp4",
        "pipe:1",
    ]
    await FFMPEG_SEMAPHORE.acquire()
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    async def stream_hls():
        try:
            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            if proc.returncode is None:
                proc.kill()
            FFMPEG_SEMAPHORE.release()

    return StreamingResponse(
        stream_hls(),
        media_type="video/mp4",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )
