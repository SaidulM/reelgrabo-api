from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
import yt_dlp
import httpx

app = FastAPI(title="SnapFetch Universal Downloader API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def health_check():
    return {"status": "online", "service": "SnapFetch API"}


@app.get("/api/info")
def get_video_info(url: str = Query(..., description="Video URL from any platform")):
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": 15,
        "http_headers": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        },
        "extractor_args": {
            "youtube": {
                "player_client": ["android", "ios", "tv_embedded"]
            }
        },
    }
    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=False)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not fetch video: {str(e)}")

    formats = info.get("formats", [])
    video_formats = []
    audio_formats = []
    seen_v = set()
    seen_a = set()

    for f in formats:
        vcodec = f.get("vcodec", "none")
        acodec = f.get("acodec", "none")
        ext = f.get("ext", "")
        direct_url = f.get("url")
        if not direct_url:
            continue

        # Video with audio (progressive)
        if vcodec != "none" and acodec != "none":
            height = f.get("height") or 0
            label = f"{height}p ({ext.upper()})" if height else ext.upper()
            if label not in seen_v:
                seen_v.add(label)
                video_formats.append({
                    "format_id": f.get("format_id"),
                    "label": label,
                    "height": height,
                    "ext": ext,
                    "filesize": f.get("filesize") or f.get("filesize_approx"),
                    "url": direct_url,
                })

        # Audio only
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
                    "filesize": f.get("filesize") or f.get("filesize_approx"),
                    "url": direct_url,
                })

    video_formats.sort(key=lambda x: x["height"], reverse=True)
    audio_formats.sort(key=lambda x: x["abr"], reverse=True)

    return {
        "title": info.get("title", "Video"),
        "thumbnail": info.get("thumbnail"),
        "duration": info.get("duration"),
        "uploader": info.get("uploader"),
        "platform": info.get("extractor_key"),
        "preview_url": video_formats[0]["url"] if video_formats else None,
        "video_formats": video_formats,
        "audio_formats": audio_formats,
    }


@app.get("/api/proxy-download")
async def proxy_download(url: str = Query(...), filename: str = Query("download.mp4")):
    async def stream_file():
        async with httpx.AsyncClient(follow_redirects=True, timeout=60.0) as client:
            async with client.stream("GET", url) as resp:
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    yield chunk

    return StreamingResponse(
        stream_file(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
