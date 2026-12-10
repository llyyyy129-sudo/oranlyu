from pathlib import Path
import os, json, time, hmac, hashlib, secrets, sqlite3, re
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import parse_qs
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi import HTTPException

app = FastAPI(title="OranLyu", docs_url=None, redoc_url=None, openapi_url=None)
ROOT = Path(__file__).resolve().parent
COOKIE = "oranlyu_session"
MAX_AGE = 86400 * 7
HEADERS = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}
def render(data=None, error=""):
    safe = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    page = (ROOT / "index.html").read_text(encoding="utf-8").replace("__FAMILY_DATA__", safe).replace("__LOGIN_ERROR__", error)
    return HTMLResponse(page, headers=HEADERS)

def password(user):
    key = {"orange": "ORANGE_PASSWORD", "family": "PARTNER_PASSWORD", "charon": "CHARON_PASSWORD"}.get(user)
    return os.environ.get(key, "") if key else ""

def signature(payload):
    secret = os.environ.get("FAMILY_SESSION_SECRET", "")
    if not secret:
        return ""
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()

def session_user(request):
    try:
        user, expiry, sig = request.cookies.get(COOKIE, "").split(".")
        expected = signature(user + "." + expiry)
        if expected and password(user) and int(expiry) > time.time() and hmac.compare_digest(sig, expected):
            return user
    except (ValueError, TypeError):
        pass
    return None

def family_trips():
    try:
        data = json.loads(os.environ.get("FAMILY_TRIPS", "[]"))
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []

@app.get("/")
def home(request: Request):
    user = session_user(request)
    if not user:
        return render()
    return render({"names": os.environ.get("FAMILY_NAMES", "我们"), "baby": os.environ.get("BABY_NAME", "宝宝"), "pet": os.environ.get("PET_NAME", "我们的伙伴"), "met": os.environ.get("MET_DATE", ""), "love": os.environ.get("LOVE_DATE", ""), "birth": os.environ.get("BIRTH_DATE", ""), "user": user, "trips": family_trips()})

@app.post("/login")
async def login(request: Request):
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 4096:
            return render(error="登录信息过长。")
    form = parse_qs(body.decode("utf-8", errors="replace"))
    user = form.get("username", [""])[0].strip().lower()
    supplied = form.get("password", [""])[0]
    expected = password(user)
    if not expected or not signature("check") or not secrets.compare_digest(supplied.encode(), expected.encode()):
        return render(error="账号或密码不正确。")
    payload = user + "." + str(int(time.time()) + MAX_AGE)
    response = RedirectResponse("/", status_code=303, headers=HEADERS)
    response.set_cookie(COOKIE, payload + "." + signature(payload), max_age=MAX_AGE, httponly=True, secure=True, samesite="strict")
    return response

@app.post("/logout")
def logout():
    response = RedirectResponse("/", status_code=303, headers=HEADERS)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return response

@app.get("/health")
def health():
    return {"status": "ok"}

# Authenticated persistent family media. Never expose the volume as static files.
MEDIA_ROOT = Path("/data") / "memories"
MAX_FILE = 100 * 1024 * 1024
MAX_STORAGE = 900 * 1024 * 1024
MIME_EXT = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp", "image/gif": ".gif", "video/mp4": ".mp4", "video/quicktime": ".mov", "video/webm": ".webm"}
def storage():
    # Fail closed instead of writing private files to a disposable container.
    mount = Path("/data")
    if not mount.is_mount():
        try:
            mounted = any(line.split()[4] == "/data" for line in Path("/proc/self/mountinfo").read_text().splitlines() if len(line.split()) > 4)
        except OSError:
            mounted = False
        if not mounted:
            raise HTTPException(503, "持久化存储暂未连接，请稍后重试。")
    MEDIA_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    return MEDIA_ROOT

@contextmanager
def media_db():
    db = sqlite3.connect(storage() / "media.sqlite", timeout=15)
    db.row_factory = sqlite3.Row
    try:
        db.execute("CREATE TABLE IF NOT EXISTS media (id TEXT PRIMARY KEY, album TEXT NOT NULL, filename TEXT NOT NULL, mime TEXT NOT NULL, bytes INTEGER NOT NULL, caption TEXT NOT NULL, created TEXT NOT NULL, uploader TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS media_likes (media_id TEXT NOT NULL REFERENCES media(id) ON DELETE CASCADE, username TEXT NOT NULL, created TEXT NOT NULL, PRIMARY KEY(media_id, username))")
        db.execute("CREATE TABLE IF NOT EXISTS love_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL, recipient TEXT NOT NULL, created TEXT NOT NULL, read_at TEXT)")
        db.execute("CREATE INDEX IF NOT EXISTS love_inbox_idx ON love_messages(recipient, read_at, id)")
        db.execute("CREATE INDEX IF NOT EXISTS love_sent_idx ON love_messages(sender, id)")
        db.execute("PRAGMA foreign_keys = ON")
        db.commit()
        yield db
        db.commit()
    finally:
        db.close()

def require_user(request, write=False):
    user = session_user(request)
    if not user:
        raise HTTPException(401, "请先登录。")
    if write and request.headers.get("x-oranlyu-action") != "media":
        raise HTTPException(403, "请求无效。")
    return user

def check_album(album):
    allowed = {"family", "baby", "pet"} | {"trip-" + str(t.get("id", "")) for t in family_trips() if isinstance(t, dict)}
    if album not in allowed or not re.fullmatch(r"[a-z0-9-]{1,64}", album):
        raise HTTPException(404, "相册不存在。")

def identify(head):
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis"):
            return None
        if brand == b"qt  ":
            return "video/quicktime"
        return "video/mp4"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/webm"
    return None

def media_info(row):
    data = dict(row)
    data["url"] = "/api/media/file/" + row["id"]
    return data

@app.get("/api/media")
def list_media(request: Request, album: str = ""):
    user = require_user(request)
    if album:
        check_album(album)
    with media_db() as db:
        if album:
            rows = db.execute("SELECT * FROM media WHERE album=? ORDER BY created DESC", (album,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM media ORDER BY created DESC").fetchall()
        likes = {}
        query = "SELECT l.media_id, l.username FROM media_likes l JOIN media m ON m.id=l.media_id"
        for like in db.execute(query + (" WHERE m.album=?" if album else "") + " ORDER BY l.username", (album,) if album else ()):
            likes.setdefault(like["media_id"], []).append(like["username"])
        items = []
        for row in rows:
            names = likes.get(row["id"], [])
            item = media_info(row)
            item.update({"like_count": len(names), "liked": user in names, "liked_by": names})
            items.append(item)
        return JSONResponse({"items": items}, headers=HEADERS)

@app.post("/api/media")
async def upload_media(request: Request, album: str, filename: str = "memory", caption: str = ""):
    user = require_user(request, write=True)
    check_album(album)
    root = storage()
    try:
        expected = int(request.headers.get("content-length", "0"))
    except ValueError:
        raise HTTPException(400, "文件大小无效。")
    if expected > MAX_FILE:
        raise HTTPException(413, "单个文件不能超过 100 MB。")
    file_id = secrets.token_hex(16)
    tmp = root / (file_id + ".part")
    final = None
    committed = False
    total, head = 0, bytearray()
    try:
        with tmp.open("xb") as f:
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_FILE:
                    raise HTTPException(413, "单个文件不能超过 100 MB。")
                if len(head) < 64:
                    head.extend(chunk[:64-len(head)])
                f.write(chunk)
        mime = identify(bytes(head))
        if not mime or total < 12:
            raise HTTPException(415, "仅支持 JPG、PNG、WEBP、GIF、MP4、MOV、WEBM。HEIC 请先转换为 JPG。")
        final = root / (file_id + MIME_EXT[mime])
        filename = filename.replace("\\", "/").split("/")[-1][:180] or "memory"
        caption = caption.strip()[:500]
        created = datetime.now(timezone.utc).isoformat()
        with media_db() as db:
            db.execute("BEGIN IMMEDIATE")
            used = db.execute("SELECT COALESCE(SUM(bytes), 0) FROM media").fetchone()[0]
            if used + total > MAX_STORAGE:
                raise HTTPException(507, "相册存储空间不足。")
            tmp.replace(final)
            db.execute("INSERT INTO media VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (file_id, album, filename, mime, total, caption, created, user))
            row = db.execute("SELECT * FROM media WHERE id=?", (file_id,)).fetchone()
        committed = True
        return JSONResponse(media_info(row), status_code=201, headers=HEADERS)
    except OSError:
        raise HTTPException(507, "存储写入失败，请检查剩余空间。")
    finally:
        tmp.unlink(missing_ok=True)
        if final is not None and not committed:
            final.unlink(missing_ok=True)

@app.get("/api/media/file/{file_id}")
def get_media(request: Request, file_id: str):
    require_user(request)
    if not re.fullmatch(r"[a-f0-9]{32}", file_id):
        raise HTTPException(404, "文件不存在。")
    with media_db() as db:
        row = db.execute("SELECT * FROM media WHERE id=?", (file_id,)).fetchone()
    if not row:
        raise HTTPException(404, "文件不存在。")
    path = storage() / (file_id + MIME_EXT[row["mime"]])
    if not path.is_file():
        raise HTTPException(404, "文件不存在。")
    return FileResponse(path, media_type=row["mime"], headers=HEADERS)

@app.delete("/api/media/{file_id}")
def delete_media(request: Request, file_id: str):
    require_user(request, write=True)
    if not re.fullmatch(r"[a-f0-9]{32}", file_id):
        raise HTTPException(404, "文件不存在。")
    with media_db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM media WHERE id=?", (file_id,)).fetchone()
        if not row:
            raise HTTPException(404, "文件不存在。")
        db.execute("DELETE FROM media_likes WHERE media_id=?", (file_id,))
        db.execute("DELETE FROM media WHERE id=?", (file_id,))
    (storage() / (file_id + MIME_EXT[row["mime"]])).unlink(missing_ok=True)
    return JSONResponse({"ok": True}, headers=HEADERS)

@app.put("/api/media/{file_id}/like")
def set_media_like(request: Request, file_id: str, liked: bool):
    user = require_user(request, write=True)
    if not re.fullmatch(r"[a-f0-9]{32}", file_id):
        raise HTTPException(404, "文件不存在。")
    with media_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM media WHERE id=?", (file_id,)).fetchone():
            raise HTTPException(404, "文件不存在。")
        if liked:
            db.execute("INSERT OR IGNORE INTO media_likes (media_id, username, created) VALUES (?, ?, ?)", (file_id, user, datetime.now(timezone.utc).isoformat()))
        else:
            db.execute("DELETE FROM media_likes WHERE media_id=? AND username=?", (file_id, user))
        names = [r["username"] for r in db.execute("SELECT username FROM media_likes WHERE media_id=? ORDER BY username", (file_id,))]
    return JSONResponse({"liked": user in names, "like_count": len(names), "liked_by": names}, headers=HEADERS)

# Private, one-click messages exclusively between Orange and Charon.
LOVE_PARTNER = {"orange": "charon", "charon": "orange"}

def require_love_partner(request, write=False):
    user = require_user(request, write=write)
    partner = LOVE_PARTNER.get(user)
    if not partner or not password(partner):
        raise HTTPException(403, "想念功能仅限 Orange 和 Charon。")
    return user, partner

@app.get("/api/love")
def love_inbox(request: Request):
    user, partner = require_love_partner(request)
    with media_db() as db:
        rows = db.execute("SELECT id, sender, recipient, created, read_at FROM love_messages WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) ORDER BY id DESC LIMIT 100", (user, partner, partner, user)).fetchall()
        unread = db.execute("SELECT COUNT(*) FROM love_messages WHERE recipient=? AND sender=? AND read_at IS NULL", (user, partner)).fetchone()[0]
        newest = db.execute("SELECT id, sender FROM love_messages WHERE recipient=? AND sender=? AND read_at IS NULL ORDER BY id DESC LIMIT 1", (user, partner)).fetchone()
        sent = db.execute("SELECT COUNT(*) FROM love_messages WHERE sender=? AND recipient=?", (user, partner)).fetchone()[0]
        received = db.execute("SELECT COUNT(*) FROM love_messages WHERE sender=? AND recipient=?", (partner, user)).fetchone()[0]
    return JSONResponse({"partner": partner, "messages": [dict(r) for r in rows], "unread": unread, "latest_unread": dict(newest) if newest else None, "sent": sent, "received": received}, headers=HEADERS)

@app.post("/api/love")
def send_love(request: Request, recipient: str = ""):
    user, partner = require_love_partner(request, write=True)
    if recipient and recipient != partner:
        raise HTTPException(400, "只能发送给你的专属伴侣。")
    now = datetime.now(timezone.utc)
    with media_db() as db:
        db.execute("BEGIN IMMEDIATE")
        cursor = db.execute("INSERT INTO love_messages (sender, recipient, created) VALUES (?, ?, ?)", (user, partner, now.isoformat()))
        message = dict(db.execute("SELECT * FROM love_messages WHERE id=?", (cursor.lastrowid,)).fetchone())
        sent = db.execute("SELECT COUNT(*) FROM love_messages WHERE sender=? AND recipient=?", (user, partner)).fetchone()[0]
    return JSONResponse({"message": message, "sent": sent}, status_code=201, headers=HEADERS)

@app.put("/api/love/read")
def read_love(request: Request, through: int):
    user, partner = require_love_partner(request, write=True)
    if through < 1:
        raise HTTPException(400, "消息编号无效。")
    with media_db() as db:
        db.execute("UPDATE love_messages SET read_at=? WHERE recipient=? AND sender=? AND id<=? AND read_at IS NULL", (datetime.now(timezone.utc).isoformat(), user, partner, through))
    return JSONResponse({"ok": True}, headers=HEADERS)
