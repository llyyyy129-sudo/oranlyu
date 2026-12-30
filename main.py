from pathlib import Path
import os, json, time, hmac, hashlib, secrets, sqlite3, re, base64, binascii
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse, Response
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

@app.get("/midnight-fireworks-2027.mp3", include_in_schema=False)
def midnight_fireworks_2027():
    return FileResponse(ROOT / "midnight-fireworks-2027.mp3", media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff", "X-Robots-Tag": "noindex, nofollow"})

@app.get("/newyear-2027.mp3", include_in_schema=False)
def newyear_2027_music():
    return FileResponse(ROOT / "newyear-2027.mp3", media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff", "X-Robots-Tag": "noindex, nofollow"})

@app.get("/holiday-christmas.mp3", include_in_schema=False)
def holiday_music():
    return FileResponse(ROOT / "holiday-christmas.mp3", media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff", "X-Robots-Tag": "noindex, nofollow"})

@app.get("/private/eve-greeting-photo", include_in_schema=False)
def eve_greeting_photo(request: Request):
    private_headers = {**HEADERS, "Cache-Control": "private, no-store", "Vary": "Cookie"}
    if not session_user(request) or datetime.now(timezone(timedelta(hours=8))).strftime("%m-%d") != "12-24":
        return Response(status_code=404, headers=private_headers)
    try:
        chunks = [os.environ.get(f"EVE_GREETING_PHOTO_{i:02d}", "") for i in range(1, 13)]
        if not all(chunks):
            return Response(status_code=503, headers=private_headers)
        photo = base64.b64decode("".join(chunks), validate=True)
        if len(photo) != 266696 or hashlib.sha256(photo).hexdigest() != "313a18a3b0c7440a9f9617993e5e726a0952b92379bbc4558e44d9140b42cc1c":
            return Response(status_code=503, headers=private_headers)
        return Response(photo, media_type="image/webp", headers=private_headers)
    except (ValueError, binascii.Error):
        return Response(status_code=503, headers=private_headers)

@app.get("/")
def home(request: Request):
    user = session_user(request)
    if not user:
        return render()
    return render({"names": os.environ.get("FAMILY_NAMES", "我们"), "baby": os.environ.get("BABY_NAME", "宝宝"), "pet": os.environ.get("PET_NAME", "我们的伙伴"), "met": os.environ.get("MET_DATE", ""), "love": os.environ.get("LOVE_DATE", ""), "birth": os.environ.get("BIRTH_DATE", ""), "user": user, "trips": family_trips(), "partner_birthday": os.environ.get("PARTNER_BIRTHDAY", "") if user in ("orange", "charon") else ""})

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
        db.execute("CREATE TABLE IF NOT EXISTS romance_items (id TEXT PRIMARY KEY, kind TEXT NOT NULL, author TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, unlock_date TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, completed TEXT, extra TEXT NOT NULL DEFAULT '{}')")
        db.execute("CREATE TABLE IF NOT EXISTS romance_files (id TEXT PRIMARY KEY, item_id TEXT NOT NULL REFERENCES romance_items(id) ON DELETE CASCADE, filename TEXT NOT NULL, mime TEXT NOT NULL, bytes INTEGER NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS romance_events (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, created TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS romance_seen (username TEXT PRIMARY KEY, event_id INTEGER NOT NULL)")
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
            used = db.execute("SELECT COALESCE(SUM(bytes), 0) FROM media").fetchone()[0] + db.execute("SELECT COALESCE(SUM(bytes),0) FROM romance_files").fetchone()[0]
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
        cutoff = (now - timedelta(seconds=60)).isoformat()
        opposite = db.execute("SELECT 1 FROM love_messages WHERE sender=? AND recipient=? AND created>=? LIMIT 1", (partner, user, cutoff)).fetchone()
        recent_match = db.execute("SELECT 1 FROM romance_events WHERE kind='match' AND created>=? LIMIT 1", (cutoff,)).fetchone()
        if opposite and not recent_match:
            db.execute("INSERT INTO romance_events(kind,actor,target,created) VALUES ('match',?,?,?)", (user, partner, now.isoformat()))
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

# Shared romance workspace, separate from the family photo library.
from urllib.parse import urlsplit
ROMANCE_KINDS = {"letter", "capsule", "gift", "wish", "travel", "song"}
SEALED_KINDS = {"capsule", "gift"}
CHINA_TZ = timezone(timedelta(hours=8))
def romance_today():
    return datetime.now(CHINA_TZ).date().isoformat()
def romance_now():
    return datetime.now(timezone.utc).isoformat()
def can_open_item(row, user):
    return row["kind"] not in SEALED_KINDS or row["author"] == user or row["unlock_date"] <= romance_today()
def romance_item(row, db, user):
    item = dict(row)
    item["locked"] = not can_open_item(row, user)
    if item["locked"]:
        item["body"] = ""
        item["extra"] = {}
        item["files"] = []
    else:
        item["extra"] = json.loads(row["extra"])
        item["files"] = [dict(f) | {"url": "/api/romance/file/" + f["id"]} for f in db.execute("SELECT * FROM romance_files WHERE item_id=?", (row["id"],))]
    return item
def romance_row(db, item_id):
    row = db.execute("SELECT * FROM romance_items WHERE id=?", (item_id,)).fetchone()
    if not row:
        raise HTTPException(404, "回忆不存在。")
    return row
def event_add(db, kind, actor, target):
    db.execute("INSERT INTO romance_events(kind,actor,target,created) VALUES (?,?,?,?)", (kind,actor,target,romance_now()))

@app.get("/api/romance")
def romance_state(request: Request):
    user, partner = require_love_partner(request)
    with media_db() as db:
        items = [romance_item(r, db, user) for r in db.execute("SELECT * FROM romance_items ORDER BY created DESC")]
        hearts = db.execute("SELECT COUNT(*) FROM love_messages WHERE (sender='orange' AND recipient='charon') OR (sender='charon' AND recipient='orange')").fetchone()[0]
        likes = db.execute("SELECT COUNT(*) FROM media_likes WHERE username IN ('orange','charon')").fetchone()[0]
        wishes = db.execute("SELECT COUNT(*) FROM romance_items WHERE kind='wish' AND completed IS NOT NULL").fetchone()[0]
        matches = db.execute("SELECT COUNT(*) FROM romance_events WHERE kind='match'").fetchone()[0]
        events = [dict(r) for r in db.execute("SELECT * FROM romance_events WHERE actor=? OR target=? ORDER BY id DESC LIMIT 100", (user,user))]
        return JSONResponse({"items":items,"hearts":hearts,"likes":likes,"wishes":wishes,"matches":matches,"events":events,"today":romance_today()},headers=HEADERS)

@app.get("/api/romance/pulse")
def romance_pulse(request: Request):
    user, partner = require_love_partner(request)
    with media_db() as db:
        seen = db.execute("SELECT event_id FROM romance_seen WHERE username=?", (user,)).fetchone()
        last = seen[0] if seen else 0
        rows = db.execute("SELECT * FROM romance_events WHERE id>? AND (target=? OR kind='match') ORDER BY id LIMIT 100", (last,user)).fetchall()
        return JSONResponse({"events":[dict(r) for r in rows]},headers=HEADERS)
@app.put("/api/romance/seen")
def romance_seen(request: Request, through: int):
    user, partner = require_love_partner(request, write=True)
    with media_db() as db:
        maximum = db.execute("SELECT COALESCE(MAX(id),0) FROM romance_events WHERE target=? OR kind='match'", (user,)).fetchone()[0]
        through = max(0,min(through,maximum))
        db.execute("INSERT INTO romance_seen(username,event_id) VALUES (?,?) ON CONFLICT(username) DO UPDATE SET event_id=MAX(event_id,excluded.event_id)", (user,through))
    return JSONResponse({"ok":True},headers=HEADERS)
@app.post("/api/romance/signal")
def romance_signal(request: Request, kind: str):
    user, partner = require_love_partner(request,write=True)
    if kind not in ("kiss","hug"):
        raise HTTPException(400,"未知互动。")
    with media_db() as db:
        event_add(db,kind,user,partner)
    return JSONResponse({"ok":True},headers=HEADERS)

@app.post("/api/romance/item")
async def romance_create(request: Request):
    user, partner = require_love_partner(request,write=True)
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw)>32768:
            raise HTTPException(413,"文字内容过长。")
    try:
        data = json.loads(raw)
        kind = data.get("kind")
        title = str(data.get("title","")).strip()[:160]
        body = str(data.get("body","")).strip()[:8000]
        unlock = str(data.get("unlock_date","")).strip()
        extra = data.get("extra") or {}
        if not isinstance(extra,dict) or kind not in ROMANCE_KINDS or not title:
            raise ValueError()
        if kind in SEALED_KINDS:
            if datetime.strptime(unlock,"%Y-%m-%d").date().isoformat()!=unlock or unlock<=romance_today():
                raise ValueError("请选择未来的解锁日期。")
        else:
            unlock=""
        if kind=="song":
            url = str(extra.get("url","")).strip()
            if url and (len(url)>2048 or urlsplit(url).scheme!="https" or not urlsplit(url).hostname):
                raise ValueError("歌曲链接必须为 HTTPS。")
            extra={"url":url,"artist":str(extra.get("artist",""))[:160]}
        elif kind=="travel":
            country=str(extra.get("country","")).strip()[:100]
            lat,lon=extra.get("lat"),extra.get("lon")
            if lat is not None or lon is not None:
                lat,lon=float(lat),float(lon)
                if not (-60<=lat<=83 and -180<=lon<=180):
                    raise ValueError("经纬度无效。")
            extra={"country":country,"lat":lat,"lon":lon}
        else:
            extra={}
    except (ValueError,TypeError,AttributeError,OverflowError) as exc:
        raise HTTPException(400,str(exc) or "请检查填写内容。")
    item_id=secrets.token_hex(16)
    with media_db() as db:
        db.execute("INSERT INTO romance_items(id,kind,author,title,body,unlock_date,created,extra) VALUES (?,?,?,?,?,?,?,?)",(item_id,kind,user,title,body,unlock,romance_now(),json.dumps(extra,ensure_ascii=False)))
        if kind in ("letter","capsule","gift"):
            event_add(db,kind,user,partner)
        item=romance_item(romance_row(db,item_id),db,user)
    return JSONResponse(item,status_code=201,headers=HEADERS)

@app.put("/api/romance/item/{item_id}/complete")
def romance_complete(request: Request, item_id: str, done: bool):
    user,partner=require_love_partner(request,write=True)
    with media_db() as db:
        row=romance_row(db,item_id)
        if row["kind"] not in ("wish","travel"):
            raise HTTPException(400,"此回忆不能标记完成。")
        db.execute("UPDATE romance_items SET completed=? WHERE id=?",(romance_now() if done else None,item_id))
        return JSONResponse(romance_item(romance_row(db,item_id),db,user),headers=HEADERS)

@app.post("/api/romance/item/{item_id}/file")
async def romance_upload(request: Request,item_id: str,filename: str="memory"):
    user,partner=require_love_partner(request,write=True)
    with media_db() as db:
        row=romance_row(db,item_id)
        if row["kind"] in ("song","travel") or (row["kind"]!="wish" and row["author"]!=user):
            raise HTTPException(403,"不能向此回忆添加附件。")
    root=storage(); fid=secrets.token_hex(16); tmp=root/(fid+".part"); final=None; committed=False; size=0; head=bytearray()
    try:
        with tmp.open("xb") as f:
            async for chunk in request.stream():
                size+=len(chunk)
                if size>MAX_FILE:
                    raise HTTPException(413,"单个附件不能超过100 MB。")
                if len(head)<64:
                    head.extend(chunk[:64-len(head)])
                f.write(chunk)
        mime=identify(bytes(head))
        if not mime or size<12:
            raise HTTPException(415,"请选择支持的图片或视频。")
        final=root/(fid+MIME_EXT[mime])
        filename=filename.replace("\\","/").split("/")[-1][:180] or "memory"
        with media_db() as db:
            db.execute("BEGIN IMMEDIATE")
            row=romance_row(db,item_id)
            if row["kind"] in ("song","travel") or (row["kind"]!="wish" and row["author"]!=user):
                raise HTTPException(403,"无权添加附件。")
            used=db.execute("SELECT COALESCE(SUM(bytes),0) FROM media").fetchone()[0]+db.execute("SELECT COALESCE(SUM(bytes),0) FROM romance_files").fetchone()[0]
            if used+size>MAX_STORAGE:
                raise HTTPException(507,"存储空间不足。")
            tmp.replace(final)
            db.execute("INSERT INTO romance_files VALUES (?,?,?,?,?)",(fid,item_id,filename,mime,size))
        committed=True
        return JSONResponse({"ok":True},status_code=201,headers=HEADERS)
    except OSError:
        raise HTTPException(507,"附件写入失败。")
    finally:
        tmp.unlink(missing_ok=True)
        if final and not committed:
            final.unlink(missing_ok=True)

@app.get("/api/romance/file/{file_id}")
def romance_file(request: Request,file_id: str):
    user,partner=require_love_partner(request)
    with media_db() as db:
        f=db.execute("SELECT * FROM romance_files WHERE id=?",(file_id,)).fetchone()
        if not f or not can_open_item(romance_row(db,f["item_id"]),user):
            raise HTTPException(404,"附件尚不可查看。")
        path=storage()/(f["id"]+MIME_EXT[f["mime"]])
    if not path.is_file():
        raise HTTPException(404,"附件不存在。")
    return FileResponse(path,media_type=f["mime"],headers=HEADERS)

# Birthday film is private, persistent and never committed to the public repository.
BIRTHDAY_STORY_MAX=20*1024*1024
def birthday_story_access(request, write=False):
    user=require_user(request, write=write)
    if user not in ("orange","charon") or (write and user!="orange"):
        raise HTTPException(403,"无权访问生日故事。")
    return user

@app.get("/api/birthday-story/status")
def birthday_story_status(request: Request):
    birthday_story_access(request)
    return JSONResponse({"ready":(storage()/"birthday-story.mp4").is_file()},headers=HEADERS)

@app.get("/api/birthday-story/video")
def birthday_story_video(request: Request):
    birthday_story_access(request)
    path=storage()/"birthday-story.mp4"
    if not path.is_file():
        raise HTTPException(404,"生日故事尚未上传。")
    return FileResponse(path,media_type="video/mp4",headers=HEADERS)

@app.post("/api/birthday-story/video")
async def birthday_story_upload(request: Request):
    birthday_story_access(request,write=True)
    root=storage()
    temp=root/("birthday-"+secrets.token_hex(12)+".part")
    dest=root/"birthday-story.mp4"
    size=0
    first=bytearray()
    try:
        with temp.open("xb") as f:
            async for chunk in request.stream():
                size+=len(chunk)
                if size>BIRTHDAY_STORY_MAX:
                    raise HTTPException(413,"视频不能超过20 MB。")
                if len(first)<64:
                    first.extend(chunk[:64-len(first)])
                f.write(chunk)
        if size<32 or first[4:8]!=b"ftyp" or identify(bytes(first))!="video/mp4":
            raise HTTPException(415,"请选择 MP4 生日视频。")
        with media_db() as db:
            db.execute("BEGIN IMMEDIATE")
            used=db.execute("SELECT COALESCE(SUM(bytes),0) FROM media").fetchone()[0]+db.execute("SELECT COALESCE(SUM(bytes),0) FROM romance_files").fetchone()[0]
            if used+size>MAX_STORAGE:
                raise HTTPException(507,"存储空间不足。")
            temp.replace(dest)
        return JSONResponse({"ready":True},status_code=201,headers=HEADERS)
    except OSError:
        raise HTTPException(507,"视频保存失败。")
    finally:
        temp.unlink(missing_ok=True)
