from pathlib import Path
import os, json, time, hmac, hashlib, secrets
from urllib.parse import parse_qs
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse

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
    return os.environ.get({"orange": "ORANGE_PASSWORD", "family": "PARTNER_PASSWORD"}.get(user, "_UNUSED"), "")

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
