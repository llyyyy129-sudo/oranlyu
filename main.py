from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse

app = FastAPI(title="OranLyu", docs_url=None, redoc_url=None, openapi_url=None)

@app.get("/", include_in_schema=False)
def home():
    return FileResponse(Path(__file__).resolve().parent / "index.html", media_type="text/html; charset=utf-8")

@app.get("/health")
def health():
    return {"status": "ok"}
