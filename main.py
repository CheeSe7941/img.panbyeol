"""img.panbyeol — 이미지·GIF 보안 포렌식 웹 애플리케이션.

실행(PyCharm 또는 터미널):  python main.py   →  http://127.0.0.1:8000
로컬 개발 서버로만 실행한다. 정적 공개 경로는 dashboard/static 뿐이며 업로드 원본은 공개되지 않는다.
"""
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

import config
from dashboard.routes import router
from database import db_manager
from scanner.verdict import InvalidSensitivity
from security import upload_protection, xss_protection

app = FastAPI(title=config.PROJECT_NAME, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(config.BASE_DIR / "dashboard" / "static")), name="static")
app.include_router(router)


@app.on_event("startup")
def _startup():
    for folder in (config.UPLOAD_DIR, config.QUARANTINE_DIR, config.REPORT_DIR):
        config.resolve_path(folder).mkdir(parents=True, exist_ok=True)
    db_manager.init_db()


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > upload_protection.max_request_bytes():
        return PlainTextResponse("요청 본문이 허용 크기를 초과했습니다.", status_code=413)
    response = await call_next(request)
    for name, value in xss_protection.SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


@app.exception_handler(InvalidSensitivity)
async def invalid_sensitivity(request: Request, exc: InvalidSensitivity):
    return JSONResponse(status_code=422, content={"error": "invalid_scan_sensitivity", "allowed": exc.allowed})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=config.APP_HOST, port=config.APP_PORT, reload=False)
