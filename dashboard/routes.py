"""대시보드와 업로드 API [1-11, 1-12, 1-15].

- 상태를 바꾸는 모든 POST는 CSRF 토큰을 검증한다.
- 격리 해제·삭제는 관리자 인증이 필요하다.
- 사용자 파일명·메타데이터는 Jinja2 자동 이스케이프를 거쳐 출력한다(|safe 미사용).
- 업로드 원본은 그대로 내려주지 않는다. 미리보기는 서버가 새로 인코딩한 PNG다.
"""
import io
import json
import secrets
from typing import List

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates

import config
from database import repository
from database.db_manager import get_session
from database.models import Evaluation, Sanitization
from dashboard import presenter
from dna import dna_comparator
from lineage import lineage_graph, lineage_manager, similarity_search
from mutation_lab import mutation_manager
from sanitization import metadata_cleaner, rescan_manager
from scanner import verdict
from security import csrf_protection, upload_protection
from upload import batch_manager, upload_manager

router = APIRouter()
templates = Jinja2Templates(directory=str(config.BASE_DIR / "dashboard" / "templates"))
templates.env.filters["pretty"] = lambda value: json.dumps(value, ensure_ascii=False, indent=2, default=str)
templates.env.filters["shorttime"] = presenter.short_time
templates.env.globals.update(present=presenter.present, finding_title=presenter.finding_title,
                             strength_label=presenter.strength_label,
                             analysis_steps=presenter.analysis_steps)
basic_auth = HTTPBasic(auto_error=False)


def render(request: Request, name: str, context: dict = None, status_code: int = 200):
    token = request.cookies.get(csrf_protection.COOKIE_NAME)
    if not csrf_protection.is_valid_token(token):
        token = csrf_protection.new_token()
    ctx = {"project": config.PROJECT_NAME, "csrf_token": token, "config": config,
           "levels": presenter.security_levels(), **(context or {})}
    response = templates.TemplateResponse(request, name, ctx, status_code=status_code)
    response.set_cookie(csrf_protection.COOKIE_NAME, token, httponly=True, samesite="strict")
    return response


def require_csrf(request: Request, csrf_token: str = Form("")):
    if not csrf_protection.verify(request.cookies.get(csrf_protection.COOKIE_NAME), csrf_token):
        raise HTTPException(status_code=403, detail="CSRF 토큰 검증 실패")


def require_admin(credentials: HTTPBasicCredentials = Depends(basic_auth)) -> str:
    if not config.ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="관리자 비밀번호(ADMIN_PASSWORD)가 설정되지 않아 관리자 기능이 꺼져 있습니다.")
    ok = credentials is not None and secrets.compare_digest(
        credentials.username.encode(), config.ADMIN_USERNAME.encode()) and secrets.compare_digest(
        credentials.password.encode(), config.ADMIN_PASSWORD.encode())
    if not ok:
        raise HTTPException(status_code=401, detail="관리자 인증 필요", headers={"WWW-Authenticate": "Basic"})
    return credentials.username


def _upload_or_404(session, upload_id: int):
    upload = repository.get_upload(session, upload_id)
    if upload is None:
        raise HTTPException(status_code=404, detail="업로드를 찾을 수 없습니다.")
    return upload


def _open_image(upload):
    """미리보기용으로 저장 원본을 연다. 격리·거부·삭제된 파일은 열지 않는다."""
    from PIL import Image
    if upload.location != "uploads" or upload.format not in config.ALLOWED_FORMATS:
        raise HTTPException(status_code=404, detail="미리보기를 제공할 수 없는 파일입니다.")
    try:
        im = Image.open(io.BytesIO(upload_manager.read_bytes(upload)))
        if im.width * im.height > config.MAX_IMAGE_PIXELS:
            raise ValueError("pixel limit")
        return im
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=404, detail="이미지를 디코딩할 수 없습니다.")


def _png_response(im, max_side: int = 512) -> Response:
    im = im.convert("RGBA")
    im.thumbnail((max_side, max_side))
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@router.get("/")
def index(request: Request, session=Depends(get_session)):
    return render(request, "index.html", {"scans": repository.list_scans(session, limit=20),
                                          "health": presenter.engine_health()})


@router.post("/scan", dependencies=[Depends(require_csrf)])
async def scan(request: Request, files: List[UploadFile] = File(default=[]),
               scan_sensitivity: str = Form(""), session=Depends(get_session)):
    sens = verdict.validate_sensitivity(scan_sensitivity)       # 잘못된 값은 422 + 허용 목록
    files = [f for f in files if f.filename]
    try:
        batch_manager.validate_file_count(len(files))            # 파일을 읽기 전에 개수부터 확인
    except batch_manager.BatchLimitError as exc:
        return render(request, "index.html", {"error": str(exc), "health": presenter.engine_health(),
                                              "scans": repository.list_scans(session, limit=20)}, 400)
    payload = []
    for f in files:
        try:
            data = await upload_protection.read_limited(f)
        except upload_protection.UploadTooLarge:
            data = None
        payload.append((f.filename, f.content_type, data))
    outcomes = upload_manager.process_batch(session, payload, sens)
    return render(request, "results.html", {"outcomes": outcomes, "sensitivity": sens})


@router.get("/scans/{scan_id}")
def scan_report(scan_id: int, request: Request, session=Depends(get_session)):
    from database.models import Scan
    scan_row = session.get(Scan, scan_id)
    if scan_row is None:
        raise HTTPException(status_code=404, detail="검사 기록을 찾을 수 없습니다.")
    upload = repository.get_upload(session, scan_row.upload_id) if scan_row.upload_id else None
    return render(request, "report.html", {"scan": scan_row, "upload": upload, "detail": scan_row.detail or {}})


@router.get("/scans/{scan_id}/report.json")
def scan_report_json(scan_id: int, session=Depends(get_session)):
    from database.models import Scan
    s = session.get(Scan, scan_id)
    if s is None:
        raise HTTPException(status_code=404, detail="검사 기록을 찾을 수 없습니다.")
    return JSONResponse({
        "project": config.PROJECT_NAME, "scan_id": s.id, "upload_id": s.upload_id, "file_name": s.file_name,
        "final_verdict": s.final_verdict, "risk_severity": s.risk_severity,
        "scan_sensitivity": s.scan_sensitivity, "raw_findings": s.raw_findings,
        "selected_findings": s.selected_findings, "reference_findings": s.reference_findings,
        "engine_results": s.engine_results, "dna": s.dna, "detail": s.detail,
        "scan_started_at": s.scan_started_at, "scan_finished_at": s.scan_finished_at})


def _uploads_page(request, session, q="", fmt="", verdict_name="", notice=None, status_code=200):
    fmt = fmt if fmt in config.ALLOWED_FORMATS else ""
    verdict_name = verdict_name if verdict_name in verdict.VERDICT_PRIORITY else ""
    rows = repository.search_uploads(session, q, fmt, verdict_name)
    return render(request, "uploads.html", {
        "rows": rows, "q": (q or "")[:200], "fmt": fmt, "verdict_name": verdict_name, "notice": notice,
        "verdicts": verdict.VERDICT_PRIORITY, "formats": sorted(config.ALLOWED_FORMATS),
        "filtered": bool(q or fmt or verdict_name)}, status_code)


@router.get("/uploads")
def uploads(request: Request, q: str = "", fmt: str = "", verdict_name: str = "", session=Depends(get_session)):
    return _uploads_page(request, session, q, fmt, verdict_name)


@router.post("/admin/uploads/delete", dependencies=[Depends(require_csrf)])
def admin_delete_history(request: Request, ids: List[int] = Form(default=[]), only: str = Form(""),
                         admin: str = Depends(require_admin), session=Depends(get_session)):
    """업로드 내역 삭제(관리자 인증 필요). only가 있으면 그 한 건만, 없으면 체크한 ids를 지운다."""
    targets = [int(only)] if only.isdigit() else ids
    deleted = 0
    for upload_id in targets[:500]:
        upload = repository.get_upload(session, upload_id)
        if upload is not None:
            upload_manager.purge(session, upload)
            repository.audit(session, admin, "delete_history", upload_id, "성공")
            deleted += 1
    notice = f"업로드 내역 {deleted}건을 삭제했습니다." if deleted else "삭제할 내역을 선택하지 않았습니다."
    return _uploads_page(request, session, notice=notice)


@router.get("/uploads/{upload_id}")
def upload_detail(upload_id: int, request: Request, session=Depends(get_session)):
    upload = _upload_or_404(session, upload_id)
    graph = lineage_graph.build_graph(session, upload) if config.ENABLE_LINEAGE else {"nodes": [], "edges": []}
    sanitizations = session.query(Sanitization).filter(Sanitization.original_id == upload_id).all()
    return render(request, "upload_detail.html", {
        "upload": upload, "scans": repository.list_scans(session, upload_id),
        "graph": graph, "mutations": lineage_manager.mutation_history(session, upload_id),
        "duplicates": similarity_search.exact_duplicates(session, upload),
        "sanitizations": sanitizations, "mutation_types": sorted(mutation_manager.EXPECTED_FINDINGS),
        "policies": metadata_cleaner.POLICIES})


@router.post("/uploads/{upload_id}/rescan", dependencies=[Depends(require_csrf)])
def rescan(upload_id: int, request: Request, scan_sensitivity: str = Form(""), session=Depends(get_session)):
    sens = verdict.validate_sensitivity(scan_sensitivity)
    upload = _upload_or_404(session, upload_id)
    try:
        scan_row, result = upload_manager.scan_upload(session, upload, sens)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return render(request, "results.html", {
        "outcomes": [{"upload": upload, "scan": scan_row, "result": result, "duplicate": False}],
        "sensitivity": sens})


@router.post("/uploads/{upload_id}/mutate", dependencies=[Depends(require_csrf)])
def mutate(upload_id: int, request: Request, mutation_type: str = Form(...), text: str = Form(""),
           mode: str = Form(""), session=Depends(get_session)):
    upload = _upload_or_404(session, upload_id)
    params = {k: v for k, v in (("text", text), ("mode", mode)) if v}
    try:
        made = mutation_manager.create_mutation(session, upload, mutation_type, params)
    except (mutation_manager.MutationError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return render(request, "results.html", {
        "outcomes": [{"upload": made["child"], "scan": made["scan"], "result": made["result"],
                      "duplicate": False}],
        "sensitivity": made["result"]["scan_sensitivity"],
        "notice": f"무해한 변형 샘플({mutation_type})을 만들었습니다. 라벨은 benign_mutation이며 "
                  f"탐지되더라도 악성코드로 집계하지 않습니다."})


@router.post("/uploads/{upload_id}/sanitize", dependencies=[Depends(require_csrf)])
def sanitize(upload_id: int, request: Request, policy: str = Form(""), session=Depends(get_session)):
    upload = _upload_or_404(session, upload_id)
    try:
        done = rescan_manager.sanitize(session, upload, policy or None)
    except (rescan_manager.SanitizationError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return render(request, "sanitize.html", {"original": upload, **done})


@router.get("/uploads/{upload_id}/preview.png")
def preview(upload_id: int, session=Depends(get_session)):
    return _png_response(_open_image(_upload_or_404(session, upload_id)))


@router.get("/uploads/{upload_id}/frames/{frame_index}.png")
def frame_preview(upload_id: int, frame_index: int, session=Depends(get_session)):
    im = _open_image(_upload_or_404(session, upload_id))
    if frame_index < 0 or frame_index >= config.MAX_GIF_FRAMES:
        raise HTTPException(status_code=404, detail="프레임 번호가 범위를 벗어났습니다.")
    try:
        im.seek(frame_index)          # 프레임 번호는 0부터 시작
    except EOFError:
        raise HTTPException(status_code=404, detail="해당 프레임이 없습니다.")
    return _png_response(im, 256)


@router.get("/uploads/{upload_id}/lsb-map.png")
def lsb_map(upload_id: int, session=Depends(get_session)):
    from scanner import color_dna_analyzer
    return _png_response(color_dna_analyzer.lsb_plane_image(_open_image(_upload_or_404(session, upload_id))))


@router.get("/uploads/{upload_id}/lineage.png")
def lineage_png(upload_id: int, session=Depends(get_session)):
    graph = lineage_graph.build_graph(session, _upload_or_404(session, upload_id))
    return Response(content=lineage_graph.render_png(graph), media_type="image/png")


@router.get("/compare")
def compare(request: Request, a: int, b: int, session=Depends(get_session)):
    ua, ub = _upload_or_404(session, a), _upload_or_404(session, b)
    sa, sb = repository.latest_scan(session, a), repository.latest_scan(session, b)
    comparison = dna_comparator.compare((sa.dna if sa else None) or {}, (sb.dna if sb else None) or {})
    pixels = None
    try:
        pixels = dna_comparator.pixel_diff(_open_image(ua), _open_image(ub))
    except HTTPException:
        pass
    return render(request, "compare.html", {"a": ua, "b": ub, "comparison": comparison, "pixels": pixels})


@router.get("/compare/diff-map.png")
def compare_diff_map(a: int, b: int, session=Depends(get_session)):
    png = dna_comparator.pixel_diff_map(_open_image(_upload_or_404(session, a)),
                                        _open_image(_upload_or_404(session, b)))
    if png is None:
        raise HTTPException(status_code=404, detail="크기가 달라 픽셀 차이 지도를 만들 수 없습니다.")
    return Response(content=png, media_type="image/png")


def _sample_index() -> list:
    path = config.BASE_DIR / "samples" / "index.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


def _sample_entry(name: str) -> dict:
    """index.json에 등록된 이름만 허용한다(사용자 입력을 경로로 직접 쓰지 않는다)."""
    for entry in _sample_index():
        if entry["file"] == name:
            return entry
    raise HTTPException(status_code=404, detail="등록되지 않은 예시 파일입니다.")


@router.get("/samples")
def samples(request: Request):
    groups = {}
    for entry in _sample_index():
        groups.setdefault(entry["group_title"], []).append(entry)
    return render(request, "samples.html", {"groups": groups})


@router.get("/samples/file")
def sample_file(name: str, download: int = 0):
    from fastapi.responses import FileResponse
    entry = _sample_entry(name)
    if entry["kind"] == "engine_test":
        raise HTTPException(status_code=404, detail="백신 연동 테스트 파일은 내려받기를 제공하지 않습니다.")
    path = config.BASE_DIR / "samples" / entry["file"]
    base = path.name
    kwargs = {"filename": base} if download else {}
    # 실제 형식과 무관하게 이미지로 해석되지 않도록 내려받기는 일반 바이너리로 보낸다
    media = "application/octet-stream" if download else ("image/gif" if entry["group"] == "gif" else "image/png")
    return FileResponse(str(path), media_type=media, **kwargs)


@router.post("/samples/scan", dependencies=[Depends(require_csrf)])
def sample_scan(request: Request, name: str = Form(...), scan_sensitivity: str = Form(""),
                session=Depends(get_session)):
    sens = verdict.validate_sensitivity(scan_sensitivity)
    entry = _sample_entry(name)
    path = config.BASE_DIR / "samples" / entry["file"]
    outcomes = upload_manager.process_batch(
        session, [(entry.get("upload_name") or path.name, None, path.read_bytes())], sens)
    return render(request, "results.html", {
        "outcomes": outcomes, "sensitivity": sens,
        "notice": f"예시 파일 검사: {entry['description']}"})


@router.get("/evaluation")
def evaluation(request: Request, session=Depends(get_session)):
    from evaluation import metrics
    rows = session.query(Evaluation).order_by(Evaluation.id.desc()).limit(50).all()
    return render(request, "evaluation.html", {"rows": rows, "show": metrics.display})


@router.post("/admin/uploads/{upload_id}/release", dependencies=[Depends(require_csrf)])
def admin_release(upload_id: int, request: Request, admin: str = Depends(require_admin),
                  session=Depends(get_session)):
    upload = _upload_or_404(session, upload_id)
    ok = upload_manager.release(session, upload)
    repository.audit(session, admin, "release_quarantine", upload_id, "성공" if ok else "대상 아님")
    return render(request, "message.html", {"message": "격리를 해제했습니다." if ok else "격리 상태가 아닙니다.",
                                            "upload": upload})


@router.post("/admin/uploads/{upload_id}/delete", dependencies=[Depends(require_csrf)])
def admin_delete(upload_id: int, request: Request, admin: str = Depends(require_admin),
                 session=Depends(get_session)):
    upload = _upload_or_404(session, upload_id)
    ok = upload_manager.delete_file(session, upload)
    repository.audit(session, admin, "delete_file", upload_id, "성공" if ok else "저장 파일 없음")
    return render(request, "message.html", {"message": "저장 파일을 삭제했습니다(검사 이력은 보존)." if ok
                                            else "삭제할 저장 파일이 없습니다.", "upload": upload})
