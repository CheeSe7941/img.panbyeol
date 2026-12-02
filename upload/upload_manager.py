"""업로드 저장·중복 식별·검사 실행 [1-2, 1-12].

- 저장 파일명은 서버가 만든 UUID이고 저장 위치는 웹 공개 디렉터리 밖(storage/)이다.
- 원본은 읽기 전용으로 보존하고 덮어쓰지 않는다.
- 중복은 SHA-256으로 식별한다. 중복이라는 이유로 판정을 바꾸지 않는다.
"""
import json
import os
import shutil

import config
from database import repository
from database.models import Upload
from dna import binary_dna
from scanner import admission, pipeline, verdict
from scanner.findings import make_finding
from security import filename_validator, path_protection
from upload import batch_manager, file_validator


def _dir_for(location: str):
    base = config.QUARANTINE_DIR if location == "quarantine" else config.UPLOAD_DIR
    path = config.resolve_path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


def stored_path(upload):
    """저장된 원본 경로. 저장하지 않았거나 삭제된 파일이면 None."""
    if not upload.stored_name or upload.location not in ("uploads", "quarantine"):
        return None
    path = path_protection.safe_join(_dir_for(upload.location), upload.stored_name)
    return path if path.is_file() else None


def read_bytes(upload) -> bytes:
    path = stored_path(upload)
    if path is None:
        raise FileNotFoundError("저장된 원본이 없습니다(거부·삭제된 파일).")
    return path.read_bytes()


def store_bytes(session, data: bytes, original_name: str, mime: str = None,
                source: str = "upload", force_new_row: bool = False, keep_file: bool = True):
    """바이트를 저장하고 (Upload, 중복 여부)를 돌려준다.

    허용 형식(PNG·JPEG·GIF) 시그니처가 아닌 파일은 디스크에 저장하지 않고 기록만 남긴다.
    """
    sha = binary_dna.sha256_hex(data)
    name = filename_validator.display_name(original_name)
    existing = repository.first_upload_by_sha256(session, sha)
    if existing is not None and not force_new_row:
        return existing, True

    signature = file_validator.sniff_signature(data)
    upload = Upload(original_name=name, format=signature, size=len(data), sha256=sha,
                    declared_mime=(mime or "")[:100], source=source)
    if existing is not None:
        upload.duplicate_of = existing.id
        upload.stored_name, upload.location = existing.stored_name, existing.location
    elif signature in config.ALLOWED_FORMATS and keep_file:
        upload.stored_name = path_protection.new_stored_name(file_validator.FORMAT_EXTENSIONS[signature])
        upload.location = "uploads"
        path = path_protection.safe_join(_dir_for("uploads"), upload.stored_name)
        with open(path, "xb") as fh:      # 'x': 기존 파일을 절대 덮어쓰지 않는다
            fh.write(data)
        os.chmod(path, 0o444)             # 원본 읽기 전용 보존
    else:
        upload.location = "rejected"
    session.add(upload)
    session.flush()
    return upload, existing is not None


def write_report(scan, result: dict):
    """보고서를 원본과 별도 위치(reports/)에 JSON으로 저장한다 [1-11-6]."""
    report_dir = config.resolve_path(config.REPORT_DIR)
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"scan_{int(scan.id)}.json"
    body = {"project": config.PROJECT_NAME, "scan_id": scan.id, "upload_id": scan.upload_id, **result}
    path.write_text(json.dumps(body, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return path


def quarantine(session, upload) -> bool:
    """원본을 격리 디렉터리로 옮긴다(같은 파일을 가리키는 중복 기록 포함)."""
    src = stored_path(upload)
    if src is None or upload.location != "uploads":
        return False
    dst = path_protection.safe_join(_dir_for("quarantine"), upload.stored_name)
    shutil.move(str(src), str(dst))
    for row in session.query(Upload).filter(Upload.stored_name == upload.stored_name):
        row.location = "quarantine"
    return True


def release(session, upload) -> bool:
    """격리 해제 (관리자 전용 기능에서만 호출한다)."""
    src = stored_path(upload)
    if src is None or upload.location != "quarantine":
        return False
    dst = path_protection.safe_join(_dir_for("uploads"), upload.stored_name)
    shutil.move(str(src), str(dst))
    for row in session.query(Upload).filter(Upload.stored_name == upload.stored_name):
        row.location = "uploads"
    return True


def delete_file(session, upload) -> bool:
    """저장 파일 삭제 (관리자 전용). 검사 이력은 남긴다."""
    path = stored_path(upload)
    if path is None:
        return False
    os.chmod(path, 0o644)
    path.unlink()
    for row in session.query(Upload).filter(Upload.stored_name == upload.stored_name):
        row.location = "deleted"
    return True


def purge(session, upload) -> bool:
    """업로드 내역을 완전히 지운다(관리자 전용): 기록, 보고서 파일, 다른 기록이 쓰지 않는 저장 원본."""
    path = stored_path(upload)
    shared = upload.stored_name and session.query(Upload).filter(
        Upload.stored_name == upload.stored_name, Upload.id != upload.id).count() > 0
    scan_ids = repository.delete_upload_records(session, upload)
    report_dir = config.resolve_path(config.REPORT_DIR)
    for scan_id in scan_ids:
        report = report_dir / f"scan_{int(scan_id)}.json"
        if report.is_file():
            report.unlink()
    if path is not None and not shared:
        os.chmod(path, 0o644)
        path.unlink()
    return True


def _record(session, upload, result: dict, duplicate_of: int = None, decision: dict = None):
    """분석 결과에 허용 정책 결과를 붙여 저장하고 보고서를 쓴다."""
    if duplicate_of is not None:
        info = make_finding("duplicate_file", location="file",
                            evidence={"sha256": upload.sha256, "first_upload_id": duplicate_of}).to_dict()
        result["raw_findings"].append(info)
        result["reference_findings"].append(info)
        result["duplicate_of"] = duplicate_of
    result["admission"] = decision or admission.decide(result)
    scan = repository.save_scan(session, upload, result)
    if upload is not None and result["final_verdict"] == verdict.MALWARE and quarantine(session, upload):
        repository.audit(session, "system", "quarantine", upload.id, "확정 탐지로 자동 격리")
    write_report(scan, result)
    return scan


def scan_upload(session, upload, sensitivity=None, engines=None, data: bytes = None,
                filename: str = None, mime: str = None, duplicate_of: int = None):
    """이미 저장된 업로드 하나를 (재)검사하고 (Scan, 결과 dict)를 저장·반환한다.

    재검사에서 허용 정책 결과는 표시만 한다. 이미 저장된 파일을 지우지 않는다.
    """
    data = read_bytes(upload) if data is None else data
    result = pipeline.analyze_bytes(
        data, filename or upload.original_name, mime if mime is not None else upload.declared_mime,
        sensitivity, engines)
    decision = admission.decide(result)
    decision["enforced"] = False
    return _record(session, upload, result, duplicate_of, decision), result


def process_batch(session, files, sensitivity=None, engines=None) -> list:
    """한 요청의 파일들을 처리한다. files: [(파일명, MIME, 바이트 또는 None(크기 초과))].

    먼저 메모리에서 분석하고, 선택한 보안 단계의 허용 정책을 통과한 파일만 디스크에 저장한다.
    차단된 파일은 저장하지 않고 검사 기록만 남긴다(확정 악성코드는 증거 보존을 위해 격리 폴더로 보낸다).
    """
    sens = verdict.validate_sensitivity(sensitivity)
    batch_manager.validate_file_count(len(files))
    limit = config.MAX_FILE_SIZE_MB * 1024 * 1024
    outcomes = []
    for name, mime, data in files:
        shown = filename_validator.display_name(name)
        if data is None or len(data) > limit:
            # 크기 제한 초과: 저장·디코딩하지 않고 분석 보류로 기록한다 [2-2]
            result = pipeline.analyze_bytes(b"\x00" * (int(limit) + 1) if data is None else data,
                                            shown, mime, sens, engines)
            result["size_bytes"] = None if data is None else len(data)
            decision = {**admission.decide(result), "enforced": True, "stored": False}
            scan = _record(session, None, result, None, decision)
            outcomes.append({"upload": None, "scan": scan, "result": result, "duplicate": False})
            continue
        result = pipeline.analyze_bytes(data, shown, mime, sens, engines)
        decision = {**admission.decide(result), "enforced": True}
        existing = repository.first_upload_by_sha256(session, binary_dna.sha256_hex(data))
        if existing is not None:
            upload, duplicate = existing, True
        else:
            keep = decision["allowed"] or result["final_verdict"] == verdict.MALWARE
            upload, duplicate = store_bytes(session, data, shown, mime, keep_file=keep)[0], False
        decision["stored"] = upload.location in ("uploads", "quarantine")
        scan = _record(session, upload, result, upload.id if duplicate else None, decision)
        outcomes.append({"upload": upload, "scan": scan, "result": result, "duplicate": duplicate})
    return outcomes
