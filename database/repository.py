"""DB 읽기·쓰기 모음. 사용자 입력은 항상 ORM 필터(바인딩 파라미터)로만 전달한다."""
from sqlalchemy import select

import config
from database.models import (AuditLog, DatasetLabel, DatasetSplit, FindingRecord, GifFrame, ImageDNA,
                             LineageEdge, Mutation, Sanitization, Scan, ScanProfile, ScanResult, Upload)
from security.sql_protection import escape_like


def get_upload(session, upload_id: int):
    return session.get(Upload, upload_id)


def first_upload_by_sha256(session, sha256: str):
    return session.execute(
        select(Upload).where(Upload.sha256 == sha256).order_by(Upload.id).limit(1)).scalar_one_or_none()


def list_uploads(session, limit: int = 200):
    return session.execute(select(Upload).order_by(Upload.id.desc()).limit(limit)).scalars().all()


def list_scans(session, upload_id: int = None, limit: int = 100):
    stmt = select(Scan).order_by(Scan.id.desc()).limit(limit)
    if upload_id is not None:
        stmt = stmt.where(Scan.upload_id == upload_id)
    return session.execute(stmt).scalars().all()


def latest_scan(session, upload_id: int):
    scans = list_scans(session, upload_id, limit=1)
    return scans[0] if scans else None


def audit(session, actor: str, action: str, target_id, result: str):
    """감사 로그. 비밀값이나 불필요한 개인정보는 기록하지 않는다 [1-12-10]."""
    session.add(AuditLog(actor=actor, action=action, target_id=str(target_id), result=result[:255]))


def save_scan(session, upload, result: dict) -> Scan:
    """분석 결과를 저장한다. 원시 근거와 선택 근거, 엔진별 결과, 민감도 이력을 모두 남긴다."""
    upload_id = upload.id if upload is not None else None
    scan = Scan(
        upload_id=upload_id, file_name=(result.get("file_name") or "")[:255],
        final_verdict=result["final_verdict"], risk_severity=result["risk_severity"],
        scan_sensitivity=result["scan_sensitivity"],
        raw_findings=result["raw_findings"], selected_findings=result["selected_findings"],
        reference_findings=result["reference_findings"], engine_results=result["engine_results"],
        dna=result["dna"],
        detail={k: result.get(k) for k in ("reasons", "notes", "hold_reasons", "gif_summary",
                                           "gif_frames", "gif_changed_frames", "structure",
                                           "format", "size_bytes", "analyzer_version", "duplicate_of", "admission")},
        scan_started_at=result["scan_started_at"], scan_finished_at=result["scan_finished_at"],
        elapsed_ms=result.get("elapsed_ms"),
    )
    session.add(scan)
    session.flush()
    session.add(ScanProfile(scan_id=scan.id, sensitivity=result["scan_sensitivity"],
                            analyzer_version=result.get("analyzer_version", config.ANALYZER_VERSION),
                            applied_thresholds=result.get("applied_thresholds")))
    for r in result["engine_results"]:
        session.add(ScanResult(
            scan_id=scan.id, upload_id=upload_id, engine=r.get("engine"),
            engine_version=(r.get("engine_version") or "")[:200], status=r.get("status"),
            detection_name=(r.get("detection_name") or "")[:200] or None,
            rule_classification=r.get("rule_classification"), elapsed_ms=r.get("elapsed_ms"),
            raw=r, scanned_at=r.get("scanned_at")))
    selected_keys = {(f["finding_type"], f["location"]) for f in result["selected_findings"]}
    for f in result["raw_findings"]:
        session.add(FindingRecord(
            scan_id=scan.id, upload_id=upload_id, finding_type=f["finding_type"], severity=f["strength"],
            location=f["location"][:255], evidence=f["evidence"], explanation=f["explanation"],
            selected=(f["finding_type"], f["location"]) in selected_keys))

    dna = result.get("dna") or {}
    if upload is not None and dna.get("visual"):
        visual = dna["visual"]
        record = session.get(ImageDNA, upload_id) or ImageDNA(upload_id=upload_id)
        record.phash = visual.get("phash")
        record.dimensions = f"{visual.get('width')}x{visual.get('height')}"
        record.color_features = dna.get("color")
        record.alpha_features = dna.get("alpha")
        record.metadata_summary = dna.get("metadata")
        record.analyzer_version = result.get("analyzer_version")
        session.add(record)
        if result.get("gif_frames"):
            for old in session.execute(select(GifFrame).where(GifFrame.upload_id == upload_id)).scalars():
                session.delete(old)
            for fr in result["gif_frames"]:
                session.add(GifFrame(upload_id=upload_id, frame_index=fr["frame_index"],
                                     frame_hash=fr["frame_hash"], width=fr["width"], height=fr["height"],
                                     duration=fr["duration"], palette_summary=fr["palette_summary"]))
    session.flush()
    return scan


def search_uploads(session, query: str = "", fmt: str = "", verdict_name: str = "", limit: int = 300):
    """업로드 내역 검색. 검색어는 파일명 일부, SHA-256 앞부분, 또는 업로드 번호(#12 / 12)다.

    사용자 입력은 바인딩 파라미터로만 전달하고 LIKE 와일드카드는 이스케이프한다.
    결과: [(Upload, 최근 Scan 또는 None)]
    """
    from sqlalchemy import or_
    stmt = select(Upload).order_by(Upload.id.desc())
    query = (query or "").strip()[:200]
    if query:
        pattern = "%" + escape_like(query) + "%"
        conditions = [Upload.original_name.like(pattern, escape="\\"),
                      Upload.sha256.like(escape_like(query.lower()) + "%", escape="\\")]
        number = query.lstrip("#")
        if number.isdigit():
            conditions.append(Upload.id == int(number))
        stmt = stmt.where(or_(*conditions))
    if fmt:
        stmt = stmt.where(Upload.format == fmt)
    rows = []
    for upload in session.execute(stmt.limit(limit)).scalars():
        scan = latest_scan(session, upload.id)
        if verdict_name and (scan is None or scan.final_verdict != verdict_name):
            continue
        rows.append((upload, scan))
    return rows


def delete_upload_records(session, upload) -> list:
    """업로드 하나의 내역(검사·근거·DNA·계보·변형 기록)을 지운다. 지운 검사 ID 목록을 돌려준다."""
    uid = upload.id
    scan_ids = [s for (s,) in session.execute(select(Scan.id).where(Scan.upload_id == uid))]
    if scan_ids:
        for model in (ScanResult, FindingRecord, ScanProfile):
            session.query(model).filter(model.scan_id.in_(scan_ids)).delete(synchronize_session=False)
        session.query(Scan).filter(Scan.id.in_(scan_ids)).delete(synchronize_session=False)
    for model in (ImageDNA, GifFrame):
        session.query(model).filter(model.upload_id == uid).delete(synchronize_session=False)
    session.query(Mutation).filter((Mutation.parent_id == uid) | (Mutation.child_id == uid)).delete(
        synchronize_session=False)
    session.query(LineageEdge).filter((LineageEdge.source_id == uid) | (LineageEdge.target_id == uid)).delete(
        synchronize_session=False)
    session.query(Sanitization).filter((Sanitization.original_id == uid) | (Sanitization.output_id == uid)).delete(
        synchronize_session=False)
    for model in (DatasetLabel, DatasetSplit):
        session.query(model).filter(model.asset_id == f"upload:{uid}").delete(synchronize_session=False)
    session.query(Upload).filter(Upload.duplicate_of == uid).update({"duplicate_of": None},
                                                                    synchronize_session=False)
    session.delete(upload)
    session.flush()
    return scan_ids
