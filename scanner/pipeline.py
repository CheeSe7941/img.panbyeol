"""파일 하나의 전체 분석 흐름 [2장]. DB에 의존하지 않고 바이트만 받아 결과 dict를 만든다.

민감도와 무관하게 항상 수행: 크기 제한, 실제 형식 검증, 픽셀·프레임 제한, 필수 엔진 검사.
민감도는 verdict.decide()에서 자체 휴리스틱 근거를 고르는 데에만 쓰인다.
"""
import time
from datetime import datetime, timezone

import config
from dna import binary_dna
from scanner import binary_checker, verdict
from scanner.findings import make_finding
from upload import file_validator


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_engines() -> list:
    from scanner import clamav_scanner, yara_scanner
    return [clamav_scanner.scan_bytes, yara_scanner.scan_bytes]


def _run_engines(data: bytes, engines) -> list:
    results = []
    for engine in engines:
        name = getattr(engine, "engine_name", getattr(engine, "__name__", "engine"))
        start = time.monotonic()
        try:
            result = dict(engine(data))
        except Exception as exc:  # 엔진 오류를 안전으로 대체하지 않는다
            result = {"engine": name, "status": "ERROR", "detail": f"엔진 실행 실패: {type(exc).__name__}",
                      "confirmed": False, "detection_name": None, "engine_version": None, "matches": [],
                      "elapsed_ms": int((time.monotonic() - start) * 1000), "scanned_at": _now()}
        results.append(result)
    return results


def _yara_findings(engine_results) -> list:
    """확정 규칙이 아닌 YARA 일치는 의심 근거로만 기록한다 [2-4]."""
    out = []
    for r in engine_results:
        for m in r.get("matches") or []:
            if m.get("confirmed"):
                continue
            first = (m.get("offsets") or [{}])[0].get("offset")
            out.append(make_finding(
                "yara_heuristic_match",
                location=f"offset {first}" if first is not None else "file",
                evidence={"engine": r.get("engine"), "rule": m.get("rule"), "rule_file": m.get("rule_file"),
                          "rule_version": m.get("rule_version"), "classification": m.get("classification"),
                          "approved": m.get("approved"), "offsets": m.get("offsets")},
                cause_group=m.get("cause_group") or f"yara:{m.get('rule')}",
                detail=f"규칙 {m.get('rule')} (분류 {m.get('classification')})"))
    return out


def _analyze_image(data, validation, deadline, findings, hold, dna, out):
    from dna import frame_dna, visual_dna
    from scanner import color_dna_analyzer, gif_scanner, image_checker, metadata_checker

    def timed_out(stage: str) -> bool:
        if time.monotonic() > deadline:
            hold.append({"code": "scan_timeout",
                         "detail": f"{stage} 단계에서 제한시간({config.SCAN_TIMEOUT_SECONDS}초) 초과"})
            return True
        return False

    fmt = validation.signature_format
    im = validation.image
    structure, structure_findings = binary_checker.inspect(data, fmt)
    findings += structure_findings
    out["structure"] = {"end_offset": structure.end_offset, "errors": structure.errors,
                        "chunk_count": len(structure.chunks)}
    if timed_out("구조 분석"):
        return

    meta_summary, meta_findings = metadata_checker.analyze(im)
    dna["metadata"] = meta_summary
    findings += meta_findings

    if config.ENABLE_COLOR_DNA:
        color, alpha, color_findings = color_dna_analyzer.analyze(im, fmt)
        dna["color"], dna["alpha"] = color, alpha
        findings += color_findings
    if timed_out("색상 분석"):
        return
    dna["visual"] = visual_dna.compute(im)

    frame_count = 1
    if fmt == "GIF" and config.ENABLE_GIF_ANALYSIS:
        frames, summary, gif_findings, gif_hold = gif_scanner.scan(data, structure, deadline)
        findings += gif_findings
        hold += gif_hold
        out["gif_frames"], out["gif_summary"] = frames, summary
        out["gif_changed_frames"] = frame_dna.changed_frames(frames)
        dna["frames"] = frame_dna.build(frames, summary)
        frame_count = len(frames)
    elif fmt == "GIF":
        hold.append({"code": "gif_analysis_disabled", "detail": "ENABLE_GIF_ANALYSIS=False. 전체 프레임 미검사"})
    findings.append(image_checker.properties_finding(data, validation, frame_count))
    timed_out("이미지 분석")


def analyze_bytes(data: bytes, filename: str, mime: str = None, sensitivity=None, engines=None) -> dict:
    sens = verdict.validate_sensitivity(sensitivity)
    engines = default_engines() if engines is None else engines
    started_at, t0 = _now(), time.monotonic()
    deadline = t0 + config.SCAN_TIMEOUT_SECONDS
    findings, hold, dna = [], [], {}
    out = {"gif_frames": [], "gif_summary": None, "gif_changed_frames": [], "structure": None}
    fmt = None

    if len(data) > config.MAX_FILE_SIZE_MB * 1024 * 1024:
        hold.append({"code": "file_size_limit",
                     "detail": f"파일 크기 {len(data)}바이트가 MAX_FILE_SIZE_MB({config.MAX_FILE_SIZE_MB})를 초과"})
        engine_results = [{"engine": getattr(e, "engine_name", "engine"), "status": "SKIPPED",
                           "detail": "크기 제한 초과로 검사하지 않음", "confirmed": False,
                           "detection_name": None, "engine_version": None, "matches": [],
                           "elapsed_ms": 0, "scanned_at": _now()} for e in engines]
    else:
        dna["binary"] = binary_dna.compute(data)
        validation = file_validator.validate(data, filename, mime)
        fmt = validation.signature_format
        findings += validation.findings
        from security import xss_protection
        names = xss_protection.find_xss_patterns(filename)
        if names:
            findings.append(make_finding(
                "xss_pattern_in_filename", location="업로드 파일명",
                evidence={"patterns": names, "filename": str(filename)[:200]},
                cause_group="xss_filename", detail=", ".join(names) + " 발견"))
        hold += validation.hold_reasons
        engine_results = _run_engines(data, engines)
        findings += _yara_findings(engine_results)
        if validation.image is not None and not hold:
            try:
                _analyze_image(data, validation, deadline, findings, hold, dna, out)
            except Exception as exc:
                hold.append({"code": "analysis_error", "detail": f"분석 중 오류: {type(exc).__name__}"})
        if validation.width:
            dna.setdefault("visual", {"width": validation.width, "height": validation.height})

    decision = verdict.decide(findings, engine_results, sens, hold)
    return {
        **decision,
        "file_name": filename,
        "format": fmt,
        "size_bytes": len(data),
        "engine_results": engine_results,
        "dna": dna,
        "analyzer_version": config.ANALYZER_VERSION,
        "applied_thresholds": {"selection": config.SENSITIVITY_SELECTION[sens],
                               "heuristics": config.HEURISTIC_THRESHOLDS,
                               "limits": {"MAX_FILE_SIZE_MB": config.MAX_FILE_SIZE_MB,
                                          "MAX_IMAGE_PIXELS": config.MAX_IMAGE_PIXELS,
                                          "MAX_GIF_FRAMES": config.MAX_GIF_FRAMES,
                                          "MAX_GIF_TOTAL_PIXELS": config.MAX_GIF_TOTAL_PIXELS,
                                          "SCAN_TIMEOUT_SECONDS": config.SCAN_TIMEOUT_SECONDS}},
        "scan_started_at": started_at,
        "scan_finished_at": _now(),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        **out,
    }
