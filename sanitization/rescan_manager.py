"""안전 재생성 후 재검사와 결과 비교 [1-10-6, 1-10-7, 2-12].

- 원본은 그대로 보존하고 새 파일을 만든다.
- 새 파일에 파일 검증·DNA·필수 엔진 검사를 다시 수행한다.
- 재생성 성공만으로 안전 판정을 내리지 않는다. SHA-256이 달라졌다는 사실만으로 성공·실패를 판정하지 않는다.
"""
import io
import os

import config
from database import repository
from database.models import LineageEdge, Sanitization
from dna import dna_comparator
from sanitization import image_rebuilder, metadata_cleaner
from scanner import binary_checker
from upload import upload_manager


class SanitizationError(RuntimeError):
    pass


def compare_files(original: bytes, rebuilt: bytes, fmt: str, dna_before: dict, dna_after: dict) -> dict:
    """원본과 새 파일의 픽셀·프레임·메타데이터·바이너리 차이."""
    from PIL import Image
    comparison = dna_comparator.compare(dna_before or {}, dna_after or {})
    comparison["pixels"] = dna_comparator.pixel_diff(Image.open(io.BytesIO(original)),
                                                     Image.open(io.BytesIO(rebuilt)))
    before = binary_checker.parse_structure(original, fmt)
    trailing = len(original) - before.end_offset if before.end_offset is not None else None
    comparison["binary"] = {"size_before": len(original), "size_after": len(rebuilt),
                            "trailing_bytes_not_copied": trailing}
    comparison["metadata_removed"] = metadata_cleaner.removed_metadata(
        (dna_before or {}).get("metadata"), (dna_after or {}).get("metadata"))
    explain = ["재인코딩으로 파일 바이트(SHA-256)가 달라지는 것은 정상이다. 이것만으로 성공·실패를 판정하지 않는다."]
    if fmt == "JPEG":
        explain.append("JPEG는 손실 압축이므로 재인코딩 시 작은 픽셀 차이가 생기는 것이 정상이다.")
    if fmt == "GIF":
        explain.append("GIF 재생성 시 동일한 연속 프레임이 합쳐지거나 팔레트가 달라질 수 있다. 프레임 수와 지속시간을 확인하라.")
    explain.append("재생성 성공이 안전을 보장하지 않는다. 새 파일의 재검사 결과를 따로 확인하라.")
    comparison["explanations"] = explain
    return comparison


def sanitize(session, original, policy: str = None, sensitivity=None, engines=None) -> dict:
    if not config.ENABLE_SANITIZATION:
        raise SanitizationError("안전 재생성이 비활성화되어 있습니다.")
    try:
        policy = metadata_cleaner.validate_policy(policy)
    except ValueError as exc:
        raise SanitizationError(str(exc))
    if original.format not in config.ALLOWED_FORMATS:
        raise SanitizationError("허용 형식의 파일만 재생성할 수 있습니다.")
    data = upload_manager.read_bytes(original)
    try:
        rebuilt, summary = image_rebuilder.rebuild(data, original.format, policy)
    except image_rebuilder.RebuildError as exc:
        raise SanitizationError(str(exc))

    stem = os.path.splitext(original.original_name)[0] or "image"
    from upload.file_validator import FORMAT_EXTENSIONS
    name = f"{stem}__sanitized{FORMAT_EXTENSIONS[original.format]}"
    previous = repository.latest_scan(session, original.id)
    dna_before = (previous.dna if previous is not None else None) or {}
    output, _ = upload_manager.store_bytes(session, rebuilt, name, source="sanitization", force_new_row=True)
    scan, result = upload_manager.scan_upload(session, output, sensitivity, engines, data=rebuilt,
                                              filename=name, mime="")
    comparison = compare_files(data, rebuilt, original.format, dna_before, result["dna"])
    comparison["worker_summary"] = summary

    record = Sanitization(original_id=original.id, output_id=output.id,
                          removed_metadata=comparison["metadata_removed"],
                          rescan_status=f"{result['final_verdict']}/{result['risk_severity']}",
                          comparison=comparison)
    session.add(record)
    session.add(LineageEdge(source_id=original.id, target_id=output.id, relation_type="sanitization",
                            evidence={"policy": policy, "basis": "안전 재생성 기록"}, confidence="confirmed"))
    session.flush()
    return {"record": record, "output": output, "scan": scan, "result": result, "comparison": comparison}
