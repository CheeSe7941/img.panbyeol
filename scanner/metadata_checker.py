"""메타데이터 분석과 Metadata DNA [1-3-5, 1-4-3].

메타데이터의 존재나 변경만으로 악성 판정하지 않는다.
"""
import hashlib
import json

import config
from scanner.findings import make_finding
from security import xss_protection

_SKIP_KEYS = {"exif", "icc_profile", "transparency", "duration", "loop", "background",
              "version", "extension", "jfif", "jfif_version", "jfif_unit", "jfif_density",
              "dpi", "gamma", "interlace", "progressive", "progression", "adobe", "adobe_transform",
              "comment", "mp", "mpoffset", "chromaticity", "srgb", "aspect"}


def _size(value) -> int:
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8", "replace"))
    return 0


def analyze(im):
    """(요약 dict, finding 목록)을 돌려준다. 값은 길이와 짧은 미리보기만 저장한다."""
    findings = []
    info = dict(im.info)
    exif_bytes = _size(info.get("exif"))
    exif_tags = 0
    try:
        exif_tags = len(im.getexif())
    except Exception as exc:
        findings.append(make_finding("metadata_oddity", location="EXIF",
                                     evidence={"error": type(exc).__name__}, detail="EXIF 파싱 오류"))
    text = {}
    for key, value in list(getattr(im, "text", {}).items()) + [
            (k, v) for k, v in info.items() if k not in _SKIP_KEYS and isinstance(v, (str, bytes))]:
        value_str = value.decode("latin-1") if isinstance(value, bytes) else str(value)
        text[str(key)] = {"bytes": _size(value), "preview": value_str[:80]}
    comment = info.get("comment")
    values = {str(k): (v.decode("latin-1") if isinstance(v, bytes) else str(v))
              for k, v in list(getattr(im, "text", {}).items()) + [
                  (k, v) for k, v in info.items() if k not in _SKIP_KEYS and isinstance(v, (str, bytes))]}
    if comment:
        values["comment"] = comment.decode("latin-1") if isinstance(comment, bytes) else str(comment)
    try:
        values.update({f"EXIF:{tag}": v for tag, v in im.getexif().items() if isinstance(v, str)})
    except Exception:
        pass
    for key, value in values.items():
        php = "PHP 코드 표식" in xss_protection.find_command_patterns(value)
        xss = [] if php else xss_protection.find_xss_patterns(value)
        commands = xss_protection.find_command_patterns(value)
        for kind, names in (("xss_pattern_in_metadata", xss), ("metadata_suspicious_string", commands)):
            if names:
                findings.append(make_finding(
                    kind, location=f"metadata '{key}'",
                    evidence={"key": key, "patterns": names, "preview": value[:120], "length": len(value)},
                    cause_group="script_text", detail=f"항목 '{key}'에서 {', '.join(names)} 발견"))
    summary = {
        "info_keys": sorted(str(k) for k in info),
        "exif_tag_count": exif_tags,
        "exif_bytes": exif_bytes,
        "icc_profile_bytes": _size(info.get("icc_profile")),
        "comment_bytes": _size(comment),
        "comment_preview": (comment.decode("latin-1") if isinstance(comment, bytes) else str(comment or ""))[:80],
        "text": text,
    }
    total = (exif_bytes + summary["icc_profile_bytes"] + summary["comment_bytes"]
             + sum(t["bytes"] for t in text.values()))
    summary["total_metadata_bytes"] = total
    summary["digest"] = hashlib.sha256(
        json.dumps(summary, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    limit = config.HEURISTIC_THRESHOLDS["metadata_large_bytes"]
    if total > limit:
        findings.append(make_finding(
            "oversized_metadata", location="metadata",
            evidence={"total_metadata_bytes": total, "threshold": limit,
                      "exif_bytes": exif_bytes, "icc_profile_bytes": summary["icc_profile_bytes"]},
            detail=f"메타데이터 합계 {total}바이트 (기준 {limit}바이트)"))
    return summary, findings
