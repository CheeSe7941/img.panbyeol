"""YARA 연동 [1-6-2, 2-4, 2-5].

- 규칙 파일(*.yar, *.yara)은 YARA_RULES_PATH에서 읽는다.
- approved_rules.json 에 {파일명: 규칙 파일 SHA-256}으로 등록된(관리자가 검토·승인한) 파일의 규칙 중
  meta의 classification = "malware_confirmed" 인 규칙만 악성코드 확정 탐지로 처리한다.
- 그 밖의 휴리스틱·테스트 규칙 일치는 의심 근거(HEURISTIC_MATCH)로만 처리한다.
- 엔진이나 규칙을 쓸 수 없으면 실패 상태로 남긴다. 안전으로 대체하지 않는다.
"""
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import config

ENGINE = "yara"
CONFIRMED_CLASSIFICATION = "malware_confirmed"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _rule_files(rules_dir: Path):
    return sorted(p for p in rules_dir.iterdir() if p.suffix.lower() in (".yar", ".yara") and p.is_file())


def load_approved(rules_dir: Path) -> set:
    """승인 목록의 해시가 실제 파일과 일치하는 규칙 파일명 집합."""
    path = rules_dir / config.YARA_APPROVED_RULES_FILE
    if not path.is_file():
        return set()
    try:
        listed = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return set()
    approved = set()
    for name, digest in (listed.items() if isinstance(listed, dict) else []):
        f = rules_dir / name
        if f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == str(digest).lower():
            approved.add(name)
    return approved


def _offsets(match) -> list:
    out = []
    for s in getattr(match, "strings", []):
        if hasattr(s, "instances"):          # yara-python 4.3+
            out += [{"offset": i.offset, "identifier": s.identifier} for i in s.instances]
        else:                                 # 이전 버전: (offset, identifier, data)
            out.append({"offset": s[0], "identifier": s[1]})
    return out[:50]


def scan_bytes(data: bytes) -> dict:
    result = {"engine": ENGINE, "engine_version": None, "status": "DISABLED", "detection_name": None,
              "confirmed": False, "rule_classification": None, "matches": [],
              "elapsed_ms": 0, "scanned_at": _now(), "detail": None}
    if not config.ENABLE_YARA:
        result["detail"] = "ENABLE_YARA=False. 검사를 완료한 것으로 간주하지 않는다."
        return result
    start = time.monotonic()
    try:
        import yara
    except ImportError:
        result.update(status="UNAVAILABLE", detail="yara-python이 설치되지 않음")
        return result
    result["engine_version"] = getattr(yara, "YARA_VERSION", None) or getattr(yara, "__version__", None)
    rules_dir = config.resolve_path(config.YARA_RULES_PATH)
    try:
        files = _rule_files(rules_dir) if rules_dir.is_dir() else []
        if not files:
            result.update(status="NO_RULES", detail=f"규칙 파일이 없음: {rules_dir}")
            return result
        rules = yara.compile(filepaths={f.name: str(f) for f in files})
    except Exception as exc:
        result.update(status="ERROR", detail=f"규칙 로딩 실패: {type(exc).__name__}: {str(exc)[:150]}")
        return result
    approved = load_approved(rules_dir)
    try:
        matches = rules.match(data=data, timeout=int(config.SCAN_TIMEOUT_SECONDS))
    except Exception as exc:
        status = "TIMEOUT" if type(exc).__name__ == "TimeoutError" else "ERROR"
        result.update(status=status, detail=f"검사 실패: {type(exc).__name__}")
        result["elapsed_ms"] = int((time.monotonic() - start) * 1000)
        return result

    for m in matches:
        meta = dict(m.meta)
        classification = str(meta.get("classification", "heuristic"))
        file_approved = m.namespace in approved
        result["matches"].append({
            "rule": m.rule, "rule_file": m.namespace, "rule_version": str(meta.get("version", "")),
            "classification": classification, "approved": file_approved,
            "confirmed": classification == CONFIRMED_CLASSIFICATION and file_approved,
            "cause_group": str(meta.get("cause_group", "")),
            "description": str(meta.get("description", ""))[:200],
            "offsets": _offsets(m),
        })
    confirmed = [m for m in result["matches"] if m["confirmed"]]
    if confirmed:
        result.update(status="DETECTED", confirmed=True, detection_name=confirmed[0]["rule"],
                      rule_classification=CONFIRMED_CLASSIFICATION)
    elif result["matches"]:
        result.update(status="HEURISTIC_MATCH", detection_name=result["matches"][0]["rule"],
                      rule_classification=result["matches"][0]["classification"],
                      detail="휴리스틱·테스트 규칙 일치. 악성코드 확정이 아니다.")
    else:
        result["status"] = "CLEAN"
    result["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return result


scan_bytes.engine_name = ENGINE
