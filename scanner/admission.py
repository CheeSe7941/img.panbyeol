"""보안 단계별 업로드 허용 정책.

판정(verdict)은 '파일이 어떤 상태인가'를 말하고, 허용 정책은 '이 단계에서 그 파일을 받아들일 것인가'를 정한다.
단계가 높을수록 허용 범위가 좁아진다: LOW → MEDIUM → HIGH → IMPOSSIBLE.

단계와 무관하게 항상 수행·차단하는 것(약화 불가):
- 형식 검증, 크기·픽셀·프레임 제한, 필수 엔진 검사는 모든 단계에서 동일하게 수행한다.
- 확정 악성코드 탐지, 허용 형식(PNG·JPEG·GIF)이 아닌 파일, 크기 제한 초과 파일은 모든 단계에서 차단한다.
"""
import config
from scanner import verdict

_RISK_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# 화면의 단계별 허용표에 쓰는 항목 (키, 설명)
POLICY_ITEMS = [
    ("malware", "확정 악성코드 탐지"),
    ("unsupported", "PNG·JPEG·GIF가 아닌 파일"),
    ("abnormal", "확장자 위장·손상된 이미지 (비정상)"),
    ("suspicious_high", "강한 의심 근거 (취약 의심/High)"),
    ("suspicious_medium", "중간 의심 근거 (취약 의심/Medium) — 파일 끝 추가 데이터, 은닉 테스트 마커 등"),
    ("hold", "검사 미완료 (분석 보류) — 엔진 연결 실패, 자원 제한 초과 등"),
    ("suspicious_low", "약한 통계 신호 (취약 의심/Low)"),
    ("metadata", "메타데이터(EXIF·텍스트·주석)가 들어 있는 파일"),
]


def blocked_items(level: str) -> set:
    """해당 단계에서 차단하는 항목 키 집합."""
    policy = config.ADMISSION_POLICY[level]
    blocked = {"malware", "unsupported"}
    if policy["block_abnormal"]:
        blocked.add("abnormal")
    if policy["block_hold"]:
        blocked.add("hold")
    floor = policy["block_suspicious_from"]
    for key, risk in (("suspicious_high", "High"), ("suspicious_medium", "Medium"), ("suspicious_low", "Low")):
        if floor and _RISK_ORDER[risk] >= _RISK_ORDER[floor]:
            blocked.add(key)
    if policy["block_metadata"]:
        blocked.add("metadata")
    return blocked


def decide(result: dict, level: str = None) -> dict:
    """분석 결과에 단계별 허용 정책을 적용한다. {'allowed', 'level', 'reasons'}"""
    level = verdict.validate_sensitivity(level or result.get("scan_sensitivity"))
    policy = config.ADMISSION_POLICY[level]
    final, risk = result["final_verdict"], result["risk_severity"]
    raw_types = {f.get("finding_type") for f in result.get("raw_findings", [])}
    hold_codes = {h.get("code") for h in result.get("hold_reasons", [])}
    reasons = []

    if final == verdict.MALWARE:
        reasons.append("확정 악성코드 탐지 — 모든 단계에서 차단")
    if "unsupported_format" in raw_types:
        reasons.append("허용 형식(PNG·JPEG·GIF)이 아님 — 모든 단계에서 차단")
    if "file_size_limit" in hold_codes:
        reasons.append("파일 크기 제한 초과 — 모든 단계에서 차단")
    if final == verdict.ABNORMAL and "unsupported_format" not in raw_types and policy["block_abnormal"]:
        reasons.append(f"비정상 파일(형식 위장·손상) — {level} 단계에서 차단")
    if final == verdict.HOLD and "file_size_limit" not in hold_codes and policy["block_hold"]:
        reasons.append(f"필수 검사 미완료(분석 보류) — {level} 단계에서 차단")
    floor = policy["block_suspicious_from"]
    if final == verdict.SUSPICIOUS and floor and _RISK_ORDER.get(risk, 0) >= _RISK_ORDER[floor]:
        reasons.append(f"취약 의심/{risk} — {level} 단계는 {floor} 이상의 의심 근거를 차단")
    if policy["block_metadata"]:
        meta = (result.get("dna") or {}).get("metadata") or {}
        if meta.get("total_metadata_bytes", 0) > 0:
            reasons.append(f"메타데이터 {meta['total_metadata_bytes']}바이트 포함 — {level} 단계에서 차단")
    return {"allowed": not reasons, "level": level, "reasons": reasons}
