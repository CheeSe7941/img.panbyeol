"""최종 판정과 위험도 산정 [2-13, 2-14, 2-15]. 표준 라이브러리만 사용하는 순수 함수다.

우선순위: 악성코드 탐지 → 비정상 → 분석 보류 → 취약 의심 → 안전
위험도는 프로젝트 초기 규칙 기반 등급이며 검증된 확률이나 업계 표준 점수가 아니다.
"""
import config
from scanner.findings import WEAK, MEDIUM, STRONG

MALWARE = "악성코드 탐지"
ABNORMAL = "비정상"
HOLD = "분석 보류"
SUSPICIOUS = "취약 의심"
SAFE = "안전"
VERDICT_PRIORITY = [MALWARE, ABNORMAL, HOLD, SUSPICIOUS, SAFE]

RISK_INFO, RISK_LOW, RISK_MEDIUM, RISK_HIGH = "Info", "Low", "Medium", "High"
RISK_CRITICAL, RISK_UNKNOWN = "Critical", "Unknown"

# 엔진이 검사를 끝까지 수행했음을 뜻하는 상태. 그 외(ERROR, TIMEOUT, UNAVAILABLE, NO_RULES,
# DISABLED, SKIPPED ...)는 검사를 완료한 것으로 간주하지 않는다 [2-5].
ENGINE_COMPLETED_STATUSES = {"CLEAN", "DETECTED", "HEURISTIC_MATCH"}

_STRENGTH_ORDER = {WEAK: 1, MEDIUM: 2, STRONG: 3}


class InvalidSensitivity(ValueError):
    def __init__(self, value):
        self.value = value
        self.allowed = sorted(config.ALLOWED_SCAN_SENSITIVITIES)
        super().__init__(f"허용되지 않는 검사 민감도: {value!r}. 허용 값: {self.allowed}")


def validate_sensitivity(value=None) -> str:
    """config.ALLOWED_SCAN_SENSITIVITIES(LOW/MEDIUM/HIGH/IMPOSSIBLE)만 허용한다. 미지정(None, '')이면 기본값 MEDIUM."""
    if value is None or value == "":
        return config.DEFAULT_SCAN_SENSITIVITY
    if not isinstance(value, str) or value not in config.ALLOWED_SCAN_SENSITIVITIES:
        raise InvalidSensitivity(value)
    return value


def _as_dict(f) -> dict:
    return f.to_dict() if hasattr(f, "to_dict") else dict(f)


def select_findings(findings, sensitivity: str):
    """민감도에 따라 주 판정에 반영할 근거와 참고 정보로 남길 근거를 나눈다.

    원시 결과는 지우지 않는다. 반영되지 않은 신호는 reference로 돌려준다 [1-15-6].
    """
    allowed = set(config.SENSITIVITY_SELECTION[sensitivity])
    selected, reference = [], []
    for f in map(_as_dict, findings):
        if f.get("abnormal") or f.get("sensitivity_exempt") or f.get("strength") in allowed:
            if f.get("strength") in _STRENGTH_ORDER:
                selected.append(f)
                continue
        reference.append(f)
    return selected, reference


def risk_from_findings(selected) -> str:
    """같은 원인(cause_group)의 신호는 하나의 독립 근거로만 센다."""
    strongest = {}
    for f in selected:
        level = _STRENGTH_ORDER.get(f.get("strength"), 0)
        if level:
            group = f.get("cause_group") or f.get("finding_type")
            strongest[group] = max(strongest.get(group, 0), level)
    strong = sum(1 for v in strongest.values() if v == 3)
    medium = sum(1 for v in strongest.values() if v == 2)
    weak = sum(1 for v in strongest.values() if v == 1)
    if strong >= 1 or medium >= 2:
        return RISK_HIGH
    if medium == 1 or weak >= 2:
        return RISK_MEDIUM
    if weak == 1:
        return RISK_LOW
    return RISK_INFO


def decide(findings, engine_results, sensitivity=None, hold_reasons=(), required_engines=None) -> dict:
    """개별 근거와 엔진 상태로 최종 판정을 만든다. 입력 근거는 모두 결과에 보존한다."""
    sens = validate_sensitivity(sensitivity)
    required = config.REQUIRED_ENGINES_FOR_SAFE if required_engines is None else required_engines
    raw = [_as_dict(f) for f in findings]
    hold = [dict(h) for h in hold_reasons]

    by_engine = {r.get("engine"): r for r in engine_results}
    for name in sorted(required):
        r = by_engine.get(name)
        if r is None:
            hold.append({"code": "engine_result_missing", "detail": f"{name}: 검사 결과 누락"})
        elif r.get("status") not in ENGINE_COMPLETED_STATUSES:
            hold.append({"code": "engine_not_completed",
                         "detail": f"{name}: {r.get('status')} {r.get('detail') or ''}".strip()})

    confirmed = [r for r in engine_results if r.get("status") == "DETECTED" and r.get("confirmed")]
    selected, reference = select_findings(raw, sens)
    abnormal = [f for f in selected if f.get("abnormal")]
    notes, reasons = [], []

    if confirmed:
        verdict, risk = MALWARE, RISK_CRITICAL
        for r in confirmed:
            reasons.append(f"{r.get('engine')} 확정 탐지: {r.get('detection_name')} "
                           f"(엔진 버전 {r.get('engine_version') or '확인 불가'})")
            if "eicar" in str(r.get("detection_name", "")).lower():
                notes.append("EICAR는 백신 연동 확인용 표준 테스트 시그니처이며 실제 악성코드가 아니다.")
    elif abnormal:
        verdict, risk = ABNORMAL, RISK_HIGH
        reasons += [f"{f['finding_type']}: {f['explanation']}" for f in abnormal]
        notes.append("비정상은 파일이 정상 분석 대상이 아니라는 뜻이며 악성코드 확정이 아니다.")
    elif hold:
        verdict, risk = HOLD, RISK_UNKNOWN
        reasons += [f"{h.get('code')}: {h.get('detail', '')}" for h in hold]
        notes.append("필수 검사가 완료되지 않아 위험도를 평가할 수 없다. 안전으로 간주하지 않는다.")
    elif selected:
        verdict, risk = SUSPICIOUS, risk_from_findings(selected)
        reasons += [f"{f['finding_type']}: {f['explanation']}" for f in selected]
        if all(f.get("strength") == WEAK for f in selected):
            notes.append("약한 통계 근거만 발견되었다. 오탐 가능성이 높으며 악성코드 탐지가 아니다.")
        notes.append("취약 의심은 구조·은닉 관련 의심 근거가 있다는 뜻이며 악성코드 확정이 아니다.")
    else:
        verdict, risk = SAFE, RISK_INFO
        reasons.append("허용 형식이고 필수 검사가 모두 완료되었으며 선택한 민감도 기준에서 의심 근거가 없다.")
        notes.append("안전은 해당 검사 범위에서 이상을 발견하지 못했다는 뜻이며 절대적인 무해성 보증이 아니다.")

    if hold and verdict in (MALWARE, ABNORMAL):
        notes.append("일부 필수 검사가 완료되지 않았다: " + "; ".join(h.get("detail", "") for h in hold))
    if sens == "LOW":
        notes.append("LOW 민감도는 검사를 생략하지 않는다. 경고가 적다는 사실은 절대 안전의 근거가 아니다.")
    if sens in ("HIGH", "IMPOSSIBLE"):
        notes.append(f"{sens} 단계는 약한 통계 신호까지 표시하므로 오탐이 증가할 수 있다.")
    if reference and any(f.get("strength") in _STRENGTH_ORDER for f in reference):
        notes.append("선택한 민감도에서 주 판정에 반영하지 않은 신호가 참고 정보에 보존되어 있다.")

    return {
        "final_verdict": verdict,
        "risk_severity": risk,
        "display": f"{verdict}/{risk}",
        "scan_sensitivity": sens,
        "reasons": reasons,
        "notes": notes,
        "hold_reasons": hold,
        "raw_findings": raw,
        "selected_findings": selected,
        "reference_findings": reference,
    }
