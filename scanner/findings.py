"""검사 근거(finding)와 규칙별 근거 강도 정의 [1-15-9, 1-16].

모든 규칙은 여기에서 강도와 설명을 코드로 명시한다.
- INFO   : 설명용 정보 (의심 근거 아님)
- WEAK   : 약한 통계 신호 (HIGH 민감도에서만 주 판정에 반영)
- MEDIUM : 중간 수준의 구체적인 구조 신호
- STRONG : 강한 구조 신호
abnormal=True 인 규칙은 민감도와 무관하게 '비정상' 판정 근거가 된다.
sensitivity_exempt=True 인 규칙은 외부 엔진 결과이므로 민감도 필터를 적용하지 않는다.
"""
from dataclasses import dataclass, field, asdict

INFO, WEAK, MEDIUM, STRONG = "INFO", "WEAK", "MEDIUM", "STRONG"


@dataclass(frozen=True)
class Rule:
    strength: str
    explanation: str
    abnormal: bool = False
    sensitivity_exempt: bool = False


RULES = {
    "file_properties": Rule(INFO, "파일의 일반 속성 기록이다. 안전 보증이 아니라 관찰 정보다."),
    "duplicate_file": Rule(INFO, "SHA-256이 같은 파일이 이미 등록되어 있다. 중복은 악성 근거가 아니다."),
    "gif_zero_duration": Rule(INFO, "지속시간이 0인 GIF 프레임이 있다. 기록용 정보이며 악성 근거가 아니다."),
    "unsupported_format": Rule(
        STRONG, "허용 목록(PNG·JPEG·GIF)에 없는 형식이거나 시그니처를 확인할 수 없다. 악성코드 확정은 아니다.",
        abnormal=True),
    "format_mismatch": Rule(
        STRONG, "확장자·MIME·시그니처·디코더 결과가 서로 일치하지 않는다(형식 위장 가능). 악성코드 확정은 아니다.",
        abnormal=True),
    "decode_error": Rule(
        STRONG, "디코더가 파일을 정상적으로 처리하지 못했다(손상 가능). 악성코드 확정은 아니다.",
        abnormal=True),
    "structure_anomaly": Rule(
        MEDIUM, "청크·세그먼트 구조에서 구체적인 이상(CRC 불일치, 종료 표식 없음 등)이 확인되었다."),
    "trailing_data": Rule(
        MEDIUM, "이미지 종료 지점 뒤에 파서가 읽지 않는 추가 데이터가 있다. "
                "정상 파일의 정당한 부가 데이터일 수 있으며 내용만으로 악성을 확정하지 않는다."),
    "oversized_metadata": Rule(
        MEDIUM, "메타데이터가 비정상적으로 크다. 정당한 부가 데이터(색상 프로파일 등)일 수 있다."),
    "lsb_test_marker": Rule(
        MEDIUM, "픽셀 LSB에서 알려진 무해한 테스트 마커가 추출되었다. 은닉 테스트 결과이며 악성코드가 아니다."),
    "rgb_test_marker": Rule(
        MEDIUM, "픽셀의 RGB 색상값 자체에 알려진 무해한 테스트 마커가 기록되어 있다. 은닉 테스트 결과이며 악성코드가 아니다."),
    "alpha_test_marker": Rule(
        MEDIUM, "투명도(Alpha) 채널의 LSB에서 알려진 무해한 테스트 마커가 추출되었다. 은닉 테스트 결과이며 악성코드가 아니다."),
    "gif_frame_test_marker": Rule(
        MEDIUM, "GIF의 여러 프레임에 나뉘어 기록된 알려진 무해한 테스트 마커가 추출되었다. 은닉 테스트 결과이며 악성코드가 아니다."),
    "metadata_suspicious_string": Rule(
        MEDIUM, "메타데이터 안에 스크립트·명령어 형태의 문자열이 있다. 이미지에 들어 있을 이유가 없는 내용이지만 "
                "문자열일 뿐 실행되지는 않으며 악성코드 확정이 아니다."),
    "xss_pattern_in_metadata": Rule(
        MEDIUM, "메타데이터 안에 HTML·JavaScript 형태의 문자열이 있다(XSS 시도 가능성). "
                "이 사이트는 출력할 때 HTML 이스케이프를 적용하므로 실행되지 않는다."),
    "xss_pattern_in_filename": Rule(
        MEDIUM, "업로드 파일명에 HTML·JavaScript 형태의 문자열이 있다(XSS 시도 가능성). "
                "이 사이트는 출력할 때 HTML 이스케이프를 적용하므로 실행되지 않는다."),
    "gif_frame_anomaly": Rule(
        MEDIUM, "GIF 프레임 구조에서 구체적인 비정상 근거(캔버스 밖 프레임, 프레임 수 불일치 등)가 확인되었다."),
    "yara_heuristic_match": Rule(
        MEDIUM, "휴리스틱·테스트 YARA 규칙이 일치했다. 악성코드 확정이 아니라 의심 근거다.",
        sensitivity_exempt=True),
    "lsb_statistical_anomaly": Rule(
        WEAK, "LSB 평면이 통계적으로 무작위에 가깝다. 약한 통계 신호이며 오탐 가능성이 높다. "
              "이 사실만으로 은닉이나 악성을 확정하지 않는다."),
    "metadata_oddity": Rule(
        WEAK, "메타데이터 파싱 중 특이점이 있었다. 약한 신호이며 악성 근거가 아니다."),
}


@dataclass
class Finding:
    finding_type: str
    strength: str
    explanation: str
    location: str = ""
    evidence: dict = field(default_factory=dict)
    cause_group: str = ""
    abnormal: bool = False
    sensitivity_exempt: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def make_finding(finding_type: str, location: str = "", evidence: dict = None,
                 cause_group: str = "", detail: str = "") -> Finding:
    """등록된 규칙으로만 finding을 만든다. 근거 없는 설명을 임의 생성하지 않는다."""
    rule = RULES[finding_type]
    explanation = rule.explanation + (f" ({detail})" if detail else "")
    return Finding(
        finding_type=finding_type,
        strength=rule.strength,
        explanation=explanation,
        location=location,
        evidence=evidence or {},
        cause_group=cause_group or finding_type,
        abnormal=rule.abnormal,
        sensitivity_exempt=rule.sensitivity_exempt,
    )
