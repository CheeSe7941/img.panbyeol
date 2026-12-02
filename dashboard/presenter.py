"""판정 결과를 사람이 읽기 쉬운 문장으로 바꾼다(화면 표시 전용).

판정 자체는 scanner/verdict.py가 만든다. 여기서는 이미 만들어진 판정·근거·엔진 상태를
쉬운 말로 풀어 쓸 뿐이며, 근거에 없는 내용을 지어내지 않는다 [1-11-5].
"""
from scanner import verdict

VERDICT_UI = {
    verdict.SAFE: ("safe", "✔", "이 검사 범위에서 이상을 발견하지 못했습니다",
                   "형식 검증, 구조 분석, 백신 엔진 검사가 모두 끝났고 의심 근거가 없습니다. "
                   "절대적인 무해성 보증은 아닙니다."),
    verdict.SUSPICIOUS: ("suspicious", "!", "의심 근거가 발견되었습니다",
                         "파일 구조나 데이터 은닉과 관련된 근거가 있습니다. 악성코드로 확정된 것은 아닙니다. "
                         "아래 근거를 확인하세요."),
    verdict.ABNORMAL: ("abnormal", "✖", "정상적인 이미지 파일이 아닙니다",
                       "형식이 위장되었거나 손상되었거나 지원하지 않는 형식입니다. 악성코드로 확정된 것은 아닙니다."),
    verdict.HOLD: ("hold", "…", "검사를 끝내지 못해 판정을 보류했습니다",
                   "필수 검사가 완료되지 않았습니다. 안전하다는 뜻도, 위험하다는 뜻도 아닙니다."),
    verdict.MALWARE: ("malware", "☠", "백신 엔진이 알려진 악성코드를 탐지했습니다",
                      "파일은 격리되었습니다. 열거나 다른 곳에 전달하지 마세요."),
}

ENGINE_NAMES = {"clamav": "ClamAV 백신", "yara": "YARA 규칙"}
ENGINE_STATUS = {
    "CLEAN": (True, "이상 없음"),
    "DETECTED": (True, "탐지됨"),
    "HEURISTIC_MATCH": (True, "휴리스틱 규칙 일치"),
    "UNAVAILABLE": (False, "연결 안 됨"),
    "NO_RULES": (False, "규칙 없음"),
    "ERROR": (False, "오류"),
    "TIMEOUT": (False, "시간 초과"),
    "DISABLED": (False, "꺼져 있음"),
    "SKIPPED": (False, "검사 안 함"),
}

HOLD_TEXT = {
    "file_size_limit": ("파일이 너무 큽니다", "파일 크기 제한을 넘어 저장·분석하지 않았습니다. 더 작은 파일로 다시 시도하세요."),
    "image_pixel_limit": ("이미지 해상도가 너무 큽니다", "픽셀 수 제한을 넘어 디코딩하지 않았습니다."),
    "gif_frame_limit": ("GIF 프레임이 너무 많습니다", "프레임 수 제한을 넘어 디코딩하지 않았습니다."),
    "gif_total_pixel_limit": ("GIF 전체 크기가 너무 큽니다", "총 디코딩 픽셀 제한을 넘었습니다."),
    "gif_frame_error": ("GIF 프레임을 읽지 못했습니다", "일부 프레임 처리 중 오류가 났습니다."),
    "gif_analysis_disabled": ("GIF 분석이 꺼져 있습니다", "설정에서 GIF 분석을 켜야 합니다."),
    "scan_timeout": ("검사 시간이 초과되었습니다", "제한 시간 안에 분석을 끝내지 못했습니다."),
    "analysis_error": ("분석 중 오류가 발생했습니다", "분석기를 끝까지 실행하지 못했습니다."),
}

FINDING_TITLES = {
    "file_properties": "파일 기본 정보",
    "duplicate_file": "이미 등록된 파일(중복)",
    "gif_zero_duration": "지속시간 0인 GIF 프레임",
    "unsupported_format": "지원하지 않는 형식",
    "format_mismatch": "확장자와 실제 형식 불일치",
    "decode_error": "이미지를 열 수 없음(손상)",
    "structure_anomaly": "파일 구조 이상",
    "trailing_data": "파일 끝의 추가 데이터",
    "oversized_metadata": "비정상적으로 큰 메타데이터",
    "lsb_test_marker": "LSB 은닉 테스트 마커",
    "gif_frame_anomaly": "GIF 프레임 구조 이상",
    "yara_heuristic_match": "YARA 휴리스틱 규칙 일치",
    "lsb_statistical_anomaly": "LSB 통계 이상(약한 신호)",
    "metadata_oddity": "메타데이터 특이점(약한 신호)",
}
STRENGTH_LABELS = {"INFO": "정보", "WEAK": "약함", "MEDIUM": "중간", "STRONG": "강함"}


def finding_title(finding_type: str) -> str:
    return FINDING_TITLES.get(finding_type, finding_type)


def strength_label(strength: str) -> str:
    return STRENGTH_LABELS.get(strength, strength)


def engine_cards(engine_results) -> list:
    cards = []
    for r in engine_results or []:
        ok, text = ENGINE_STATUS.get(r.get("status"), (False, r.get("status") or "알 수 없음"))
        if r.get("status") == "DETECTED":
            text = f"탐지됨: {r.get('detection_name')}"
        cards.append({"name": ENGINE_NAMES.get(r.get("engine"), r.get("engine")), "engine": r.get("engine"),
                      "ok": ok, "alert": r.get("status") in ("DETECTED", "HEURISTIC_MATCH"), "text": text,
                      "status": r.get("status")})
    return cards


def _engine_action(engine: str, status: str):
    if engine == "clamav":
        return ("백신 엔진(ClamAV)에 연결하지 못했습니다",
                "서버에 ClamAV가 설치·실행되어 있지 않습니다. 서버에 SSH로 접속해 아래 명령을 한 번 실행한 뒤 "
                "‘재검사’를 누르세요.", "bash ~/img.panbyeol/setup_clamav.sh")
    if engine == "yara":
        return ("YARA 규칙 검사를 완료하지 못했습니다",
                "yara-python 설치 여부와 rules 폴더의 규칙 파일(*.yar)을 확인하세요.", None)
    return (f"검사 엔진 {engine}을(를) 실행하지 못했습니다", f"상태: {status}", None)


def hold_actions(hold_reasons, engine_results) -> list:
    """보류 사유를 '무엇이 문제이고 무엇을 하면 되는지'로 풀어 쓴다."""
    actions, seen = [], set()
    for r in engine_results or []:
        if r.get("status") not in verdict.ENGINE_COMPLETED_STATUSES and r.get("engine") not in seen:
            seen.add(r.get("engine"))
            title, text, cmd = _engine_action(r.get("engine"), r.get("status"))
            actions.append({"title": title, "text": text, "cmd": cmd})
    for h in hold_reasons or []:
        code = h.get("code")
        if code in HOLD_TEXT and code not in seen:
            seen.add(code)
            actions.append({"title": HOLD_TEXT[code][0], "text": HOLD_TEXT[code][1]})
        elif code == "engine_result_missing" and code not in seen:
            seen.add(code)
            actions.append({"title": "검사 엔진 결과가 없습니다", "text": h.get("detail", "")})
    return actions


LEVEL_HELP = {
    "LOW": "웬만한 파일은 받아들입니다. 확정 악성코드와 이미지가 아닌 파일만 차단하고 나머지는 경고와 함께 저장합니다.",
    "MEDIUM": "기본 권장. 확장자 위장·손상 파일과 강한 의심 근거가 있는 파일을 차단합니다.",
    "HIGH": "검사를 끝내지 못한 파일과 중간 수준 의심 근거까지 차단합니다. 약한 통계 신호도 표시합니다.",
    "IMPOSSIBLE": "가장 엄격. 모든 검사를 통과하고 의심 신호와 메타데이터가 전혀 없는 ‘안전’ 파일만 받아들입니다.",
}


def security_levels() -> list:
    """단계 선택 화면용: 단계별 설명과 허용/차단 항목."""
    import config
    from scanner import admission
    out = []
    for level in config.SECURITY_LEVELS:
        blocked = admission.blocked_items(level)
        out.append({"level": level, "help": LEVEL_HELP[level], "default": level == config.DEFAULT_SCAN_SENSITIVITY,
                    "false_positive_warning": "WEAK" in config.SENSITIVITY_SELECTION[level],
                    "items": [{"text": text, "blocked": key in blocked} for key, text in admission.POLICY_ITEMS]})
    return out


def present(final_verdict, risk_severity, engine_results=None, hold_reasons=None, admission=None) -> dict:
    key, icon, headline, summary = VERDICT_UI.get(final_verdict, ("hold", "?", final_verdict, ""))
    return {"key": key, "icon": icon, "headline": headline, "summary": summary,
            "label": final_verdict, "risk": risk_severity, "admission": admission,
            "engines": engine_cards(engine_results),
            "actions": hold_actions(hold_reasons, engine_results) if final_verdict == verdict.HOLD else []}


def engine_health() -> list:
    """첫 화면에 보여 줄 검사 엔진 준비 상태."""
    from scanner import clamav_scanner, yara_scanner
    clam = clamav_scanner.ping()
    yara = yara_scanner.scan_bytes(b"")
    yara_ok = yara["status"] in verdict.ENGINE_COMPLETED_STATUSES
    return [
        {"name": ENGINE_NAMES["clamav"], "ok": clam["ok"],
         "text": "연결됨" if clam["ok"] else "연결 안 됨",
         "help": None if clam["ok"] else _engine_action("clamav", "UNAVAILABLE")[1],
         "cmd": None if clam["ok"] else _engine_action("clamav", "UNAVAILABLE")[2]},
        {"name": ENGINE_NAMES["yara"], "ok": yara_ok,
         "text": "준비됨" if yara_ok else ENGINE_STATUS.get(yara["status"], (False, yara["status"]))[1],
         "help": None if yara_ok else _engine_action("yara", yara["status"])[1], "cmd": None},
    ]


def short_time(value) -> str:
    """'2026-12-02T04:43:54.2+00:00' → '2026-12-02 04:43 UTC'"""
    text = str(value or "")
    return f"{text[:10]} {text[11:16]} UTC" if len(text) >= 16 else text


# ---------------------------------------------------------------------------
# 검사 과정 표: 분석 모듈별로 "무엇을 검사했고, 무엇이 발견되었고, 어떻게 처리했는지"
# 이미 저장된 근거(raw_findings)와 DNA 수치만으로 만든다. 근거에 없는 내용은 쓰지 않는다.
# ---------------------------------------------------------------------------
FINDING_TITLES.update({
    "rgb_test_marker": "RGB 색상값 은닉 테스트 마커",
    "alpha_test_marker": "Alpha 채널 은닉 테스트 마커",
    "gif_frame_test_marker": "GIF 프레임 분산 은닉 테스트 마커",
    "metadata_suspicious_string": "메타데이터 속 스크립트·명령어 문자열",
    "xss_pattern_in_metadata": "메타데이터 속 HTML·JavaScript 문자열",
    "xss_pattern_in_filename": "파일명 속 HTML·JavaScript 문자열",
})

MODULES = [
    ("signature", "File Signature Analyzer", "확장자와 실제 파일 형식", {"format_mismatch", "unsupported_format"}),
    ("structure", "Structure Analyzer", "이미지 헤더·청크·프레임 구조", {"decode_error", "structure_anomaly"}),
    ("binary", "Binary Analyzer", "파일 내부 및 이미지 종료 뒤 추가 데이터", {"trailing_data", "yara_heuristic_match"}),
    ("metadata", "Metadata Analyzer", "EXIF 및 메타데이터", {"oversized_metadata", "metadata_oddity", "metadata_suspicious_string"}),
    ("lsb", "LSB Analyzer", "픽셀 최하위 비트 패턴", {"lsb_test_marker", "lsb_statistical_anomaly"}),
    ("rgb", "RGB Analyzer", "RGB 색상값과 통계", {"rgb_test_marker"}),
    ("alpha", "Alpha Analyzer", "투명도 채널 데이터", {"alpha_test_marker"}),
    ("gif", "GIF Frame Analyzer", "프레임별 구조와 색상 데이터", {"gif_frame_test_marker", "gif_frame_anomaly", "gif_zero_duration"}),
    ("web", "Web Security Analyzer", "XSS 및 사용자 입력", {"xss_pattern_in_filename", "xss_pattern_in_metadata"}),
]
PIXEL_MODULES = {"binary", "metadata", "lsb", "rgb", "alpha", "gif"}
STATUS_LABELS = {"clean": "이상 없음", "found": "발견", "na": "적용 불가", "limited": "제한적 적용",
                 "skipped": "수행 못 함"}


def _checked_text(key, fmt, dna) -> tuple:
    """(상태 초기값, 무엇을 검사했는지 설명)."""
    color, alpha = dna.get("color") or {}, dna.get("alpha") or {}
    meta, frames = dna.get("metadata") or {}, dna.get("frames") or {}
    lsb = color.get("lsb") or {}
    if key == "signature":
        return "clean", f"확장자, MIME, 파일 시그니처(매직 넘버), 디코더 결과를 서로 대조했습니다. 판독된 실제 형식: {fmt or '알 수 없음'}."
    if key == "structure":
        return "clean", "헤더부터 종료 표식까지 청크·세그먼트·프레임 구조를 따라가며 길이와 CRC를 확인하고, 디코더로 픽셀 전체를 디코딩했습니다."
    if key == "binary":
        return "clean", "이미지 데이터가 끝나는 지점 뒤에 남는 바이트가 있는지 확인하고, YARA 규칙으로 파일 전체의 바이트 패턴을 검사했습니다."
    if key == "metadata":
        return "clean", (f"EXIF 태그 {meta.get('exif_tag_count', 0)}개, 텍스트 항목 {len(meta.get('text') or {})}개, "
                         f"메타데이터 합계 {meta.get('total_metadata_bytes', 0)}바이트의 크기와 문자열을 검사했습니다.")
    if key == "lsb":
        ratio = lsb.get("one_ratio") or {}
        stats = f"LSB가 1인 비율 R {ratio.get('R')}, G {ratio.get('G')}, B {ratio.get('B')}"
        if fmt == "JPEG":
            return "limited", f"{stats}을 기록만 했습니다. JPG는 손실 압축이라 픽셀 비트가 보존되지 않으므로 PNG와 같은 LSB 은닉 검사를 적용하지 않습니다."
        if fmt == "GIF":
            return "clean", f"첫 프레임의 {stats}을 계산하고 LSB 테스트 마커를 검색했습니다. 프레임별 검사는 GIF Frame Analyzer가 수행합니다."
        return "clean", f"{stats}과 이웃 비트 일치율을 계산하고, LSB에 기록된 테스트 마커를 검색했습니다."
    if key == "rgb":
        ch = color.get("channels") or {}
        mean = ", ".join(f"{c} {ch.get(c, {}).get('mean')}" for c in "RGB")
        text = f"색상 수 {color.get('unique_colors')}개, 채널 평균({mean})과 분포를 계산"
        if fmt == "JPEG":
            return "limited", text + "했습니다. JPG는 손실 압축이라 색상값에 직접 기록된 데이터 검색은 적용하지 않습니다."
        return "clean", text + "하고, 픽셀 색상값에 직접 기록된 테스트 마커를 검색했습니다."
    if key == "alpha":
        if fmt == "JPEG":
            return "na", "일반적인 JPG는 투명도 채널을 지원하지 않습니다."
        if not alpha.get("present"):
            return "na", "이 이미지에는 투명도 채널이 없습니다."
        what = "투명 색상 인덱스로 만들어진 " if fmt == "GIF" else ""
        return "clean", (f"{what}투명 픽셀 {alpha.get('transparent_pixels', 0)}개, 반투명 픽셀 {alpha.get('partial_pixels', 0)}개의 "
                         "분포를 계산하고, Alpha LSB에 기록된 테스트 마커를 검색했습니다.")
    if key == "gif":
        if fmt != "GIF":
            return "na", "GIF가 아니므로 프레임 분석 대상이 아닙니다."
        return "clean", (f"프레임 {frames.get('frame_count', 0)}개를 전부 디코딩해 프레임별 해시·크기·지속시간·팔레트·변화량을 비교하고, "
                         "여러 프레임에 나뉘어 기록된 테스트 마커를 검색했습니다. (프레임 번호는 0부터)")
    return "clean", "업로드 파일명과 메타데이터 문자열에서 HTML·JavaScript 형태를 검사했습니다. 화면에 출력할 때는 항상 HTML 이스케이프를 적용합니다."


def _action(findings) -> str:
    if any(f.get("abnormal") for f in findings):
        return "비정상 파일로 분류했습니다. 악성코드 확정은 아닙니다."
    strengths = {f.get("strength") for f in findings}
    if strengths & {"STRONG", "MEDIUM"}:
        return "의심 근거로 기록했습니다. 악성코드 확정은 아닙니다."
    if "WEAK" in strengths:
        return "약한 신호로 기록했습니다. High 이상 단계에서만 판정에 반영합니다."
    return "참고 정보로만 기록했습니다."


# 발견 항목별 팁: (왜 취약한가, 무엇을 하면 좋은가)
_PIXEL_DO = ("출처가 확실하지 않으면 사용하지 말고 원본을 다시 받으세요. 숨은 데이터를 없애려면 JPG로 변환하거나 크기를 "
             "조절하는 등 픽셀 값이 바뀌는 재저장이 필요합니다. 이 사이트의 '정화'는 픽셀을 그대로 보존하므로 픽셀 속 데이터는 "
             "지워지지 않습니다.")
TIPS = {
    "lsb_test_marker": ("PNG·GIF 같은 무손실 형식은 픽셀 값이 1비트까지 그대로 보존됩니다. 그래서 색의 맨 끝 비트(LSB)를 바꿔도 "
                        "눈으로는 차이가 보이지 않아, 이미지를 데이터 운반 통로로 쓸 수 있습니다.", _PIXEL_DO),
    "lsb_statistical_anomaly": ("LSB 평면이 무작위에 가까우면 데이터가 숨겨졌을 가능성이 있지만, 사진·노이즈가 많은 그림에서도 "
                                "흔히 나타나는 약한 신호입니다.", "이것만으로 문제 삼지 말고, 다른 근거가 함께 있는지와 파일 출처를 확인하세요."),
    "rgb_test_marker": ("픽셀의 색상값(R·G·B 숫자) 자체를 데이터로 쓸 수 있습니다. 픽셀 몇 개의 색만 달라지므로 "
                        "그림으로는 거의 티가 나지 않습니다.", _PIXEL_DO),
    "alpha_test_marker": ("투명도(Alpha) 채널은 화면에서 잘 보이지 않는 값이라 데이터를 숨기기 쉽습니다. 완전 투명한 영역의 값은 "
                          "아무도 확인하지 않습니다.", "투명도가 필요 없는 이미지라면 Alpha 채널을 제거해(불투명 배경으로 합쳐) 다시 저장하세요. "
                          "투명도가 필요하면 출처를 확인한 원본을 사용하세요."),
    "gif_frame_test_marker": ("GIF는 프레임이 여러 장이라 데이터를 조금씩 나눠 숨길 수 있습니다. 첫 프레임만 검사하는 도구는 "
                              "이를 놓칩니다.", "모든 프레임을 검사하는 도구를 쓰고(이 사이트는 전부 검사합니다), 출처가 불확실한 GIF는 "
                              "색 수를 줄이거나 크기를 바꿔 다시 만들어 사용하세요."),
    "gif_frame_anomaly": ("프레임 구조가 규격과 다르면 프로그램마다 다르게 해석해, 일부 뷰어에서 오류나 취약점 문제를 일으킬 수 있습니다.",
                          "'정화'로 프레임을 새로 만들어 저장하거나, 원본을 다시 받으세요."),
    "oversized_metadata": ("메타데이터는 그림에 표시되지 않는 부가 영역이라, 크기가 지나치게 크면 다른 데이터를 실어 나르는 데 "
                           "쓰였을 수 있습니다.", "'정화'에서 메타데이터 제거를 선택해 다시 저장하세요. 그림 내용은 그대로 유지됩니다."),
    "metadata_suspicious_string": ("메타데이터 문자열은 이미지에서는 실행되지 않지만, 서버가 이 파일을 스크립트로 해석하도록 잘못 "
                                   "설정되어 있거나 다른 프로그램이 이 값을 그대로 실행하면 문제가 됩니다.",
                                   "'정화'로 메타데이터를 제거하세요. 서버 운영자는 업로드 폴더에서 스크립트가 실행되지 않게 하고, "
                                   "메타데이터 값을 명령어나 코드로 넘기지 마세요."),
    "metadata_oddity": ("메타데이터가 규격대로 읽히지 않았습니다. 대부분 저장 프로그램의 문제입니다.",
                        "신경 쓰인다면 '정화'로 메타데이터를 제거하세요."),
    "trailing_data": ("이미지 프로그램은 종료 지점까지만 읽기 때문에 그 뒤에 붙은 데이터는 그림에 나타나지 않습니다. "
                      "그래서 다른 파일이나 데이터를 몰래 붙여 전달할 수 있습니다.",
                      "'정화'를 실행하면 종료 지점 뒤의 데이터를 버리고 이미지 부분만 새로 저장합니다."),
    "yara_heuristic_match": ("파일 안에서 스크립트 모양의 문자열이나 테스트 패턴이 발견되었습니다. 이미지로 열 때는 실행되지 않지만 "
                             "이미지에 있을 이유가 없는 내용입니다.", "어느 위치에서 나왔는지(메타데이터·파일 끝) 위 항목을 확인하고 '정화'로 제거하세요."),
    "format_mismatch": ("확장자와 실제 형식이 다르면 사람과 프로그램이 파일 종류를 잘못 판단합니다. 확장자만 믿는 서버·필터를 "
                        "통과시키는 데 쓰이는 수법입니다.", "실제 형식에 맞는 확장자로 고쳐서 다시 올리세요. 서버 운영자는 확장자가 아니라 "
                        "파일 시그니처와 디코딩 결과로 형식을 확인해야 합니다."),
    "unsupported_format": ("이 사이트가 분석할 수 있는 형식(PNG·JPEG·GIF)이 아니어서 내용을 확인할 수 없습니다.",
                           "PNG·JPEG·GIF 중 하나로 저장해서 다시 올리세요."),
    "decode_error": ("파일이 손상되었거나 일부러 규격에 어긋나게 만들어졌습니다. 이런 파일은 프로그램마다 다르게 해석되어 "
                     "뷰어의 오류나 취약점을 건드릴 수 있습니다.", "열지 말고 원본을 다시 받으세요. 전송 중 깨진 것일 수 있습니다."),
    "structure_anomaly": ("청크·세그먼트 구조가 규격과 다릅니다(CRC 불일치, 종료 표식 없음 등). 손상되었거나 누군가 파일 내부를 "
                          "직접 고쳤다는 뜻입니다.", "원본을 다시 받거나, 이미지가 열린다면 '정화'로 구조를 새로 만들어 저장하세요."),
    "xss_pattern_in_filename": ("파일명을 웹 화면에 그대로 출력하는 사이트에서는 이 문자열이 HTML로 해석되어 스크립트가 실행될 수 "
                                "있습니다(XSS). 이미지 자체가 아니라 그 사이트의 출력 방식이 취약한 것입니다.",
                                "파일명을 일반적인 이름으로 바꾸세요. 사이트 운영자는 사용자 입력을 출력할 때 반드시 HTML 이스케이프를 "
                                "적용하고, 저장 파일명은 서버가 새로 만든 이름을 쓰세요(이 사이트는 둘 다 적용)."),
    "xss_pattern_in_metadata": ("메타데이터 값을 웹 화면에 그대로 보여 주는 사이트(갤러리·EXIF 뷰어 등)에서는 이 문자열이 "
                                "스크립트로 실행될 수 있습니다(XSS).", "'정화'로 메타데이터를 제거하세요. 사이트 운영자는 메타데이터도 "
                                "사용자 입력으로 취급해 이스케이프해야 합니다."),
}
ENGINE_TIP = ("백신 엔진이 알려진 악성코드 시그니처와 일치한다고 확정했습니다.",
              "파일을 열거나 다른 사람에게 전달하지 말고 삭제하세요. 받은 경로(사이트·메신저)도 다시 확인하세요. "
              "EICAR 테스트 파일이라면 연동 확인용이므로 정상 동작입니다.")


def _tips(findings) -> list:
    seen, out = set(), []
    for f in findings:
        kind = f.get("finding_type")
        if kind in TIPS and kind not in seen:
            seen.add(kind)
            out.append({"title": finding_title(kind), "why": TIPS[kind][0], "do": TIPS[kind][1]})
    return out


def analysis_steps(fmt, raw_findings, dna, hold_reasons=None, engine_results=None) -> dict:
    """{'steps': [...], 'summary': {...}} — 분석 모듈별 검사 내용과 결과."""
    raw, dna = list(raw_findings or []), dna or {}
    analyzed = bool(dna.get("color") or dna.get("metadata"))
    types = {f.get("finding_type") for f in raw}
    if "unsupported_format" in types:
        reason = "허용 형식(PNG·JPEG·GIF)이 아니어서 디코딩하지 않았습니다."
    elif "decode_error" in types:
        reason = "이미지를 디코딩하지 못해 픽셀·메타데이터 분석을 수행할 수 없었습니다."
    elif hold_reasons:
        reason = "자원 제한 초과 등으로 분석을 중단했습니다: " + "; ".join(
            h.get("detail", "") for h in hold_reasons if not str(h.get("code", "")).startswith("engine"))
    else:
        reason = "분석을 수행하지 못했습니다."

    steps = []
    for key, name, target, owned in MODULES:
        mine = [f for f in raw if f.get("finding_type") in owned]
        real = [f for f in mine if f.get("strength") != "INFO"]
        status, checked = _checked_text(key, fmt, dna)
        if key in PIXEL_MODULES and not analyzed and not real:
            status, checked = ("na", checked) if status == "na" and fmt else ("skipped", reason)
        if key == "structure" and not analyzed and not real and "unsupported_format" in types:
            status, checked = "skipped", reason
        if real:
            status = "found"
        steps.append({
            "key": key, "name": name, "target": target, "status": status, "label": STATUS_LABELS[status],
            "checked": checked,
            "found": [{"title": finding_title(f["finding_type"]), "text": f.get("explanation", ""),
                       "location": f.get("location", ""), "strength": strength_label(f.get("strength"))}
                      for f in (real or [])],
            "notes": [f.get("explanation", "") for f in mine if f.get("strength") == "INFO"],
            "action": _action(real) if real else "",
            "tips": _tips(real),
        })
    for card in engine_cards(engine_results):
        found = card["status"] in ("DETECTED", "HEURISTIC_MATCH")
        status = "found" if found else ("clean" if card["ok"] else "skipped")
        what = ("알려진 악성코드 시그니처로 파일 전체를 검사했습니다." if card["engine"] == "clamav"
                else "관리자가 준비한 YARA 규칙으로 파일 바이트 패턴을 검사했습니다.")
        steps.append({
            "key": card["engine"], "name": card["name"] + " 엔진", "target": "알려진 악성코드·규칙 패턴",
            "status": status, "label": STATUS_LABELS[status] if not found else card["text"],
            "checked": what if card["ok"] else f"엔진을 실행하지 못했습니다({card['text']}). 이 검사는 완료되지 않았습니다.",
            "found": [], "notes": [],
            "action": ("확정 탐지로 처리해 파일을 차단·격리했습니다." if card["status"] == "DETECTED"
                       else "휴리스틱 규칙 일치를 의심 근거로 기록했습니다." if found else ""),
            "tips": ([{"title": "악성코드 탐지", "why": ENGINE_TIP[0], "do": ENGINE_TIP[1]}]
                     if card["status"] == "DETECTED" else []),
        })
    count = lambda s: sum(1 for step in steps if step["status"] == s)
    return {"steps": steps, "summary": {"total": len(steps), "found": count("found"), "clean": count("clean"),
                                        "na": count("na") + count("limited"), "skipped": count("skipped")}}
