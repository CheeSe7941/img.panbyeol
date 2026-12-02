"""사용자 파일명 처리 [1-12-3]. 사용자 파일명은 표시·기록용으로만 쓰고 경로로 쓰지 않는다."""
import re
import unicodedata

_MAX_LEN = 200


def display_name(filename) -> str:
    """경로 구분자·제어문자를 제거한 표시용 이름. 화면 출력 시에는 템플릿이 추가로 HTML 이스케이프한다."""
    name = unicodedata.normalize("NFC", str(filename or ""))
    name = name.replace("\\", "/").split("/")[-1]          # 디렉터리 부분 제거
    name = "".join(ch for ch in name if ch.isprintable())
    name = re.sub(r"\s+", " ", name).strip().lstrip(".")
    return name[:_MAX_LEN] or "unnamed"


def has_path_tricks(filename) -> bool:
    raw = str(filename or "")
    return any(t in raw for t in ("..", "/", "\\", "\x00", ":"))
