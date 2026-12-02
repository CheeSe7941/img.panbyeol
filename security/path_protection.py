"""경로 조작 방어 [1-12-3]. 저장 경로는 서버가 정한 디렉터리 안으로 고정한다."""
import re
import uuid
from pathlib import Path

_STORED_NAME = re.compile(r"^[0-9a-f]{32}\.(png|jpg|gif|bin)$")


class PathViolation(ValueError):
    pass


def new_stored_name(extension: str) -> str:
    """사용자 파일명과 무관한 임의 파일명."""
    ext = extension if extension in (".png", ".jpg", ".gif") else ".bin"
    return uuid.uuid4().hex + ext


def safe_join(base_dir, stored_name: str) -> Path:
    """stored_name이 서버가 만든 형식이고 결과 경로가 base_dir 바로 아래일 때만 허용한다."""
    if not isinstance(stored_name, str) or not _STORED_NAME.match(stored_name):
        raise PathViolation("허용되지 않는 저장 파일명")
    base = Path(base_dir).resolve()
    target = (base / stored_name).resolve()
    if target.parent != base:
        raise PathViolation("저장 경로가 지정된 디렉터리를 벗어남")
    return target
