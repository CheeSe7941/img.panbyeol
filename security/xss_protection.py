"""XSS 방어 [1-12-7].

- 템플릿은 Jinja2 자동 이스케이프를 사용하고 |safe 필터를 쓰지 않는다.
- 사용자 파일명·메타데이터는 항상 이스케이프된 텍스트로만 출력한다.
- 응답에는 CSP 등 보안 헤더를 붙인다.
"""
import html
import re

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                               "script-src 'self'; object-src 'none'; base-uri 'none'; "
                               "frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def escape(value) -> str:
    """템플릿 밖(JSON이 아닌 문자열 조립)에서 HTML에 넣을 값을 이스케이프한다."""
    return html.escape(str(value), quote=True)


_XSS_PATTERNS = [
    ("HTML 태그", re.compile(r"<\s*/?\s*[a-zA-Z][^<>]{0,200}>")),
    ("javascript: 주소", re.compile(r"javascript\s*:", re.I)),
    ("이벤트 핸들러(on...=)", re.compile(r"\bon[a-z]{3,20}\s*=", re.I)),
]
_COMMAND_PATTERNS = [
    ("PHP 코드 표식", re.compile(r"<\?php", re.I)),
    ("셸·명령어 문자열", re.compile(r"powershell|cmd\.exe|/bin/(ba)?sh|\bcurl\s+http|\bwget\s+http", re.I)),
    ("eval 호출 형태", re.compile(r"\beval\s*\(", re.I)),
]


def find_xss_patterns(text) -> list:
    """문자열에서 HTML·JavaScript 형태(XSS에 쓰이는 형태)를 찾아 이름 목록으로 돌려준다."""
    text = str(text or "")
    return [name for name, pattern in _XSS_PATTERNS if pattern.search(text)]


def find_command_patterns(text) -> list:
    """문자열에서 스크립트·명령어 형태를 찾아 이름 목록으로 돌려준다."""
    text = str(text or "")
    return [name for name, pattern in _COMMAND_PATTERNS if pattern.search(text)]
