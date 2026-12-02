"""CSRF 방어 [1-12-8]: 서명된 이중 제출 쿠키(double-submit cookie).

상태를 바꾸는 모든 POST 요청은 쿠키의 토큰과 폼의 토큰이 같고 서명이 유효해야 한다.
"""
import hashlib
import hmac
import secrets

import config

COOKIE_NAME = "csrf_token"
FIELD_NAME = "csrf_token"
_runtime_key = secrets.token_bytes(32)


def _key() -> bytes:
    return config.SECRET_KEY.encode("utf-8") if config.SECRET_KEY else _runtime_key


def _sign(nonce: str) -> str:
    return hmac.new(_key(), nonce.encode("ascii"), hashlib.sha256).hexdigest()


def new_token() -> str:
    nonce = secrets.token_hex(16)
    return f"{nonce}.{_sign(nonce)}"


def is_valid_token(token) -> bool:
    if not isinstance(token, str) or token.count(".") != 1:
        return False
    nonce, signature = token.split(".")
    if not nonce or not all(c in "0123456789abcdef" for c in nonce):
        return False
    return hmac.compare_digest(signature, _sign(nonce))


def verify(cookie_token, form_token) -> bool:
    if not cookie_token or not form_token:
        return False
    return hmac.compare_digest(str(cookie_token), str(form_token)) and is_valid_token(cookie_token)
