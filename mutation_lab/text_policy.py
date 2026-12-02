"""Mutation Lab 테스트 문자열 정책 [1-7-9].

실행되지 않는 짧은 ASCII 문자열만 허용한다. 실제 악성코드·실행 페이로드를 만들거나 넣지 않는다.
"""
import re

import config

_ALLOWED = re.compile(r"^[A-Za-z0-9 _.\-]+$")


def validate_test_text(text) -> str:
    text = "hello-test" if text in (None, "") else str(text)
    if len(text) > config.MAX_TEST_TEXT_LENGTH:
        raise ValueError(f"테스트 문자열은 {config.MAX_TEST_TEXT_LENGTH}자 이하여야 합니다.")
    if not _ALLOWED.match(text):
        raise ValueError("테스트 문자열은 영문·숫자·공백·'_'·'.'·'-'만 사용할 수 있습니다.")
    return text
