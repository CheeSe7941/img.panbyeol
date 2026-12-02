"""추가 데이터 테스트 [1-7-4]: 이미지 종료 데이터 뒤에 무해한 식별 문자열을 붙인다."""
import config
from mutation_lab.text_policy import validate_test_text


def append(data: bytes, text: str = None):
    text = validate_test_text(text)
    tail = (config.TRAILING_TEST_MARKER + text).encode("ascii")
    return data + tail, {"marker": config.TRAILING_TEST_MARKER, "text": text,
                         "offset": len(data), "length": len(tail)}
