"""LSB 테스트 [1-7-2]: 실행되지 않는 짧은 테스트 문자열을 픽셀 LSB에 기록한다."""
import io

import config
from mutation_lab.text_policy import validate_test_text
from scanner import color_dna_analyzer
from scanner.image_checker import to_array


def embed(data: bytes, text: str = None):
    """마커 + 테스트 문자열을 RGB LSB에 기록한 PNG를 만든다. (새 바이트, 파라미터)."""
    from PIL import Image
    text = validate_test_text(text)
    payload = (config.LSB_TEST_MARKER + text).encode("ascii") + b"\x00"
    im = Image.open(io.BytesIO(data))
    arr = color_dna_analyzer.embed_lsb_bytes(to_array(im), payload)
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")   # LSB는 무손실 형식에서만 보존되므로 PNG로 저장
    return buf.getvalue(), {"marker": config.LSB_TEST_MARKER, "text": text, "output_format": "PNG"}
