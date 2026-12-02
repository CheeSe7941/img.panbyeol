"""RGB 값·Alpha 채널·GIF 프레임에 무해한 테스트 문자열을 기록한다 (은닉 기법별 탐지 확인용).

실행되지 않는 짧은 ASCII 문자열만 기록한다. 실제 악성코드·실행 페이로드를 넣지 않는다 [1-7-9].
"""
import io

import config
from mutation_lab import gif_mutation
from mutation_lab.text_policy import validate_test_text
from scanner import color_dna_analyzer
from scanner.image_checker import to_array


def _png(arr) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")
    return buf.getvalue()


def embed_rgb_values(data: bytes, text: str = None):
    """RGB Data Hiding: 첫 픽셀들의 R·G·B 값 자체를 테스트 문자열의 바이트로 바꾼다."""
    import numpy as np
    from PIL import Image
    text = validate_test_text(text)
    payload = np.frombuffer((config.RGB_TEST_MARKER + text).encode("ascii") + b"\x00", dtype=np.uint8)
    arr = to_array(Image.open(io.BytesIO(data))).copy()
    rgb = arr[..., :3].copy()
    flat = rgb.reshape(-1)
    if payload.size > flat.size:
        raise ValueError("이미지가 너무 작아 테스트 문자열을 기록할 수 없습니다.")
    flat[: payload.size] = payload
    arr[..., :3] = flat.reshape(rgb.shape)
    return _png(arr), {"marker": config.RGB_TEST_MARKER, "text": text, "pixels_changed": -(-payload.size // 3)}


def embed_alpha(data: bytes, text: str = None):
    """Alpha Channel Hiding: 투명도 채널의 LSB에 테스트 문자열을 기록한다(없으면 알파 채널을 추가)."""
    import numpy as np
    from PIL import Image
    text = validate_test_text(text)
    bits = np.unpackbits(np.frombuffer((config.ALPHA_TEST_MARKER + text).encode("ascii") + b"\x00", dtype=np.uint8))
    arr = np.asarray(Image.open(io.BytesIO(data)).convert("RGBA")).copy()
    alpha = arr[..., 3].copy().reshape(-1)
    if bits.size > alpha.size:
        raise ValueError("이미지가 너무 작아 테스트 문자열을 기록할 수 없습니다.")
    alpha[: bits.size] = (alpha[: bits.size] & 0xFE) | bits
    arr[..., 3] = alpha.reshape(arr.shape[:2])
    return _png(arr), {"marker": config.ALPHA_TEST_MARKER, "text": text}


def embed_gif_frames(data: bytes, text: str = None):
    """GIF Frame Steganography: 테스트 문자열을 프레임마다 몇 바이트씩 나누어 RGB LSB에 기록한다."""
    import numpy as np
    from PIL import Image
    text = validate_test_text(text)
    payload = (config.GIF_FRAME_TEST_MARKER + text).encode("ascii") + b"\x00"
    size = config.GIF_FRAME_CHUNK_BYTES
    frames, durations, loop = gif_mutation._load_frames(data)
    needed = -(-len(payload) // size)
    if needed > len(frames):
        raise ValueError(f"프레임이 부족합니다(필요 {needed}개, 현재 {len(frames)}개). 더 짧은 문자열을 쓰세요.")
    out = []
    for index, frame in enumerate(frames):
        arr = np.asarray(frame.convert("RGB")).copy()
        chunk = payload[index * size:(index + 1) * size].ljust(size, b"\x00")
        out.append(Image.fromarray(color_dna_analyzer.embed_lsb_bytes(arr, chunk)))
    buf = io.BytesIO()
    kwargs = {"save_all": True, "append_images": out[1:], "duration": durations}
    if loop is not None:
        kwargs["loop"] = loop
    out[0].save(buf, "GIF", **kwargs)
    return buf.getvalue(), {"marker": config.GIF_FRAME_TEST_MARKER, "text": text, "frames_used": needed,
                            "bytes_per_frame": size}
