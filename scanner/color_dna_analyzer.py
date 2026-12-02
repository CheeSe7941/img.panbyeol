"""Color DNA · Alpha DNA · LSB 분석 [1-3-3, 1-3-4, 1-4-4~1-4-7, 2-7].

기본 결과는 통계와 특징값이다. 색상값·LSB 비율·Alpha 분포만으로 취약 의심이나 악성 판정을 내리지 않는다.
알려진 무해한 테스트 마커가 추출된 경우에만 은닉 의심(lsb_test_marker)으로 기록한다.
"""
import config
from scanner.findings import make_finding
from scanner.image_checker import to_array

LSB_SCAN_BYTES = 256


def extract_lsb_bytes(arr, nbytes: int) -> bytes:
    """RGB 채널의 최하위 비트를 행 우선 순서로 읽어 바이트로 묶는다(바이트당 MSB 먼저)."""
    import numpy as np
    bits = (arr[..., :3] & 1).reshape(-1)[: nbytes * 8]
    bits = bits[: (bits.size // 8) * 8]
    return np.packbits(bits.astype(np.uint8)).tobytes()


def embed_lsb_bytes(arr, payload: bytes):
    """extract_lsb_bytes와 같은 순서로 payload를 기록한 새 배열을 돌려준다(Mutation Lab 전용)."""
    import numpy as np
    out = arr.copy()
    rgb = out[..., :3].copy()
    flat = rgb.reshape(-1)
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
    if bits.size > flat.size:
        raise ValueError("이미지가 너무 작아 테스트 문자열을 기록할 수 없습니다.")
    flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits
    out[..., :3] = flat.reshape(rgb.shape)
    return out


def find_lsb_test_marker(arr):
    """알려진 테스트 마커로 시작하면 뒤따르는 테스트 문자열을 돌려준다. 없으면 None."""
    marker = config.LSB_TEST_MARKER.encode("ascii")
    raw = extract_lsb_bytes(arr, LSB_SCAN_BYTES)
    if not raw.startswith(marker):
        return None
    text = raw[len(marker):].split(b"\x00")[0]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in text)


def find_rgb_value_marker(arr):
    """픽셀 RGB 값 자체(행 우선, R·G·B 순)에 기록된 테스트 마커. 없으면 None."""
    marker = config.RGB_TEST_MARKER.encode("ascii")
    raw = arr[..., :3].reshape(-1)[:LSB_SCAN_BYTES].tobytes()
    if not raw.startswith(marker):
        return None
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw[len(marker):].split(b"\x00")[0])


def extract_alpha_lsb_bytes(arr, nbytes: int) -> bytes:
    import numpy as np
    bits = (arr[..., 3] & 1).reshape(-1)[: nbytes * 8]
    bits = bits[: (bits.size // 8) * 8]
    return np.packbits(bits.astype(np.uint8)).tobytes()


def find_alpha_test_marker(arr):
    """Alpha 채널 LSB에 기록된 테스트 마커. 없거나 알파 채널이 없으면 None."""
    if arr.shape[2] != 4:
        return None
    marker = config.ALPHA_TEST_MARKER.encode("ascii")
    raw = extract_alpha_lsb_bytes(arr, LSB_SCAN_BYTES)
    if not raw.startswith(marker):
        return None
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw[len(marker):].split(b"\x00")[0])


def _adjacent_agreement(plane) -> float:
    """가로로 이웃한 비트가 같은 비율. 무작위면 0.5에 가깝다."""
    if plane.shape[1] < 2:
        return 1.0
    return float((plane[:, 1:] == plane[:, :-1]).mean())


def analyze(im, fmt: str):
    """(color_features, alpha_features, finding 목록)을 돌려준다."""
    import numpy as np
    arr = to_array(im)
    height, width, channels = arr.shape
    rgb = arr[..., :3]
    findings = []

    packed = arr.reshape(-1, channels).astype(np.uint32)
    keys = (packed[:, 0] << 16) | (packed[:, 1] << 8) | packed[:, 2]
    if channels == 4:
        keys = (keys << 8) | packed[:, 3]
    color = {
        "width": width, "height": height,
        "unique_colors": int(np.unique(keys).size),
        "channels": {},
    }
    for i, name in enumerate("RGB"):
        ch = rgb[..., i]
        color["channels"][name] = {
            "mean": round(float(ch.mean()), 4), "std": round(float(ch.std()), 4),
            "min": int(ch.min()), "max": int(ch.max()),
            "histogram16": np.bincount(ch.reshape(-1) >> 4, minlength=16).tolist(),
        }

    alpha = {"present": channels == 4}
    if channels == 4 and config.ENABLE_ALPHA_ANALYSIS:
        a = arr[..., 3]
        alpha.update({
            "min": int(a.min()), "max": int(a.max()), "mean": round(float(a.mean()), 4),
            "transparent_pixels": int((a == 0).sum()),
            "partial_pixels": int(((a > 0) & (a < 255)).sum()),
            "opaque_pixels": int((a == 255).sum()),
        })

    if config.ENABLE_LSB_ANALYSIS:
        lsb = rgb & 1
        ratios = {name: round(float(lsb[..., i].mean()), 4) for i, name in enumerate("RGB")}
        adjacent = {name: round(_adjacent_agreement(lsb[..., i]), 4) for i, name in enumerate("RGB")}
        upper = round(float(np.mean([_adjacent_agreement((rgb[..., i] >> 4) & 1) for i in range(3)])), 4)
        color["lsb"] = {"one_ratio": ratios, "adjacent_agreement": adjacent,
                        "upper_bit_adjacent_agreement": upper}

        # JPEG는 손실 압축이라 픽셀 비트가 보존되지 않으므로 마커 검색을 적용하지 않는다.
        text = find_lsb_test_marker(arr) if fmt != "JPEG" else None
        rgb_text = find_rgb_value_marker(arr) if fmt != "JPEG" else None
        alpha_text = find_alpha_test_marker(arr) if fmt != "JPEG" and config.ENABLE_ALPHA_ANALYSIS else None
        if rgb_text is not None:
            findings.append(make_finding(
                "rgb_test_marker", location="pixel (0,0)부터 RGB 값 행 우선 순서",
                evidence={"marker": config.RGB_TEST_MARKER, "test_text": rgb_text},
                detail="픽셀 색상값에 기록된 테스트 마커 확인"))
        if alpha_text is not None:
            findings.append(make_finding(
                "alpha_test_marker", location="pixel (0,0)부터 Alpha LSB 행 우선 순서",
                evidence={"marker": config.ALPHA_TEST_MARKER, "test_text": alpha_text},
                detail="Alpha 채널 LSB 테스트 마커 확인"))
        if text is not None:
            findings.append(make_finding(
                "lsb_test_marker", location="pixel (0,0)부터 RGB LSB 행 우선 순서",
                evidence={"marker": config.LSB_TEST_MARKER, "test_text": text},
                detail="Mutation Lab 테스트 마커 확인"))

        th = config.HEURISTIC_THRESHOLDS
        noisy_lsb = (all(abs(v - 0.5) < th["lsb_ratio_tolerance"] for v in ratios.values())
                     and all(abs(v - 0.5) < th["lsb_adjacent_tolerance"] for v in adjacent.values()))
        # 무손실 형식에서, 상위 비트는 구조적인데 LSB 평면만 무작위에 가까운 경우에만 약한 신호로 기록한다.
        if (fmt == "PNG" and width * height >= th["lsb_min_pixels"] and noisy_lsb
                and upper >= th["lsb_upper_bit_structure_min"]):
            findings.append(make_finding(
                "lsb_statistical_anomaly", location="전체 픽셀 RGB LSB 평면",
                evidence={"one_ratio": ratios, "adjacent_agreement": adjacent,
                          "upper_bit_adjacent_agreement": upper, "thresholds": th}))
    return color, alpha, findings


def lsb_plane_image(im):
    """LSB 지도 [1-11-2]: 채널별 LSB를 0/255로 펼친 RGB 이미지. 통계 표시이며 악성 표시가 아니다."""
    from PIL import Image
    arr = to_array(im)
    return Image.fromarray(((arr[..., :3] & 1) * 255).astype("uint8"), "RGB")
