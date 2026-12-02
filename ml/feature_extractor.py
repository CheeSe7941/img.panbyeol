"""이미지 특징 추출 [1-17-9]: Pillow·NumPy 기반의 단순 특징. 도트/2D 분류와 정상 패턴 실험에 쓴다."""
import io

FEATURE_NAMES = [
    "log_pixels", "aspect_ratio", "unique_colors_log", "unique_color_ratio", "has_alpha",
    "transparent_ratio", "mean_r", "mean_g", "mean_b", "std_r", "std_g", "std_b",
    "same_right_ratio", "same_down_ratio", "mean_run_length", "lsb_one_ratio",
    "lsb_adjacent_agreement", "edge_strength", "top16_color_coverage",
]


def extract(source) -> list:
    """파일 경로, 바이트, 또는 Pillow 이미지에서 특징 벡터(FEATURE_NAMES 순서)를 만든다."""
    import numpy as np
    from PIL import Image
    if isinstance(source, (bytes, bytearray)):
        im = Image.open(io.BytesIO(source))
    elif isinstance(source, Image.Image):
        im = source
    else:
        im = Image.open(source)
    arr = np.asarray(im.convert("RGBA")).astype(np.int32)
    h, w, _ = arr.shape
    rgb, alpha = arr[..., :3], arr[..., 3]
    pixels = h * w
    keys = (rgb[..., 0] << 16) | (rgb[..., 1] << 8) | rgb[..., 2]
    values, counts = np.unique(keys, return_counts=True)
    same_right = (keys[:, 1:] == keys[:, :-1]) if w > 1 else np.ones((h, 1), bool)
    same_down = (keys[1:, :] == keys[:-1, :]) if h > 1 else np.ones((1, w), bool)
    gray = rgb.mean(axis=2)
    edge = (np.abs(np.diff(gray, axis=1)).mean() if w > 1 else 0.0) + \
           (np.abs(np.diff(gray, axis=0)).mean() if h > 1 else 0.0)
    lsb = rgb & 1
    lsb_adj = (lsb[:, 1:] == lsb[:, :-1]).mean() if w > 1 else 1.0
    return [
        float(np.log10(pixels)), w / h, float(np.log10(values.size)), values.size / pixels,
        float(alpha.min() < 255), float((alpha == 0).mean()),
        *[float(rgb[..., i].mean()) for i in range(3)], *[float(rgb[..., i].std()) for i in range(3)],
        float(same_right.mean()), float(same_down.mean()),
        float(1.0 / max(1e-9, 1.0 - same_right.mean())) if same_right.mean() < 1 else float(w),
        float(lsb.mean()), float(lsb_adj), float(edge),
        float(np.sort(counts)[::-1][:16].sum() / pixels),
    ]
